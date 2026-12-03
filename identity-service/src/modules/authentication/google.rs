use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::{
    error::AppError,
    modules::{
        audit::{AuditEvent, AuditRepository},
        tokens::{CreateRefreshToken, KeyManager, RefreshTokenRepository},
        users::{AccountStatus, User, UserRepository},
    },
    security::{
        jwt::AccessTokenClaims,
        tokens::generate_opaque_token,
    },
    state::AppState,
};

#[derive(Debug, Serialize)]
pub struct GoogleAuthUrlResponse {
    pub authorization_url: String,
    pub state: String,
    pub nonce: String,
}

#[derive(Debug, Deserialize)]
pub struct GoogleCallbackPayload {
    pub provider_subject: String,
    pub email: String,
    pub email_verified: bool,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub tenant_id: Option<Uuid>,
}

/// Google OIDC Federation service.
/// Links external Google identities (`oauth_accounts`) to internal `users` without storing provider access tokens.
pub struct GoogleAuthService;

impl GoogleAuthService {
    pub fn build_authorization_url(
        google_client_id: &str,
        redirect_uri: &str,
    ) -> Result<GoogleAuthUrlResponse, AppError> {
        let state = generate_opaque_token("gst_", 24);
        let nonce = generate_opaque_token("gno_", 24);

        let mut url = Url::parse("https://accounts.google.com/o/oauth2/v2/auth")
            .map_err(|e| AppError::Internal(format!("invalid google auth URL: {e}")))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("client_id", google_client_id);
            q.append_pair("redirect_uri", redirect_uri);
            q.append_pair("response_type", "code");
            q.append_pair("scope", "openid email profile");
            q.append_pair("state", &state);
            q.append_pair("nonce", &nonce);
            q.append_pair("access_type", "online");
        }

        Ok(GoogleAuthUrlResponse {
            authorization_url: url.to_string(),
            state,
            nonce,
        })
    }

    /// Link or provision an internal user from a verified Google OIDC identity (`sub`, `email`).
    pub async fn complete_federated_login(
        state: &AppState,
        payload: GoogleCallbackPayload,
        ip: Option<&str>,
        ua: Option<&str>,
    ) -> Result<crate::modules::authentication::AuthTokenResponse, AppError> {
        let tenant_id = payload.tenant_id.unwrap_or(state.config.default_tenant_id);
        let email = payload.email.trim().to_lowercase();

        let mut tx = state.db.begin().await?;

        let existing_user_id: Option<Uuid> = sqlx::query_scalar(
            r#"
            SELECT user_id FROM oauth_accounts
            WHERE tenant_id = $1 AND provider = 'google' AND provider_subject = $2
            "#,
        )
        .bind(tenant_id)
        .bind(&payload.provider_subject)
        .fetch_optional(&mut *tx)
        .await?;

        let user = if let Some(uid) = existing_user_id {
            sqlx::query_as::<_, User>(
                r#"
                SELECT id, tenant_id, email::text AS email, email_verified, display_name, avatar_url,
                       status, preferences, last_login_at, created_at, updated_at
                FROM users WHERE id = $1
                "#,
            )
            .bind(uid)
            .fetch_one(&mut *tx)
            .await?
        } else {
            // Link to existing user by email, or create a new passwordless user
            let by_email = sqlx::query_as::<_, User>(
                r#"
                SELECT id, tenant_id, email::text AS email, email_verified, display_name, avatar_url,
                       status, preferences, last_login_at, created_at, updated_at
                FROM users WHERE tenant_id = $1 AND email = $2 AND status != 'deleted'
                "#,
            )
            .bind(tenant_id)
            .bind(&email)
            .fetch_optional(&mut *tx)
            .await?;

            let user = match by_email {
                Some(u) => u,
                None => {
                    let created = sqlx::query_as::<_, User>(
                        r#"
                        INSERT INTO users (tenant_id, email, email_verified, display_name, avatar_url, status)
                        VALUES ($1, $2, $3, $4, $5, 'active')
                        RETURNING id, tenant_id, email::text AS email, email_verified, display_name, avatar_url,
                                  status, preferences, last_login_at, created_at, updated_at
                        "#,
                    )
                    .bind(tenant_id)
                    .bind(&email)
                    .bind(payload.email_verified)
                    .bind(payload.display_name.as_deref())
                    .bind(payload.avatar_url.as_deref())
                    .fetch_one(&mut *tx)
                    .await?;

                    sqlx::query(
                        r#"
                        INSERT INTO user_roles (user_id, role_id)
                        SELECT $1, id FROM roles WHERE tenant_id = $2 AND name = 'USER'
                        ON CONFLICT DO NOTHING
                        "#,
                    )
                    .bind(created.id)
                    .bind(tenant_id)
                    .execute(&mut *tx)
                    .await?;

                    created
                }
            };

            sqlx::query(
                r#"
                INSERT INTO oauth_accounts (tenant_id, user_id, provider, provider_subject, provider_email)
                VALUES ($1, $2, 'google', $3, $4)
                ON CONFLICT (tenant_id, provider, provider_subject) DO NOTHING
                "#,
            )
            .bind(tenant_id)
            .bind(user.id)
            .bind(&payload.provider_subject)
            .bind(&email)
            .execute(&mut *tx)
            .await?;

            user
        };

        if matches!(
            user.status,
            AccountStatus::Suspended | AccountStatus::Deleted
        ) {
            return Err(AppError::Forbidden(
                "account is suspended or deactivated".to_string(),
            ));
        }

        tx.commit().await?;

        let session_expires =
            Utc::now() + Duration::seconds(state.config.refresh_token_ttl_seconds);
        let session_id: Uuid = sqlx::query_scalar(
            r#"
            INSERT INTO user_sessions (tenant_id, user_id, ip_address, user_agent, expires_at)
            VALUES ($1, $2, $3, $4, $5)
            RETURNING id
            "#,
        )
        .bind(tenant_id)
        .bind(user.id)
        .bind(ip)
        .bind(ua)
        .bind(session_expires)
        .fetch_one(&state.db)
        .await?;

        let (roles, permissions) =
            UserRepository::get_roles_and_permissions(&state.db, user.id).await?;
        let now = Utc::now().timestamp();
        let claims = AccessTokenClaims {
            iss: state.config.issuer_url.clone(),
            sub: user.id.to_string(),
            aud: vec![state.config.issuer_url.clone()],
            exp: now + state.config.access_token_ttl_seconds,
            iat: now,
            jti: Uuid::now_v7().to_string(),
            client_id: "google-oidc".to_string(),
            token_use: "access".to_string(),
            scope: "openid profile email".to_string(),
            roles,
            permissions,
            resource_grants: std::collections::HashMap::new(),
        };

        let access_token = KeyManager::sign_jwt(&state.db, &state.key_store, &claims).await?;
        let (_rt_id, refresh_token) = RefreshTokenRepository::create(
            &state.db,
            CreateRefreshToken {
                tenant_id,
                session_id: Some(session_id),
                family_id: Uuid::now_v7(),
                parent_id: None,
                user_id: Some(user.id),
                client_id: "google-oidc",
                scope: "openid profile email",
                ttl_seconds: state.config.refresh_token_ttl_seconds,
            },
        )
        .await?;

        AuditRepository::record(
            &state.db,
            AuditEvent {
                tenant_id: Some(tenant_id),
                actor_id: Some(user.id),
                actor_type: "user",
                event_type: "auth.google_login",
                ip_address: ip,
                user_agent: ua,
                metadata: serde_json::json!({ "provider": "google" }),
            },
        )
        .await?;

        Ok(crate::modules::authentication::AuthTokenResponse {
            access_token,
            refresh_token,
            token_type: "Bearer",
            expires_in: state.config.access_token_ttl_seconds,
            user,
        })
    }
}
