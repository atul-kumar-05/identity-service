pub mod google;

use std::collections::HashMap;

use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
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
        password::{hash_password, verify_password},
        tokens::{generate_opaque_token, hash_token},
    },
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    pub password: String,
    pub display_name: Option<String>,
    pub tenant_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct RegisterResponse {
    pub user: User,
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    pub tenant_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct AuthTokenResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    pub user: User,
}

#[derive(Debug, Deserialize)]
pub struct VerifyEmailRequest {
    pub token: String,
}

#[derive(Debug, Deserialize)]
pub struct ForgotPasswordRequest {
    pub email: String,
    pub tenant_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub struct ResetPasswordRequest {
    pub token: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize)]
pub struct LogoutRequest {
    pub refresh_token: String,
}

pub struct AuthService;

impl AuthService {
    pub async fn register(
        state: &AppState,
        req: RegisterRequest,
        ip: Option<&str>,
        ua: Option<&str>,
    ) -> Result<RegisterResponse, AppError> {
        let email = normalize_and_validate_email(&req.email)?;
        validate_password_strength(&req.password)?;
        let tenant_id = req.tenant_id.unwrap_or(state.config.default_tenant_id);

        let password_hash = hash_password(req.password).await?;
        let user = UserRepository::create_with_password(
            &state.db,
            tenant_id,
            &email,
            &password_hash,
            req.display_name.as_deref(),
        )
        .await?;

        // Issue email verification token (24h TTL)
        let raw_token = generate_opaque_token("ev_", 32);
        let token_hash = hash_token(&raw_token);
        let expires_at = Utc::now() + Duration::hours(24);

        sqlx::query(
            r#"
            INSERT INTO email_verification_tokens (tenant_id, user_id, token_hash, expires_at)
            VALUES ($1, $2, $3, $4)
            "#,
        )
        .bind(tenant_id)
        .bind(user.id)
        .bind(&token_hash)
        .bind(expires_at)
        .execute(&state.db)
        .await?;

        state
            .email_sender
            .send_verification_email(&user.email, &raw_token)
            .await?;

        AuditRepository::record(
            &state.db,
            AuditEvent {
                tenant_id: Some(tenant_id),
                actor_id: Some(user.id),
                actor_type: "user",
                event_type: "auth.register",
                ip_address: ip,
                user_agent: ua,
                metadata: serde_json::json!({ "email": user.email }),
            },
        )
        .await?;

        Ok(RegisterResponse {
            user,
            message: "Registration successful. Please verify your email address.".to_string(),
        })
    }

    pub async fn login(
        state: &AppState,
        req: LoginRequest,
        ip: Option<&str>,
        ua: Option<&str>,
    ) -> Result<AuthTokenResponse, AppError> {
        let email = normalize_and_validate_email(&req.email)?;
        let tenant_id = req.tenant_id.unwrap_or(state.config.default_tenant_id);

        let user = UserRepository::find_by_email(&state.db, tenant_id, &email)
            .await?
            .ok_or_else(|| AppError::Unauthorized("invalid email or password".to_string()))?;

        if matches!(
            user.status,
            AccountStatus::Suspended | AccountStatus::Deleted
        ) {
            return Err(AppError::Forbidden(
                "account is suspended or deactivated".to_string(),
            ));
        }

        let cred = UserRepository::find_credential(&state.db, user.id)
            .await?
            .ok_or_else(|| {
                AppError::Unauthorized("password login is not configured for this account".into())
            })?;

        if let Some(locked_until) = cred.locked_until {
            if locked_until > Utc::now() {
                return Err(AppError::Forbidden(
                    "account is temporarily locked due to too many failed attempts".to_string(),
                ));
            }
        }

        let valid = verify_password(req.password, cred.password_hash).await?;
        if !valid {
            UserRepository::record_failed_login(
                &state.db,
                user.id,
                state.config.max_failed_login_attempts,
                state.config.lockout_duration_seconds,
            )
            .await?;

            AuditRepository::record(
                &state.db,
                AuditEvent {
                    tenant_id: Some(tenant_id),
                    actor_id: Some(user.id),
                    actor_type: "user",
                    event_type: "auth.login_failed",
                    ip_address: ip,
                    user_agent: ua,
                    metadata: serde_json::json!({}),
                },
            )
            .await?;

            return Err(AppError::Unauthorized(
                "invalid email or password".to_string(),
            ));
        }

        UserRepository::record_successful_login(&state.db, user.id).await?;

        // Create user session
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
            client_id: "direct-auth".to_string(),
            token_use: "access".to_string(),
            scope: "openid profile email".to_string(),
            roles,
            permissions,
            resource_grants: HashMap::new(),
        };

        let access_token = KeyManager::sign_jwt(&state.db, &state.key_store, &claims).await?;
        let family_id = Uuid::now_v7();
        let (_rt_id, refresh_token) = RefreshTokenRepository::create(
            &state.db,
            CreateRefreshToken {
                tenant_id,
                session_id: Some(session_id),
                family_id,
                parent_id: None,
                user_id: Some(user.id),
                client_id: "direct-auth",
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
                event_type: "auth.login_success",
                ip_address: ip,
                user_agent: ua,
                metadata: serde_json::json!({ "session_id": session_id }),
            },
        )
        .await?;

        Ok(AuthTokenResponse {
            access_token,
            refresh_token,
            token_type: "Bearer",
            expires_in: state.config.access_token_ttl_seconds,
            user,
        })
    }

    pub async fn logout(state: &AppState, req: LogoutRequest) -> Result<(), AppError> {
        RefreshTokenRepository::revoke_by_raw_token(&state.db, &req.refresh_token).await?;
        Ok(())
    }

    pub async fn verify_email(state: &AppState, token: &str) -> Result<(), AppError> {
        let token_hash = hash_token(token);
        let mut tx = state.db.begin().await?;

        let user_id: Uuid = sqlx::query_scalar(
            r#"
            UPDATE email_verification_tokens
            SET consumed_at = NOW()
            WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > NOW()
            RETURNING user_id
            "#,
        )
        .bind(&token_hash)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::BadRequest("invalid or expired verification token".to_string()))?;

        sqlx::query(
            r#"
            UPDATE users
            SET email_verified = TRUE,
                status = CASE WHEN status = 'pending_verification' THEN 'active' ELSE status END,
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    pub async fn forgot_password(
        state: &AppState,
        req: ForgotPasswordRequest,
    ) -> Result<(), AppError> {
        let email = normalize_and_validate_email(&req.email)?;
        let tenant_id = req.tenant_id.unwrap_or(state.config.default_tenant_id);

        if let Some(user) = UserRepository::find_by_email(&state.db, tenant_id, &email).await? {
            let raw_token = generate_opaque_token("pr_", 32);
            let token_hash = hash_token(&raw_token);
            let expires_at = Utc::now() + Duration::hours(1);

            sqlx::query(
                r#"
                INSERT INTO password_reset_tokens (tenant_id, user_id, token_hash, expires_at)
                VALUES ($1, $2, $3, $4)
                "#,
            )
            .bind(tenant_id)
            .bind(user.id)
            .bind(&token_hash)
            .bind(expires_at)
            .execute(&state.db)
            .await?;

            state
                .email_sender
                .send_password_reset_email(&user.email, &raw_token)
                .await?;
        }

        // Always return Ok to prevent email enumeration
        Ok(())
    }

    pub async fn reset_password(
        state: &AppState,
        req: ResetPasswordRequest,
    ) -> Result<(), AppError> {
        validate_password_strength(&req.new_password)?;
        let token_hash = hash_token(&req.token);
        let new_hash = hash_password(req.new_password).await?;

        let mut tx = state.db.begin().await?;
        let user_id: Uuid = sqlx::query_scalar(
            r#"
            UPDATE password_reset_tokens
            SET consumed_at = NOW()
            WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > NOW()
            RETURNING user_id
            "#,
        )
        .bind(&token_hash)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AppError::BadRequest("invalid or expired reset token".to_string()))?;

        sqlx::query(
            r#"
            UPDATE credentials
            SET password_hash = $2, failed_attempts = 0, locked_until = NULL,
                password_updated_at = NOW(), updated_at = NOW()
            WHERE user_id = $1
            "#,
        )
        .bind(user_id)
        .bind(&new_hash)
        .execute(&mut *tx)
        .await?;

        // Revoke all active refresh tokens and sessions for security
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE user_sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    pub async fn change_password(
        state: &AppState,
        user_id: Uuid,
        req: ChangePasswordRequest,
    ) -> Result<(), AppError> {
        validate_password_strength(&req.new_password)?;
        let cred = UserRepository::find_credential(&state.db, user_id)
            .await?
            .ok_or_else(|| AppError::BadRequest("no password credential found".to_string()))?;

        let valid = verify_password(req.current_password, cred.password_hash).await?;
        if !valid {
            return Err(AppError::Unauthorized(
                "current password is incorrect".to_string(),
            ));
        }

        let new_hash = hash_password(req.new_password).await?;
        sqlx::query(
            "UPDATE credentials SET password_hash = $2, password_updated_at = NOW(), updated_at = NOW() WHERE user_id = $1",
        )
        .bind(user_id)
        .bind(&new_hash)
        .execute(&state.db)
        .await?;

        Ok(())
    }
}

pub fn normalize_and_validate_email(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim().to_lowercase();
    if trimmed.len() < 3
        || !trimmed.contains('@')
        || trimmed.starts_with('@')
        || trimmed.ends_with('@')
    {
        return Err(AppError::Validation("invalid email address".to_string()));
    }
    Ok(trimmed)
}

pub fn validate_password_strength(password: &str) -> Result<(), AppError> {
    if password.len() < 12 {
        return Err(AppError::Validation(
            "password must be at least 12 characters long".to_string(),
        ));
    }
    if password.len() > 128 {
        return Err(AppError::Validation(
            "password must be at most 128 characters long".to_string(),
        ));
    }
    Ok(())
}
