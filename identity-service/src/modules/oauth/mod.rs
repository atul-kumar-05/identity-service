use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{
    error::OAuthError,
    modules::{
        clients::{OAuthClient, OAuthClientRepository, OAuthClientType},
        oidc::OidcService,
        tokens::{CreateRefreshToken, KeyManager, RefreshTokenRepository},
        users::{AccountStatus, UserRepository},
    },
    security::{
        jwt::AccessTokenClaims,
        password::verify_password,
        pkce::{is_valid_code_verifier, verify_pkce_s256},
        tokens::{generate_opaque_token, hash_token},
    },
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeSubmit {
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    pub email: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct TokenRequest {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub scope: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    pub scope: String,
}

#[derive(Debug, Deserialize)]
pub struct RevokeRequest {
    pub token: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct IntrospectRequest {
    pub token: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct IntrospectResponse {
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
}

#[derive(Debug, FromRow)]
struct AuthCodeRow {
    tenant_id: Uuid,
    client_id: String,
    user_id: Uuid,
    redirect_uri: String,
    scope: String,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    nonce: Option<String>,
    auth_time: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    consumed_at: Option<DateTime<Utc>>,
}

pub struct OAuthService;

impl OAuthService {
    /// Validate `GET /oauth2/authorize` parameters before rendering login/redirecting.
    pub async fn validate_authorize_request(
        state: &AppState,
        q: &AuthorizeQuery,
    ) -> Result<(OAuthClient, String), OAuthError> {
        if q.response_type != "code" {
            return Err(OAuthError::InvalidRequest(
                "only response_type=code is supported".to_string(),
            ));
        }

        let client = OAuthClientRepository::find_by_client_id(&state.db, &q.client_id)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?
            .ok_or_else(|| OAuthError::InvalidClient("unknown client_id".to_string()))?;

        if !client.is_active {
            return Err(OAuthError::InvalidClient("client is disabled".to_string()));
        }

        if !client
            .allowed_grants
            .iter()
            .any(|g| g == "authorization_code")
        {
            return Err(OAuthError::UnauthorizedClient(
                "client is not authorized for authorization_code grant".to_string(),
            ));
        }

        let redirect_uris = OAuthClientRepository::get_redirect_uris(&state.db, client.id)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;
        if !redirect_uris.iter().any(|u| u == &q.redirect_uri) {
            return Err(OAuthError::InvalidRequest(
                "redirect_uri does not match registered URIs".to_string(),
            ));
        }

        // PKCE S256 required for public clients, supported for confidential clients
        match (
            client.client_type,
            q.code_challenge.as_deref(),
            q.code_challenge_method.as_deref(),
        ) {
            (OAuthClientType::Public, None, _) => {
                return Err(OAuthError::InvalidRequest(
                    "code_challenge is required for public clients".to_string(),
                ));
            }
            (_, Some(_), Some(method)) if method != "S256" => {
                return Err(OAuthError::InvalidRequest(
                    "only code_challenge_method=S256 is supported".to_string(),
                ));
            }
            (_, Some(_), None) => {
                return Err(OAuthError::InvalidRequest(
                    "code_challenge_method=S256 is required when code_challenge is provided"
                        .to_string(),
                ));
            }
            _ => {}
        }

        let allowed_scopes = OAuthClientRepository::get_allowed_scopes(&state.db, client.id)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        let requested = q.scope.as_deref().unwrap_or("openid");
        let resolved_scope = resolve_and_validate_scopes(requested, &allowed_scopes)?;

        Ok((client, resolved_scope))
    }

    /// Authenticate user and issue a short-lived, single-use authorization code.
    pub async fn issue_authorization_code(
        state: &AppState,
        req: &AuthorizeSubmit,
    ) -> Result<String, OAuthError> {
        let query = AuthorizeQuery {
            response_type: "code".to_string(),
            client_id: req.client_id.clone(),
            redirect_uri: req.redirect_uri.clone(),
            scope: Some(req.scope.clone()),
            state: req.state.clone(),
            code_challenge: req.code_challenge.clone(),
            code_challenge_method: req.code_challenge_method.clone(),
            nonce: req.nonce.clone(),
        };
        let (client, resolved_scope) = Self::validate_authorize_request(state, &query).await?;

        let email = req.email.trim().to_lowercase();
        let user = UserRepository::find_by_email(&state.db, client.tenant_id, &email)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?
            .ok_or_else(|| OAuthError::InvalidGrant("invalid user credentials".to_string()))?;

        if matches!(
            user.status,
            AccountStatus::Suspended | AccountStatus::Deleted
        ) {
            return Err(OAuthError::InvalidGrant(
                "user account is suspended or deactivated".to_string(),
            ));
        }

        let cred = UserRepository::find_credential(&state.db, user.id)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?
            .ok_or_else(|| OAuthError::InvalidGrant("invalid user credentials".to_string()))?;

        let valid = verify_password(req.password.clone(), cred.password_hash)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;
        if !valid {
            return Err(OAuthError::InvalidGrant(
                "invalid user credentials".to_string(),
            ));
        }

        let raw_code = generate_opaque_token("ac_", 32);
        let code_hash = hash_token(&raw_code);
        let expires_at = Utc::now() + Duration::seconds(state.config.auth_code_ttl_seconds);

        sqlx::query(
            r#"
            INSERT INTO authorization_codes (
                code_hash, tenant_id, client_id, user_id, redirect_uri, scope,
                code_challenge, code_challenge_method, nonce, auth_time, expires_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW(), $10)
            "#,
        )
        .bind(&code_hash)
        .bind(client.tenant_id)
        .bind(&client.client_id)
        .bind(user.id)
        .bind(&req.redirect_uri)
        .bind(&resolved_scope)
        .bind(&req.code_challenge)
        .bind(&req.code_challenge_method)
        .bind(&req.nonce)
        .bind(expires_at)
        .execute(&state.db)
        .await
        .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        Ok(raw_code)
    }

    /// Handle `POST /oauth2/token` for `authorization_code`, `client_credentials`, and `refresh_token`.
    pub async fn handle_token_request(
        state: &AppState,
        req: TokenRequest,
        basic_auth: Option<(String, String)>,
    ) -> Result<TokenResponse, OAuthError> {
        match req.grant_type.as_str() {
            "authorization_code" => Self::grant_authorization_code(state, req, basic_auth).await,
            "client_credentials" => Self::grant_client_credentials(state, req, basic_auth).await,
            "refresh_token" => Self::grant_refresh_token(state, req, basic_auth).await,
            "implicit" | "password" => Err(OAuthError::UnsupportedGrantType(format!(
                "grant_type '{}' is disallowed",
                req.grant_type
            ))),
            other => Err(OAuthError::UnsupportedGrantType(format!(
                "unsupported grant_type '{other}'"
            ))),
        }
    }

    async fn authenticate_client(
        state: &AppState,
        body_client_id: Option<&str>,
        body_client_secret: Option<&str>,
        basic_auth: Option<(String, String)>,
        require_secret_for_confidential: bool,
    ) -> Result<OAuthClient, OAuthError> {
        let (client_id, client_secret) = match basic_auth {
            Some((id, secret)) => (id, Some(secret)),
            None => (
                body_client_id
                    .ok_or_else(|| OAuthError::InvalidClient("missing client_id".to_string()))?
                    .to_string(),
                body_client_secret.map(|s| s.to_string()),
            ),
        };

        let client = OAuthClientRepository::find_by_client_id(&state.db, &client_id)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?
            .ok_or_else(|| OAuthError::InvalidClient("unknown client_id".to_string()))?;

        if !client.is_active {
            return Err(OAuthError::InvalidClient("client is disabled".to_string()));
        }

        if client.client_type == OAuthClientType::Confidential && require_secret_for_confidential {
            let secret = client_secret.ok_or_else(|| {
                OAuthError::InvalidClient("client_secret is required".to_string())
            })?;
            let valid = OAuthClientRepository::verify_secret(&client, &secret)
                .await
                .map_err(|e| OAuthError::ServerError(e.to_string()))?;
            if !valid {
                return Err(OAuthError::InvalidClient(
                    "invalid client_secret".to_string(),
                ));
            }
        }

        Ok(client)
    }

    async fn grant_authorization_code(
        state: &AppState,
        req: TokenRequest,
        basic_auth: Option<(String, String)>,
    ) -> Result<TokenResponse, OAuthError> {
        let client = Self::authenticate_client(
            state,
            req.client_id.as_deref(),
            req.client_secret.as_deref(),
            basic_auth,
            true,
        )
        .await?;

        let raw_code = req
            .code
            .as_deref()
            .ok_or_else(|| OAuthError::InvalidRequest("missing code".to_string()))?;
        let redirect_uri = req
            .redirect_uri
            .as_deref()
            .ok_or_else(|| OAuthError::InvalidRequest("missing redirect_uri".to_string()))?;

        let code_hash = hash_token(raw_code);
        let mut tx = state
            .db
            .begin()
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        let row = sqlx::query_as::<_, AuthCodeRow>(
            r#"
            SELECT tenant_id, client_id, user_id, redirect_uri, scope,
                   code_challenge, code_challenge_method, nonce, auth_time, expires_at, consumed_at
            FROM authorization_codes
            WHERE code_hash = $1
            FOR UPDATE
            "#,
        )
        .bind(&code_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| OAuthError::ServerError(e.to_string()))?
        .ok_or_else(|| OAuthError::InvalidGrant("invalid authorization code".to_string()))?;

        if row.consumed_at.is_some() {
            return Err(OAuthError::InvalidGrant(
                "authorization code has already been used".to_string(),
            ));
        }
        if row.expires_at <= Utc::now() {
            return Err(OAuthError::InvalidGrant(
                "authorization code expired".to_string(),
            ));
        }
        if row.client_id != client.client_id {
            return Err(OAuthError::InvalidGrant(
                "authorization code was not issued to this client".to_string(),
            ));
        }
        if row.redirect_uri != redirect_uri {
            return Err(OAuthError::InvalidGrant(
                "redirect_uri mismatch".to_string(),
            ));
        }

        if let Some(challenge) = &row.code_challenge {
            if row.code_challenge_method.as_deref() != Some("S256") {
                return Err(OAuthError::InvalidGrant(
                    "unsupported PKCE code_challenge_method".to_string(),
                ));
            }
            let verifier = req.code_verifier.as_deref().ok_or_else(|| {
                OAuthError::InvalidRequest("missing code_verifier for PKCE".to_string())
            })?;
            if !is_valid_code_verifier(verifier) || !verify_pkce_s256(verifier, challenge) {
                return Err(OAuthError::InvalidGrant(
                    "invalid PKCE code_verifier".to_string(),
                ));
            }
        }

        sqlx::query("UPDATE authorization_codes SET consumed_at = NOW() WHERE code_hash = $1")
            .bind(&code_hash)
            .execute(&mut *tx)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        let user = UserRepository::find_by_id(&state.db, row.tenant_id, row.user_id)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?
            .ok_or_else(|| OAuthError::InvalidGrant("user not found".to_string()))?;

        let (roles, permissions) = UserRepository::get_roles_and_permissions(&state.db, user.id)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        let ttl = client
            .access_token_ttl_seconds
            .map(|v| v as i64)
            .unwrap_or(state.config.access_token_ttl_seconds);
        let audiences = if client.allowed_audiences.is_empty() {
            vec![state.config.issuer_url.clone()]
        } else {
            client.allowed_audiences.clone()
        };

        let now = Utc::now().timestamp();
        let access_claims = AccessTokenClaims {
            iss: state.config.issuer_url.clone(),
            sub: user.id.to_string(),
            aud: audiences,
            exp: now + ttl,
            iat: now,
            jti: Uuid::now_v7().to_string(),
            client_id: client.client_id.clone(),
            token_use: "access".to_string(),
            scope: row.scope.clone(),
            roles,
            permissions,
            resource_grants: HashMap::new(),
        };

        let access_token = KeyManager::sign_jwt(&state.db, &state.key_store, &access_claims)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        let id_token = if row.scope.split_whitespace().any(|s| s == "openid") {
            let token = OidcService::build_and_sign_id_token(
                state,
                &user,
                &client.client_id,
                &row.scope,
                row.auth_time.timestamp(),
                row.nonce,
            )
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;
            Some(token)
        } else {
            None
        };

        let refresh_ttl = client
            .refresh_token_ttl_seconds
            .map(|v| v as i64)
            .unwrap_or(state.config.refresh_token_ttl_seconds);

        let refresh_token = if client.allowed_grants.iter().any(|g| g == "refresh_token") {
            let (_id, rt) = RefreshTokenRepository::create(
                &state.db,
                CreateRefreshToken {
                    tenant_id: row.tenant_id,
                    session_id: None,
                    family_id: Uuid::now_v7(),
                    parent_id: None,
                    user_id: Some(user.id),
                    client_id: &client.client_id,
                    scope: &row.scope,
                    ttl_seconds: refresh_ttl,
                },
            )
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;
            Some(rt)
        } else {
            None
        };

        Ok(TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: ttl,
            refresh_token,
            id_token,
            scope: row.scope,
        })
    }

    async fn grant_client_credentials(
        state: &AppState,
        req: TokenRequest,
        basic_auth: Option<(String, String)>,
    ) -> Result<TokenResponse, OAuthError> {
        let client = Self::authenticate_client(
            state,
            req.client_id.as_deref(),
            req.client_secret.as_deref(),
            basic_auth,
            true,
        )
        .await?;

        if client.client_type != OAuthClientType::Confidential {
            return Err(OAuthError::UnauthorizedClient(
                "client_credentials requires a confidential client".to_string(),
            ));
        }
        if !client
            .allowed_grants
            .iter()
            .any(|g| g == "client_credentials")
        {
            return Err(OAuthError::UnauthorizedClient(
                "client is not authorized for client_credentials grant".to_string(),
            ));
        }

        let allowed_scopes = OAuthClientRepository::get_allowed_scopes(&state.db, client.id)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;
        let requested_scope = req
            .scope
            .as_deref()
            .unwrap_or(&allowed_scopes.join(" "))
            .to_string();
        let resolved_scope = resolve_and_validate_scopes(&requested_scope, &allowed_scopes)?;

        let (roles, permissions) =
            OAuthClientRepository::get_client_roles_and_permissions(&state.db, client.id)
                .await
                .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        let ttl = client
            .access_token_ttl_seconds
            .map(|v| v as i64)
            .unwrap_or(state.config.access_token_ttl_seconds);
        let audiences = if client.allowed_audiences.is_empty() {
            vec![state.config.issuer_url.clone()]
        } else {
            client.allowed_audiences.clone()
        };

        let now = Utc::now().timestamp();
        let claims = AccessTokenClaims {
            iss: state.config.issuer_url.clone(),
            sub: client.client_id.clone(),
            aud: audiences,
            exp: now + ttl,
            iat: now,
            jti: Uuid::now_v7().to_string(),
            client_id: client.client_id,
            token_use: "access".to_string(),
            scope: resolved_scope.clone(),
            roles,
            permissions,
            resource_grants: HashMap::new(),
        };

        let access_token = KeyManager::sign_jwt(&state.db, &state.key_store, &claims)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        Ok(TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: ttl,
            refresh_token: None,
            id_token: None,
            scope: resolved_scope,
        })
    }

    async fn grant_refresh_token(
        state: &AppState,
        req: TokenRequest,
        basic_auth: Option<(String, String)>,
    ) -> Result<TokenResponse, OAuthError> {
        let raw_refresh = req
            .refresh_token
            .as_deref()
            .ok_or_else(|| OAuthError::InvalidRequest("missing refresh_token".to_string()))?;

        let (record, new_refresh_token) = RefreshTokenRepository::rotate(
            &state.db,
            raw_refresh,
            state.config.refresh_token_ttl_seconds,
        )
        .await?;

        // If client_id was supplied or basic auth used, verify ownership
        if req.client_id.is_some() || basic_auth.is_some() {
            let client = Self::authenticate_client(
                state,
                req.client_id.as_deref(),
                req.client_secret.as_deref(),
                basic_auth,
                true,
            )
            .await?;
            if client.client_id != record.client_id {
                return Err(OAuthError::InvalidGrant(
                    "refresh token was issued to a different client".to_string(),
                ));
            }
        }

        let user_id = record.user_id.ok_or_else(|| {
            OAuthError::InvalidGrant("refresh token is not bound to a user".to_string())
        })?;

        let (roles, permissions) = UserRepository::get_roles_and_permissions(&state.db, user_id)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        let now = Utc::now().timestamp();
        let claims = AccessTokenClaims {
            iss: state.config.issuer_url.clone(),
            sub: user_id.to_string(),
            aud: vec![state.config.issuer_url.clone()],
            exp: now + state.config.access_token_ttl_seconds,
            iat: now,
            jti: Uuid::now_v7().to_string(),
            client_id: record.client_id,
            token_use: "access".to_string(),
            scope: record.scope.clone(),
            roles,
            permissions,
            resource_grants: HashMap::new(),
        };

        let access_token = KeyManager::sign_jwt(&state.db, &state.key_store, &claims)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        Ok(TokenResponse {
            access_token,
            token_type: "Bearer",
            expires_in: state.config.access_token_ttl_seconds,
            refresh_token: Some(new_refresh_token),
            id_token: None,
            scope: record.scope,
        })
    }

    pub async fn introspect(
        state: &AppState,
        req: IntrospectRequest,
        basic_auth: Option<(String, String)>,
    ) -> Result<IntrospectResponse, OAuthError> {
        let client = Self::authenticate_client(
            state,
            req.client_id.as_deref(),
            req.client_secret.as_deref(),
            basic_auth,
            true,
        )
        .await?;
        if client.client_type != OAuthClientType::Confidential {
            return Err(OAuthError::UnauthorizedClient(
                "introspection requires a confidential client".to_string(),
            ));
        }

        match KeyManager::verify_bearer_token(&state.db, &state.config, &req.token, None).await {
            Ok(claims) => Ok(IntrospectResponse {
                active: true,
                sub: Some(claims.sub),
                client_id: Some(claims.client_id),
                scope: Some(claims.scope),
                exp: Some(claims.exp),
                iat: Some(claims.iat),
                iss: Some(claims.iss),
            }),
            Err(_) => Ok(IntrospectResponse {
                active: false,
                sub: None,
                client_id: None,
                scope: None,
                exp: None,
                iat: None,
                iss: None,
            }),
        }
    }
}

fn resolve_and_validate_scopes(requested: &str, allowed: &[String]) -> Result<String, OAuthError> {
    let req_scopes: Vec<&str> = requested.split_whitespace().collect();
    if req_scopes.is_empty() {
        return Ok(String::new());
    }
    for s in &req_scopes {
        if !allowed.iter().any(|a| a == s) {
            return Err(OAuthError::InvalidScope(format!(
                "scope '{s}' is not permitted for this client"
            )));
        }
    }
    Ok(req_scopes.join(" "))
}
