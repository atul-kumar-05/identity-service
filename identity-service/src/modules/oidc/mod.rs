use chrono::Utc;
use serde::Serialize;

use crate::{
    error::AppError,
    modules::{tokens::KeyManager, users::User},
    security::jwt::{AccessTokenClaims, IdTokenClaims},
    state::AppState,
};

#[derive(Debug, Serialize)]
pub struct OidcDiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub revocation_endpoint: String,
    pub introspection_endpoint: String,
    pub response_types_supported: Vec<&'static str>,
    pub grant_types_supported: Vec<&'static str>,
    pub subject_types_supported: Vec<&'static str>,
    pub id_token_signing_alg_values_supported: Vec<&'static str>,
    pub scopes_supported: Vec<&'static str>,
    pub token_endpoint_auth_methods_supported: Vec<&'static str>,
    pub code_challenge_methods_supported: Vec<&'static str>,
    pub claims_supported: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct UserInfoResponse {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
}

pub struct OidcService;

impl OidcService {
    pub fn discovery_document(issuer: &str) -> OidcDiscoveryDocument {
        let base = issuer.trim_end_matches('/');
        OidcDiscoveryDocument {
            issuer: base.to_string(),
            authorization_endpoint: format!("{base}/oauth2/authorize"),
            token_endpoint: format!("{base}/oauth2/token"),
            userinfo_endpoint: format!("{base}/oauth2/userinfo"),
            jwks_uri: format!("{base}/.well-known/jwks.json"),
            revocation_endpoint: format!("{base}/oauth2/revoke"),
            introspection_endpoint: format!("{base}/oauth2/introspect"),
            response_types_supported: vec!["code"],
            grant_types_supported: vec![
                "authorization_code",
                "client_credentials",
                "refresh_token",
            ],
            subject_types_supported: vec!["public"],
            id_token_signing_alg_values_supported: vec!["RS256"],
            scopes_supported: vec!["openid", "profile", "email", "offline_access"],
            token_endpoint_auth_methods_supported: vec![
                "client_secret_basic",
                "client_secret_post",
                "none",
            ],
            code_challenge_methods_supported: vec!["S256"],
            claims_supported: vec![
                "sub",
                "iss",
                "aud",
                "exp",
                "iat",
                "auth_time",
                "nonce",
                "email",
                "email_verified",
                "name",
            ],
        }
    }

    pub async fn build_and_sign_id_token(
        state: &AppState,
        user: &User,
        client_id: &str,
        scope: &str,
        auth_time: i64,
        nonce: Option<String>,
    ) -> Result<String, AppError> {
        let has_email = scope.split_whitespace().any(|s| s == "email");
        let has_profile = scope.split_whitespace().any(|s| s == "profile");
        let now = Utc::now().timestamp();

        let claims = IdTokenClaims {
            iss: state.config.issuer_url.clone(),
            sub: user.id.to_string(),
            aud: client_id.to_string(),
            exp: now + state.config.id_token_ttl_seconds,
            iat: now,
            auth_time,
            nonce,
            email: if has_email {
                Some(user.email.clone())
            } else {
                None
            },
            email_verified: if has_email {
                Some(user.email_verified)
            } else {
                None
            },
            name: if has_profile {
                user.display_name.clone()
            } else {
                None
            },
        };

        KeyManager::sign_jwt(&state.db, &state.key_store, &claims).await
    }

    pub fn build_userinfo(user: &User, claims: &AccessTokenClaims) -> UserInfoResponse {
        let has_email = claims.scope.split_whitespace().any(|s| s == "email");
        let has_profile = claims.scope.split_whitespace().any(|s| s == "profile");

        UserInfoResponse {
            sub: user.id.to_string(),
            email: if has_email {
                Some(user.email.clone())
            } else {
                None
            },
            email_verified: if has_email {
                Some(user.email_verified)
            } else {
                None
            },
            name: if has_profile {
                user.display_name.clone()
            } else {
                None
            },
            picture: if has_profile {
                user.avatar_url.clone()
            } else {
                None
            },
        }
    }
}
