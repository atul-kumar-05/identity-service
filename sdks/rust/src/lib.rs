use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::RwLock;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(rename = "use")]
    pub key_use: Option<String>,
    pub alg: Option<String>,
    pub kid: String,
    pub n: String,
    pub e: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JwksDocument {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Vec<String>,
    pub exp: i64,
    pub iat: i64,
    #[serde(default)]
    pub nbf: Option<i64>,
    pub jti: String,
    pub client_id: String,
    pub token_use: String,
    pub scope: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Debug, Error)]
pub enum SdkError {
    #[error("missing or malformed Authorization header")]
    MissingToken,
    #[error("invalid token: {0}")]
    InvalidToken(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("jwks fetch failed: {0}")]
    JwksFetch(String),
}

#[derive(Serialize)]
struct SdkErrorBody {
    error: SdkErrorDetail,
}

#[derive(Serialize)]
struct SdkErrorDetail {
    code: &'static str,
    message: String,
}

impl IntoResponse for SdkError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            Self::MissingToken | Self::InvalidToken(_) => {
                (StatusCode::UNAUTHORIZED, "AUTH_UNAUTHORIZED")
            }
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, "AUTH_FORBIDDEN"),
            Self::JwksFetch(_) => (StatusCode::SERVICE_UNAVAILABLE, "AUTH_JWKS_UNAVAILABLE"),
        };

        (
            status,
            Json(SdkErrorBody {
                error: SdkErrorDetail {
                    code,
                    message: self.to_string(),
                },
            }),
        )
            .into_response()
    }
}

/// Abstract JWKS fetcher so services can plug in their HTTP client (e.g. reqwest/hyper) or mocks in tests.
pub trait JwksProvider: Send + Sync {
    fn fetch_jwks(&self) -> BoxFuture<'_, Result<JwksDocument, SdkError>>;
}

#[derive(Clone)]
pub struct VerifierConfig {
    pub expected_issuer: String,
    pub expected_audience: String,
    pub cache_ttl: Duration,
    pub refresh_cooldown: Duration,
}

struct CachedJwks {
    keys: HashMap<String, DecodingKey>,
    fetched_at: Instant,
    last_miss_refresh: Option<Instant>,
}

/// Thread-safe RS256 JWT verifier with local JWKS caching and automatic `kid`-miss refresh.
#[derive(Clone)]
pub struct JwtVerifier {
    provider: Arc<dyn JwksProvider>,
    config: VerifierConfig,
    cache: Arc<RwLock<Option<CachedJwks>>>,
}

impl JwtVerifier {
    pub fn new(provider: Arc<dyn JwksProvider>, config: VerifierConfig) -> Self {
        Self {
            provider,
            config,
            cache: Arc::new(RwLock::new(None)),
        }
    }

    pub async fn verify_access_token(&self, token: &str) -> Result<AccessTokenClaims, SdkError> {
        let header =
            decode_header(token).map_err(|e| SdkError::InvalidToken(format!("header: {e}")))?;

        // Enforce RS256 allowlist; never trust algorithm from untrusted token blindly
        if header.alg != Algorithm::RS256 {
            return Err(SdkError::InvalidToken(
                "unsupported signing algorithm; RS256 required".to_string(),
            ));
        }

        let kid = header
            .kid
            .ok_or_else(|| SdkError::InvalidToken("missing kid in JWT header".to_string()))?;

        let decoding_key = self.get_or_refresh_key(&kid).await?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&self.config.expected_issuer]);
        validation.set_audience(&[&self.config.expected_audience]);
        validation.validate_exp = true;
        validation.validate_nbf = true;

        let data = decode::<AccessTokenClaims>(token, &decoding_key, &validation)
            .map_err(|e| SdkError::InvalidToken(e.to_string()))?;

        if data.claims.token_use != "access" {
            return Err(SdkError::InvalidToken(
                "invalid token_use claim".to_string(),
            ));
        }

        Ok(data.claims)
    }

    async fn get_or_refresh_key(&self, kid: &str) -> Result<DecodingKey, SdkError> {
        {
            let guard = self.cache.read().await;
            if let Some(cached) = guard.as_ref() {
                if cached.fetched_at.elapsed() < self.config.cache_ttl {
                    if let Some(key) = cached.keys.get(kid) {
                        return Ok(key.clone());
                    }
                    // Unknown kid within TTL -> check cooldown before refreshing
                    if let Some(last_miss) = cached.last_miss_refresh {
                        if last_miss.elapsed() < self.config.refresh_cooldown {
                            return Err(SdkError::InvalidToken(format!("unknown kid '{kid}'")));
                        }
                    }
                }
            }
        }

        // Refresh JWKS from provider
        let doc = self.provider.fetch_jwks().await?;
        let mut new_map = HashMap::new();
        for jwk in doc.keys {
            if jwk.kty == "RSA" {
                if let Ok(key) = DecodingKey::from_rsa_components(&jwk.n, &jwk.e) {
                    new_map.insert(jwk.kid, key);
                }
            }
        }

        let found = new_map.get(kid).cloned();
        let now = Instant::now();
        let mut guard = self.cache.write().await;
        *guard = Some(CachedJwks {
            keys: new_map,
            fetched_at: now,
            last_miss_refresh: Some(now),
        });

        found.ok_or_else(|| SdkError::InvalidToken(format!("unknown kid '{kid}'")))
    }
}

/// Axum extractor for verified Bearer access tokens.
#[derive(Debug, Clone)]
pub struct VerifiedAuth(pub AccessTokenClaims);

impl VerifiedAuth {
    pub fn require_scope(&self, scope: &str) -> Result<(), SdkError> {
        if self.0.scope.split_whitespace().any(|s| s == scope) {
            Ok(())
        } else {
            Err(SdkError::Forbidden(format!("missing scope '{scope}'")))
        }
    }

    pub fn require_permission(&self, perm: &str) -> Result<(), SdkError> {
        if self.0.permissions.iter().any(|p| p == perm) {
            Ok(())
        } else {
            Err(SdkError::Forbidden(format!("missing permission '{perm}'")))
        }
    }
}

/// State trait for Axum applications using `VerifiedAuth`.
pub trait HasJwtVerifier {
    fn jwt_verifier(&self) -> &JwtVerifier;
}

impl<S> FromRequestParts<S> for VerifiedAuth
where
    S: HasJwtVerifier + Send + Sync,
{
    type Rejection = SdkError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or(SdkError::MissingToken)?;

        let token = header
            .strip_prefix("Bearer ")
            .ok_or(SdkError::MissingToken)?;

        let claims = state.jwt_verifier().verify_access_token(token).await?;
        Ok(Self(claims))
    }
}
