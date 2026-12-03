use std::collections::HashMap;

use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

use crate::error::AppError;

/// Standardized Access Token claims (RS256 JWT) validated locally by downstream microservices.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Vec<String>,
    pub exp: i64,
    pub iat: i64,
    pub jti: String,
    pub client_id: String,
    pub token_use: String,
    pub scope: String,
    pub roles: Vec<String>,
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub resource_grants: HashMap<String, Vec<String>>,
}

/// OpenID Connect ID Token claims (RS256 JWT).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    pub auth_time: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Sign any serializable claims struct as an RS256 JWT with the given `kid` header.
pub fn sign_rs256_jwt<T: Serialize>(
    kid: &str,
    private_key_pem: &str,
    claims: &T,
) -> Result<String, AppError> {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_string());
    header.typ = Some("JWT".to_string());

    let encoding_key = EncodingKey::from_rsa_pem(private_key_pem.as_bytes())
        .map_err(|e| AppError::Internal(format!("invalid RSA encoding key: {e}")))?;

    encode(&header, claims, &encoding_key)
        .map_err(|e| AppError::Internal(format!("JWT signing failed: {e}")))
}

/// Verify an RS256 access token against a public key PEM, expected issuer, and optional audience.
pub fn verify_access_token(
    token: &str,
    public_key_pem: &str,
    expected_issuer: &str,
    expected_audience: Option<&str>,
) -> Result<AccessTokenClaims, AppError> {
    let decoding_key = DecodingKey::from_rsa_pem(public_key_pem.as_bytes())
        .map_err(|e| AppError::Internal(format!("invalid RSA decoding key: {e}")))?;

    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[expected_issuer]);
    if let Some(aud) = expected_audience {
        validation.set_audience(&[aud]);
    } else {
        validation.validate_aud = false;
    }

    let token_data = decode::<AccessTokenClaims>(token, &decoding_key, &validation)
        .map_err(|e| AppError::Unauthorized(format!("invalid access token: {e}")))?;

    if token_data.claims.token_use != "access" {
        return Err(AppError::Unauthorized(
            "invalid token_use claim".to_string(),
        ));
    }

    Ok(token_data.claims)
}
