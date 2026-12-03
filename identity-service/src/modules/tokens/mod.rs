use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::decode_header;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{
    config::AppConfig,
    error::{AppError, OAuthError},
    infrastructure::keystore::LocalEncryptedKeyStore,
    security::{
        jwt::{sign_rs256_jwt, verify_access_token, AccessTokenClaims},
        keys::{public_pem_to_jwk, JwksDocument},
        tokens::{generate_opaque_token, hash_token},
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type, Serialize, Deserialize)]
#[sqlx(type_name = "signing_key_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum SigningKeyStatus {
    Active,
    Retiring,
    Revoked,
}

#[derive(Debug, Clone, FromRow)]
pub struct SigningKeyMetadata {
    pub kid: String,
    pub algorithm: String,
    pub public_key_pem: String,
    pub key_backend: String,
    pub key_ref: String,
    pub status: SigningKeyStatus,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

pub struct KeyManager;

impl KeyManager {
    /// Ensure at least one active signing key exists; generate and store one if not.
    pub async fn ensure_active_key(
        db: &PgPool,
        key_store: &LocalEncryptedKeyStore,
    ) -> Result<SigningKeyMetadata, AppError> {
        let existing = sqlx::query_as::<_, SigningKeyMetadata>(
            r#"
            SELECT kid, algorithm, public_key_pem, key_backend, key_ref, status, created_at, expires_at
            FROM signing_keys_metadata
            WHERE status = 'active'
            ORDER BY created_at DESC
            LIMIT 1
            "#,
        )
        .fetch_optional(db)
        .await?;

        if let Some(key) = existing {
            return Ok(key);
        }

        Self::generate_and_activate_key(db, key_store).await
    }

    /// Generate a new RS256 signing key, store encrypted private key in KeyStore, and insert metadata.
    pub async fn generate_and_activate_key(
        db: &PgPool,
        key_store: &LocalEncryptedKeyStore,
    ) -> Result<SigningKeyMetadata, AppError> {
        let stored = key_store.generate_and_store().await?;

        let meta = sqlx::query_as::<_, SigningKeyMetadata>(
            r#"
            INSERT INTO signing_keys_metadata (kid, algorithm, public_key_pem, key_backend, key_ref, status)
            VALUES ($1, 'RS256', $2, $3, $4, 'active')
            RETURNING kid, algorithm, public_key_pem, key_backend, key_ref, status, created_at, expires_at
            "#,
        )
        .bind(&stored.kid)
        .bind(&stored.public_key_pem)
        .bind(stored.key_backend)
        .bind(&stored.key_ref)
        .fetch_one(db)
        .await?;

        tracing::info!(kid = %meta.kid, "Generated and activated new RS256 signing key");
        Ok(meta)
    }

    /// Rotate signing keys: mark current `active` keys as `retiring` and create a new `active` key.
    pub async fn rotate_key(
        db: &PgPool,
        key_store: &LocalEncryptedKeyStore,
    ) -> Result<SigningKeyMetadata, AppError> {
        let mut tx = db.begin().await?;
        sqlx::query("UPDATE signing_keys_metadata SET status = 'retiring' WHERE status = 'active'")
            .execute(&mut *tx)
            .await?;

        let stored = key_store.generate_and_store().await?;
        let meta = sqlx::query_as::<_, SigningKeyMetadata>(
            r#"
            INSERT INTO signing_keys_metadata (kid, algorithm, public_key_pem, key_backend, key_ref, status)
            VALUES ($1, 'RS256', $2, $3, $4, 'active')
            RETURNING kid, algorithm, public_key_pem, key_backend, key_ref, status, created_at, expires_at
            "#,
        )
        .bind(&stored.kid)
        .bind(&stored.public_key_pem)
        .bind(stored.key_backend)
        .bind(&stored.key_ref)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        tracing::info!(kid = %meta.kid, "Rotated RS256 signing key");
        Ok(meta)
    }

    /// Build the public JWKS document from all `active` and `retiring` keys.
    pub async fn get_jwks(db: &PgPool) -> Result<JwksDocument, AppError> {
        let keys = sqlx::query_as::<_, SigningKeyMetadata>(
            r#"
            SELECT kid, algorithm, public_key_pem, key_backend, key_ref, status, created_at, expires_at
            FROM signing_keys_metadata
            WHERE status IN ('active', 'retiring')
            ORDER BY created_at DESC
            "#,
        )
        .fetch_all(db)
        .await?;

        let jwks = keys
            .iter()
            .map(|k| public_pem_to_jwk(&k.kid, &k.public_key_pem))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(JwksDocument { keys: jwks })
    }

    /// Sign an RS256 JWT using the currently active signing key.
    pub async fn sign_jwt<T: Serialize>(
        db: &PgPool,
        key_store: &LocalEncryptedKeyStore,
        claims: &T,
    ) -> Result<String, AppError> {
        let active = Self::ensure_active_key(db, key_store).await?;
        let private_pem = key_store.load_private_key_pem(&active.kid).await?;
        sign_rs256_jwt(&active.kid, &private_pem, claims)
    }

    /// Verify an incoming RS256 access token by looking up its `kid` in `signing_keys_metadata`.
    pub async fn verify_bearer_token(
        db: &PgPool,
        config: &AppConfig,
        token: &str,
        expected_audience: Option<&str>,
    ) -> Result<AccessTokenClaims, AppError> {
        let header = decode_header(token)
            .map_err(|e| AppError::Unauthorized(format!("malformed JWT header: {e}")))?;

        let kid = header
            .kid
            .ok_or_else(|| AppError::Unauthorized("missing kid in JWT header".to_string()))?;

        let meta = sqlx::query_as::<_, SigningKeyMetadata>(
            r#"
            SELECT kid, algorithm, public_key_pem, key_backend, key_ref, status, created_at, expires_at
            FROM signing_keys_metadata
            WHERE kid = $1 AND status IN ('active', 'retiring')
            "#,
        )
        .bind(&kid)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::Unauthorized("unknown or revoked signing key".to_string()))?;

        verify_access_token(
            token,
            &meta.public_key_pem,
            &config.issuer_url,
            expected_audience,
        )
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct RefreshTokenRecord {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub session_id: Option<Uuid>,
    pub family_id: Uuid,
    pub user_id: Option<Uuid>,
    pub client_id: String,
    pub scope: String,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

pub struct CreateRefreshToken<'a> {
    pub tenant_id: Uuid,
    pub session_id: Option<Uuid>,
    pub family_id: Uuid,
    pub parent_id: Option<Uuid>,
    pub user_id: Option<Uuid>,
    pub client_id: &'a str,
    pub scope: &'a str,
    pub ttl_seconds: i64,
}

pub struct RefreshTokenRepository;

impl RefreshTokenRepository {
    /// Issue a new refresh token in a new or existing token family.
    pub async fn create(
        db: &PgPool,
        params: CreateRefreshToken<'_>,
    ) -> Result<(Uuid, String), AppError> {
        let raw_token = generate_opaque_token("rt_", 32);
        let token_hash = hash_token(&raw_token);
        let expires_at = Utc::now() + Duration::seconds(params.ttl_seconds);

        let id: Uuid = sqlx::query_scalar(
            r#"
            INSERT INTO refresh_tokens (tenant_id, session_id, token_hash, family_id, parent_id, user_id, client_id, scope, expires_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            RETURNING id
            "#,
        )
        .bind(params.tenant_id)
        .bind(params.session_id)
        .bind(&token_hash)
        .bind(params.family_id)
        .bind(params.parent_id)
        .bind(params.user_id)
        .bind(params.client_id)
        .bind(params.scope)
        .bind(expires_at)
        .fetch_one(db)
        .await?;

        Ok((id, raw_token))
    }

    /// Rotate a refresh token atomically with reuse detection.
    /// If an already-used token is presented, the entire `family_id` is revoked.
    pub async fn rotate(
        db: &PgPool,
        raw_token: &str,
        ttl_seconds: i64,
    ) -> Result<(RefreshTokenRecord, String), OAuthError> {
        let token_hash = hash_token(raw_token);
        let mut tx = db
            .begin()
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        let record = sqlx::query_as::<_, RefreshTokenRecord>(
            r#"
            SELECT id, tenant_id, session_id, family_id, user_id, client_id, scope, expires_at, used_at, revoked_at
            FROM refresh_tokens
            WHERE token_hash = $1
            FOR UPDATE
            "#,
        )
        .bind(&token_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| OAuthError::ServerError(e.to_string()))?
        .ok_or_else(|| OAuthError::InvalidGrant("invalid refresh token".to_string()))?;

        if record.revoked_at.is_some() {
            return Err(OAuthError::InvalidGrant(
                "refresh token has been revoked".to_string(),
            ));
        }

        if record.used_at.is_some() {
            // Replay / reuse detected -> revoke entire token family
            sqlx::query(
                "UPDATE refresh_tokens SET revoked_at = NOW() WHERE family_id = $1 AND revoked_at IS NULL",
            )
            .bind(record.family_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;

            if let Some(session_id) = record.session_id {
                sqlx::query(
                    "UPDATE user_sessions SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL",
                )
                .bind(session_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| OAuthError::ServerError(e.to_string()))?;
            }

            tx.commit()
                .await
                .map_err(|e| OAuthError::ServerError(e.to_string()))?;

            tracing::warn!(family_id = %record.family_id, "Refresh token reuse detected; family revoked");
            return Err(OAuthError::InvalidGrant(
                "refresh token reuse detected; session revoked".to_string(),
            ));
        }

        if record.expires_at <= Utc::now() {
            return Err(OAuthError::InvalidGrant(
                "refresh token expired".to_string(),
            ));
        }

        // Mark current token as used
        sqlx::query("UPDATE refresh_tokens SET used_at = NOW() WHERE id = $1")
            .bind(record.id)
            .execute(&mut *tx)
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        let new_raw_token = generate_opaque_token("rt_", 32);
        let new_hash = hash_token(&new_raw_token);
        let new_expires_at = Utc::now() + Duration::seconds(ttl_seconds);

        sqlx::query(
            r#"
            INSERT INTO refresh_tokens (tenant_id, session_id, token_hash, family_id, parent_id, user_id, client_id, scope, expires_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            "#,
        )
        .bind(record.tenant_id)
        .bind(record.session_id)
        .bind(&new_hash)
        .bind(record.family_id)
        .bind(record.id)
        .bind(record.user_id)
        .bind(&record.client_id)
        .bind(&record.scope)
        .bind(new_expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;

        Ok((record, new_raw_token))
    }

    pub async fn revoke_by_raw_token(db: &PgPool, raw_token: &str) -> Result<(), AppError> {
        let token_hash = hash_token(raw_token);
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = NOW() WHERE token_hash = $1 AND revoked_at IS NULL",
        )
        .bind(&token_hash)
        .execute(db)
        .await?;
        Ok(())
    }
}
