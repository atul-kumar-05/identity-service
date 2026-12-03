use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{
    error::AppError,
    security::{
        password::{hash_password, verify_password},
        tokens::generate_opaque_token,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type, Serialize, Deserialize)]
#[sqlx(type_name = "oauth_client_type", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum OAuthClientType {
    Public,
    Confidential,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct OAuthClient {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub application_id: Option<Uuid>,
    pub client_id: String,
    #[serde(skip_serializing)]
    pub client_secret_hash: Option<String>,
    pub client_type: OAuthClientType,
    pub name: String,
    pub allowed_grants: Vec<String>,
    pub allowed_audiences: Vec<String>,
    pub access_token_ttl_seconds: Option<i32>,
    pub refresh_token_ttl_seconds: Option<i32>,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateClientRequest {
    pub tenant_id: Option<Uuid>,
    pub application_id: Option<Uuid>,
    pub client_id: Option<String>,
    pub client_type: OAuthClientType,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub allowed_grants: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub allowed_audiences: Vec<String>,
    pub access_token_ttl_seconds: Option<i32>,
    pub refresh_token_ttl_seconds: Option<i32>,
}

#[derive(Debug, Serialize)]
pub struct CreateClientResponse {
    pub client: OAuthClient,
    /// Returned ONCE upon creation/rotation for confidential clients; never retrievable again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: Vec<String>,
}

pub struct OAuthClientRepository;

impl OAuthClientRepository {
    pub fn validate_grants(grants: &[String]) -> Result<(), AppError> {
        for g in grants {
            match g.as_str() {
                "authorization_code" | "client_credentials" | "refresh_token" => {}
                "implicit" | "password" => {
                    return Err(AppError::Validation(format!(
                        "grant_type '{g}' is disallowed by security policy"
                    )));
                }
                other => {
                    return Err(AppError::Validation(format!(
                        "unsupported grant_type '{other}'"
                    )));
                }
            }
        }
        if grants.is_empty() {
            return Err(AppError::Validation(
                "allowed_grants must not be empty".to_string(),
            ));
        }
        Ok(())
    }

    pub async fn create(
        db: &PgPool,
        tenant_id: Uuid,
        req: CreateClientRequest,
    ) -> Result<CreateClientResponse, AppError> {
        Self::validate_grants(&req.allowed_grants)?;

        let client_id = req
            .client_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| generate_opaque_token("cli_", 16));

        let (plain_secret, secret_hash) = match req.client_type {
            OAuthClientType::Confidential => {
                let raw = generate_opaque_token("cs_", 32);
                let hashed = hash_password(raw.clone()).await?;
                (Some(raw), Some(hashed))
            }
            OAuthClientType::Public => (None, None),
        };

        let mut tx = db.begin().await?;

        let client = sqlx::query_as::<_, OAuthClient>(
            r#"
            INSERT INTO oauth_clients (
                tenant_id, application_id, client_id, client_secret_hash, client_type,
                name, allowed_grants, allowed_audiences, access_token_ttl_seconds, refresh_token_ttl_seconds
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            RETURNING id, tenant_id, application_id, client_id, client_secret_hash, client_type,
                      name, allowed_grants, allowed_audiences, access_token_ttl_seconds, refresh_token_ttl_seconds,
                      is_active, created_at, updated_at
            "#,
        )
        .bind(tenant_id)
        .bind(req.application_id)
        .bind(&client_id)
        .bind(&secret_hash)
        .bind(req.client_type)
        .bind(&req.name)
        .bind(&req.allowed_grants)
        .bind(&req.allowed_audiences)
        .bind(req.access_token_ttl_seconds)
        .bind(req.refresh_token_ttl_seconds)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db_err) if db_err.is_unique_violation() => {
                AppError::Conflict("oauth client_id already exists".to_string())
            }
            _ => AppError::Database(e),
        })?;

        for uri in &req.redirect_uris {
            sqlx::query(
                "INSERT INTO oauth_redirect_uris (client_id, uri) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(client.id)
            .bind(uri)
            .execute(&mut *tx)
            .await?;
        }

        for scope_name in &req.allowed_scopes {
            sqlx::query(
                r#"
                INSERT INTO client_scopes (client_id, scope_id)
                SELECT $1, id FROM oauth_scopes WHERE tenant_id = $2 AND name = $3
                ON CONFLICT DO NOTHING
                "#,
            )
            .bind(client.id)
            .bind(tenant_id)
            .bind(scope_name)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;

        Ok(CreateClientResponse {
            client,
            client_secret: plain_secret,
            redirect_uris: req.redirect_uris,
            allowed_scopes: req.allowed_scopes,
        })
    }

    pub async fn find_by_client_id(
        db: &PgPool,
        client_id: &str,
    ) -> Result<Option<OAuthClient>, AppError> {
        let client = sqlx::query_as::<_, OAuthClient>(
            r#"
            SELECT id, tenant_id, application_id, client_id, client_secret_hash, client_type,
                   name, allowed_grants, allowed_audiences, access_token_ttl_seconds, refresh_token_ttl_seconds,
                   is_active, created_at, updated_at
            FROM oauth_clients
            WHERE client_id = $1
            "#,
        )
        .bind(client_id)
        .fetch_optional(db)
        .await?;

        Ok(client)
    }

    pub async fn get_redirect_uris(
        db: &PgPool,
        client_uuid: Uuid,
    ) -> Result<Vec<String>, AppError> {
        let uris: Vec<String> = sqlx::query_scalar(
            "SELECT uri FROM oauth_redirect_uris WHERE client_id = $1 ORDER BY uri",
        )
        .bind(client_uuid)
        .fetch_all(db)
        .await?;
        Ok(uris)
    }

    pub async fn get_allowed_scopes(
        db: &PgPool,
        client_uuid: Uuid,
    ) -> Result<Vec<String>, AppError> {
        let scopes: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT s.name
            FROM oauth_scopes s
            JOIN client_scopes cs ON cs.scope_id = s.id
            WHERE cs.client_id = $1
            ORDER BY s.name
            "#,
        )
        .bind(client_uuid)
        .fetch_all(db)
        .await?;
        Ok(scopes)
    }

    pub async fn get_client_roles_and_permissions(
        db: &PgPool,
        client_uuid: Uuid,
    ) -> Result<(Vec<String>, Vec<String>), AppError> {
        let roles: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT r.name
            FROM roles r
            JOIN client_roles cr ON cr.role_id = r.id
            WHERE cr.client_id = $1
            ORDER BY r.name
            "#,
        )
        .bind(client_uuid)
        .fetch_all(db)
        .await?;

        let permissions: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT DISTINCT p.name
            FROM permissions p
            JOIN role_permissions rp ON rp.permission_id = p.id
            JOIN client_roles cr ON cr.role_id = rp.role_id
            WHERE cr.client_id = $1
            ORDER BY p.name
            "#,
        )
        .bind(client_uuid)
        .fetch_all(db)
        .await?;

        Ok((roles, permissions))
    }

    pub async fn verify_secret(client: &OAuthClient, secret: &str) -> Result<bool, AppError> {
        match &client.client_secret_hash {
            Some(hash) => verify_password(secret.to_string(), hash.clone()).await,
            None => Ok(false),
        }
    }

    pub async fn list_for_tenant(
        db: &PgPool,
        tenant_id: Uuid,
    ) -> Result<Vec<OAuthClient>, AppError> {
        let clients = sqlx::query_as::<_, OAuthClient>(
            r#"
            SELECT id, tenant_id, application_id, client_id, client_secret_hash, client_type,
                   name, allowed_grants, allowed_audiences, access_token_ttl_seconds, refresh_token_ttl_seconds,
                   is_active, created_at, updated_at
            FROM oauth_clients
            WHERE tenant_id = $1
            ORDER BY created_at DESC
            "#,
        )
        .bind(tenant_id)
        .fetch_all(db)
        .await?;
        Ok(clients)
    }

    pub async fn rotate_secret(
        db: &PgPool,
        tenant_id: Uuid,
        client_uuid: Uuid,
    ) -> Result<String, AppError> {
        let new_secret = generate_opaque_token("cs_", 32);
        let new_hash = hash_password(new_secret.clone()).await?;

        let result = sqlx::query(
            r#"
            UPDATE oauth_clients
            SET client_secret_hash = $3, updated_at = NOW()
            WHERE id = $1 AND tenant_id = $2 AND client_type = 'confidential'
            "#,
        )
        .bind(client_uuid)
        .bind(tenant_id)
        .bind(&new_hash)
        .execute(db)
        .await?;

        if result.rows_affected() == 0 {
            return Err(AppError::NotFound(
                "confidential oauth client not found".to_string(),
            ));
        }

        Ok(new_secret)
    }

    pub async fn delete_for_tenant(
        db: &PgPool,
        tenant_id: Uuid,
        client_uuid: Uuid,
    ) -> Result<(), AppError> {
        let result = sqlx::query("DELETE FROM oauth_clients WHERE id = $1 AND tenant_id = $2")
            .bind(client_uuid)
            .bind(tenant_id)
            .execute(db)
            .await?;

        if result.rows_affected() == 0 {
            return Err(AppError::NotFound("oauth client not found".to_string()));
        }
        Ok(())
    }

    pub async fn update_status_and_name(
        db: &PgPool,
        tenant_id: Uuid,
        client_uuid: Uuid,
        name: Option<&str>,
        is_active: Option<bool>,
    ) -> Result<OAuthClient, AppError> {
        let client = sqlx::query_as::<_, OAuthClient>(
            r#"
            UPDATE oauth_clients
            SET name = COALESCE($3, name),
                is_active = COALESCE($4, is_active),
                updated_at = NOW()
            WHERE id = $1 AND tenant_id = $2
            RETURNING id, tenant_id, application_id, client_id, client_secret_hash, client_type,
                      name, allowed_grants, allowed_audiences, access_token_ttl_seconds, refresh_token_ttl_seconds,
                      is_active, created_at, updated_at
            "#,
        )
        .bind(client_uuid)
        .bind(tenant_id)
        .bind(name)
        .bind(is_active)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("oauth client not found".to_string()))?;

        Ok(client)
    }
}
