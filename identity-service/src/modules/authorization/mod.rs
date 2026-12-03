use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::{error::AppError, middleware::auth::AuthenticatedUser};

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Role {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub is_system: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Permission {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateRoleRequest {
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreatePermissionRequest {
    pub name: String,
    pub description: Option<String>,
}

pub fn require_permission(auth: &AuthenticatedUser, perm: &str) -> Result<(), AppError> {
    if auth.claims.permissions.iter().any(|p| p == perm)
        || auth.claims.roles.iter().any(|r| r == "SUPER_ADMIN")
    {
        return Ok(());
    }
    Err(AppError::Forbidden(format!(
        "missing required permission '{perm}'"
    )))
}

pub fn require_scope(auth: &AuthenticatedUser, scope: &str) -> Result<(), AppError> {
    if auth.claims.scope.split_whitespace().any(|s| s == scope) {
        return Ok(());
    }
    Err(AppError::Forbidden(format!(
        "missing required scope '{scope}'"
    )))
}

pub struct AuthorizationRepository;

impl AuthorizationRepository {
    pub async fn list_roles(db: &PgPool, tenant_id: Uuid) -> Result<Vec<Role>, AppError> {
        let roles = sqlx::query_as::<_, Role>(
            "SELECT id, tenant_id, name, description, is_system, created_at FROM roles WHERE tenant_id = $1 ORDER BY name",
        )
        .bind(tenant_id)
        .fetch_all(db)
        .await?;
        Ok(roles)
    }

    pub async fn create_role(
        db: &PgPool,
        tenant_id: Uuid,
        req: CreateRoleRequest,
    ) -> Result<Role, AppError> {
        let role = sqlx::query_as::<_, Role>(
            r#"
            INSERT INTO roles (tenant_id, name, description)
            VALUES ($1, $2, $3)
            RETURNING id, tenant_id, name, description, is_system, created_at
            "#,
        )
        .bind(tenant_id)
        .bind(req.name.trim())
        .bind(req.description)
        .fetch_one(db)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db_err) if db_err.is_unique_violation() => {
                AppError::Conflict("role already exists".to_string())
            }
            _ => AppError::Database(e),
        })?;
        Ok(role)
    }

    pub async fn create_permission(
        db: &PgPool,
        tenant_id: Uuid,
        req: CreatePermissionRequest,
    ) -> Result<Permission, AppError> {
        let perm = sqlx::query_as::<_, Permission>(
            r#"
            INSERT INTO permissions (tenant_id, name, description)
            VALUES ($1, $2, $3)
            RETURNING id, tenant_id, name, description, created_at
            "#,
        )
        .bind(tenant_id)
        .bind(req.name.trim())
        .bind(req.description)
        .fetch_one(db)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db_err) if db_err.is_unique_violation() => {
                AppError::Conflict("permission already exists".to_string())
            }
            _ => AppError::Database(e),
        })?;
        Ok(perm)
    }

    pub async fn assign_role_to_user(
        db: &PgPool,
        user_id: Uuid,
        role_id: Uuid,
    ) -> Result<(), AppError> {
        sqlx::query(
            "INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(user_id)
        .bind(role_id)
        .execute(db)
        .await?;
        Ok(())
    }

    pub async fn assign_permission_to_role(
        db: &PgPool,
        role_id: Uuid,
        permission_id: Uuid,
    ) -> Result<(), AppError> {
        sqlx::query(
            "INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(role_id)
        .bind(permission_id)
        .execute(db)
        .await?;
        Ok(())
    }
}
