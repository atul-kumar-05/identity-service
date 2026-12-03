use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::error::AppError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type, Serialize, Deserialize)]
#[sqlx(type_name = "account_status", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    PendingVerification,
    Active,
    Suspended,
    Deleted,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct User {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub email: String,
    pub email_verified: bool,
    pub display_name: Option<String>,
    pub avatar_url: Option<String>,
    pub status: AccountStatus,
    pub preferences: Value,
    pub last_login_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, FromRow)]
pub struct UserCredential {
    pub user_id: Uuid,
    pub password_hash: String,
    pub failed_attempts: i32,
    pub locked_until: Option<DateTime<Utc>>,
}

pub struct UserRepository;

impl UserRepository {
    /// Create a user, their password credential, and assign the default `USER` role in one transaction.
    pub async fn create_with_password(
        db: &PgPool,
        tenant_id: Uuid,
        email: &str,
        password_hash: &str,
        display_name: Option<&str>,
    ) -> Result<User, AppError> {
        let mut tx = db.begin().await?;

        let user = sqlx::query_as::<_, User>(
            r#"
            INSERT INTO users (tenant_id, email, display_name, status)
            VALUES ($1, $2, $3, 'pending_verification')
            RETURNING id, tenant_id, email::text AS email, email_verified, display_name, avatar_url,
                      status, preferences, last_login_at, created_at, updated_at
            "#,
        )
        .bind(tenant_id)
        .bind(email)
        .bind(display_name)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db_err) if db_err.is_unique_violation() => {
                AppError::Conflict("an account with this email already exists".to_string())
            }
            _ => AppError::Database(e),
        })?;

        sqlx::query(
            r#"
            INSERT INTO credentials (user_id, password_hash)
            VALUES ($1, $2)
            "#,
        )
        .bind(user.id)
        .bind(password_hash)
        .execute(&mut *tx)
        .await?;

        // Assign default USER role if present for tenant
        sqlx::query(
            r#"
            INSERT INTO user_roles (user_id, role_id)
            SELECT $1, id FROM roles WHERE tenant_id = $2 AND name = 'USER'
            ON CONFLICT DO NOTHING
            "#,
        )
        .bind(user.id)
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(user)
    }

    pub async fn find_by_email(
        db: &PgPool,
        tenant_id: Uuid,
        email: &str,
    ) -> Result<Option<User>, AppError> {
        let user = sqlx::query_as::<_, User>(
            r#"
            SELECT id, tenant_id, email::text AS email, email_verified, display_name, avatar_url,
                   status, preferences, last_login_at, created_at, updated_at
            FROM users
            WHERE tenant_id = $1 AND email = $2 AND status != 'deleted'
            "#,
        )
        .bind(tenant_id)
        .bind(email)
        .fetch_optional(db)
        .await?;

        Ok(user)
    }

    pub async fn find_by_id(
        db: &PgPool,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<User>, AppError> {
        let user = sqlx::query_as::<_, User>(
            r#"
            SELECT id, tenant_id, email::text AS email, email_verified, display_name, avatar_url,
                   status, preferences, last_login_at, created_at, updated_at
            FROM users
            WHERE tenant_id = $1 AND id = $2 AND status != 'deleted'
            "#,
        )
        .bind(tenant_id)
        .bind(user_id)
        .fetch_optional(db)
        .await?;

        Ok(user)
    }

    pub async fn find_credential(
        db: &PgPool,
        user_id: Uuid,
    ) -> Result<Option<UserCredential>, AppError> {
        let cred = sqlx::query_as::<_, UserCredential>(
            r#"
            SELECT user_id, password_hash, failed_attempts, locked_until
            FROM credentials
            WHERE user_id = $1
            "#,
        )
        .bind(user_id)
        .fetch_optional(db)
        .await?;

        Ok(cred)
    }

    pub async fn record_failed_login(
        db: &PgPool,
        user_id: Uuid,
        max_attempts: i32,
        lockout_seconds: i64,
    ) -> Result<(), AppError> {
        sqlx::query(
            r#"
            UPDATE credentials
            SET failed_attempts = failed_attempts + 1,
                locked_until = CASE
                    WHEN failed_attempts + 1 >= $2 THEN NOW() + ($3 * INTERVAL '1 second')
                    ELSE locked_until
                END,
                updated_at = NOW()
            WHERE user_id = $1
            "#,
        )
        .bind(user_id)
        .bind(max_attempts)
        .bind(lockout_seconds)
        .execute(db)
        .await?;

        Ok(())
    }

    pub async fn record_successful_login(db: &PgPool, user_id: Uuid) -> Result<(), AppError> {
        let mut tx = db.begin().await?;
        sqlx::query(
            "UPDATE credentials SET failed_attempts = 0, locked_until = NULL, updated_at = NOW() WHERE user_id = $1",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE users SET last_login_at = NOW(), updated_at = NOW() WHERE id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(())
    }

    pub async fn update_profile(
        db: &PgPool,
        tenant_id: Uuid,
        user_id: Uuid,
        display_name: Option<&str>,
        avatar_url: Option<&str>,
        preferences: Option<&Value>,
    ) -> Result<User, AppError> {
        let user = sqlx::query_as::<_, User>(
            r#"
            UPDATE users
            SET display_name = COALESCE($3, display_name),
                avatar_url = COALESCE($4, avatar_url),
                preferences = COALESCE($5, preferences),
                updated_at = NOW()
            WHERE tenant_id = $1 AND id = $2 AND status != 'deleted'
            RETURNING id, tenant_id, email::text AS email, email_verified, display_name, avatar_url,
                      status, preferences, last_login_at, created_at, updated_at
            "#,
        )
        .bind(tenant_id)
        .bind(user_id)
        .bind(display_name)
        .bind(avatar_url)
        .bind(preferences)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".to_string()))?;

        Ok(user)
    }

    pub async fn soft_delete(db: &PgPool, tenant_id: Uuid, user_id: Uuid) -> Result<(), AppError> {
        let result = sqlx::query(
            "UPDATE users SET status = 'deleted', updated_at = NOW() WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(user_id)
        .execute(db)
        .await?;

        if result.rows_affected() == 0 {
            return Err(AppError::NotFound("user not found".to_string()));
        }
        Ok(())
    }

    pub async fn get_roles_and_permissions(
        db: &PgPool,
        user_id: Uuid,
    ) -> Result<(Vec<String>, Vec<String>), AppError> {
        let roles: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT r.name
            FROM roles r
            JOIN user_roles ur ON ur.role_id = r.id
            WHERE ur.user_id = $1
            ORDER BY r.name
            "#,
        )
        .bind(user_id)
        .fetch_all(db)
        .await?;

        let permissions: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT DISTINCT p.name
            FROM permissions p
            JOIN role_permissions rp ON rp.permission_id = p.id
            JOIN user_roles ur ON ur.role_id = rp.role_id
            WHERE ur.user_id = $1
            ORDER BY p.name
            "#,
        )
        .bind(user_id)
        .fetch_all(db)
        .await?;

        Ok((roles, permissions))
    }
}
