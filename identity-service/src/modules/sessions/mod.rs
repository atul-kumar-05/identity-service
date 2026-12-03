use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::error::AppError;

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct UserSession {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub struct SessionRepository;

impl SessionRepository {
    pub async fn list_active(
        db: &PgPool,
        tenant_id: Uuid,
        user_id: Uuid,
    ) -> Result<Vec<UserSession>, AppError> {
        let sessions = sqlx::query_as::<_, UserSession>(
            r#"
            SELECT id, tenant_id, user_id, ip_address, user_agent, last_seen_at, expires_at, revoked_at, created_at
            FROM user_sessions
            WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > NOW()
            ORDER BY last_seen_at DESC
            "#,
        )
        .bind(tenant_id)
        .bind(user_id)
        .fetch_all(db)
        .await?;

        Ok(sessions)
    }

    pub async fn revoke_one(
        db: &PgPool,
        tenant_id: Uuid,
        user_id: Uuid,
        session_id: Uuid,
    ) -> Result<(), AppError> {
        let mut tx = db.begin().await?;

        let result = sqlx::query(
            r#"
            UPDATE user_sessions
            SET revoked_at = NOW()
            WHERE id = $1 AND tenant_id = $2 AND user_id = $3 AND revoked_at IS NULL
            "#,
        )
        .bind(session_id)
        .bind(tenant_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

        if result.rows_affected() == 0 {
            return Err(AppError::NotFound("active session not found".to_string()));
        }

        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = NOW() WHERE session_id = $1 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    pub async fn revoke_all(db: &PgPool, tenant_id: Uuid, user_id: Uuid) -> Result<(), AppError> {
        let mut tx = db.begin().await?;

        sqlx::query(
            "UPDATE user_sessions SET revoked_at = NOW() WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(tenant_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = NOW() WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(tenant_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }
}
