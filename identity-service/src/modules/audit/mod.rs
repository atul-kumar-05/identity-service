use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;

pub struct AuditEvent<'a> {
    pub tenant_id: Option<Uuid>,
    pub actor_id: Option<Uuid>,
    pub actor_type: &'a str,
    pub event_type: &'a str,
    pub ip_address: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub metadata: Value,
}

pub struct AuditRepository;

impl AuditRepository {
    pub async fn record(db: &PgPool, event: AuditEvent<'_>) -> Result<(), AppError> {
        sqlx::query(
            r#"
            INSERT INTO audit_logs (tenant_id, actor_id, actor_type, event_type, ip_address, user_agent, metadata)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(event.tenant_id)
        .bind(event.actor_id)
        .bind(event.actor_type)
        .bind(event.event_type)
        .bind(event.ip_address)
        .bind(event.user_agent)
        .bind(event.metadata)
        .execute(db)
        .await?;

        Ok(())
    }
}
