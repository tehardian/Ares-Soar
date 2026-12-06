use std::net::IpAddr;

use sqlx::PgExecutor;
use uuid::Uuid;

use crate::error::AppError;

#[derive(Debug, Clone, Copy)]
pub enum Outcome {
    Success,
    Failure,
    Denied,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Outcome::Success => "success",
            Outcome::Failure => "failure",
            Outcome::Denied => "denied",
        }
    }
}

pub struct AuditEntry<'a> {
    pub actor_user_id: Option<Uuid>,
    pub actor_username: &'a str,
    pub action: &'a str,
    pub target_type: Option<&'a str>,
    pub target_id: Option<String>,
    pub outcome: Outcome,
    pub source_ip: Option<IpAddr>,
    pub details: serde_json::Value,
}

/// Takes a pool or a transaction: write the audit row in the same transaction as the change it records.
pub async fn record<'c>(db: impl PgExecutor<'c>, e: AuditEntry<'_>) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO audit_log
           (actor_user_id, actor_username, action, target_type, target_id, outcome, source_ip, details)
         VALUES ($1, $2, $3, $4, $5, $6, $7::inet, $8)",
    )
    .bind(e.actor_user_id)
    .bind(e.actor_username)
    .bind(e.action)
    .bind(e.target_type)
    .bind(e.target_id)
    .bind(e.outcome.as_str())
    .bind(e.source_ip.map(|ip| ip.to_string()))
    .bind(e.details)
    .execute(db)
    .await
    .map_err(|e| AppError::Internal(e.into()))?;
    Ok(())
}
