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

tokio::task_local! {
    /// Set while a playbook step runs: whatever the step does is recorded with its run.
    pub static PLAYBOOK_RUN: Uuid;
}

pub fn playbook_run() -> Option<Uuid> {
    PLAYBOOK_RUN.try_with(|id| *id).ok()
}

/// Takes a pool or a transaction: write the audit row in the same transaction as the change it records.
pub async fn record<'c>(db: impl PgExecutor<'c>, e: AuditEntry<'_>) -> Result<(), AppError> {
    // What ARES does by itself comes from no address (see `playbook_runner::Run::ip`).
    let own = e.actor_user_id.is_none();
    let source_ip = e.source_ip.filter(|ip| !(own && ip.is_unspecified()));
    let mut details = e.details;
    if let (Some(run), Some(d)) = (playbook_run(), details.as_object_mut()) {
        d.insert("playbook_run_id".into(), run.to_string().into());
    }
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
    .bind(source_ip.map(|ip| ip.to_string()))
    .bind(details)
    .execute(db)
    .await
    .map_err(|e| AppError::Internal(e.into()))?;
    Ok(())
}
