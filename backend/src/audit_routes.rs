use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::app::AppState;
use crate::audit::{self, AuditEntry, Outcome};
use crate::auth::AuthUser;
use crate::client_ip::ClientIp;
use crate::error::AppError;
use crate::users::model::Role;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/audit", get(list))
        .route("/api/integrations", get(integrations))
}

#[derive(Deserialize)]
struct Page {
    limit: Option<i64>,
    before_id: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
struct AuditRow {
    id: i64,
    at: DateTime<Utc>,
    actor_user_id: Option<Uuid>,
    actor_username: String,
    action: String,
    target_type: Option<String>,
    target_id: Option<String>,
    outcome: String,
    source_ip: Option<String>,
    details: Value,
}

async fn list(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Query(p): Query<Page>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin, Role::Analyst])?;
    let limit = p.limit.unwrap_or(50).clamp(1, 200);
    let items = sqlx::query_as::<_, AuditRow>(
        "SELECT id, at, actor_user_id, actor_username, action, target_type, target_id, outcome,
                host(source_ip) AS source_ip, details
         FROM audit_log WHERE ($1::bigint IS NULL OR id < $1)
         ORDER BY id DESC LIMIT $2",
    )
    .bind(p.before_id)
    .bind(limit)
    .fetch_all(&st.db)
    .await
    .map_err(|e| AppError::Internal(e.into()))?;
    let next = (items.len() as i64 == limit)
        .then(|| items.last().map(|r| r.id))
        .flatten();

    audit::record(
        &st.db,
        AuditEntry {
            actor_user_id: caller.user_id(),
            actor_username: &caller.username,
            action: "audit_viewed",
            target_type: None,
            target_id: None,
            outcome: Outcome::Success,
            source_ip: Some(ip),
            details: json!({ "limit": limit, "before_id": p.before_id }),
        },
    )
    .await?;
    Ok(Json(json!({ "items": items, "next_before_id": next })))
}

async fn integrations(
    State(st): State<AppState>,
    caller: AuthUser,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin, Role::Analyst])?;
    // An integration's events carry its name as source, so the newest one is its last delivery.
    let last: Vec<(String, DateTime<Utc>)> =
        sqlx::query_as("SELECT source, max(received_at) FROM events GROUP BY source")
            .fetch_all(&st.db)
            .await
            .map_err(|e| AppError::Internal(e.into()))?;
    // CTI providers follow the settings edited in ARES, not just .env.
    let cti = crate::settings::providers(&st).await?;
    let ai = matches!(
        crate::llm_profiles::active(&st).await?,
        crate::llm_profiles::Active::Ready(_)
    );
    // So do Wazuh, TheHive, Cortex and Shuffle.
    let connectors = crate::connector_settings::statuses(&st).await?;
    let mut list: Vec<Value> = st
        .config
        .integrations
        .iter()
        .map(|i| {
            let connector = connectors.iter().find(|(n, _)| *n == i.name);
            let status = match cti.iter().find(|p| p.name == i.name) {
                Some(p) if !p.enabled => "disabled",
                Some(p) if p.key.is_some() => "configured",
                Some(_) => "not_configured",
                None if connector.is_some() => connector.map_or("", |(_, s)| s),
                None if i.name == "anthropic" && ai => "configured",
                None => "not_configured",
            };
            let at = last.iter().find(|(s, _)| s == i.name).map(|(_, t)| t);
            json!({ "name": i.name, "status": status, "last_event_at": at })
        })
        .collect();
    for (name, status) in crate::notifications::statuses(&st).await? {
        list.push(json!({ "name": name, "status": status, "last_event_at": null }));
    }
    Ok(Json(Value::Array(list)))
}
