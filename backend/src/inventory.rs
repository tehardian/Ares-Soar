//! Read-only views derived from ingested events: hosts (Agents), IPs (Network Monitoring),
//! incident relationships (Attack Graph) and AI summaries across incidents.

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::app::AppState;
use crate::auth::AuthUser;
use crate::error::AppError;
use crate::events::db_err;
use crate::users::model::Role;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/inventory/hosts", get(hosts))
        .route("/api/inventory/ips", get(ips))
        .route("/api/graph", get(graph))
        .route("/api/summaries", get(summaries))
}

#[derive(Serialize, sqlx::FromRow)]
struct Host {
    host: String,
    events: i64,
    incidents: i64,
    sources: Vec<String>,
    worst_severity: String,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
}

// shortcut: hosts are the names events report, not enrolled agents; read the Wazuh agent API when one is connected.
async fn hosts(State(st): State<AppState>, _: AuthUser) -> Result<Json<Value>, AppError> {
    let items = sqlx::query_as::<_, Host>(
        "SELECT e.host AS host, count(DISTINCT e.id) AS events, count(DISTINCT ie.incident_id) AS incidents,
                array_agg(DISTINCT e.source) AS sources,
                (array['info','low','medium','high','critical'])[max(array_position(array['info','low','medium','high','critical'], e.severity))] AS worst_severity,
                min(e.occurred_at) AS first_seen, max(e.occurred_at) AS last_seen
         FROM events e LEFT JOIN incident_events ie ON ie.event_id = e.id
         WHERE e.host IS NOT NULL
         GROUP BY e.host ORDER BY last_seen DESC LIMIT 500",
    )
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Serialize, sqlx::FromRow)]
struct Ip {
    ip: String,
    as_source: i64,
    as_destination: i64,
    hosts: i64,
    last_seen: DateTime<Utc>,
    blocked_dry_run: bool,
}

async fn ips(State(st): State<AppState>, _: AuthUser) -> Result<Json<Value>, AppError> {
    let items = sqlx::query_as::<_, Ip>(
        "WITH x AS (
            SELECT src_ip AS ip, true AS src, host, occurred_at FROM events WHERE src_ip IS NOT NULL
            UNION ALL
            SELECT dst_ip, false, host, occurred_at FROM events WHERE dst_ip IS NOT NULL
         )
         SELECT host(x.ip) AS ip, count(*) FILTER (WHERE x.src) AS as_source,
                count(*) FILTER (WHERE NOT x.src) AS as_destination, count(DISTINCT x.host) AS hosts,
                max(x.occurred_at) AS last_seen,
                exists(SELECT 1 FROM simulated_blocklist b WHERE b.target = x.ip) AS blocked_dry_run
         FROM x GROUP BY x.ip ORDER BY last_seen DESC LIMIT 500",
    )
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Serialize, sqlx::FromRow)]
struct Edge {
    incident_id: Uuid,
    number: i64,
    title: String,
    severity: String,
    host: Option<String>,
    src_ip: Option<String>,
    dst_ip: Option<String>,
}

/// Incident → host / IP links of the 50 newest unclosed incidents; shared nodes show correlation.
async fn graph(State(st): State<AppState>, _: AuthUser) -> Result<Json<Value>, AppError> {
    let edges = sqlx::query_as::<_, Edge>(
        "WITH i AS (SELECT * FROM incidents WHERE status <> 'closed' ORDER BY created_at DESC LIMIT 50)
         SELECT DISTINCT i.id AS incident_id, i.number::bigint AS number, i.title, i.severity,
                e.host, host(e.src_ip) AS src_ip, host(e.dst_ip) AS dst_ip
         FROM i JOIN incident_events ie ON ie.incident_id = i.id JOIN events e ON e.id = ie.event_id",
    )
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    Ok(Json(json!({ "edges": edges })))
}

#[derive(Serialize, sqlx::FromRow)]
struct Summary {
    at: DateTime<Utc>,
    actor_username: String,
    body: String,
    incident_id: Uuid,
    number: i64,
    title: String,
    /// The model that wrote it.
    model: Option<String>,
}

async fn summaries(State(st): State<AppState>, caller: AuthUser) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin, Role::Analyst])?;
    let items = sqlx::query_as::<_, Summary>(
        "SELECT t.at, t.actor_username, t.body, i.id AS incident_id, i.number::bigint AS number, i.title,
                t.data->>'model' AS model
         FROM incident_timeline t JOIN incidents i ON i.id = t.incident_id
         WHERE t.kind = 'ai_summary' ORDER BY t.id DESC LIMIT 50",
    )
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    use crate::llm_profiles::{Active, active};
    // Analysts see where a summary would send incident data.
    Ok(Json(match active(&st).await? {
        Active::Ready(t) => json!({ "configured": true, "profile": t.name, "provider": t.provider,
            "model": t.model, "destination": t.base_url, "problem": null, "items": items }),
        Active::Broken { name, reason } => {
            json!({ "configured": false, "profile": name, "problem": reason, "items": items })
        }
        Active::None => json!({ "configured": false, "problem": null, "items": items }),
    }))
}
