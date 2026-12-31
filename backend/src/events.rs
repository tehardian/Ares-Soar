use std::net::IpAddr;

use axum::extract::{Query, State};
use axum::http::StatusCode;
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

pub const EVENT_SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/events", get(list).post(ingest))
        .route("/api/events/stats", get(stats))
}

pub fn db_err(e: sqlx::Error) -> AppError {
    AppError::Internal(e.into())
}

/// `value` must be one of `allowed`.
pub fn one_of(field: &str, value: &str, allowed: &[&str]) -> Result<(), AppError> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(AppError::BadRequest(format!(
            "{field} must be one of {}",
            allowed.join(", ")
        )))
    }
}

/// Trimmed length (in characters) must be within `min..=max`.
pub fn len_in(field: &str, value: &str, min: usize, max: usize) -> Result<(), AppError> {
    let n = value.trim().chars().count();
    if (min..=max).contains(&n) {
        Ok(())
    } else {
        Err(AppError::BadRequest(format!(
            "{field} must be {min} to {max} characters"
        )))
    }
}

pub fn limit_of(limit: Option<i64>) -> i64 {
    limit.unwrap_or(50).clamp(1, 200)
}

/// An event as a source delivers it, before validation.
#[derive(Deserialize)]
pub struct NewEvent {
    pub source: String,
    pub source_event_id: String,
    pub occurred_at: DateTime<Utc>,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub host: Option<String>,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub username: Option<String>,
    #[serde(default)]
    pub raw: Option<Value>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct EventOut {
    pub id: Uuid,
    pub source: String,
    pub source_event_id: String,
    pub occurred_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub host: Option<String>,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub username: Option<String>,
    pub raw: Value,
}

fn validate(r: &NewEvent) -> Result<(), AppError> {
    let source_ok = (1..=64).contains(&r.source.len())
        && r.source
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'));
    if !source_ok {
        return Err(AppError::BadRequest(
            "source must be 1 to 64 characters from [a-z0-9_.-]".into(),
        ));
    }
    len_in("source_event_id", &r.source_event_id, 1, 256)?;
    one_of("severity", &r.severity, EVENT_SEVERITIES)?;
    len_in("category", &r.category, 1, 64)?;
    len_in("title", &r.title, 1, 300)?;
    for (f, v) in [("host", &r.host), ("username", &r.username)] {
        if let Some(v) = v {
            len_in(f, v, 1, 256)?;
        }
    }
    Ok(())
}

async fn ingest(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Json(r): Json<NewEvent>,
) -> Result<(StatusCode, Json<EventOut>), AppError> {
    caller.require(&[Role::Admin, Role::Analyst])?;
    let (status, ev) = store(&st.db, &r, Some((&caller, ip))).await?;
    Ok((status, Json(ev)))
}

/// Validates and stores an event. A duplicate (source, source_event_id) returns 200 with the stored
/// event and changes nothing; a new one returns 201. `actor` adds an audit row in the same transaction;
/// without one (an integration delivered it) the event is queued for automatic incidents.
pub async fn store(
    db: &sqlx::PgPool,
    r: &NewEvent,
    actor: Option<(&AuthUser, IpAddr)>,
) -> Result<(StatusCode, EventOut), AppError> {
    validate(r)?;
    let mut tx = db.begin().await.map_err(db_err)?;
    let inserted = sqlx::query_as::<_, EventOut>(
        "INSERT INTO events (source, source_event_id, occurred_at, severity, category, title,
                             host, src_ip, dst_ip, username, raw)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::inet, $9::inet, $10, $11)
         ON CONFLICT (source, source_event_id) DO NOTHING
         RETURNING id, source, source_event_id, occurred_at, received_at, severity, category, title,
                   host, host(src_ip) AS src_ip, host(dst_ip) AS dst_ip, username, raw",
    )
    .bind(&r.source)
    .bind(r.source_event_id.trim())
    .bind(r.occurred_at)
    .bind(&r.severity)
    .bind(r.category.trim())
    .bind(r.title.trim())
    .bind(r.host.as_deref().map(str::trim))
    .bind(r.src_ip.map(|i| i.to_string()))
    .bind(r.dst_ip.map(|i| i.to_string()))
    .bind(r.username.as_deref().map(str::trim))
    .bind(r.raw.clone().unwrap_or_else(|| json!({})))
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;

    let Some(ev) = inserted else {
        // Duplicate delivery: hand back the stored event, change nothing.
        tx.rollback().await.map_err(db_err)?;
        let ev = sqlx::query_as::<_, EventOut>(
            "SELECT id, source, source_event_id, occurred_at, received_at, severity, category, title,
                    host, host(src_ip) AS src_ip, host(dst_ip) AS dst_ip, username, raw
             FROM events WHERE source = $1 AND source_event_id = $2",
        )
        .bind(&r.source)
        .bind(r.source_event_id.trim())
        .fetch_one(db)
        .await
        .map_err(db_err)?;
        return Ok((StatusCode::OK, ev));
    };
    if let Some((caller, ip)) = actor {
        audit::record(
            &mut *tx,
            AuditEntry {
                actor_user_id: caller.user_id(),
                actor_username: &caller.username,
                action: "event_ingested",
                target_type: Some("event"),
                target_id: Some(ev.id.to_string()),
                outcome: Outcome::Success,
                source_ip: Some(ip),
                details: json!({ "source": ev.source, "source_event_id": ev.source_event_id }),
            },
        )
        .await?;
    } else {
        crate::auto_incidents::queue(&mut tx, ev.id).await?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok((StatusCode::CREATED, ev))
}

#[derive(Deserialize)]
struct ListQ {
    source: Option<String>,
    severity: Option<String>,
    limit: Option<i64>,
    before: Option<Uuid>,
}

async fn list(
    State(st): State<AppState>,
    _caller: AuthUser,
    Query(q): Query<ListQ>,
) -> Result<Json<Value>, AppError> {
    let limit = limit_of(q.limit);
    let items = sqlx::query_as::<_, EventOut>(
        "SELECT id, source, source_event_id, occurred_at, received_at, severity, category, title,
                host, host(src_ip) AS src_ip, host(dst_ip) AS dst_ip, username, raw
         FROM events
         WHERE ($1::text IS NULL OR source = $1)
           AND ($2::text IS NULL OR severity = $2)
           AND ($3::uuid IS NULL OR (received_at, id) < (SELECT received_at, id FROM events WHERE id = $3))
         ORDER BY received_at DESC, id DESC LIMIT $4",
    )
    .bind(q.source)
    .bind(q.severity)
    .bind(q.before)
    .bind(limit)
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    let next = (items.len() as i64 == limit)
        .then(|| items.last().map(|e| e.id))
        .flatten();
    // Alerts that got no incident because of the hourly limit and still have none.
    let ids: Vec<Uuid> = items.iter().map(|e| e.id).collect();
    let limited: Vec<Uuid> = sqlx::query_scalar(
        "SELECT t.event_id FROM event_triage t WHERE t.event_id = ANY($1) AND t.outcome = 'limited'
           AND NOT EXISTS (SELECT 1 FROM incident_events ie WHERE ie.event_id = t.event_id)",
    )
    .bind(ids)
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    Ok(Json(
        json!({ "items": items, "next_before": next, "limited": limited }),
    ))
}

async fn stats(State(st): State<AppState>, _caller: AuthUser) -> Result<Json<Value>, AppError> {
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE received_at > now() - interval '24 hours'",
    )
    .fetch_one(&st.db)
    .await
    .map_err(db_err)?;
    Ok(Json(json!({ "last_24h": n })))
}
