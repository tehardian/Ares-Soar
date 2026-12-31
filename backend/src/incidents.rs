use std::net::IpAddr;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use crate::app::AppState;
use crate::audit::{self, AuditEntry, Outcome};
use crate::auth::AuthUser;
use crate::client_ip::ClientIp;
use crate::error::AppError;
use crate::events::{EventOut, db_err, len_in, limit_of, one_of};
use crate::users::model::Role;

pub(crate) const SEVERITIES: &[&str] = &["low", "medium", "high", "critical"];
const DISPOSITIONS: &[&str] = &["true_positive", "false_positive", "benign"];
const STATUSES: &[&str] = &["open", "investigating", "contained", "resolved", "closed"];
const WRITERS: &[Role] = &[Role::Admin, Role::Analyst];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/incidents", get(list).post(create))
        .route("/api/incidents/stats", get(stats))
        .route("/api/incidents/{id}", get(detail).patch(update))
        .route("/api/incidents/{id}/comments", post(comment))
        .route("/api/incidents/{id}/events", post(link))
}

/// open → investigating → contained → resolved → closed; any non-closed → resolved; resolved → investigating.
fn transition_allowed(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("open", "investigating")
            | ("investigating", "contained")
            | ("resolved", "closed")
            | ("resolved", "investigating")
    ) || (to == "resolved" && from != "closed")
}

macro_rules! incident_select {
    () => {
        "SELECT i.id, i.number, i.title, i.description, i.severity, i.status, i.confidence,
                i.assignee_id, a.username::text AS assignee_username,
                i.created_by, COALESCE(c.username::text, 'ARES') AS created_by_username,
                i.created_at, i.updated_at, i.resolved_at, i.disposition
         FROM incidents i LEFT JOIN users a ON a.id = i.assignee_id LEFT JOIN users c ON c.id = i.created_by "
    };
}

#[derive(Serialize, sqlx::FromRow)]
pub(crate) struct IncidentOut {
    id: Uuid,
    number: i64,
    title: String,
    description: String,
    pub(crate) severity: String,
    status: String,
    pub(crate) confidence: Option<i16>,
    assignee_id: Option<Uuid>,
    assignee_username: Option<String>,
    /// None: ARES made it from alerts.
    created_by: Option<Uuid>,
    created_by_username: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    resolved_at: Option<DateTime<Utc>>,
    disposition: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
struct TimelineOut {
    id: i64,
    at: DateTime<Utc>,
    actor_user_id: Option<Uuid>,
    actor_username: String,
    kind: String,
    body: String,
    data: Value,
}

pub(crate) async fn fetch(db: &mut PgConnection, id: Uuid) -> Result<IncidentOut, AppError> {
    sqlx::query_as::<_, IncidentOut>(concat!(incident_select!(), "WHERE i.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
        .map_err(db_err)?
        .ok_or(AppError::NotFound)
}

pub(crate) async fn timeline(
    db: &mut PgConnection,
    incident: Uuid,
    caller: &AuthUser,
    kind: &str,
    body: &str,
    data: Value,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO incident_timeline (incident_id, actor_user_id, actor_username, kind, body, data)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(incident)
    .bind(caller.user_id())
    .bind(&caller.username)
    .bind(kind)
    .bind(body)
    .bind(data)
    .execute(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

pub(crate) async fn log(
    db: &mut PgConnection,
    caller: &AuthUser,
    ip: IpAddr,
    action: &str,
    incident: Uuid,
    details: Value,
) -> Result<(), AppError> {
    audit::record(
        db,
        AuditEntry {
            actor_user_id: caller.user_id(),
            actor_username: &caller.username,
            action,
            target_type: Some("incident"),
            target_id: Some(incident.to_string()),
            outcome: Outcome::Success,
            source_ip: Some(ip),
            details,
        },
    )
    .await
}

/// Locks the incident row for the rest of the transaction; a closed incident takes no changes.
pub(crate) async fn lock_open(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
) -> Result<Current, AppError> {
    let cur = sqlx::query_as::<_, Current>(
        "SELECT status, severity, confidence, assignee_id, title, disposition FROM incidents WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or(AppError::NotFound)?;
    if cur.status == "closed" {
        return Err(AppError::Conflict("incident is closed".into()));
    }
    Ok(cur)
}

#[derive(sqlx::FromRow)]
pub(crate) struct Current {
    status: String,
    severity: String,
    confidence: Option<i16>,
    assignee_id: Option<Uuid>,
    title: String,
    disposition: Option<String>,
}

/// Links events that exist; unknown ids → 400. Returns the ids newly linked.
async fn link_events(
    db: &mut PgConnection,
    incident: Uuid,
    caller: &AuthUser,
    ids: &[Uuid],
) -> Result<Vec<Uuid>, AppError> {
    if ids.len() > 100 {
        return Err(AppError::BadRequest(
            "at most 100 event_ids per request".into(),
        ));
    }
    let known: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE id = ANY($1)")
        .bind(ids)
        .fetch_one(&mut *db)
        .await
        .map_err(db_err)?;
    let mut distinct = ids.to_vec();
    distinct.sort();
    distinct.dedup();
    if known != distinct.len() as i64 {
        return Err(AppError::BadRequest("unknown event id".into()));
    }
    let linked: Vec<Uuid> = sqlx::query_scalar(
        "INSERT INTO incident_events (incident_id, event_id, linked_by)
         SELECT $1, e, $3 FROM unnest($2::uuid[]) AS e
         ON CONFLICT DO NOTHING RETURNING event_id",
    )
    .bind(incident)
    .bind(&distinct)
    .bind(caller.id)
    .fetch_all(&mut *db)
    .await
    .map_err(db_err)?;
    for e in &linked {
        timeline(
            &mut *db,
            incident,
            caller,
            "event_linked",
            "",
            json!({ "event_id": e }),
        )
        .await?;
    }
    Ok(linked)
}

fn check_confidence(c: Option<i16>) -> Result<(), AppError> {
    match c {
        Some(v) if !(0..=100).contains(&v) => {
            Err(AppError::BadRequest("confidence must be 0 to 100".into()))
        }
        _ => Ok(()),
    }
}

#[derive(Deserialize)]
struct CreateReq {
    title: String,
    #[serde(default)]
    description: String,
    severity: String,
    confidence: Option<i16>,
    #[serde(default)]
    event_ids: Vec<Uuid>,
}

async fn create(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Json(r): Json<CreateReq>,
) -> Result<(StatusCode, Json<IncidentOut>), AppError> {
    caller.require(WRITERS)?;
    len_in("title", &r.title, 1, 300)?;
    len_in("description", &r.description, 0, 10_000)?;
    one_of("severity", &r.severity, SEVERITIES)?;
    check_confidence(r.confidence)?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO incidents (title, description, severity, confidence, created_by)
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(r.title.trim())
    .bind(r.description.trim())
    .bind(&r.severity)
    .bind(r.confidence)
    .bind(caller.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    timeline(
        &mut tx,
        id,
        &caller,
        "created",
        "",
        json!({ "severity": r.severity }),
    )
    .await?;
    let linked = link_events(&mut tx, id, &caller, &r.event_ids).await?;
    let details = json!({ "title": r.title.trim(), "severity": r.severity, "event_ids": linked });
    log(&mut tx, &caller, ip, "incident_created", id, details).await?;
    let out = fetch(&mut tx, id).await?;
    tx.commit().await.map_err(db_err)?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// Distinguishes a field that is absent (None) from one sent as null (Some(None)).
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

#[derive(Deserialize)]
struct PatchReq {
    status: Option<String>,
    severity: Option<String>,
    #[serde(default, deserialize_with = "present")]
    confidence: Option<Option<i16>>,
    #[serde(default, deserialize_with = "present")]
    assignee_id: Option<Option<Uuid>>,
    title: Option<String>,
    #[serde(default, deserialize_with = "present")]
    disposition: Option<Option<String>>,
}

async fn update(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(r): Json<PatchReq>,
) -> Result<Json<IncidentOut>, AppError> {
    caller.require(WRITERS)?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let cur = lock_open(&mut tx, id).await?;
    let mut changes = serde_json::Map::new();

    let status = match r.status.filter(|s| *s != cur.status) {
        Some(s) => {
            one_of("status", &s, STATUSES)?;
            if !transition_allowed(&cur.status, &s) {
                return Err(AppError::Conflict(format!(
                    "cannot move from {} to {s}",
                    cur.status
                )));
            }
            let d = json!({ "old": cur.status, "new": s });
            timeline(&mut tx, id, &caller, "status_changed", "", d.clone()).await?;
            changes.insert("status".into(), d);
            s
        }
        None => cur.status.clone(),
    };
    let severity = match r.severity.filter(|s| *s != cur.severity) {
        Some(s) => {
            one_of("severity", &s, SEVERITIES)?;
            let d = json!({ "old": cur.severity, "new": s });
            timeline(&mut tx, id, &caller, "severity_changed", "", d.clone()).await?;
            changes.insert("severity".into(), d);
            s
        }
        None => cur.severity.clone(),
    };
    let confidence = match r.confidence.filter(|c| *c != cur.confidence) {
        Some(c) => {
            check_confidence(c)?;
            let d = json!({ "old": cur.confidence, "new": c });
            timeline(&mut tx, id, &caller, "confidence_changed", "", d.clone()).await?;
            changes.insert("confidence".into(), d);
            c
        }
        None => cur.confidence,
    };
    let assignee = match r.assignee_id.filter(|a| *a != cur.assignee_id) {
        Some(a) => {
            if let Some(uid) = a {
                let ok: Option<bool> = sqlx::query_scalar(
                    "SELECT is_active AND role <> 'read_only' FROM users WHERE id = $1",
                )
                .bind(uid)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
                if ok != Some(true) {
                    return Err(AppError::BadRequest(
                        "assignee must be an active admin or analyst".into(),
                    ));
                }
            }
            let d = json!({ "old": cur.assignee_id, "new": a });
            timeline(&mut tx, id, &caller, "assigned", "", d.clone()).await?;
            changes.insert("assignee_id".into(), d);
            a
        }
        None => cur.assignee_id,
    };
    let title = match r
        .title
        .map(|t| t.trim().to_string())
        .filter(|t| *t != cur.title)
    {
        Some(t) => {
            len_in("title", &t, 1, 300)?;
            let d = json!({ "old": cur.title, "new": t });
            timeline(&mut tx, id, &caller, "title_changed", "", d.clone()).await?;
            changes.insert("title".into(), d);
            t
        }
        None => cur.title.clone(),
    };
    let disposition = match r.disposition.filter(|d| *d != cur.disposition) {
        Some(d) => {
            if let Some(v) = &d {
                one_of("disposition", v, DISPOSITIONS)?;
            }
            let x = json!({ "old": cur.disposition, "new": d });
            timeline(&mut tx, id, &caller, "disposition_changed", "", x.clone()).await?;
            changes.insert("disposition".into(), x);
            d
        }
        None => cur.disposition.clone(),
    };

    if !changes.is_empty() {
        sqlx::query(
            "UPDATE incidents SET status = $1, severity = $2, confidence = $3, assignee_id = $4, title = $5,
                    disposition = $7, updated_at = now(),
                    resolved_at = CASE WHEN $1 = 'resolved' AND status <> 'resolved' THEN now()
                                       WHEN $1 = 'investigating' THEN NULL
                                       ELSE resolved_at END
             WHERE id = $6",
        )
        .bind(&status)
        .bind(&severity)
        .bind(confidence)
        .bind(assignee)
        .bind(&title)
        .bind(id)
        .bind(&disposition)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        log(
            &mut tx,
            &caller,
            ip,
            "incident_updated",
            id,
            Value::Object(changes),
        )
        .await?;
    }
    let out = fetch(&mut tx, id).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(out))
}

#[derive(Deserialize)]
struct CommentReq {
    body: String,
}

async fn comment(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(r): Json<CommentReq>,
) -> Result<StatusCode, AppError> {
    caller.require(WRITERS)?;
    len_in("body", &r.body, 1, 5000)?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    lock_open(&mut tx, id).await?;
    timeline(&mut tx, id, &caller, "comment", r.body.trim(), json!({})).await?;
    log(&mut tx, &caller, ip, "incident_commented", id, json!({})).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
struct LinkReq {
    event_ids: Vec<Uuid>,
}

async fn link(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(r): Json<LinkReq>,
) -> Result<Json<Value>, AppError> {
    caller.require(WRITERS)?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    lock_open(&mut tx, id).await?;
    let linked = link_events(&mut tx, id, &caller, &r.event_ids).await?;
    if !linked.is_empty() {
        log(
            &mut tx,
            &caller,
            ip,
            "incident_events_linked",
            id,
            json!({ "event_ids": linked }),
        )
        .await?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(Json(json!({ "linked": linked })))
}

async fn detail(
    State(st): State<AppState>,
    _caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    let mut db = st.db.acquire().await.map_err(db_err)?;
    let incident = fetch(&mut db, id).await?;
    let events = sqlx::query_as::<_, EventOut>(
        "SELECT e.id, e.source, e.source_event_id, e.occurred_at, e.received_at, e.severity, e.category,
                e.title, e.host, host(e.src_ip) AS src_ip, host(e.dst_ip) AS dst_ip, e.username, e.raw
         FROM incident_events ie JOIN events e ON e.id = ie.event_id
         WHERE ie.incident_id = $1 ORDER BY e.occurred_at, e.id",
    )
    .bind(id)
    .fetch_all(&mut *db)
    .await
    .map_err(db_err)?;
    let timeline = sqlx::query_as::<_, TimelineOut>(
        "SELECT id, at, actor_user_id, actor_username, kind, body, data
         FROM incident_timeline WHERE incident_id = $1 ORDER BY id",
    )
    .bind(id)
    .fetch_all(&mut *db)
    .await
    .map_err(db_err)?;
    let more: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM event_triage WHERE incident_id = $1 AND outcome = 'counted'",
    )
    .bind(id)
    .fetch_one(&mut *db)
    .await
    .map_err(db_err)?;
    Ok(Json(
        json!({ "incident": incident, "events": events, "more_events": more, "timeline": timeline }),
    ))
}

#[derive(Deserialize)]
struct ListQ {
    status: Option<String>,
    severity: Option<String>,
    assignee: Option<String>,
    q: Option<String>,
    limit: Option<i64>,
    before: Option<Uuid>,
}

async fn list(
    State(st): State<AppState>,
    caller: AuthUser,
    Query(q): Query<ListQ>,
) -> Result<Json<Value>, AppError> {
    let limit = limit_of(q.limit);
    let assignee = q
        .assignee
        .map(|a| if a == "me" { caller.id.to_string() } else { a });
    // Escape LIKE wildcards so the search term matches literally.
    let pattern = q.q.filter(|s| !s.trim().is_empty()).map(|s| {
        let esc = s
            .trim()
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        format!("%{esc}%")
    });
    let items = sqlx::query_as::<_, IncidentOut>(concat!(
        incident_select!(),
        "WHERE ($1::text IS NULL OR i.status = $1)
           AND ($2::text IS NULL OR i.severity = $2)
           AND ($3::text IS NULL OR ($3 = 'none' AND i.assignee_id IS NULL) OR i.assignee_id::text = $3)
           AND ($4::text IS NULL OR i.title ILIKE $4)
           AND ($5::uuid IS NULL OR (i.created_at, i.id) < (SELECT created_at, id FROM incidents WHERE id = $5))
         ORDER BY i.created_at DESC, i.id DESC LIMIT $6"
    ))
    .bind(q.status)
    .bind(q.severity)
    .bind(assignee)
    .bind(pattern)
    .bind(q.before)
    .bind(limit)
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    let next = (items.len() as i64 == limit)
        .then(|| items.last().map(|i| i.id))
        .flatten();
    Ok(Json(json!({ "items": items, "next_before": next })))
}

async fn stats(State(st): State<AppState>, _caller: AuthUser) -> Result<Json<Value>, AppError> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT severity, count(*) FROM incidents WHERE status NOT IN ('resolved', 'closed') GROUP BY severity",
    )
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    let mut by = serde_json::Map::new();
    for s in SEVERITIES {
        let n = rows.iter().find(|(k, _)| k == s).map_or(0, |(_, n)| *n);
        by.insert((*s).into(), json!(n));
    }
    Ok(Json(json!({ "open_by_severity": by })))
}

#[cfg(test)]
mod tests {
    use super::transition_allowed as t;

    #[test]
    fn transitions() {
        assert!(
            t("open", "investigating")
                && t("investigating", "contained")
                && t("contained", "resolved")
        );
        assert!(t("resolved", "closed") && t("resolved", "investigating") && t("open", "resolved"));
        assert!(!t("open", "contained") && !t("open", "closed") && !t("closed", "resolved"));
        assert!(!t("contained", "investigating") && !t("investigating", "open"));
    }
}
