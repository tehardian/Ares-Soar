//! Evidence registry: files attached to an incident, their SHA-256 at collection, verification
//! against that hash, and an append-only chain of custody (collected, verified, downloaded).

use std::net::IpAddr;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::app::AppState;
use crate::audit::{self, AuditEntry, Outcome};
use crate::auth::AuthUser;
use crate::client_ip::ClientIp;
use crate::error::AppError;
use crate::events::{db_err, len_in};
use crate::incidents::{lock_open, timeline};
use crate::users::model::Role;

pub const MAX_BYTES: usize = 10 * 1024 * 1024;
const HANDLERS: &[Role] = &[Role::Admin, Role::Analyst];

/// Mounted outside the app's 64 KiB body limit; uploads get their own cap.
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/incidents/{id}/evidence",
            get(for_incident).post(upload),
        )
        .route("/api/evidence", get(registry))
        .route("/api/evidence/{id}/custody", get(custody))
        .route("/api/evidence/{id}/verify", post(verify))
        .route("/api/evidence/{id}/download", get(download))
        .layer(DefaultBodyLimit::max(MAX_BYTES))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Serialize, sqlx::FromRow)]
struct EvidenceOut {
    id: Uuid,
    incident_id: Uuid,
    incident_number: i64,
    filename: String,
    media_type: String,
    size_bytes: i64,
    sha256: String,
    source: String,
    collected_by_username: String,
    collected_at: DateTime<Utc>,
    /// Outcome of the newest verification; None = never verified.
    last_verification: Option<String>,
}

macro_rules! evidence_select {
    () => {
        "SELECT e.id, e.incident_id, i.number::bigint AS incident_number, e.filename, e.media_type,
                e.size_bytes, e.sha256, e.source, u.username::text AS collected_by_username, e.collected_at,
                (SELECT c.action FROM evidence_custody c
                  WHERE c.evidence_id = e.id AND c.action IN ('verified', 'verification_failed')
                  ORDER BY c.id DESC LIMIT 1) AS last_verification
         FROM evidence e JOIN incidents i ON i.id = e.incident_id JOIN users u ON u.id = e.collected_by "
    };
}

#[derive(Deserialize)]
struct UploadQuery {
    filename: String,
    #[serde(default)]
    source: String,
}

async fn upload(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(incident): Path<Uuid>,
    Query(q): Query<UploadQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<EvidenceOut>), AppError> {
    caller.require(HANDLERS)?;
    let filename = q.filename.trim();
    len_in("filename", filename, 1, 255)?;
    if filename.contains(['/', '\\']) || filename.chars().any(char::is_control) {
        return Err(AppError::BadRequest(
            "filename must be a plain file name".into(),
        ));
    }
    len_in("source", q.source.trim(), 0, 200)?;
    if body.is_empty() {
        return Err(AppError::BadRequest("evidence file is empty".into()));
    }
    // Recorded for the analyst only; downloads are always served as opaque bytes.
    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() <= 100)
        .unwrap_or("application/octet-stream");
    let sha = sha256_hex(&body);

    let mut tx = st.db.begin().await.map_err(db_err)?;
    lock_open(&mut tx, incident).await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO evidence (incident_id, filename, media_type, size_bytes, sha256, content, source, collected_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(incident)
    .bind(filename)
    .bind(media_type)
    .bind(body.len() as i64)
    .bind(&sha)
    .bind(body.as_ref())
    .bind(q.source.trim())
    .bind(caller.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    custody_row(&mut tx, id, &caller, "collected", &sha, q.source.trim()).await?;
    timeline(
        &mut tx,
        incident,
        &caller,
        "evidence",
        &format!("collected evidence {filename} (sha256 {})", &sha[..12]),
        json!({ "evidence_id": id, "sha256": sha, "size_bytes": body.len() }),
    )
    .await?;
    log(
        &mut tx,
        &caller,
        ip,
        "evidence_collected",
        id,
        Outcome::Success,
        json!({ "incident_id": incident, "filename": filename, "sha256": sha }),
    )
    .await?;
    let out = fetch(&mut tx, id).await?;
    tx.commit().await.map_err(db_err)?;
    Ok((StatusCode::CREATED, Json(out)))
}

async fn for_incident(
    State(st): State<AppState>,
    caller: AuthUser,
    Path(incident): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    caller.require(HANDLERS)?;
    let items = sqlx::query_as::<_, EvidenceOut>(concat!(
        evidence_select!(),
        "WHERE e.incident_id = $1 ORDER BY e.collected_at"
    ))
    .bind(incident)
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    Ok(Json(json!({ "items": items })))
}

async fn registry(State(st): State<AppState>, caller: AuthUser) -> Result<Json<Value>, AppError> {
    caller.require(HANDLERS)?;
    // shortcut: newest 500 only, add keyset paging when a lab collects more.
    let items = sqlx::query_as::<_, EvidenceOut>(concat!(
        evidence_select!(),
        "ORDER BY e.collected_at DESC LIMIT 500"
    ))
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Serialize, sqlx::FromRow)]
struct CustodyOut {
    id: i64,
    at: DateTime<Utc>,
    actor_username: String,
    action: String,
    sha256: String,
    note: String,
}

async fn custody(
    State(st): State<AppState>,
    caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    caller.require(HANDLERS)?;
    let items = sqlx::query_as::<_, CustodyOut>(
        "SELECT id, at, actor_username, action, sha256, note FROM evidence_custody
         WHERE evidence_id = $1 ORDER BY id",
    )
    .bind(id)
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    if items.is_empty() {
        return Err(AppError::NotFound);
    }
    Ok(Json(json!({ "items": items })))
}

/// Re-hashes the stored bytes and compares with the hash recorded at collection.
async fn verify(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    caller.require(HANDLERS)?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let (recorded, content): (String, Vec<u8>) =
        sqlx::query_as("SELECT sha256, content FROM evidence WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or(AppError::NotFound)?;
    let actual = sha256_hex(&content);
    let passed = actual == recorded;
    let action = if passed {
        "verified"
    } else {
        "verification_failed"
    };
    custody_row(&mut tx, id, &caller, action, &actual, "").await?;
    log(
        &mut tx,
        &caller,
        ip,
        "evidence_verified",
        id,
        if passed {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        json!({ "recorded": recorded, "actual": actual }),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(
        json!({ "passed": passed, "recorded_sha256": recorded, "actual_sha256": actual }),
    ))
}

async fn download(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    caller.require(HANDLERS)?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let (filename, sha, content): (String, String, Vec<u8>) =
        sqlx::query_as("SELECT filename, sha256, content FROM evidence WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or(AppError::NotFound)?;
    custody_row(&mut tx, id, &caller, "downloaded", &sha, "").await?;
    log(
        &mut tx,
        &caller,
        ip,
        "evidence_downloaded",
        id,
        Outcome::Success,
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    // Never echo the uploaded type: evidence may be hostile HTML or script.
    let safe_name: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || ".-_".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{safe_name}\""),
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (header::HeaderName::from_static("x-evidence-sha256"), sha),
        ],
        content,
    ))
}

async fn fetch(db: &mut PgConnection, id: Uuid) -> Result<EvidenceOut, AppError> {
    sqlx::query_as::<_, EvidenceOut>(concat!(evidence_select!(), "WHERE e.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
        .map_err(db_err)?
        .ok_or(AppError::NotFound)
}

async fn custody_row(
    db: &mut PgConnection,
    id: Uuid,
    caller: &AuthUser,
    action: &str,
    sha: &str,
    note: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO evidence_custody (evidence_id, actor_user_id, actor_username, action, sha256, note)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(caller.id)
    .bind(&caller.username)
    .bind(action)
    .bind(sha)
    .bind(note)
    .execute(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

async fn log(
    db: &mut PgConnection,
    caller: &AuthUser,
    ip: IpAddr,
    action: &str,
    id: Uuid,
    outcome: Outcome,
    details: Value,
) -> Result<(), AppError> {
    audit::record(
        db,
        AuditEntry {
            actor_user_id: caller.user_id(),
            actor_username: &caller.username,
            action,
            target_type: Some("evidence"),
            target_id: Some(id.to_string()),
            outcome,
            source_ip: Some(ip),
            details,
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            super::sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
