//! Response Center: playbook catalog, target allowlist, and the request → approve → execute →
//! verify → rollback lifecycle. Only dry-run exists: execution writes to `simulated_blocklist`.

use std::net::IpAddr;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::app::AppState;
use crate::audit::{self, AuditEntry, Outcome};
use crate::auth::AuthUser;
use crate::client_ip::ClientIp;
use crate::error::AppError;
use crate::events::{db_err, len_in, limit_of, one_of};
use crate::incidents::timeline;
use crate::users::model::Role;

const PLAYBOOK: &str = "block-ip";
const STATUSES: &[&str] = &[
    "pending_approval",
    "rejected",
    "verified",
    "verification_failed",
    "rolled_back",
    "rollback_failed",
];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/response/playbooks", get(playbooks))
        .route("/api/response/allowlist", get(allowlist).post(allow))
        .route("/api/response/allowlist/{id}", delete(disallow))
        .route("/api/response/actions", get(list))
        .route("/api/response/actions/{id}/approve", post(approve))
        .route("/api/response/actions/{id}/reject", post(reject))
        .route("/api/response/actions/{id}/rollback", post(rollback))
        .route(
            "/api/incidents/{id}/responses",
            get(for_incident).post(request),
        )
}

async fn playbooks(caller: AuthUser) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin, Role::Analyst])?;
    Ok(Json(json!({ "items": [{
        "id": "block-ip",
        "name": "Block IP (dry run)",
        "action": "block_ip",
        "modes": ["dry_run"],
        "description": "Simulates adding the IP to a firewall blocklist, verifies it, and can roll it back. Touches no real system."
    }] })))
}

// ---------- allowlist ----------

#[derive(Serialize, sqlx::FromRow)]
struct AllowOut {
    id: i64,
    target: String,
    note: String,
    created_by_username: String,
    created_at: DateTime<Utc>,
}

async fn allowlist(State(st): State<AppState>, caller: AuthUser) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin, Role::Analyst])?;
    let items = sqlx::query_as::<_, AllowOut>(
        "SELECT l.id, l.target::text AS target, l.note, u.username::text AS created_by_username, l.created_at
         FROM response_allowlist l JOIN users u ON u.id = l.created_by ORDER BY l.target",
    )
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
struct NewAllow {
    target: String,
    #[serde(default)]
    note: String,
}

async fn allow(
    State(st): State<AppState>,
    ClientIp(client): ClientIp,
    caller: AuthUser,
    Json(r): Json<NewAllow>,
) -> Result<(StatusCode, Json<AllowOut>), AppError> {
    caller.require(&[Role::Admin])?;
    len_in("note", &r.note, 0, 200)?;
    let too_wide = || {
        AppError::BadRequest(
            "target must be an IP or CIDR no wider than IPv4 /16 or IPv6 /48".into(),
        )
    };
    // Require a full address and an explicit width: Postgres reads a bare "10" as classful 10.0.0.0/8.
    let (net, len) = match r.target.trim().split_once('/') {
        Some((net, len)) => (net, len.parse::<u8>().map_err(|_| too_wide())?),
        None => (r.target.trim(), 128),
    };
    let net: IpAddr = net.parse().map_err(|_| too_wide())?;
    if len < if net.is_ipv4() { 16 } else { 48 } {
        return Err(too_wide());
    }
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO response_allowlist (target, note, created_by) VALUES ($1::cidr, $2, $3) RETURNING id",
    )
    .bind(r.target.trim())
    .bind(r.note.trim())
    .bind(caller.id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match e.as_database_error().and_then(|d| d.code()).as_deref() {
        Some("22P02") => AppError::BadRequest(
            "target must be an IP or CIDR no wider than IPv4 /16 or IPv6 /48".into(),
        ),
        Some("23505") => AppError::Conflict("target already allowlisted".into()),
        _ => db_err(e),
    })?;
    let out = sqlx::query_as::<_, AllowOut>(
        "SELECT l.id, l.target::text AS target, l.note, u.username::text AS created_by_username, l.created_at
         FROM response_allowlist l JOIN users u ON u.id = l.created_by WHERE l.id = $1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    audit_row(
        &mut tx,
        &caller,
        client,
        "response_allowlist_added",
        "allowlist",
        id.to_string(),
        Outcome::Success,
        json!({ "target": out.target, "note": out.note }),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok((StatusCode::CREATED, Json(out)))
}

async fn disallow(
    State(st): State<AppState>,
    ClientIp(client): ClientIp,
    caller: AuthUser,
    Path(id): Path<i64>,
) -> Result<StatusCode, AppError> {
    caller.require(&[Role::Admin])?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let target: String =
        sqlx::query_scalar("DELETE FROM response_allowlist WHERE id = $1 RETURNING target::text")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or(AppError::NotFound)?;
    audit_row(
        &mut tx,
        &caller,
        client,
        "response_allowlist_removed",
        "allowlist",
        id.to_string(),
        Outcome::Success,
        json!({ "target": target }),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- policy ----------

#[derive(Serialize, Clone)]
pub(crate) struct Check {
    pub name: &'static str,
    pub passed: bool,
    detail: String,
}

fn check(name: &'static str, passed: bool, detail: impl Into<String>) -> Check {
    Check {
        name,
        passed,
        detail: detail.into(),
    }
}

/// Addresses ARES must never block: special-purpose ranges and its own trusted proxies.
fn protected(ip: IpAddr, own: &[IpAddr]) -> bool {
    if let IpAddr::V6(v) = ip
        && let Some(v4) = v.to_ipv4_mapped()
    {
        return protected(IpAddr::V4(v4), own) || own.contains(&ip);
    }
    let special = match ip {
        IpAddr::V4(v) => {
            v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || v.is_broadcast()
                || v.is_link_local()
        }
        IpAddr::V6(v) => {
            v.is_loopback() || v.is_unspecified() || v.is_multicast() || v.is_unicast_link_local()
        }
    };
    special || own.contains(&ip)
}

/// Analysts mark an incident with one of these when it needs no response.
pub(crate) fn dismissed(disposition: Option<&str>) -> bool {
    matches!(disposition, Some("false_positive" | "benign"))
}

/// The request-time checks. `automated`: an AI or a playbook asked, not a person by hand. Locks the incident row, so call it before locking any action row.
async fn target_checks(
    db: &mut PgConnection,
    st: &AppState,
    incident: Uuid,
    target: IpAddr,
    automated: bool,
) -> Result<Vec<Check>, AppError> {
    let (status, disposition): (String, Option<String>) =
        sqlx::query_as("SELECT status, disposition FROM incidents WHERE id = $1 FOR UPDATE")
            .bind(incident)
            .fetch_optional(&mut *db)
            .await
            .map_err(db_err)?
            .ok_or(AppError::NotFound)?;
    let ip = target.to_string();
    let on_incident: bool = sqlx::query_scalar(
        "SELECT exists(SELECT 1 FROM incident_events ie JOIN events e ON e.id = ie.event_id
                       WHERE ie.incident_id = $1 AND (e.src_ip = $2::inet OR e.dst_ip = $2::inet))",
    )
    .bind(incident)
    .bind(&ip)
    .fetch_one(&mut *db)
    .await
    .map_err(db_err)?;
    let listed: Option<String> = sqlx::query_scalar(
        "SELECT target::text FROM response_allowlist WHERE $1::inet <<= target ORDER BY masklen(target) DESC LIMIT 1 FOR SHARE",
    )
    .bind(&ip)
    .fetch_optional(&mut *db)
    .await
    .map_err(db_err)?;
    let protected = protected(target, &st.config.trusted_proxies);
    let mut checks = vec![
        check(
            "incident_open",
            status != "closed",
            format!("incident status is {status}"),
        ),
        check(
            "target_on_incident",
            on_incident,
            if on_incident {
                "target appears in a linked event"
            } else {
                "target is not in any linked event"
            },
        ),
        check(
            "target_allowlisted",
            listed.is_some(),
            listed.map_or("target is outside the allowlist".into(), |c| {
                format!("inside {c}")
            }),
        ),
        check(
            "target_not_protected",
            !protected,
            if protected {
                "special-purpose or ARES infrastructure address"
            } else {
                "not a protected address"
            },
        ),
        check(
            "mode_dry_run",
            true,
            "dry run: nothing outside ARES is changed",
        ),
    ];
    if automated {
        let d = disposition.as_deref();
        checks.push(check(
            "incident_not_dismissed",
            !dismissed(d),
            format!("incident disposition is {}", d.unwrap_or("not set")),
        ));
    }
    Ok(checks)
}

pub(crate) fn denied(checks: &[Check]) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "error": "policy_denied", "message": "response policy denied this action", "checks": checks })),
    )
        .into_response()
}

#[allow(clippy::too_many_arguments)]
async fn audit_row(
    db: &mut PgConnection,
    caller: &AuthUser,
    ip: IpAddr,
    action: &str,
    target_type: &str,
    target_id: String,
    outcome: Outcome,
    details: Value,
) -> Result<(), AppError> {
    audit::record(
        db,
        AuditEntry {
            actor_user_id: caller.user_id(),
            actor_username: &caller.username,
            action,
            target_type: Some(target_type),
            target_id: Some(target_id),
            outcome,
            source_ip: Some(ip),
            details,
        },
    )
    .await
}

/// Denials are audited on their own connection: the denied transaction never commits.
async fn audit_denied(
    st: &AppState,
    caller: &AuthUser,
    ip: IpAddr,
    kind: &str,
    id: String,
    details: Value,
) -> Result<(), AppError> {
    let mut c = st.db.acquire().await.map_err(db_err)?;
    audit_row(
        &mut c,
        caller,
        ip,
        "response_denied",
        kind,
        id,
        Outcome::Denied,
        details,
    )
    .await
}

// ---------- actions ----------

macro_rules! action_select {
    () => {
        "SELECT a.id, a.incident_id, i.number AS incident_number, a.playbook, a.action,
                host(a.target) AS target, a.mode, a.status, a.policy, a.requested_by,
                COALESCE(r.username::text, 'ARES') AS requested_by_username, a.requested_at,
                (SELECT c.username::text FROM playbook_runs pr JOIN users c ON c.id = pr.chosen_by
                 WHERE pr.id = a.playbook_run_id) AS playbook_chosen_by_username,
                d.username::text AS decided_by_username, a.decided_at, a.decision_note, a.executed_at,
                a.result, a.verification, a.ai_proposal, a.playbook_run_id, b.username::text AS rolled_back_by_username, a.rolled_back_at
         FROM response_actions a JOIN incidents i ON i.id = a.incident_id
         LEFT JOIN users r ON r.id = a.requested_by
         LEFT JOIN users d ON d.id = a.decided_by LEFT JOIN users b ON b.id = a.rolled_back_by "
    };
}

#[derive(Serialize, sqlx::FromRow)]
pub(crate) struct ActionOut {
    pub id: Uuid,
    incident_id: Uuid,
    incident_number: i64,
    playbook: String,
    action: String,
    pub target: String,
    mode: String,
    status: String,
    policy: Value,
    /// None: ARES asked, during an automatic playbook run.
    requested_by: Option<Uuid>,
    requested_by_username: String,
    /// The admin who chose that playbook.
    playbook_chosen_by_username: Option<String>,
    requested_at: DateTime<Utc>,
    decided_by_username: Option<String>,
    decided_at: Option<DateTime<Utc>>,
    decision_note: String,
    executed_at: Option<DateTime<Utc>>,
    result: Value,
    verification: Value,
    /// Set when the AI analyst proposed it.
    ai_proposal: Option<Value>,
    /// Set when a playbook run asked for it.
    playbook_run_id: Option<Uuid>,
    rolled_back_by_username: Option<String>,
    rolled_back_at: Option<DateTime<Utc>>,
}

async fn one(db: &mut PgConnection, id: Uuid) -> Result<ActionOut, AppError> {
    sqlx::query_as::<_, ActionOut>(concat!(action_select!(), "WHERE a.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
        .map_err(db_err)?
        .ok_or(AppError::NotFound)
}

#[derive(Deserialize)]
struct ListQuery {
    status: Option<String>,
    limit: Option<i64>,
}

async fn list(
    State(st): State<AppState>,
    caller: AuthUser,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin, Role::Analyst])?;
    if let Some(s) = &q.status {
        one_of("status", s, STATUSES)?;
    }
    let items = sqlx::query_as::<_, ActionOut>(concat!(
        action_select!(),
        "WHERE ($1::text IS NULL OR a.status = $1) ORDER BY a.requested_at DESC LIMIT $2"
    ))
    .bind(q.status)
    .bind(limit_of(q.limit))
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    Ok(Json(json!({ "items": items })))
}

async fn for_incident(
    State(st): State<AppState>,
    caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin, Role::Analyst])?;
    let items = sqlx::query_as::<_, ActionOut>(concat!(
        action_select!(),
        "WHERE a.incident_id = $1 ORDER BY a.requested_at DESC LIMIT 200"
    ))
    .bind(id)
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
struct NewAction {
    playbook: String,
    target: String,
    mode: Option<String>,
}

async fn request(
    State(st): State<AppState>,
    ClientIp(client): ClientIp,
    caller: AuthUser,
    Path(incident): Path<Uuid>,
    Json(r): Json<NewAction>,
) -> Result<Response, AppError> {
    caller.require(&[Role::Admin, Role::Analyst])?;
    one_of("playbook", &r.playbook, &[PLAYBOOK])?;
    one_of("mode", r.mode.as_deref().unwrap_or("dry_run"), &["dry_run"])?;
    let target: IpAddr = r
        .target
        .trim()
        .parse()
        .map_err(|_| AppError::BadRequest("target must be an IP address".into()))?;
    Ok(
        match create(&st, &caller, client, incident, target, None).await? {
            Created::Pending(out) => (StatusCode::CREATED, Json(out)).into_response(),
            Created::Denied(checks) => denied(&checks),
        },
    )
}

/// The targets among `ips` that an AI or a playbook may ask to block now, or why there are none.
/// Changes nothing; `create` checks again.
pub(crate) async fn eligible(
    st: &AppState,
    incident: Uuid,
    ips: &[IpAddr],
) -> Result<Vec<IpAddr>, AppError> {
    let none = |why: &str| Err(AppError::Conflict(why.into()));
    let mut tx = st.db.begin().await.map_err(db_err)?;
    crate::incidents::lock_open(&mut tx, incident).await?;
    let disposition: Option<String> =
        sqlx::query_scalar("SELECT disposition FROM incidents WHERE id = $1")
            .bind(incident)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
    if dismissed(disposition.as_deref()) {
        return none(
            "the incident is marked false positive or benign, so only a person can request a block by hand",
        );
    }
    if ips.is_empty() {
        return none("no linked event has an IP address, so there is nothing to block");
    }
    let mut listed = false;
    let mut ok = Vec::new();
    for ip in ips {
        let checks = target_checks(&mut tx, st, incident, *ip, true).await?;
        listed |= checks
            .iter()
            .any(|c| c.name == "target_allowlisted" && c.passed);
        if checks.iter().any(|c| !c.passed) {
            continue;
        }
        let active: bool = sqlx::query_scalar(
            "SELECT exists(SELECT 1 FROM response_actions WHERE action = 'block_ip' AND target = $1::inet
                           AND status IN ('pending_approval', 'verified', 'rollback_failed'))",
        )
        .bind(ip.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if !active {
            ok.push(*ip);
        }
    }
    if !listed && ips.len() == 1 {
        return none("this IP is not in the target allowlist");
    }
    if !listed {
        return none("no IP in this incident's first 200 events is in the target allowlist");
    }
    if ok.is_empty() && ips.len() == 1 {
        return none("this IP is protected or already has an active block or request");
    }
    if ok.is_empty() {
        return none("every allowlisted IP is protected or already has an active block");
    }
    Ok(ok)
}

pub(crate) enum Created {
    Pending(Box<ActionOut>),
    /// The policy said no; already audited.
    Denied(Vec<Check>),
}

/// Policy checks, then a pending request with its timeline and audit rows. The only way in, for
/// people and for AI proposals (`ai` set). `caller` is the requester either way.
pub(crate) async fn create(
    st: &AppState,
    caller: &AuthUser,
    client: IpAddr,
    incident: Uuid,
    target: IpAddr,
    ai: Option<Value>,
) -> Result<Created, AppError> {
    let mut tx = st.db.begin().await.map_err(db_err)?;
    // An AI answer can take minutes; the requester may have lost their rights since the request began.
    // ARES may ask only from inside a run that it started itself.
    let may: bool = sqlx::query_scalar(
        "SELECT CASE WHEN $1::uuid IS NULL
                     THEN exists(SELECT 1 FROM playbook_runs WHERE id = $2 AND started_by IS NULL)
                     ELSE exists(SELECT 1 FROM users WHERE id = $1 AND is_active AND role IN ('admin', 'analyst')) END",
    )
    .bind(caller.user_id())
    .bind(audit::playbook_run())
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    if !may {
        return Err(AppError::Forbidden);
    }
    let automated = ai.is_some() || audit::playbook_run().is_some();
    let checks = target_checks(&mut tx, st, incident, target, automated).await?;
    if checks.iter().any(|c| !c.passed) {
        drop(tx);
        let details = json!({ "stage": "request", "playbook": PLAYBOOK, "ai": ai.is_some(), "target": target.to_string(), "checks": checks });
        audit_denied(
            st,
            caller,
            client,
            "incident",
            incident.to_string(),
            details,
        )
        .await?;
        return Ok(Created::Denied(checks));
    }
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO response_actions (incident_id, playbook, action, target, mode, status, policy, requested_by, ai_proposal, playbook_run_id)
         VALUES ($1, $2, 'block_ip', $3::inet, 'dry_run', 'pending_approval', $4, $5, $6, $7) RETURNING id",
    )
    .bind(incident)
    .bind(PLAYBOOK)
    .bind(target.to_string())
    .bind(json!({ "request": checks }))
    .bind(caller.user_id())
    .bind(&ai)
    .bind(audit::playbook_run())
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match e.as_database_error() {
        Some(d) if d.is_unique_violation() => {
            AppError::Conflict("an active block_ip action already exists for this target".into())
        }
        _ => db_err(e),
    })?;
    crate::notifications::queue(&mut tx, "approval_waiting", id, incident).await?;
    let mut data = json!({ "action_id": id, "action": "block_ip", "target": target.to_string(), "mode": "dry_run" });
    let mut body = format!("requested block_ip on {target} (dry run), awaiting approval");
    if let Some(p) = ai {
        let reason = p["reason"].as_str().unwrap_or_default();
        body = format!("AI proposed block_ip on {target} (dry run), awaiting approval: {reason}");
        data["ai_proposal"] = p;
    }
    timeline(&mut tx, incident, caller, "response", &body, data.clone()).await?;
    audit_row(
        &mut tx,
        caller,
        client,
        "response_requested",
        "response_action",
        id.to_string(),
        Outcome::Success,
        data,
    )
    .await?;
    let out = one(&mut tx, id).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Created::Pending(Box::new(out)))
}

#[derive(Deserialize, Default)]
struct Decision {
    #[serde(default)]
    note: String,
}

/// Locks the action row; call only after its incident is locked. Returns (status, requested_by);
/// ARES is None.
async fn lock_action(db: &mut PgConnection, id: Uuid) -> Result<(String, Option<Uuid>), AppError> {
    sqlx::query_as("SELECT status, requested_by FROM response_actions WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(db)
        .await
        .map_err(db_err)?
        .ok_or(AppError::NotFound)
}

/// Same lock order as `request` (incident, then action) so concurrent calls cannot deadlock.
async fn lock_incident(db: &mut PgConnection, id: Uuid) -> Result<(), AppError> {
    sqlx::query("SELECT 1 FROM incidents WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Incident and target never change after insert, so reading them unlocked is safe.
async fn incident_and_target(st: &AppState, id: Uuid) -> Result<(Uuid, IpAddr), AppError> {
    let (incident, target): (Uuid, String) =
        sqlx::query_as("SELECT incident_id, host(target) FROM response_actions WHERE id = $1")
            .bind(id)
            .fetch_optional(&st.db)
            .await
            .map_err(db_err)?
            .ok_or(AppError::NotFound)?;
    let target = target
        .parse()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("stored target: {e}")))?;
    Ok((incident, target))
}

async fn approve(
    State(st): State<AppState>,
    ClientIp(client): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(d): Json<Decision>,
) -> Result<Response, AppError> {
    caller.require(&[Role::Admin])?;
    len_in("note", &d.note, 0, 500)?;
    let (incident, target) = incident_and_target(&st, id).await?;
    // Never changes after insert, so reading it unlocked is safe.
    let automated: bool = sqlx::query_scalar(
        "SELECT ai_proposal IS NOT NULL OR playbook_run_id IS NOT NULL FROM response_actions WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&st.db)
    .await
    .map_err(db_err)?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let mut checks = target_checks(&mut tx, &st, incident, target, automated).await?; // incident lock first
    let (status, requested_by) = lock_action(&mut tx, id).await?;
    if status != "pending_approval" {
        return Err(AppError::Conflict(format!("action is {status}")));
    }
    checks.push(check(
        "approver_is_admin",
        caller.role == Role::Admin,
        format!("approver role is {}", caller.role.as_str()),
    ));
    checks.push(check(
        "approver_not_requester",
        requested_by != Some(caller.id),
        match requested_by {
            None => "ARES asked by itself: a person approves",
            Some(r) if r == caller.id => "requester cannot approve their own action",
            Some(_) => "four-eyes: a second person approves",
        },
    ));
    if checks.iter().any(|c| !c.passed) {
        drop(tx);
        let details =
            json!({ "stage": "approval", "target": target.to_string(), "checks": checks });
        audit_denied(
            &st,
            &caller,
            client,
            "response_action",
            id.to_string(),
            details,
        )
        .await?;
        return Ok(denied(&checks));
    }

    // Dry-run execution: record the block in ARES only. Nothing leaves this database.
    let ip = target.to_string();
    sqlx::query(
        "INSERT INTO simulated_blocklist (target, action_id) VALUES ($1::inet, $2) ON CONFLICT (target) DO NOTHING",
    )
    .bind(&ip)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let result = json!({
        "mode": "dry_run",
        "simulated": true,
        "would_run": format!("nft add element inet filter ares_block {{ {ip} }}"),
    });
    // Verification reads state back instead of trusting the write above.
    let passed: bool = sqlx::query_scalar(
        "SELECT exists(SELECT 1 FROM simulated_blocklist WHERE target = $1::inet AND action_id = $2)",
    )
    .bind(&ip)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    let verification = json!({
        "check": "simulated blocklist holds the target for this action",
        "passed": passed,
        "checked_at": Utc::now(),
    });
    let new_status = if passed {
        "verified"
    } else {
        "verification_failed"
    };
    sqlx::query(
        "UPDATE response_actions SET status = $2, decided_by = $3, decided_at = now(), decision_note = $4,
                executed_at = now(), result = $5, verification = $6, policy = policy || $7
         WHERE id = $1",
    )
    .bind(id)
    .bind(new_status)
    .bind(caller.id)
    .bind(d.note.trim())
    .bind(&result)
    .bind(&verification)
    .bind(json!({ "approval": checks }))
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let mut data = json!({ "action_id": id, "target": ip, "status": new_status, "approved_by": caller.username });
    if requested_by.is_none() {
        let chosen_by: Uuid = sqlx::query_scalar(
            "SELECT r.chosen_by FROM response_actions a JOIN playbook_runs r ON r.id = a.playbook_run_id WHERE a.id = $1",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        data["automatic"] = json!(true);
        data["approver_chose_playbook"] = json!(chosen_by == caller.id);
    }
    let body = format!("approved and ran block_ip on {ip} (dry run): {new_status}");
    timeline(&mut tx, incident, &caller, "response", &body, data.clone()).await?;
    let outcome = if passed {
        Outcome::Success
    } else {
        crate::notifications::queue(&mut tx, "verification_failed", id, incident).await?;
        Outcome::Failure
    };
    audit_row(
        &mut tx,
        &caller,
        client,
        "response_executed",
        "response_action",
        id.to_string(),
        outcome,
        data,
    )
    .await?;
    let out = one(&mut tx, id).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(out).into_response())
}

async fn reject(
    State(st): State<AppState>,
    ClientIp(client): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(d): Json<Decision>,
) -> Result<Json<ActionOut>, AppError> {
    caller.require(&[Role::Admin])?;
    len_in("note", &d.note, 0, 500)?;
    let (incident, target) = incident_and_target(&st, id).await?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    lock_incident(&mut tx, incident).await?;
    let (status, _) = lock_action(&mut tx, id).await?;
    if status != "pending_approval" {
        return Err(AppError::Conflict(format!("action is {status}")));
    }
    sqlx::query(
        "UPDATE response_actions SET status = 'rejected', decided_by = $2, decided_at = now(), decision_note = $3
         WHERE id = $1",
    )
    .bind(id)
    .bind(caller.id)
    .bind(d.note.trim())
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let data = json!({ "action_id": id, "target": target.to_string(), "note": d.note.trim() });
    let body = format!("rejected block_ip on {target}");
    timeline(&mut tx, incident, &caller, "response", &body, data.clone()).await?;
    audit_row(
        &mut tx,
        &caller,
        client,
        "response_rejected",
        "response_action",
        id.to_string(),
        Outcome::Success,
        data,
    )
    .await?;
    let out = one(&mut tx, id).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(out))
}

async fn rollback(
    State(st): State<AppState>,
    ClientIp(client): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(d): Json<Decision>,
) -> Result<Json<ActionOut>, AppError> {
    caller.require(&[Role::Admin])?; // lifting containment is an admin decision
    len_in("note", &d.note, 0, 500)?;
    let (incident, target) = incident_and_target(&st, id).await?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    lock_incident(&mut tx, incident).await?;
    let (status, _) = lock_action(&mut tx, id).await?;
    if status != "verified" && status != "rollback_failed" {
        return Err(AppError::Conflict(format!(
            "only a verified action (or a failed rollback) can be rolled back; this one is {status}"
        )));
    }
    let ip = target.to_string();
    sqlx::query("DELETE FROM simulated_blocklist WHERE target = $1::inet AND action_id = $2")
        .bind(&ip)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let still: bool = sqlx::query_scalar(
        "SELECT exists(SELECT 1 FROM simulated_blocklist WHERE target = $1::inet AND action_id = $2)",
    )
    .bind(&ip)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    // A failed rollback is recorded (the block stays active) so rollback success can be measured.
    let new_status = if still {
        "rollback_failed"
    } else {
        "rolled_back"
    };
    sqlx::query(
        "UPDATE response_actions SET status = $4, rolled_back_by = $2, rolled_back_at = now(),
                verification = verification || $3
         WHERE id = $1",
    )
    .bind(id)
    .bind(caller.id)
    .bind(json!({ "rollback": { "check": "simulated blocklist no longer holds the target", "passed": !still, "checked_at": Utc::now() } }))
    .bind(new_status)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let data =
        json!({ "action_id": id, "target": ip, "status": new_status, "note": d.note.trim() });
    if still {
        crate::notifications::queue(&mut tx, "verification_failed", id, incident).await?;
    }
    let body = format!("rollback of block_ip on {ip}: {new_status}");
    timeline(&mut tx, incident, &caller, "response", &body, data.clone()).await?;
    audit_row(
        &mut tx,
        &caller,
        client,
        "response_rolled_back",
        "response_action",
        id.to_string(),
        if still {
            Outcome::Failure
        } else {
            Outcome::Success
        },
        data,
    )
    .await?;
    let out = one(&mut tx, id).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_covers_mapped_and_link_local() {
        let p = |s: &str| protected(s.parse().unwrap(), &[]);
        for ip in [
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "169.254.1.1",
            "fe80::1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
        ] {
            assert!(p(ip), "{ip}");
        }
        assert!(!p("45.1.2.3"));
        assert!(protected(
            "10.0.0.5".parse().unwrap(),
            &["10.0.0.5".parse().unwrap()]
        ));
    }
}
