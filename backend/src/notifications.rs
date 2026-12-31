//! Outgoing notifications. Channels are set up by admins in ARES. An event queues its messages in
//! its own transaction; one worker sends them. Nothing comes back in, and a channel that is down
//! never delays an incident, a playbook or a decision.

use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::app::AppState;
use crate::audit::{self, AuditEntry, Outcome};
use crate::auth::AuthUser;
use crate::client_ip::ClientIp;
use crate::config::Secret;
use crate::error::AppError;
use crate::events::{db_err, one_of};
use crate::notify_senders::{Failed, Jira, SLACK, slack, telegram};
use crate::settings::{decrypt, encrypt, last4};
use crate::users::model::Role;

const KINDS: &[&str] = &["telegram", "slack", "jira"];
const EVENTS: &[&str] = &[
    "approval_waiting",
    "incident_opened",
    "playbook_failed",
    "verification_failed",
];
const IDLE: Duration = Duration::from_secs(3);
/// Minutes to wait after each failed try; the try after the last one is final.
const RETRY_MINUTES: [i64; 4] = [1, 3, 8, 18];
/// A service cannot make ARES wait longer than this.
const MAX_WAIT_SECS: i64 = 3600;
const UNREADABLE: &str = "the stored token cannot be decrypted; enter it again";
const UNCERTAIN: &str = "Jira did not answer, so the issue may exist; look there first";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/settings/notifications", get(list).post(create))
        .route(
            "/api/settings/notifications/{id}",
            put(update).delete(remove),
        )
        .route("/api/settings/notifications/{id}/enabled", put(set_enabled))
        .route("/api/settings/notifications/{id}/test", post(test))
}

/// Queues one message per channel that wants this event. Call inside the event's transaction.
pub(crate) async fn queue(
    db: &mut PgConnection,
    event: &str,
    subject: Uuid,
    incident: Uuid,
) -> Result<(), AppError> {
    // The row lock keeps a channel that is being deleted from failing the event itself.
    sqlx::query(
        "INSERT INTO notifications (channel_id, event, subject_id, incident_id)
         SELECT id, $1, $2, $3 FROM notification_channels WHERE enabled AND $1 = ANY(events)
         FOR KEY SHARE
         ON CONFLICT DO NOTHING",
    )
    .bind(event)
    .bind(subject)
    .bind(incident)
    .execute(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

// ---- Worker ----

/// Starts the sender. Call once, after the server owns its port, so no other ARES is running.
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        while let Err(e) = recover(&st).await {
            tracing::error!(error = ?e, "notification recovery failed; retrying");
            tokio::time::sleep(IDLE * 5).await;
        }
        loop {
            match deliver(&st).await {
                Ok(true) => {}
                Ok(false) => tokio::time::sleep(IDLE).await,
                Err(e) => {
                    tracing::error!(error = ?e, "sending notifications; retrying");
                    tokio::time::sleep(IDLE * 5).await;
                    // A message whose result could not be saved must not stay "sending".
                    let _ = recover(&st).await;
                }
            }
        }
    });
}

/// A message cut off by a restart is sent again: twice is better than never. Not so for a new Jira
/// issue, where a duplicate is worse.
pub async fn recover(st: &AppState) -> Result<(), AppError> {
    sqlx::query(
        "WITH cut AS (
             SELECT n.id, c.kind = 'jira' AND i.issue_key IS NULL AS creating
             FROM notifications n JOIN notification_channels c ON c.id = n.channel_id
                  LEFT JOIN notification_issues i ON i.channel_id = n.channel_id AND i.incident_id = n.incident_id
             WHERE n.status = 'sending')
         UPDATE notifications n SET next_at = now(),
                status = CASE WHEN cut.creating THEN 'unknown' ELSE 'queued' END,
                error = CASE WHEN cut.creating THEN $1 ELSE n.error END
         FROM cut WHERE n.id = cut.id",
    )
    .bind(UNCERTAIN)
    .execute(&st.db)
    .await
    .map_err(db_err)?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct Message {
    id: Uuid,
    channel_id: Uuid,
    event: String,
    subject_id: Uuid,
    incident_id: Option<Uuid>,
    held: Option<i32>,
    attempts: i32,
    old: bool,
}

/// Handles the oldest message that is due. False when there is nothing to do.
pub async fn deliver(st: &AppState) -> Result<bool, AppError> {
    if report_held(st).await? {
        return Ok(true);
    }
    let m = sqlx::query_as::<_, Message>(
        "UPDATE notifications SET status = 'sending', attempts = attempts + 1
         WHERE id = (SELECT id FROM notifications WHERE status = 'queued' AND next_at <= now()
                     ORDER BY next_at, created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
         RETURNING id, channel_id, event, subject_id, incident_id, held, attempts,
                   created_at < now() - interval '24 hours' AS old",
    )
    .fetch_optional(&st.db)
    .await
    .map_err(db_err)?;
    let Some(m) = m else { return Ok(false) };
    // Deleting a channel takes its messages with it.
    let Some(ch) = rows(st).await?.into_iter().find(|c| c.id == m.channel_id) else {
        return Ok(true);
    };
    if !ch.enabled {
        close(
            &st.db,
            m.id,
            "dropped",
            Some("the channel was switched off"),
        )
        .await?;
        return Ok(true);
    }
    if m.old {
        close(&st.db, m.id, "dropped", Some("too old to send")).await?;
        return Ok(true);
    }
    if m.held.is_none() && sent_last_hour(st, ch.id).await? >= i64::from(ch.max_per_hour) {
        close(&st.db, m.id, "held", Some("over the hourly limit")).await?;
        return Ok(true);
    }
    let Some(text) = compose(st, &ch, &m).await? else {
        close(&st.db, m.id, "dropped", Some("already decided")).await?;
        return Ok(true);
    };
    match ch.deliver(st, &m, &text).await? {
        Ok(new_issue) => {
            let mut tx = st.db.begin().await.map_err(db_err)?;
            close(&mut *tx, m.id, "sent", None).await?;
            if let (Some(key), Some(incident)) = (new_issue, m.incident_id) {
                keep_issue(&mut tx, &ch, incident, &key).await?;
            }
            tx.commit().await.map_err(db_err)?;
            record_health(st, &ch, None).await?;
        }
        Err(f) => {
            record_health(st, &ch, Some(&f.why)).await?;
            let wait = RETRY_MINUTES.get(m.attempts as usize - 1);
            match wait.filter(|_| f.retry) {
                _ if f.uncertain => close(&st.db, m.id, "unknown", Some(UNCERTAIN)).await?,
                None => close(&st.db, m.id, "failed", Some(&f.why)).await?,
                Some(minutes) => {
                    let secs = (minutes * 60).max(f.wait_secs.unwrap_or(0).min(MAX_WAIT_SECS));
                    postpone(st, &m, secs, &f.why).await?;
                }
            }
        }
    }
    Ok(true)
}

/// Remembers the issue for later comments and shows its key on the incident.
async fn keep_issue(
    db: &mut PgConnection,
    ch: &Row,
    incident: Uuid,
    key: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO notification_issues (channel_id, incident_id, issue_key) VALUES ($1, $2, $3)",
    )
    .bind(ch.id)
    .bind(incident)
    .bind(key)
    .execute(&mut *db)
    .await
    .map_err(db_err)?;
    let body = format!("created Jira issue {key}");
    let data = json!({ "connector": "jira", "issue_key": key, "channel": ch.name });
    let ares = AuthUser::ares();
    crate::incidents::timeline(db, incident, &ares, "connector", &body, data).await
}

async fn close<'c>(
    db: impl sqlx::PgExecutor<'c>,
    id: Uuid,
    status: &str,
    error: Option<&str>,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE notifications SET status = $2, error = $3,
                sent_at = CASE WHEN $2 = 'sent' THEN now() END
         WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(error)
    .execute(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// The whole channel waits, so one that is down costs a single timeout and not one per message.
async fn postpone(st: &AppState, m: &Message, secs: i64, why: &str) -> Result<(), AppError> {
    let mut tx = st.db.begin().await.map_err(db_err)?;
    sqlx::query("UPDATE notifications SET status = 'queued', error = $2 WHERE id = $1")
        .bind(m.id)
        .bind(why)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    sqlx::query(
        "UPDATE notifications SET next_at = greatest(next_at, now() + make_interval(secs => $2))
         WHERE channel_id = $1 AND status = 'queued'",
    )
    .bind(m.channel_id)
    .bind(secs as f64)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)
}

async fn sent_last_hour(st: &AppState, channel: Uuid) -> Result<i64, AppError> {
    sqlx::query_scalar(
        "SELECT count(*) FROM notifications WHERE channel_id = $1 AND sent_at > now() - interval '1 hour'",
    )
    .bind(channel)
    .fetch_one(&st.db)
    .await
    .map_err(db_err)
}

/// Once a channel is under its limit again, queues one message saying how many were held back.
async fn report_held(st: &AppState) -> Result<bool, AppError> {
    let n = sqlx::query(
        "WITH free AS (
             SELECT c.id FROM notification_channels c
             WHERE c.enabled
               AND EXISTS (SELECT 1 FROM notifications n WHERE n.channel_id = c.id AND n.status = 'held')
               AND (SELECT count(*) FROM notifications n
                    WHERE n.channel_id = c.id AND n.sent_at > now() - interval '1 hour') < c.max_per_hour),
         gone AS (
             UPDATE notifications n SET status = 'dropped' FROM free
             WHERE n.channel_id = free.id AND n.status = 'held' RETURNING n.channel_id)
         INSERT INTO notifications (channel_id, event, subject_id, held)
         SELECT channel_id, 'held_back', gen_random_uuid(), count(*)::int FROM gone GROUP BY channel_id",
    )
    .execute(&st.db)
    .await
    .map_err(db_err)?
    .rows_affected();
    Ok(n > 0)
}

// ---- Text ----

/// Titles can hold text an attacker wrote to a log: one line, no links, no mentions.
fn harmless(s: &str) -> String {
    let s: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect();
    s.replace("://", "[:]//").replace('@', "(at)")
}

fn severity(s: &str, id: bool) -> &str {
    match (s, id) {
        ("low", true) => "rendah",
        ("medium", true) => "sedang",
        ("high", true) => "tinggi",
        ("critical", true) => "kritis",
        _ => s,
    }
}

/// The message as it is now, or None when it no longer matters.
async fn compose(st: &AppState, ch: &Row, m: &Message) -> Result<Option<String>, AppError> {
    let id = ch.lang == "id";
    let t = |en: &'static str, ind: &'static str| if id { ind } else { en };
    if let Some(n) = m.held {
        return Ok(Some(if id {
            format!(
                "ARES: {n} notifikasi ditahan\nBatas per jam tercapai. Buka ARES untuk melihatnya."
            )
        } else {
            format!(
                "ARES: {n} notifications were held back\nThe hourly limit was reached. Open ARES to see them."
            )
        }));
    }
    let (number, sev, title): (i64, String, String) =
        sqlx::query_as("SELECT number::bigint, severity, title FROM incidents WHERE id = $1")
            .bind(m.incident_id)
            .fetch_one(&st.db)
            .await
            .map_err(db_err)?;
    let action: Option<(String, String, String)> =
        sqlx::query_as("SELECT status, mode, host(target) FROM response_actions WHERE id = $1")
            .bind(m.subject_id)
            .fetch_optional(&st.db)
            .await
            .map_err(db_err)?;
    let simulated = action.as_ref().is_some_and(|a| a.1 == "dry_run");
    let block = match simulated {
        true => t("Block an IP (simulation)", "Blokir IP (simulasi)"),
        false => t("Block an IP", "Blokir IP"),
    };
    let (head, what, place) = match m.event.as_str() {
        "approval_waiting" => {
            if action.as_ref().is_none_or(|a| a.0 != "pending_approval") {
                return Ok(None);
            }
            (
                t("waiting for approval", "menunggu persetujuan"),
                Some(block),
                t(
                    "Decide in ARES, Response Center.",
                    "Putuskan di ARES, Pusat Respons.",
                ),
            )
        }
        "incident_opened" => (
            t("new incident", "insiden baru"),
            None,
            t("Open it in ARES, Incidents.", "Buka di ARES, Insiden."),
        ),
        "playbook_failed" => (
            t("a playbook failed", "playbook gagal"),
            None,
            t(
                "See ARES, Workflow Executions.",
                "Lihat di ARES, Eksekusi Workflow.",
            ),
        ),
        _ => (
            t("verification failed", "verifikasi gagal"),
            Some(block),
            t(
                "Check ARES, Response Center.",
                "Periksa di ARES, Pusat Respons.",
            ),
        ),
    };
    let mut lines = vec![
        format!("ARES: {head}"),
        format!(
            "INC-{number}, {} {}",
            t("severity", "keparahan"),
            severity(&sev, id)
        ),
    ];
    if ch.include_details {
        lines.push(harmless(&title));
    }
    if let Some(what) = what {
        lines.push(match &action {
            Some(a) if ch.include_details => format!("{what}: {}", a.2),
            _ => what.into(),
        });
    }
    lines.push(place.into());
    Ok(Some(lines.join("\n")))
}

// ---- Settings ----

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    name: String,
    kind: String,
    config: Value,
    secret_enc: Vec<u8>,
    secret_last4: Option<String>,
    enabled: bool,
    events: Vec<String>,
    include_details: bool,
    lang: String,
    max_per_hour: i32,
    last_status: Option<String>,
    last_checked_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    updated_by_username: Option<String>,
    updated_at: DateTime<Utc>,
}

fn aad(id: Uuid) -> String {
    format!("notify:{id}")
}

impl Row {
    fn secret(&self, st: &AppState) -> Option<Secret> {
        let key = st.config.encryption_key.as_ref()?;
        decrypt(key, &aad(self.id), &self.secret_enc).map(Secret)
    }

    fn jira(&self) -> Jira {
        serde_json::from_value(self.config.clone()).unwrap_or_default()
    }

    /// Sends one message. For Jira: a comment when the incident has an issue, otherwise a new issue
    /// whose key is returned. Only creating an issue can end `uncertain`; the rest may repeat.
    async fn deliver(
        &self,
        st: &AppState,
        m: &Message,
        text: &str,
    ) -> Result<Result<Option<String>, Failed>, AppError> {
        let Some(secret) = self.secret(st) else {
            return Ok(Err(Failed::settings(UNREADABLE)));
        };
        let sent = if self.kind == "jira" {
            let issue: Option<String> = sqlx::query_scalar(
                "SELECT issue_key FROM notification_issues WHERE channel_id = $1 AND incident_id = $2",
            )
            .bind(self.id)
            .bind(m.incident_id)
            .fetch_optional(&st.db)
            .await
            .map_err(db_err)?;
            match issue {
                None => {
                    return Ok(self
                        .jira()
                        .create(&st.notify, &secret, text)
                        .await
                        .map(Some));
                }
                Some(key) => self.jira().comment(&st.notify, &secret, &key, text).await,
            }
        } else {
            self.say(st, &secret, text).await
        };
        Ok(match sent {
            Ok(()) => Ok(None),
            Err(f) => Err(Failed {
                uncertain: false,
                ..f
            }),
        })
    }

    /// Telegram and Slack.
    async fn say(&self, st: &AppState, secret: &Secret, text: &str) -> Result<(), Failed> {
        if self.kind == "slack" {
            return slack(&st.notify, secret, text).await;
        }
        let chat = self.config["chat_id"].as_str().unwrap_or_default();
        telegram(&st.notify, secret, chat, text).await
    }

    fn json(&self, st: &AppState) -> Value {
        let readable = self.secret(st).is_some();
        json!({
            "id": self.id,
            "name": self.name,
            "kind": self.kind,
            "config": self.config,
            "secret_readable": readable,
            "secret_last4": if readable { self.secret_last4.as_deref() } else { None },
            "enabled": self.enabled,
            "events": self.events,
            "include_details": self.include_details,
            "lang": self.lang,
            "max_per_hour": self.max_per_hour,
            "health": self.last_status.as_ref().map(|s| json!({
                "status": s, "at": self.last_checked_at, "error": self.last_error })),
            "updated_by_username": self.updated_by_username,
            "updated_at": self.updated_at,
        })
    }
}

async fn rows(st: &AppState) -> Result<Vec<Row>, AppError> {
    sqlx::query_as::<_, Row>(
        "SELECT c.id, c.name, c.kind, c.config, c.secret_enc, c.secret_last4, c.enabled, c.events,
                c.include_details, c.lang, c.max_per_hour, c.last_status, c.last_checked_at,
                c.last_error, u.username::text AS updated_by_username, c.updated_at
         FROM notification_channels c LEFT JOIN users u ON u.id = c.updated_by ORDER BY lower(c.name)",
    )
    .fetch_all(&st.db)
    .await
    .map_err(db_err)
}

async fn row(st: &AppState, id: Uuid) -> Result<Row, AppError> {
    let found = rows(st).await?.into_iter().find(|r| r.id == id);
    found.ok_or(AppError::NotFound)
}

/// Status per kind for the integration list.
pub async fn statuses(st: &AppState) -> Result<Vec<(&'static str, &'static str)>, AppError> {
    let rows = rows(st).await?;
    let status = |kind: &str| {
        let usable: Vec<bool> = rows
            .iter()
            .filter(|r| r.kind == kind && r.secret(st).is_some())
            .map(|r| r.enabled)
            .collect();
        match usable.as_slice() {
            [] => "not_configured",
            on if on.contains(&true) => "configured",
            _ => "disabled",
        }
    };
    Ok(KINDS.iter().map(|k| (*k, status(k))).collect())
}

/// Keeps the outcome of a real call, unless the settings changed meanwhile.
async fn record_health(st: &AppState, ch: &Row, error: Option<&str>) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE notification_channels SET last_status = $3, last_error = $4, last_checked_at = now()
         WHERE id = $1 AND updated_at = $2",
    )
    .bind(ch.id)
    .bind(ch.updated_at)
    .bind(if error.is_some() { "error" } else { "ok" })
    .bind(error)
    .execute(&st.db)
    .await
    .map_err(db_err)?;
    Ok(())
}

async fn list(State(st): State<AppState>, caller: AuthUser) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    let items: Vec<Value> = rows(&st).await?.iter().map(|r| r.json(&st)).collect();
    let recent: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('id', n.id, 'channel', c.name, 'event', n.event, 'incident', i.number,
                'held', n.held, 'status', n.status, 'attempts', n.attempts, 'error', n.error,
                'created_at', n.created_at, 'sent_at', n.sent_at,
                'next_at', CASE WHEN n.status = 'queued' AND n.attempts > 0 THEN n.next_at END)
         FROM notifications n JOIN notification_channels c ON c.id = n.channel_id
              LEFT JOIN incidents i ON i.id = n.incident_id
         ORDER BY n.created_at DESC LIMIT 50",
    )
    .fetch_all(&st.db)
    .await
    .map_err(db_err)?;
    Ok(Json(json!({
        "encryption_ready": st.config.encryption_key.is_some(),
        "items": items,
        "recent": recent,
    })))
}

#[derive(Deserialize)]
struct JiraForm {
    #[serde(default)]
    site: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    issue_type: String,
}

/// The whole form; the secret is only sent when it changes.
#[derive(Deserialize)]
struct Save {
    name: String,
    kind: String,
    /// Telegram.
    #[serde(default)]
    chat_id: String,
    #[serde(flatten)]
    jira: JiraForm,
    secret: Option<String>,
    enabled: bool,
    events: Vec<String>,
    include_details: bool,
    lang: String,
    max_per_hour: i32,
}

/// It becomes part of the request's path, so its shape matters.
fn telegram_token(t: &str) -> bool {
    t.len() <= 128
        && t.split_once(':').is_some_and(|(bot, key)| {
            !bot.is_empty()
                && bot.chars().all(|c| c.is_ascii_digit())
                && key.len() >= 20
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        })
}

fn telegram_chat(c: &str) -> bool {
    match c.strip_prefix('@') {
        Some(name) => {
            (4..=32).contains(&name.len())
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        None => {
            let digits = c.strip_prefix('-').unwrap_or(c);
            (1..=20).contains(&digits.len()) && digits.chars().all(|c| c.is_ascii_digit())
        }
    }
}

fn slack_webhook(u: &str) -> bool {
    let parts = u
        .strip_prefix(SLACK)
        .and_then(|p| p.strip_prefix("/services/"));
    u.len() <= 300
        && parts.is_some_and(|p| {
            p.split('/').count() == 3
                && p.split('/')
                    .all(|x| !x.is_empty() && x.chars().all(|c| c.is_ascii_alphanumeric()))
        })
}

/// Accepts `example`, `example.atlassian.net` or the full address; keeps only the name.
fn jira_site(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase();
    let s = s
        .strip_prefix("https://")
        .unwrap_or(&s)
        .trim_end_matches('/');
    let s = s.strip_suffix(".atlassian.net").unwrap_or(s);
    let ok = (1..=63).contains(&s.len())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !s.starts_with('-')
        && !s.ends_with('-');
    ok.then(|| s.into())
}

/// The part of the form that belongs to the service and is not secret, checked and tidied.
fn destination(r: &Save) -> Result<Value, AppError> {
    let bad = |m: &str| Err(AppError::BadRequest(m.into()));
    match r.kind.as_str() {
        "slack" => Ok(json!({})),
        "jira" => {
            let Some(site) = jira_site(&r.jira.site) else {
                return bad("the Jira site must look like example.atlassian.net");
            };
            let email = r.jira.email.trim();
            if email.len() > 254
                || !email.contains('@')
                || !email.chars().all(|c| c.is_ascii_graphic() && c != ':')
            {
                return bad("enter the email address of the Jira account");
            }
            let project = r.jira.project.trim().to_ascii_uppercase();
            if !(2..=32).contains(&project.len())
                || !project.starts_with(|c: char| c.is_ascii_uppercase())
                || !project
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return bad(
                    "the project key is the short code before the issue number, such as SOC",
                );
            }
            let issue_type = r.jira.issue_type.trim();
            if !(1..=60).contains(&issue_type.chars().count())
                || issue_type.chars().any(char::is_control)
            {
                return bad("enter the issue type, such as Task");
            }
            Ok(
                json!({ "site": site, "email": email, "project": project, "issue_type": issue_type }),
            )
        }
        _ => {
            let chat = r.chat_id.trim();
            if !telegram_chat(chat) {
                return bad("the chat ID must be a number, or a channel name such as @my_channel");
            }
            Ok(json!({ "chat_id": chat }))
        }
    }
}

type Encrypted = (Vec<u8>, Option<String>);

/// Tidies the form, returns the destination and encrypts a new secret.
fn check(st: &AppState, id: Uuid, r: &mut Save) -> Result<(Value, Option<Encrypted>), AppError> {
    let bad = |m: &str| Err(AppError::BadRequest(m.into()));
    r.name = r.name.trim().into();
    if !(1..=60).contains(&r.name.chars().count()) || r.name.chars().any(char::is_control) {
        return bad("name must be 1 to 60 characters");
    }
    one_of("kind", &r.kind, KINDS)?;
    one_of("lang", &r.lang, &["en", "id"])?;
    for e in &r.events {
        one_of("event", e, EVENTS)?;
    }
    r.events.sort();
    r.events.dedup();
    if r.events.is_empty() {
        return bad("choose at least one event");
    }
    if !(1..=100).contains(&r.max_per_hour) {
        return bad("the hourly limit must be 1 to 100");
    }
    let config = destination(r)?;
    let Some(s) = r.secret.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((config, None));
    };
    match r.kind.as_str() {
        "telegram" if !telegram_token(s) => {
            return bad("this is not a Telegram bot token; copy it from @BotFather");
        }
        "slack" if !slack_webhook(s) => {
            return bad("the webhook URL must start with https://hooks.slack.com/services/");
        }
        "jira" if s.len() > 512 || !s.chars().all(|c| c.is_ascii_graphic()) => {
            return bad("the API token must be at most 512 characters without spaces");
        }
        _ => {}
    }
    let key = st
        .config
        .encryption_key
        .as_ref()
        .ok_or(AppError::Unavailable(
            "ENCRYPTION_KEY is not set, so API keys cannot be stored",
        ))?;
    Ok((config, Some((encrypt(key, &aad(id), s)?, last4(s)))))
}

fn name_taken(e: sqlx::Error) -> AppError {
    match e.as_database_error() {
        Some(d) if d.is_unique_violation() => {
            AppError::Conflict("a channel with this name already exists".into())
        }
        _ => db_err(e),
    }
}

fn entry<'a>(
    caller: &'a AuthUser,
    ip: std::net::IpAddr,
    action: &'static str,
    id: Uuid,
    details: Value,
) -> AuditEntry<'a> {
    AuditEntry {
        actor_user_id: caller.user_id(),
        actor_username: &caller.username,
        action,
        target_type: Some("notification_channel"),
        target_id: Some(id.to_string()),
        outcome: Outcome::Success,
        source_ip: Some(ip),
        details,
    }
}

/// Never the secret itself: only whether it changed.
fn change(r: &Save, config: &Value, new_secret: bool) -> Value {
    json!({ "name": r.name, "kind": r.kind, "config": config, "enabled": r.enabled,
        "events": r.events, "include_details": r.include_details, "lang": r.lang,
        "max_per_hour": r.max_per_hour, "secret_changed": new_secret })
}

async fn create(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Json(mut r): Json<Save>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    caller.require(&[Role::Admin])?;
    let id = Uuid::new_v4();
    let (config, Some((blob, l4))) = check(&st, id, &mut r)? else {
        return Err(AppError::BadRequest(
            "enter the token or webhook URL".into(),
        ));
    };
    let mut tx = st.db.begin().await.map_err(db_err)?;
    sqlx::query(
        "INSERT INTO notification_channels (id, name, kind, config, secret_enc, secret_last4, enabled,
                                            events, include_details, lang, max_per_hour, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(id)
    .bind(&r.name)
    .bind(&r.kind)
    .bind(&config)
    .bind(blob)
    .bind(l4)
    .bind(r.enabled)
    .bind(&r.events)
    .bind(r.include_details)
    .bind(&r.lang)
    .bind(r.max_per_hour)
    .bind(caller.id)
    .execute(&mut *tx)
    .await
    .map_err(name_taken)?;
    let e = entry(
        &caller,
        ip,
        "notification_channel_created",
        id,
        change(&r, &config, true),
    );
    audit::record(&mut *tx, e).await?;
    tx.commit().await.map_err(db_err)?;
    Ok((StatusCode::CREATED, Json(row(&st, id).await?.json(&st))))
}

async fn update(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(mut r): Json<Save>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    let (config, secret) = check(&st, id, &mut r)?;
    let details = change(&r, &config, secret.is_some());
    let (blob, l4) = secret.unzip();
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let old: Value = sqlx::query_scalar(
        "SELECT config FROM notification_channels WHERE id = $1 AND kind = $2 FOR UPDATE",
    )
    .bind(id)
    .bind(&r.kind)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or(AppError::NotFound)?;
    // Otherwise an edit could send a token nobody can read to a site of the editor's choosing.
    if blob.is_none() && old["site"] != config["site"] {
        return Err(AppError::BadRequest(
            "enter the API token again when changing the site".into(),
        ));
    }
    // Issues of another project are not this channel's to comment on.
    if old["site"] != config["site"] || old["project"] != config["project"] {
        sqlx::query("DELETE FROM notification_issues WHERE channel_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
    }
    sqlx::query(
        "UPDATE notification_channels SET name = $2, config = $4,
                secret_last4 = CASE WHEN $5::bytea IS NULL THEN secret_last4 ELSE $6 END,
                secret_enc = coalesce($5, secret_enc),
                enabled = $7, events = $8, include_details = $9, lang = $10, max_per_hour = $11,
                last_status = NULL, last_checked_at = NULL, last_error = NULL,
                updated_by = $12, updated_at = now()
         WHERE id = $1 AND kind = $3",
    )
    .bind(id)
    .bind(&r.name)
    .bind(&r.kind)
    .bind(&config)
    .bind(blob)
    .bind(l4.flatten())
    .bind(r.enabled)
    .bind(&r.events)
    .bind(r.include_details)
    .bind(&r.lang)
    .bind(r.max_per_hour)
    .bind(caller.id)
    .execute(&mut *tx)
    .await
    .map_err(name_taken)?;
    settle_queue(&mut tx, id, r.enabled).await?;
    let e = entry(&caller, ip, "notification_channel_updated", id, details);
    audit::record(&mut *tx, e).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(row(&st, id).await?.json(&st)))
}

/// Switched off: nothing waits for later. Changed: waiting messages try the new settings at once.
async fn settle_queue(db: &mut PgConnection, id: Uuid, enabled: bool) -> Result<(), AppError> {
    let sql = if enabled {
        "UPDATE notifications SET next_at = now() WHERE channel_id = $1 AND status = 'queued'"
    } else {
        "UPDATE notifications SET status = 'dropped', error = 'the channel was switched off'
         WHERE channel_id = $1 AND status IN ('queued', 'held')"
    };
    sqlx::query(sql)
        .bind(id)
        .execute(db)
        .await
        .map_err(db_err)?;
    Ok(())
}

#[derive(Deserialize)]
struct SetEnabled {
    enabled: bool,
}

async fn set_enabled(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(r): Json<SetEnabled>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let name: String = sqlx::query_scalar(
        "UPDATE notification_channels SET enabled = $2, updated_by = $3, updated_at = now()
         WHERE id = $1 RETURNING name",
    )
    .bind(id)
    .bind(r.enabled)
    .bind(caller.id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or(AppError::NotFound)?;
    settle_queue(&mut tx, id, r.enabled).await?;
    let d = json!({ "name": name, "enabled": r.enabled });
    let e = entry(&caller, ip, "notification_channel_updated", id, d);
    audit::record(&mut *tx, e).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(row(&st, id).await?.json(&st)))
}

async fn remove(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    caller.require(&[Role::Admin])?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let name: String =
        sqlx::query_scalar("DELETE FROM notification_channels WHERE id = $1 RETURNING name")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or(AppError::NotFound)?;
    let e = entry(
        &caller,
        ip,
        "notification_channel_deleted",
        id,
        json!({ "name": name }),
    );
    audit::record(&mut *tx, e).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(StatusCode::NO_CONTENT)
}

/// One fixed sentence, never incident data; for Jira a read that creates nothing. Works on a channel
/// that is switched off too.
async fn test(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    let ch = row(&st, id).await?;
    let text = if ch.lang == "id" {
        "ARES: pesan tes\nSaluran ini berfungsi. Tidak ada yang perlu dilakukan."
    } else {
        "ARES: test message\nThis channel works. There is nothing to do."
    };
    let result = match ch.secret(&st) {
        None => Err(Failed::settings(UNREADABLE)),
        Some(s) if ch.kind == "jira" => ch.jira().check(&st.notify, &s).await,
        Some(s) => ch.say(&st, &s, text).await,
    };
    let error = result.err().map(|f| f.why);
    record_health(&st, &ch, error.as_deref()).await?;
    let status = if error.is_some() { "error" } else { "ok" };
    let d = json!({ "name": ch.name, "status": status, "error": error });
    let mut e = entry(&caller, ip, "notification_channel_tested", id, d);
    if error.is_some() {
        e.outcome = Outcome::Failure;
    }
    audit::record(&st.db, e).await?;
    Ok(Json(json!({ "status": status, "error": error })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telegram_settings_shapes() {
        assert!(telegram_token("123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"));
        for t in [
            "",
            "123456",
            "123456:short",
            "x:ABC-DEF1234ghIkl-zyx57W2v1u123ew11",
            "123456:ABC-DEF1234ghIkl/../zyx57W2v1u123",
        ] {
            assert!(!telegram_token(t), "{t}");
        }
        for c in ["12345", "-1001234567890", "@my_channel"] {
            assert!(telegram_chat(c), "{c}");
        }
        for c in ["", "-", "@", "@a b c d", "12a", "https://t.me/x"] {
            assert!(!telegram_chat(c), "{c}");
        }
    }

    #[test]
    fn slack_and_jira_settings_shapes() {
        assert!(slack_webhook(
            "https://hooks.slack.com/services/T000/B000/XXXXxxxx"
        ));
        for u in [
            "http://hooks.slack.com/services/T000/B000/XXXX",
            "https://hooks.slack.com.evil.test/services/T000/B000/XXXX",
            "https://hooks.slack.com/services/T000/B000",
            "https://hooks.slack.com/services/T000/../XXXX",
            "https://hooks.slack.com/services/T000/B000/XXXX?a=b",
        ] {
            assert!(!slack_webhook(u), "{u}");
        }
        for s in [
            "example",
            "Example.atlassian.net",
            " https://example.atlassian.net/ ",
        ] {
            assert_eq!(jira_site(s).as_deref(), Some("example"), "{s}");
        }
        for s in [
            "",
            "evil.test",
            "evil.test/x.atlassian.net",
            "a@b",
            "http://example.atlassian.net",
            "a.b.atlassian.net",
        ] {
            assert_eq!(jira_site(s), None, "{s}");
        }
    }

    #[test]
    fn titles_are_made_harmless() {
        assert_eq!(
            harmless("hi\n@all http://evil.test"),
            "hi (at)all http[:]//evil.test"
        );
        assert_eq!(harmless(&"x".repeat(500)).len(), 200);
    }
}
