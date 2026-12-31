//! Wazuh, TheHive, Cortex and Shuffle settings edited in ARES by admins, with `.env` as fallback.
//! A stored secret replaces the whole `.env` entry, so an edit can never send a key from `.env`
//! to an address chosen in the UI. Shuffle's secret is its webhook URL; Wazuh's is a token that
//! ARES generates, shows once and keeps only as a hash.

use axum::extract::{Path, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::app::AppState;
use crate::audit::{self, AuditEntry, Outcome};
use crate::auth::AuthUser;
use crate::client_ip::ClientIp;
use crate::config::Secret;
use crate::connectors::call;
use crate::error::AppError;
use crate::events::db_err;
use crate::settings::{check_url, decrypt, encrypt, last4};
use crate::users::model::Role;

const NAMES: [&str; 4] = ["wazuh", "thehive", "cortex", "shuffle"];

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/settings/connectors", get(list))
        .route("/api/settings/connectors/{name}", put(update))
        .route("/api/settings/connectors/{name}/test", post(test))
        .route("/api/settings/connectors/wazuh/token", post(new_token))
}

#[derive(sqlx::FromRow)]
struct Row {
    name: String,
    enabled: bool,
    api_key_enc: Option<Vec<u8>>,
    key_last4: Option<String>,
    base_url: Option<String>,
    analyzer_id: Option<String>,
    token_hash: Option<Vec<u8>>,
    last_status: Option<String>,
    last_checked_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    updated_by_username: Option<String>,
    updated_at: DateTime<Utc>,
}

async fn rows(st: &AppState) -> Result<Vec<Row>, AppError> {
    sqlx::query_as::<_, Row>(
        "SELECT s.name, s.enabled, s.api_key_enc, s.key_last4, s.base_url, s.analyzer_id,
                s.token_hash, s.last_status, s.last_checked_at, s.last_error,
                u.username::text AS updated_by_username, s.updated_at
         FROM integration_settings s LEFT JOIN users u ON u.id = s.updated_by
         WHERE s.name IN ('wazuh', 'thehive', 'cortex', 'shuffle')",
    )
    .fetch_all(&st.db)
    .await
    .map_err(db_err)
}

/// One of the services ARES calls, ready to use.
pub struct Connector {
    name: &'static str,
    /// No trailing slash; for Shuffle the whole webhook URL, which is a credential.
    pub url: Secret,
    pub key: Secret,
    /// Cortex only.
    pub analyzer: String,
    /// Set when the settings are stored in ARES; `.env` settings keep no health.
    version: Option<DateTime<Utc>>,
}

/// Where the settings in effect come from.
enum Source {
    Ares(Connector),
    Env(Connector),
    /// Stored, but it no longer decrypts (ENCRYPTION_KEY changed). `.env` is not used instead.
    Unreadable,
    None,
}

fn from_env(st: &AppState, name: &'static str) -> Option<Connector> {
    let c = &st.config;
    let (url, key, analyzer) = match name {
        "thehive" => {
            let e = c.thehive.as_ref()?;
            (Secret(e.base_url.clone()), e.key.clone(), String::new())
        }
        "cortex" => {
            let (e, a) = c.cortex.as_ref()?;
            (Secret(e.base_url.clone()), e.key.clone(), a.clone())
        }
        "shuffle" => {
            let u = c.shuffle_webhook_url.as_ref()?;
            (u.clone(), u.clone(), String::new())
        }
        _ => return None,
    };
    Some(Connector {
        name,
        url,
        key,
        analyzer,
        version: None,
    })
}

fn resolve(st: &AppState, name: &'static str, row: Option<&Row>) -> Source {
    let Some((r, blob)) = row.and_then(|r| Some((r, r.api_key_enc.as_ref()?))) else {
        return from_env(st, name).map_or(Source::None, Source::Env);
    };
    let key = st.config.encryption_key.as_ref();
    let Some(secret) = key.and_then(|k| decrypt(k, name, blob)).map(Secret) else {
        return Source::Unreadable;
    };
    Source::Ares(Connector {
        name,
        url: r.base_url.clone().map_or(secret.clone(), Secret),
        key: secret,
        analyzer: r.analyzer_id.clone().unwrap_or_default(),
        version: Some(r.updated_at),
    })
}

/// The connector as ARES should use it now, or why it can't be used.
pub async fn connector(st: &AppState, name: &'static str) -> Result<Connector, AppError> {
    let rows = rows(st).await?;
    let row = rows.iter().find(|r| r.name == name);
    if row.is_some_and(|r| !r.enabled) {
        return Err(AppError::Unavailable("this integration is turned off"));
    }
    match resolve(st, name, row) {
        Source::Ares(c) | Source::Env(c) => Ok(c),
        Source::Unreadable => Err(AppError::Unavailable(
            "the stored key cannot be decrypted; an admin enters it again on the Integrations page",
        )),
        Source::None => Err(AppError::Unavailable(
            "this integration is not configured; an admin sets it up on the Integrations page",
        )),
    }
}

/// SHA-256 of the token Wazuh must send, or None when no token is set.
pub async fn wazuh_token_hash(st: &AppState) -> Result<Option<[u8; 32]>, AppError> {
    let rows = rows(st).await?;
    let row = rows.iter().find(|r| r.name == "wazuh");
    if row.is_some_and(|r| !r.enabled) {
        return Err(AppError::Unavailable("wazuh integration is turned off"));
    }
    if let Some(h) = row.and_then(|r| r.token_hash.as_deref()) {
        return Ok(h.try_into().ok());
    }
    let env = st.config.wazuh_webhook_token.as_ref();
    Ok(env.map(|t| Sha256::digest(t.expose().as_bytes()).into()))
}

/// Status per connector for the integration list.
pub async fn statuses(st: &AppState) -> Result<Vec<(&'static str, &'static str)>, AppError> {
    let rows = rows(st).await?;
    Ok(NAMES
        .iter()
        .map(|&name| {
            let row = rows.iter().find(|r| r.name == name);
            let ready = if name == "wazuh" {
                row.is_some_and(|r| r.token_hash.is_some())
                    || st.config.wazuh_webhook_token.is_some()
            } else {
                matches!(resolve(st, name, row), Source::Ares(_) | Source::Env(_))
            };
            let status = match ready {
                _ if row.is_some_and(|r| !r.enabled) => "disabled",
                true => "configured",
                false => "not_configured",
            };
            (name, status)
        })
        .collect())
}

impl Connector {
    /// Calls the service and keeps the outcome as its health, unless the settings changed meanwhile.
    pub async fn call(
        &self,
        st: &AppState,
        service: &str,
        req: reqwest::RequestBuilder,
    ) -> Result<Value, AppError> {
        let out = call(service, req).await;
        self.record_health(st, out.as_ref().err()).await?;
        out
    }

    async fn record_health(&self, st: &AppState, error: Option<&AppError>) -> Result<(), AppError> {
        let Some(version) = self.version else {
            return Ok(());
        };
        sqlx::query(
            "UPDATE integration_settings
             SET last_status = $3, last_error = $4, last_checked_at = now()
             WHERE name = $1 AND updated_at = $2",
        )
        .bind(self.name)
        .bind(version)
        .bind(if error.is_some() { "error" } else { "ok" })
        .bind(error.map(ToString::to_string))
        .execute(&st.db)
        .await
        .map_err(db_err)?;
        Ok(())
    }
}

/// Scheme and host only: the rest of a webhook URL is the secret.
fn origin(url: &str) -> Option<String> {
    reqwest::Url::parse(url)
        .ok()
        .map(|u| u.origin().ascii_serialization())
}

fn item(st: &AppState, name: &'static str, rows: &[Row]) -> Value {
    let row = rows.iter().find(|r| r.name == name);
    let stored4 = row.and_then(|r| r.key_last4.clone());
    let (source, last, url, analyzer) = if name == "wazuh" {
        match (
            row.and_then(|r| r.token_hash.as_ref()),
            &st.config.wazuh_webhook_token,
        ) {
            (Some(_), _) => ("ares", stored4, None, None),
            (None, Some(t)) => ("env", last4(t.expose()), None, None),
            (None, None) => ("none", None, None, None),
        }
    } else {
        let show = |c: Connector| {
            let url = if name == "shuffle" {
                origin(c.url.expose())
            } else {
                Some(c.url.expose().to_string())
            };
            (url, (name == "cortex").then_some(c.analyzer))
        };
        match resolve(st, name, row) {
            Source::Ares(c) => {
                let (u, a) = show(c);
                ("ares", stored4, u, a)
            }
            Source::Env(c) => {
                let l = last4(c.key.expose());
                let (u, a) = show(c);
                ("env", l, u, a)
            }
            Source::Unreadable => (
                "unreadable",
                None,
                row.and_then(|r| r.base_url.clone()),
                row.and_then(|r| r.analyzer_id.clone()),
            ),
            Source::None => ("none", None, None, None),
        }
    };
    let health = row.and_then(|r| {
        r.last_status
            .as_ref()
            .map(|s| json!({ "status": s, "at": r.last_checked_at, "error": r.last_error }))
    });
    json!({
        "name": name,
        "enabled": row.is_none_or(|r| r.enabled),
        "key_source": source,
        "key_last4": last,
        "base_url": url,
        "analyzer_id": analyzer,
        "health": health,
        "updated_by_username": row.and_then(|r| r.updated_by_username.clone()),
        "updated_at": row.map(|r| r.updated_at),
    })
}

fn known(name: &str) -> Result<&'static str, AppError> {
    NAMES
        .into_iter()
        .find(|n| *n == name)
        .ok_or(AppError::NotFound)
}

async fn list(State(st): State<AppState>, caller: AuthUser) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    let rows = rows(&st).await?;
    let items: Vec<Value> = NAMES.iter().map(|n| item(&st, n, &rows)).collect();
    Ok(Json(
        json!({ "encryption_ready": st.config.encryption_key.is_some(), "items": items }),
    ))
}

/// Exactly one kind of change per request: the form, the switch, or a reset to `.env`.
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Update {
    Clear { clear: bool },
    Enabled { enabled: bool },
    Form(Form),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Form {
    /// TheHive and Cortex.
    base_url: Option<String>,
    /// API key, or Shuffle's webhook URL. Left out to keep the stored one.
    secret: Option<String>,
    analyzer_id: Option<String>,
}

fn bad<T>(m: &str) -> Result<T, AppError> {
    Err(AppError::BadRequest(m.into()))
}

/// The webhook URL may carry a query, unlike a base URL.
fn check_webhook(u: &str) -> Result<(), AppError> {
    let ok = reqwest::Url::parse(u).is_ok_and(|p| {
        matches!(p.scheme(), "http" | "https")
            && p.host_str().is_some()
            && p.username().is_empty()
            && p.password().is_none()
            && p.fragment().is_none()
    });
    if ok {
        Ok(())
    } else {
        bad("the webhook URL must be a full http(s) URL")
    }
}

/// Checks the form against what is stored and writes it. Returns the audit details.
async fn save(
    st: &AppState,
    tx: &mut sqlx::PgConnection,
    name: &'static str,
    f: Form,
) -> Result<Value, AppError> {
    let filled = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    if name == "wazuh" {
        return bad("Wazuh uses a token that ARES generates");
    }
    let secret = filled(&f.secret);
    if let Some(s) = &secret {
        if s.len() > 512 || !s.chars().all(|c| c.is_ascii_graphic()) {
            return bad("the key must be at most 512 characters without spaces");
        }
        if name == "shuffle" {
            check_webhook(s)?;
        }
    }
    let base_url = match (name, filled(&f.base_url)) {
        ("shuffle", _) => None,
        (_, Some(u)) => Some(check_url(&u)?),
        (_, None) => return bad("a base URL is required"),
    };
    let analyzer = match (name, filled(&f.analyzer_id)) {
        ("cortex", Some(a))
            if a.len() <= 128
                && a.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_-".contains(c)) =>
        {
            Some(a)
        }
        // It becomes part of the request path.
        ("cortex", _) => {
            return bad("the analyzer ID may only contain letters, digits, _ and -");
        }
        _ => None,
    };
    let (old_url, has_key): (Option<String>, bool) = sqlx::query_as(
        "SELECT base_url, api_key_enc IS NOT NULL FROM integration_settings WHERE name = $1",
    )
    .bind(name)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    let sealed = match &secret {
        Some(s) => {
            let enc = st
                .config
                .encryption_key
                .as_ref()
                .ok_or(AppError::Unavailable(
                    "ENCRYPTION_KEY is not set, so API keys cannot be stored",
                ))?;
            Some((encrypt(enc, name, s)?, last4(s)))
        }
        None if !has_key => return bad("an API key or webhook URL is required"),
        // Otherwise an edit could send a key nobody can read to a host of the editor's choosing.
        None if old_url != base_url => {
            return bad("enter the API key again when changing the provider or base URL");
        }
        None => None,
    };
    let details =
        json!({ "base_url": base_url, "analyzer_id": analyzer, "key_changed": sealed.is_some() });
    let changed = sealed.is_some();
    let (blob, l4) = sealed.unzip();
    sqlx::query(
        "UPDATE integration_settings SET base_url = $2, analyzer_id = $3,
                api_key_enc = CASE WHEN $4 THEN $5 ELSE api_key_enc END,
                key_last4 = CASE WHEN $4 THEN $6 ELSE key_last4 END,
                last_status = NULL, last_checked_at = NULL, last_error = NULL
         WHERE name = $1",
    )
    .bind(name)
    .bind(base_url)
    .bind(analyzer)
    .bind(changed)
    .bind(blob)
    .bind(l4.flatten())
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    Ok(details)
}

/// Creates or touches the row; it stays locked until the transaction ends.
async fn touch(tx: &mut sqlx::PgConnection, name: &str, caller: &AuthUser) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO integration_settings (name, updated_by) VALUES ($1, $2)
         ON CONFLICT (name) DO UPDATE SET updated_by = $2, updated_at = now()",
    )
    .bind(name)
    .bind(caller.id)
    .execute(tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

fn entry<'a>(
    caller: &'a AuthUser,
    ip: std::net::IpAddr,
    action: &'static str,
    name: &str,
    details: Value,
) -> AuditEntry<'a> {
    AuditEntry {
        actor_user_id: caller.user_id(),
        actor_username: &caller.username,
        action,
        target_type: Some("integration"),
        target_id: Some(name.into()),
        outcome: Outcome::Success,
        source_ip: Some(ip),
        details,
    }
}

async fn update(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(name): Path<String>,
    Json(r): Json<Update>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    let name = known(&name)?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    touch(&mut tx, name, &caller).await?;
    // Never the secret itself: only whether it changed.
    let details = match r {
        Update::Clear { clear: true } => {
            sqlx::query(
                "UPDATE integration_settings SET base_url = NULL, analyzer_id = NULL,
                        api_key_enc = NULL, token_hash = NULL, key_last4 = NULL,
                        last_status = NULL, last_checked_at = NULL, last_error = NULL
                 WHERE name = $1",
            )
            .bind(name)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            json!({ "cleared": true })
        }
        Update::Clear { clear: false } => return bad("clear must be true"),
        Update::Enabled { enabled } => {
            sqlx::query("UPDATE integration_settings SET enabled = $2 WHERE name = $1")
                .bind(name)
                .bind(enabled)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            json!({ "enabled": enabled })
        }
        Update::Form(f) => save(&st, &mut tx, name, f).await?,
    };
    audit::record(
        &mut *tx,
        entry(&caller, ip, "integration_settings_updated", name, details),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(item(&st, name, &rows(&st).await?)))
}

/// Replaces Wazuh's token. The answer is the only place it ever appears.
async fn new_token(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    let token: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let hash = Sha256::digest(token.as_bytes());
    let mut tx = st.db.begin().await.map_err(db_err)?;
    touch(&mut tx, "wazuh", &caller).await?;
    sqlx::query(
        "UPDATE integration_settings SET token_hash = $1, key_last4 = $2 WHERE name = 'wazuh'",
    )
    .bind(hash.as_slice())
    .bind(last4(&token))
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    audit::record(
        &mut *tx,
        entry(
            &caller,
            ip,
            "integration_token_created",
            "wazuh",
            Value::Null,
        ),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(json!({ "token": token })))
}

/// Never incident data. TheHive and Cortex are only read; Shuffle has nothing to read, so its
/// workflow receives one message marked as a test.
async fn test(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(name): Path<String>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    let name = known(&name)?;
    if name == "wazuh" {
        return bad("Wazuh calls ARES, so there is nothing to test from here");
    }
    let c = connector(&st, name).await?;
    let base = c.url.expose();
    let (service, req, field) = match name {
        "thehive" => (
            "TheHive",
            st.http
                .get(format!("{base}/api/v1/user/current"))
                .bearer_auth(c.key.expose()),
            Some("login"),
        ),
        "cortex" => (
            "Cortex",
            st.http
                .get(format!("{base}/api/analyzer/{}", c.analyzer))
                .bearer_auth(c.key.expose()),
            Some("name"),
        ),
        _ => (
            "Shuffle",
            st.http.post(base).json(
                &json!({ "source": "ares", "test": true, "message": "ARES connection test" }),
            ),
            None,
        ),
    };
    let result = match (call(service, req).await, field) {
        // Any web server can answer 200; this one has to be the right service.
        (Ok(v), Some(f)) if !v[f].is_string() => Err(AppError::BadGateway(format!(
            "{service}: unexpected response, check the address"
        ))),
        (r, _) => r,
    };
    let error = result.err();
    c.record_health(&st, error.as_ref()).await?;
    let error = error.map(|e| e.to_string());
    let status = if error.is_some() { "error" } else { "ok" };
    let out = json!({ "status": status, "error": error });
    let mut e = entry(&caller, ip, "integration_tested", name, out.clone());
    if error.is_some() {
        e.outcome = Outcome::Failure;
    }
    audit::record(&st.db, e).await?;
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_url_rules_and_origin() {
        let hook = "https://shuffle.lab:3443/api/v1/hooks/webhook_abc?x=1";
        assert!(check_webhook(hook).is_ok());
        assert_eq!(origin(hook).as_deref(), Some("https://shuffle.lab:3443"));
        for b in [
            "ftp://x/y",
            "https://u:p@x/y",
            "https://x/y#z",
            "webhook_abc",
        ] {
            assert!(check_webhook(b).is_err(), "{b}");
        }
    }

    #[test]
    fn update_is_one_kind_of_change() {
        let p = |s: &str| serde_json::from_str::<Update>(s);
        assert!(matches!(
            p(r#"{"clear":true}"#),
            Ok(Update::Clear { clear: true })
        ));
        assert!(matches!(
            p(r#"{"enabled":false}"#),
            Ok(Update::Enabled { enabled: false })
        ));
        assert!(matches!(p(r#"{"secret":"x"}"#), Ok(Update::Form(_))));
        assert!(p(r#"{"enabled":false,"secret":"x"}"#).is_err());
    }
}
