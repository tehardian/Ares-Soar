//! Language-model profiles for the AI analyst, edited in ARES by admins. At most one is active;
//! with none active the ANTHROPIC_API_KEY from `.env` applies. A broken active profile is an
//! error, never a reason to send incident data somewhere else.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::app::AppState;
use crate::audit::{self, AuditEntry, Outcome};
use crate::auth::AuthUser;
use crate::client_ip::ClientIp;
use crate::config::Secret;
use crate::error::AppError;
use crate::events::{db_err, one_of};
use crate::llm::{self, ANTHROPIC_URL, Failure, OPENAI_URL, Target};
use crate::settings::{check_url, decrypt, encrypt, last4};
use crate::users::model::Role;

/// Model used with the `.env` key.
const ENV_MODEL: &str = "claude-opus-5-5";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/settings/llm", get(list).post(create))
        .route("/api/settings/llm/active", put(set_active))
        .route("/api/settings/llm/{id}", put(update).delete(remove))
}

/// Its own router: a model call can outlast the app-wide 15 s request timeout.
pub fn test_router() -> Router<AppState> {
    Router::new().route("/api/settings/llm/{id}/test", post(test))
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    name: String,
    provider: String,
    model: String,
    base_url: Option<String>,
    effort: Option<String>,
    instructions: Option<String>,
    api_key_enc: Option<Vec<u8>>,
    key_last4: Option<String>,
    is_active: bool,
    last_status: Option<String>,
    last_checked_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    updated_by_username: Option<String>,
    updated_at: DateTime<Utc>,
}

fn aad(id: Uuid) -> String {
    format!("llm:{id}")
}

fn default_url(provider: &str) -> &'static str {
    if provider == "anthropic" {
        ANTHROPIC_URL
    } else {
        OPENAI_URL
    }
}

impl Row {
    fn url(&self) -> &str {
        self.base_url
            .as_deref()
            .unwrap_or_else(|| default_url(&self.provider))
    }

    /// The stored key, or why the profile can't be used.
    fn key(&self, st: &AppState) -> Result<Option<Secret>, &'static str> {
        match &self.api_key_enc {
            Some(blob) => st
                .config
                .encryption_key
                .as_ref()
                .and_then(|k| decrypt(k, &aad(self.id), blob))
                .map(|k| Some(Secret(k)))
                .ok_or("the profile's API key cannot be decrypted; enter it again"),
            None if self.provider == "anthropic" => Err("the profile has no API key"),
            // A local model usually needs none.
            None => Ok(None),
        }
    }

    fn target(&self, st: &AppState) -> Result<Target, &'static str> {
        Ok(Target {
            profile_id: Some(self.id),
            name: self.name.clone(),
            provider: self.provider.clone(),
            model: self.model.clone(),
            base_url: self.url().to_string(),
            effort: self.effort.clone(),
            key: self.key(st)?,
            instructions: self.instructions.clone(),
            version: Some(self.updated_at),
        })
    }

    fn json(&self, st: &AppState) -> Value {
        let source = match (&self.api_key_enc, self.key(st)) {
            (None, _) => "none",
            (_, Ok(_)) => "ares",
            (_, Err(_)) => "unreadable",
        };
        json!({
            "id": self.id,
            "name": self.name,
            "provider": self.provider,
            "model": self.model,
            "base_url": self.url(),
            "base_url_overridden": self.base_url.is_some(),
            "effort": self.effort,
            "instructions": self.instructions,
            "key_source": source,
            "key_last4": if source == "ares" { self.key_last4.as_deref() } else { None },
            "is_active": self.is_active,
            "health": self.last_status.as_ref().map(|s| json!({
                "status": s, "at": self.last_checked_at, "error": self.last_error })),
            "updated_by_username": self.updated_by_username,
            "updated_at": self.updated_at,
        })
    }
}

async fn rows(st: &AppState) -> Result<Vec<Row>, AppError> {
    sqlx::query_as::<_, Row>(
        "SELECT p.id, p.name, p.provider, p.model, p.base_url, p.effort, p.instructions,
                p.api_key_enc, p.key_last4, p.is_active, p.last_status, p.last_checked_at,
                p.last_error, u.username::text AS updated_by_username, p.updated_at
         FROM llm_profiles p LEFT JOIN users u ON u.id = p.updated_by ORDER BY lower(p.name)",
    )
    .fetch_all(&st.db)
    .await
    .map_err(db_err)
}

async fn row(st: &AppState, id: Uuid) -> Result<Row, AppError> {
    let mut all = rows(st).await?;
    let i = all
        .iter()
        .position(|r| r.id == id)
        .ok_or(AppError::NotFound)?;
    Ok(all.swap_remove(i))
}

/// What a summary would use right now.
pub enum Active {
    Ready(Target),
    /// A profile is active but unusable; `.env` is deliberately not used instead.
    Broken {
        name: String,
        reason: &'static str,
    },
    None,
}

pub async fn active(st: &AppState) -> Result<Active, AppError> {
    if let Some(r) = rows(st).await?.into_iter().find(|r| r.is_active) {
        return Ok(match r.target(st) {
            Ok(t) => Active::Ready(t),
            Err(reason) => Active::Broken {
                name: r.name,
                reason,
            },
        });
    }
    Ok(match &st.config.anthropic_api_key {
        None => Active::None,
        Some(k) => Active::Ready(Target {
            profile_id: None,
            name: ".env".into(),
            provider: "anthropic".into(),
            model: ENV_MODEL.into(),
            base_url: ANTHROPIC_URL.into(),
            effort: Some("low".into()),
            key: Some(k.clone()),
            instructions: None,
            version: None,
        }),
    })
}

/// Stores the outcome of a real call as the profile's health, unless it was edited meanwhile.
pub async fn record_health(
    st: &AppState,
    t: &Target,
    error: Option<&Failure>,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE llm_profiles SET last_status = $3, last_error = $4, last_checked_at = now()
         WHERE id = $1 AND updated_at = $2",
    )
    .bind(t.profile_id)
    .bind(t.version)
    .bind(if error.is_some() { "error" } else { "ok" })
    .bind(error.map(|e| &e.0))
    .execute(&st.db)
    .await
    .map_err(db_err)?;
    Ok(())
}

async fn list(State(st): State<AppState>, caller: AuthUser) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    let items: Vec<Value> = rows(&st).await?.iter().map(|r| r.json(&st)).collect();
    let env = st.config.anthropic_api_key.as_ref().map(|k| {
        json!({ "model": ENV_MODEL, "base_url": ANTHROPIC_URL, "key_last4": last4(k.expose()) })
    });
    Ok(Json(json!({
        "encryption_ready": st.config.encryption_key.is_some(),
        "env": env,
        "items": items,
    })))
}

/// The whole form; the key is only sent when it changes.
#[derive(Deserialize)]
struct Save {
    name: String,
    provider: String,
    model: String,
    base_url: Option<String>,
    effort: Option<String>,
    instructions: Option<String>,
    api_key: Option<String>,
    #[serde(default)]
    clear_key: bool,
}

/// Trimmed, with empty meaning absent.
fn filled(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

struct Checked {
    name: String,
    model: String,
    base_url: Option<String>,
    effort: Option<String>,
    instructions: Option<String>,
    /// Ciphertext and last four characters.
    key: Option<(Vec<u8>, Option<String>)>,
}

fn check(st: &AppState, id: Uuid, r: &Save) -> Result<Checked, AppError> {
    let bad = |m: &str| Err(AppError::BadRequest(m.into()));
    let (name, model) = (r.name.trim(), r.model.trim());
    if !(1..=60).contains(&name.chars().count()) || name.chars().any(char::is_control) {
        return bad("name must be 1 to 60 characters");
    }
    one_of("provider", &r.provider, &["anthropic", "openai"])?;
    if !(1..=200).contains(&model.len()) || !model.chars().all(|c| c.is_ascii_graphic()) {
        return bad("model must be a model ID without spaces, at most 200 characters");
    }
    let effort = filled(&r.effort);
    if let Some(e) = effort {
        one_of("effort", e, &["low", "medium", "high", "xhigh", "max"])?;
    }
    let instructions = filled(&r.instructions);
    if instructions.is_some_and(|i| i.chars().count() > 2000) {
        return bad("instructions must be at most 2000 characters");
    }
    let key = match filled(&r.api_key) {
        None => None,
        Some(k) if k.len() > 512 || !k.chars().all(|c| c.is_ascii_graphic()) => {
            return bad("api_key must be at most 512 characters without spaces");
        }
        Some(k) => {
            let enc = st
                .config
                .encryption_key
                .as_ref()
                .ok_or(AppError::Unavailable(
                    "ENCRYPTION_KEY is not set, so API keys cannot be stored",
                ))?;
            Some((encrypt(enc, &aad(id), k)?, last4(k)))
        }
    };
    Ok(Checked {
        name: name.into(),
        model: model.into(),
        base_url: filled(&r.base_url).map(check_url).transpose()?,
        effort: effort.map(Into::into),
        instructions: instructions.map(Into::into),
        key,
    })
}

fn name_taken(e: sqlx::Error) -> AppError {
    match e.as_database_error() {
        Some(d) if d.is_unique_violation() => {
            AppError::Conflict("a profile with this name already exists".into())
        }
        _ => db_err(e),
    }
}

fn entry<'a>(
    caller: &'a AuthUser,
    ip: std::net::IpAddr,
    action: &'static str,
    id: Option<Uuid>,
    details: Value,
) -> AuditEntry<'a> {
    AuditEntry {
        actor_user_id: caller.user_id(),
        actor_username: &caller.username,
        action,
        target_type: Some("llm_profile"),
        target_id: id.map(|i| i.to_string()),
        outcome: Outcome::Success,
        source_ip: Some(ip),
        details,
    }
}

/// Never the key itself: only whether it changed.
fn change(r: &Save, c: &Checked) -> Value {
    json!({
        "name": c.name, "provider": r.provider, "model": c.model, "effort": c.effort,
        "base_url": c.base_url.as_deref().unwrap_or(default_url(&r.provider)),
        "instructions": c.instructions, "key_changed": c.key.is_some() || r.clear_key,
    })
}

async fn create(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Json(r): Json<Save>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    caller.require(&[Role::Admin])?;
    let id = Uuid::new_v4();
    let c = check(&st, id, &r)?;
    let details = change(&r, &c);
    let (blob, l4) = c.key.unzip();
    let mut tx = st.db.begin().await.map_err(db_err)?;
    sqlx::query(
        "INSERT INTO llm_profiles (id, name, provider, model, base_url, effort, instructions,
                                   api_key_enc, key_last4, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(id)
    .bind(c.name)
    .bind(&r.provider)
    .bind(c.model)
    .bind(c.base_url)
    .bind(c.effort)
    .bind(c.instructions)
    .bind(blob)
    .bind(l4.flatten())
    .bind(caller.id)
    .execute(&mut *tx)
    .await
    .map_err(name_taken)?;
    audit::record(
        &mut *tx,
        entry(&caller, ip, "llm_profile_created", Some(id), details),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok((StatusCode::CREATED, Json(row(&st, id).await?.json(&st))))
}

async fn update(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
    Json(r): Json<Save>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    let c = check(&st, id, &r)?;
    let mut tx = st.db.begin().await.map_err(db_err)?;
    let (provider, url, has_key): (String, Option<String>, bool) = sqlx::query_as(
        "SELECT provider, base_url, api_key_enc IS NOT NULL FROM llm_profiles WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or(AppError::NotFound)?;
    // Otherwise an edit could send a key nobody can read to a host of the editor's choosing.
    let old = url.as_deref().unwrap_or(default_url(&provider));
    let new = c.base_url.as_deref().unwrap_or(default_url(&r.provider));
    if has_key && c.key.is_none() && !r.clear_key && (old != new || provider != r.provider) {
        return Err(AppError::BadRequest(
            "enter the API key again when changing the provider or base URL".into(),
        ));
    }
    let details = change(&r, &c);
    let replace_key = c.key.is_some() || r.clear_key;
    let (blob, l4) = c.key.unzip();
    sqlx::query(
        "UPDATE llm_profiles SET name = $2, provider = $3, model = $4, base_url = $5, effort = $6,
                instructions = $7,
                api_key_enc = CASE WHEN $8 THEN $9 ELSE api_key_enc END,
                key_last4 = CASE WHEN $8 THEN $10 ELSE key_last4 END,
                last_status = NULL, last_checked_at = NULL, last_error = NULL,
                updated_by = $11, updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(c.name)
    .bind(&r.provider)
    .bind(c.model)
    .bind(c.base_url)
    .bind(c.effort)
    .bind(c.instructions)
    .bind(replace_key)
    .bind(blob)
    .bind(l4.flatten())
    .bind(caller.id)
    .execute(&mut *tx)
    .await
    .map_err(name_taken)?;
    audit::record(
        &mut *tx,
        entry(&caller, ip, "llm_profile_updated", Some(id), details),
    )
    .await?;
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
    let (name, was_active): (String, bool) =
        sqlx::query_as("DELETE FROM llm_profiles WHERE id = $1 RETURNING name, is_active")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or(AppError::NotFound)?;
    let details = json!({ "name": name, "was_active": was_active });
    audit::record(
        &mut *tx,
        entry(&caller, ip, "llm_profile_deleted", Some(id), details),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct SetActive {
    /// null = no active profile. The custom deserializer makes leaving it out an error.
    #[serde(deserialize_with = "Option::deserialize")]
    id: Option<Uuid>,
}

async fn set_active(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Json(r): Json<SetActive>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    let mut details = json!({ "name": null });
    if let Some(id) = r.id {
        let p = row(&st, id).await?;
        p.key(&st)
            .map_err(|why| AppError::BadRequest(format!("cannot use this profile: {why}")))?;
        details = json!({ "name": p.name, "provider": p.provider, "model": p.model, "base_url": p.url() });
    }
    let mut tx = st.db.begin().await.map_err(db_err)?;
    // Two admins switching at once take turns, so the one-active index never trips.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('llm_profiles.active'))")
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    sqlx::query("UPDATE llm_profiles SET is_active = false WHERE is_active")
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    if let Some(id) = r.id {
        let n = sqlx::query("UPDATE llm_profiles SET is_active = true WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?
            .rows_affected();
        if n == 0 {
            return Err(AppError::NotFound);
        }
    }
    audit::record(
        &mut *tx,
        entry(&caller, ip, "llm_profile_activated", r.id, details),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(json!({ "id": r.id })))
}

#[derive(Serialize)]
struct Tested {
    status: &'static str,
    error: Option<String>,
    model: Option<String>,
}

/// One fixed sentence, never incident data.
async fn test(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    caller: AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Tested>, AppError> {
    caller.require(&[Role::Admin])?;
    let t = row(&st, id)
        .await?
        .target(&st)
        .map_err(|why| AppError::BadRequest(format!("cannot test: {why}")))?;
    let result = llm::ask(
        &t,
        "This is a connection test from ARES.",
        "Reply with the single word OK.".into(),
    )
    .await;
    record_health(&st, &t, result.as_ref().err()).await?;
    let r = match result {
        Ok(a) => Tested {
            status: "ok",
            error: None,
            model: Some(a.model),
        },
        Err(Failure(e)) => Tested {
            status: "error",
            error: Some(e),
            model: None,
        },
    };
    let details =
        json!({ "name": t.name, "base_url": t.base_url, "status": r.status, "error": r.error });
    let mut e = entry(&caller, ip, "llm_profile_tested", Some(id), details);
    if r.error.is_some() {
        e.outcome = Outcome::Failure;
    }
    audit::record(&st.db, e).await?;
    Ok(Json(r))
}
