//! Threat-intel provider settings edited in ARES: keys encrypted with ENCRYPTION_KEY, .env as fallback.

use std::net::IpAddr;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use axum::extract::{Path, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::Engine;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

use crate::app::AppState;
use crate::audit::{self, AuditEntry, Outcome};
use crate::auth::AuthUser;
use crate::client_ip::ClientIp;
use crate::config::{IntelProvider, Secret};
use crate::error::AppError;
use crate::events::db_err;
use crate::intel::{self, IntelResult};
use crate::users::model::Role;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/settings/intel", get(list))
        .route("/api/settings/intel/{name}", put(update))
        .route("/api/settings/intel/{name}/test", post(test))
}

/// A harmless, always-public address for "Test connection".
const TEST_IP: &str = "8.8.8.8";

fn cipher(key: &Secret) -> Option<Aes256Gcm> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(key.expose())
        .ok()?;
    Aes256Gcm::new_from_slice(&raw).ok()
}

/// 12-byte random nonce || ciphertext; `aad` binds the blob to its owner row.
pub(crate) fn encrypt(key: &Secret, aad: &str, plain: &str) -> Result<Vec<u8>, AppError> {
    let c = cipher(key).ok_or_else(|| AppError::Internal(anyhow::anyhow!("bad ENCRYPTION_KEY")))?;
    let mut n = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut n);
    let nonce = Nonce::from(n);
    let mut out = n.to_vec();
    out.extend(
        c.encrypt(
            &nonce,
            Payload {
                msg: plain.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| AppError::Internal(anyhow::anyhow!("encrypt failed")))?,
    );
    Ok(out)
}

/// None when the blob is malformed or was sealed with another key or for another provider.
pub(crate) fn decrypt(key: &Secret, aad: &str, blob: &[u8]) -> Option<String> {
    let (n, ct) = blob.split_at_checked(12)?;
    let nonce = Nonce::from(<[u8; 12]>::try_from(n).ok()?);
    let plain = cipher(key)?
        .decrypt(
            &nonce,
            Payload {
                msg: ct,
                aad: aad.as_bytes(),
            },
        )
        .ok()?;
    String::from_utf8(plain).ok()
}

/// Last four characters, only for keys long enough that four don't give them away.
pub(crate) fn last4(k: &str) -> Option<String> {
    let c: Vec<char> = k.chars().collect();
    (c.len() >= 12).then(|| c[c.len() - 4..].iter().collect())
}

#[derive(sqlx::FromRow)]
struct Stored {
    name: String,
    enabled: bool,
    api_key_enc: Option<Vec<u8>>,
    key_last4: Option<String>,
    base_url: Option<String>,
    updated_by_username: Option<String>,
    updated_at: DateTime<Utc>,
}

async fn stored(st: &AppState) -> Result<Vec<Stored>, AppError> {
    sqlx::query_as::<_, Stored>(
        "SELECT s.name, s.enabled, s.api_key_enc, s.key_last4, s.base_url,
                u.username::text AS updated_by_username, s.updated_at
         FROM integration_settings s LEFT JOIN users u ON u.id = s.updated_by",
    )
    .fetch_all(&st.db)
    .await
    .map_err(db_err)
}

/// Where a provider's effective key came from, for the UI.
enum KeySource {
    Ares,
    Env,
    /// Stored, but it no longer decrypts (ENCRYPTION_KEY changed); treated as missing.
    Unreadable,
    None,
}

fn effective(st: &AppState, env: &IntelProvider, s: Option<&Stored>) -> (IntelProvider, KeySource) {
    let mut p = env.clone();
    let Some(s) = s else {
        let src = if p.key.is_some() {
            KeySource::Env
        } else {
            KeySource::None
        };
        return (p, src);
    };
    p.enabled = s.enabled;
    // An address set in ARES only goes with a key set in ARES: never send the .env key there.
    if let (Some(u), Some(_)) = (&s.base_url, &s.api_key_enc) {
        p.base_url = u.clone();
    }
    let src = match &s.api_key_enc {
        None if p.key.is_some() => KeySource::Env,
        None => KeySource::None,
        Some(blob) => match st
            .config
            .encryption_key
            .as_ref()
            .and_then(|k| decrypt(k, env.name, blob))
        {
            Some(k) => {
                p.key = Some(Secret(k));
                KeySource::Ares
            }
            None => {
                p.key = None;
                KeySource::Unreadable
            }
        },
    };
    (p, src)
}

/// The providers as ARES should use them right now: stored settings over .env.
pub async fn providers(st: &AppState) -> Result<Vec<IntelProvider>, AppError> {
    let rows = stored(st).await?;
    Ok(st
        .config
        .intel
        .iter()
        .map(|p| effective(st, p, rows.iter().find(|s| s.name == p.name)).0)
        .collect())
}

async fn item(st: &AppState, name: &str) -> Result<Value, AppError> {
    let rows = stored(st).await?;
    let env = st
        .config
        .intel
        .iter()
        .find(|p| p.name == name)
        .ok_or(AppError::NotFound)?;
    let s = rows.iter().find(|s| s.name == name);
    let (p, src) = effective(st, env, s);
    let (source, last4) = match src {
        KeySource::Ares => ("ares", s.and_then(|s| s.key_last4.clone())),
        KeySource::Env => ("env", env.key.as_ref().and_then(|k| last4(k.expose()))),
        KeySource::Unreadable => ("unreadable", None),
        KeySource::None => ("none", None),
    };
    let health: Option<(String, DateTime<Utc>, Option<String>)> = sqlx::query_as(
        "SELECT status, looked_up_at, error FROM enrichments WHERE provider = $1
         ORDER BY looked_up_at DESC LIMIT 1",
    )
    .bind(name)
    .fetch_optional(&st.db)
    .await
    .map_err(db_err)?;
    Ok(json!({
        "name": name,
        "kind": "cti",
        "enabled": p.enabled,
        "key_source": source,
        "key_last4": last4,
        "base_url": p.base_url,
        "base_url_overridden": s.is_some_and(|s| s.base_url.is_some() && s.api_key_enc.is_some()),
        "updated_by_username": s.and_then(|s| s.updated_by_username.clone()),
        "updated_at": s.map(|s| s.updated_at),
        "health": health.map(|(status, at, error)| json!({ "status": status, "at": at, "error": error })),
    }))
}

async fn list(State(st): State<AppState>, caller: AuthUser) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    let mut items = Vec::new();
    for p in &st.config.intel {
        items.push(item(&st, p.name).await?);
    }
    Ok(Json(
        json!({ "encryption_ready": st.config.encryption_key.is_some(), "items": items }),
    ))
}

/// Distinguishes a missing field (keep) from an explicit null (reset to .env).
fn some<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

#[derive(Deserialize)]
struct Update {
    api_key: Option<String>,
    #[serde(default)]
    clear_key: bool,
    enabled: Option<bool>,
    #[serde(default, deserialize_with = "some")]
    base_url: Option<Option<String>>,
}

pub(crate) fn check_url(u: &str) -> Result<String, AppError> {
    let bad = || {
        AppError::BadRequest(
            "base_url must be an http(s) URL without credentials, query or fragment, at most 200 characters"
                .into(),
        )
    };
    let u = u.trim().trim_end_matches('/');
    let parsed = reqwest::Url::parse(u).map_err(|_| bad())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || u.len() > 200
    {
        return Err(bad());
    }
    Ok(u.to_string())
}

async fn update(
    State(st): State<AppState>,
    ClientIp(client): ClientIp,
    caller: AuthUser,
    Path(name): Path<String>,
    Json(r): Json<Update>,
) -> Result<Json<Value>, AppError> {
    caller.require(&[Role::Admin])?;
    if !st.config.intel.iter().any(|p| p.name == name) {
        return Err(AppError::NotFound);
    }
    let new_key = match r.api_key.as_deref().map(str::trim) {
        Some(k) if !k.is_empty() => {
            if k.len() > 512 {
                return Err(AppError::BadRequest("api_key is too long".into()));
            }
            let key = st
                .config
                .encryption_key
                .as_ref()
                .ok_or(AppError::Unavailable(
                    "ENCRYPTION_KEY is not set; API keys can only come from .env",
                ))?;
            Some((encrypt(key, &name, k)?, last4(k)))
        }
        _ => None,
    };
    let base_url = match &r.base_url {
        Some(Some(u)) if !u.trim().is_empty() => Some(Some(check_url(u)?)),
        Some(_) => Some(None),
        // The address was only for the key being removed.
        None if r.clear_key => Some(None),
        None => None,
    };
    let mut tx = st.db.begin().await.map_err(db_err)?;
    // Upsert, then apply each requested change; untouched columns keep their value.
    sqlx::query(
        "INSERT INTO integration_settings (name, updated_by) VALUES ($1, $2)
         ON CONFLICT (name) DO UPDATE SET updated_by = $2, updated_at = now()",
    )
    .bind(&name)
    .bind(caller.id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let key_changed = new_key.is_some() || r.clear_key;
    if let (Some(new), None) = (&base_url, &new_key) {
        let (old, has_key): (Option<String>, bool) = sqlx::query_as(
            "SELECT base_url, api_key_enc IS NOT NULL FROM integration_settings WHERE name = $1",
        )
        .bind(&name)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let keeps_key = has_key && !r.clear_key;
        // Otherwise an edit could send a key nobody can read to a host of the editor's choosing.
        if (keeps_key && *new != old) || (!keeps_key && new.is_some()) {
            return Err(AppError::BadRequest(
                "enter the API key again when changing the provider or base URL".into(),
            ));
        }
    }
    if key_changed {
        let (blob, l4) = match new_key {
            Some((b, l)) => (Some(b), l),
            None => (None, None),
        };
        sqlx::query(
            "UPDATE integration_settings SET api_key_enc = $2, key_last4 = $3 WHERE name = $1",
        )
        .bind(&name)
        .bind(blob)
        .bind(l4)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }
    if let Some(e) = r.enabled {
        sqlx::query("UPDATE integration_settings SET enabled = $2 WHERE name = $1")
            .bind(&name)
            .bind(e)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
    }
    if let Some(u) = &base_url {
        sqlx::query("UPDATE integration_settings SET base_url = $2 WHERE name = $1")
            .bind(&name)
            .bind(u)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
    }
    audit::record(
        &mut *tx,
        AuditEntry {
            actor_user_id: caller.user_id(),
            actor_username: &caller.username,
            action: "integration_settings_updated",
            target_type: Some("integration"),
            target_id: Some(name.clone()),
            outcome: Outcome::Success,
            source_ip: Some(client),
            // Never the key itself: only that it changed.
            details: json!({ "key_changed": key_changed, "key_cleared": r.clear_key, "enabled": r.enabled, "base_url": base_url }),
        },
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(item(&st, &name).await?))
}

async fn test(
    State(st): State<AppState>,
    ClientIp(client): ClientIp,
    caller: AuthUser,
    Path(name): Path<String>,
) -> Result<Json<IntelResult>, AppError> {
    caller.require(&[Role::Admin])?;
    let p = providers(&st)
        .await?
        .into_iter()
        .find(|p| p.name == name)
        .ok_or(AppError::NotFound)?;
    if p.key.is_none() {
        return Err(AppError::BadRequest(format!("{name} has no API key")));
    }
    let ip: IpAddr = TEST_IP.parse().expect("valid test ip");
    let r = intel::fresh(&st.db, &st.http, &p, ip).await?;
    audit::record(
        &st.db,
        AuditEntry {
            actor_user_id: caller.user_id(),
            actor_username: &caller.username,
            action: "integration_tested",
            target_type: Some("integration"),
            target_id: Some(name),
            outcome: if r.status == "ok" {
                Outcome::Success
            } else {
                Outcome::Failure
            },
            source_ip: Some(client),
            details: json!({ "status": r.status, "error": r.error }),
        },
    )
    .await?;
    Ok(Json(r))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_is_bound_to_key_and_provider() {
        let k = Secret("YXJlcy10ZXN0LWVuY3J5cHRpb24ta2V5LTMyYnl0ZXM=".into());
        let other = Secret("b3RoZXItdGVzdC1lbmNyeXB0aW9uLWtleS0zMmJpdCE=".into());
        let blob = encrypt(&k, "otx", "secret-api-key-123").unwrap();
        assert_ne!(
            encrypt(&k, "otx", "secret-api-key-123").unwrap(),
            blob,
            "fresh nonce"
        );
        assert_eq!(
            decrypt(&k, "otx", &blob).as_deref(),
            Some("secret-api-key-123")
        );
        assert_eq!(decrypt(&k, "virustotal", &blob), None);
        assert_eq!(decrypt(&other, "otx", &blob), None);
        assert_eq!(decrypt(&k, "otx", &blob[..5]), None);
    }

    #[test]
    fn last4_only_for_long_keys() {
        assert_eq!(last4("k-vt"), None);
        assert_eq!(last4("abcdefgh1234").as_deref(), Some("1234"));
    }

    #[test]
    fn base_url_rules() {
        assert_eq!(
            check_url("https://x.example/").unwrap(),
            "https://x.example"
        );
        for bad in [
            "ftp://x",
            "https://u:p@x",
            "https://x/?a=1",
            "https://x/#f",
            "nope",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }
}
