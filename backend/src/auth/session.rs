use base64::Engine;
use rand::RngCore;
use redis::AsyncCommands;
use redis::aio::ConnectionManager;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::users::model::{Role, User};

pub const COOKIE: &str = "ares_session";
const IDLE_SECS: u64 = 8 * 3600;
const MAX_AGE_SECS: i64 = 12 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionData {
    pub user_id: Uuid,
    pub username: String,
    pub role: Role,
    pub created_at: i64,
}

fn hash_id(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Redis key for a raw session id. Only the hash is stored, never the raw id.
pub fn key(raw: &str) -> String {
    format!("session:{}", hash_id(raw))
}

fn user_set(user_id: Uuid) -> String {
    format!("user_sessions:{user_id}")
}

pub async fn create(redis: &ConnectionManager, user: &User) -> redis::RedisResult<String> {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let data = SessionData {
        user_id: user.id,
        username: user.username.clone(),
        role: user.role,
        created_at: chrono::Utc::now().timestamp(),
    };
    let mut r = redis.clone();
    let json = serde_json::to_string(&data).expect("serialize session");
    let _: () = r.set_ex(key(&raw), json, IDLE_SECS).await?;
    let _: () = r.sadd(user_set(user.id), hash_id(&raw)).await?;
    Ok(raw)
}

pub async fn load(redis: &ConnectionManager, raw: &str) -> redis::RedisResult<Option<SessionData>> {
    let mut r = redis.clone();
    let k = key(raw);
    let Some(json): Option<String> = r.get(&k).await? else {
        return Ok(None);
    };
    let Ok(data) = serde_json::from_str::<SessionData>(&json) else {
        return Ok(None);
    };
    if chrono::Utc::now().timestamp() - data.created_at > MAX_AGE_SECS {
        let _: () = r.del(&k).await?;
        return Ok(None);
    }
    let _: () = r.expire(&k, IDLE_SECS as i64).await?;
    Ok(Some(data))
}

pub async fn destroy(
    redis: &ConnectionManager,
    raw: &str,
    user_id: Uuid,
) -> redis::RedisResult<()> {
    let mut r = redis.clone();
    let _: () = r.del(key(raw)).await?;
    let _: () = r.srem(user_set(user_id), hash_id(raw)).await?;
    Ok(())
}

pub async fn revoke_all(redis: &ConnectionManager, user_id: Uuid) -> redis::RedisResult<()> {
    let mut r = redis.clone();
    let hashes: Vec<String> = r.smembers(user_set(user_id)).await?;
    let mut keys: Vec<String> = hashes.iter().map(|h| format!("session:{h}")).collect();
    keys.push(user_set(user_id));
    let _: () = r.del(keys).await?;
    Ok(())
}
