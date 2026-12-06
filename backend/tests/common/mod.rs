#![allow(dead_code)]
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use ares_backend::app::{AppState, router};
use ares_backend::config::Config;
use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

pub fn test_config() -> Config {
    let mut m: HashMap<String, String> = std::env::vars().collect();
    for (k, t) in [
        ("DATABASE_URL", "TEST_DATABASE_URL"),
        ("MIGRATION_DATABASE_URL", "TEST_MIGRATION_DATABASE_URL"),
        ("REDIS_URL", "TEST_REDIS_URL"),
    ] {
        let v = m.get(t).cloned().unwrap_or_else(|| panic!("{t} not set"));
        m.insert(k.into(), v);
    }
    m.insert("APP_ENV".into(), "test".into());
    m.insert("WAZUH_WEBHOOK_TOKEN".into(), WAZUH_TOKEN.into());
    m.insert("TRUSTED_PROXIES".into(), "127.0.0.1".into());
    Config::from_map(&m).expect("test config")
}

pub async fn test_state() -> AppState {
    let config = test_config();
    ares_backend::db::migrate(&config.migration_database_url)
        .await
        .expect("migrate test db");
    AppState::connect(Arc::new(config))
        .await
        .expect("connect test services")
}

pub async fn test_app() -> (Router, AppState) {
    let state = test_state().await;
    let app =
        router(state.clone()).layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    (app, state)
}

pub async fn send(
    app: &Router,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, headers, json)
}

pub fn get(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

pub fn get_with(uri: &str, cookie: &str) -> Request<Body> {
    Request::get(uri)
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap()
}

pub fn json_req(method: &str, uri: &str, cookie: Option<&str>, body: &str) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    b.body(Body::from(body.to_string())).unwrap()
}

pub const TEST_PASSWORD: &str = "correct-horse-battery";
pub const WAZUH_TOKEN: &str = "test-wazuh-token-0123456789abcdef0123";

/// Inserts an active user with TEST_PASSWORD and a unique name.
pub async fn create_user(st: &AppState, role: &str) -> (uuid::Uuid, String) {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let hash = HASH.get_or_init(|| ares_backend::auth::password::hash(TEST_PASSWORD).unwrap());
    let name = format!("ares-test-{}", uuid::Uuid::new_v4());
    let id = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(&name)
    .bind(hash)
    .bind(role)
    .fetch_one(&st.db)
    .await
    .unwrap();
    (id, name)
}

/// A fresh client IP per test so rate-limit counters don't collide.
pub fn rand_ip() -> String {
    let b = uuid::Uuid::new_v4().into_bytes();
    format!("10.{}.{}.{}", b[0], b[1], b[2])
}

pub fn login(user: &str, pass: &str, ip: &str) -> Request<Body> {
    let body = serde_json::json!({ "username": user, "password": pass }).to_string();
    let mut r = json_req("POST", "/api/auth/login", None, &body);
    r.headers_mut()
        .insert("x-forwarded-for", ip.parse().unwrap());
    r
}

/// "ares_session=<value>" from a Set-Cookie response header.
pub fn cookie_of(h: &axum::http::HeaderMap) -> String {
    h.get("set-cookie")
        .expect("set-cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

/// Logs in a fresh user of `role`; returns its id, name and cookie.
pub async fn session_for(app: &Router, st: &AppState, role: &str) -> (uuid::Uuid, String, String) {
    let (id, name) = create_user(st, role).await;
    let (s, h, _) = send(app, login(&name, TEST_PASSWORD, &rand_ip())).await;
    assert_eq!(s, StatusCode::OK);
    (id, name, cookie_of(&h))
}

/// A fake Redis that answers every command with an error, or nothing at all once `silent` is set.
pub async fn fake_redis(silent: std::sync::Arc<std::sync::atomic::AtomicBool>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let silent = silent.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if silent.load(std::sync::atomic::Ordering::SeqCst) {
                        continue;
                    }
                    let cmds = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .filter(|l| l.starts_with('*'))
                        .count();
                    for _ in 0..cmds {
                        if s.write_all(b"-ERR down\r\n").await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    format!("redis://{addr}/0")
}
