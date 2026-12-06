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
