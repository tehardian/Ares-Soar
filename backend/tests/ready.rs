mod common;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ares_backend::app::{AppState, router};
use ares_backend::config::Secret;
use axum::http::StatusCode;

#[tokio::test]
async fn ready_ok() {
    let (app, _) = common::test_app().await;
    let (s, _, b) = common::send(&app, common::get("/ready")).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["status"], "ready");
}

async fn app_with_fake_redis(silent: Arc<AtomicBool>) -> axum::Router {
    let mut cfg = common::test_config();
    cfg.redis_url = Secret(common::fake_redis(silent).await);
    router(AppState::connect(Arc::new(cfg)).await.expect("connect"))
}

#[tokio::test]
async fn ready_redis_down_503() {
    let app = app_with_fake_redis(Arc::new(AtomicBool::new(false))).await;
    let (s, _, b) = common::send(&app, common::get("/ready")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(b["message"], "redis");
}

/// Redis accepts the connection but stops answering: callers get a fast 503, not a 15 s hang.
#[tokio::test]
async fn hung_redis_gives_fast_503_on_authenticated_route() {
    let silent = Arc::new(AtomicBool::new(false));
    let app = app_with_fake_redis(silent.clone()).await;
    silent.store(true, Ordering::SeqCst);
    let req = common::get_with("/api/auth/me", "ares_session=whatever");
    let (s, _, b) = tokio::time::timeout(Duration::from_secs(5), common::send(&app, req))
        .await
        .expect("request hung instead of failing fast");
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(b["message"], "redis");
}
