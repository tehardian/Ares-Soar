mod common;
use std::sync::Arc;

use ares_backend::app::{AppState, router};
use axum::http::StatusCode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn ready_ok() {
    let (app, _) = common::test_app().await;
    let (s, _, b) = common::send(&app, common::get("/ready")).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["status"], "ready");
}

/// A fake Redis that answers every command with an error, so PING fails.
async fn broken_redis() -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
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

#[tokio::test]
async fn ready_redis_down_503() {
    let mut cfg = common::test_config();
    cfg.redis_url = ares_backend::config::Secret(broken_redis().await);
    let state = AppState::connect(Arc::new(cfg)).await.expect("connect");
    let app = router(state);
    let (s, _, b) = common::send(&app, common::get("/ready")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(b["message"], "redis");
}
