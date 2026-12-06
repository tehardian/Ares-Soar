mod common;
use axum::http::StatusCode;

#[tokio::test]
async fn health_ok() {
    let (app, _) = common::test_app().await;
    let (s, _, b) = common::send(&app, common::get("/health")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["status"], "ok");
}
