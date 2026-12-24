mod common;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{get_with, json_req, send, session_for};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

async fn incident(app: &Router, c: &str) -> String {
    let body = json!({ "title": "evidence test", "severity": "medium" }).to_string();
    let (s, _, inc) = send(app, json_req("POST", "/api/incidents", Some(c), &body)).await;
    assert_eq!(s, StatusCode::CREATED, "{inc}");
    inc["id"].as_str().unwrap().to_string()
}

fn upload(inc: &str, c: &str, name: &str, bytes: &'static [u8]) -> Request<Body> {
    Request::post(format!(
        "/api/incidents/{inc}/evidence?filename={name}&source=lab-1"
    ))
    .header("cookie", c)
    .header("content-type", "text/html")
    .body(Body::from(bytes))
    .unwrap()
}

#[tokio::test]
async fn collect_verify_download_keeps_custody() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let inc = incident(&app, &c).await;

    let (s, _, ev) = send(&app, upload(&inc, &c, "auth.log", b"abc")).await;
    assert_eq!(s, StatusCode::CREATED, "{ev}");
    assert_eq!(
        ev["sha256"],
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(ev["size_bytes"], 3);
    let id = ev["id"].as_str().unwrap();

    let (s, _, v) = send(
        &app,
        json_req(
            "POST",
            &format!("/api/evidence/{id}/verify"),
            Some(&c),
            "{}",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["passed"], true);

    let res = app
        .clone()
        .oneshot(get_with(&format!("/api/evidence/{id}/download"), &c))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    // Served as opaque bytes whatever type was uploaded.
    assert_eq!(res.headers()["content-type"], "application/octet-stream");
    assert_eq!(res.headers()["x-content-type-options"], "nosniff");
    assert_eq!(
        res.into_body().collect().await.unwrap().to_bytes().as_ref(),
        b"abc"
    );

    let (_, _, cu) = send(&app, get_with(&format!("/api/evidence/{id}/custody"), &c)).await;
    let actions: Vec<&str> = cu["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["collected", "verified", "downloaded"]);

    let (_, _, list) = send(
        &app,
        get_with(&format!("/api/incidents/{inc}/evidence"), &c),
    )
    .await;
    assert_eq!(list["items"][0]["last_verification"], "verified");
    let (_, _, d) = send(&app, get_with(&format!("/api/incidents/{inc}"), &c)).await;
    let kinds: Vec<Value> = d["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["kind"].clone())
        .collect();
    assert!(kinds.contains(&json!("evidence")), "{kinds:?}");
}

#[tokio::test]
async fn read_only_cannot_collect_and_bad_names_are_refused() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let (_, _, ro) = session_for(&app, &st, "read_only").await;
    let inc = incident(&app, &c).await;
    assert_eq!(
        send(&app, upload(&inc, &ro, "a.log", b"x")).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&app, upload(&inc, &c, "..%2Fetc", b"x")).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(&app, upload(&inc, &c, "empty.log", b"")).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn evidence_rows_are_immutable() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let inc = incident(&app, &c).await;
    let (_, _, ev) = send(&app, upload(&inc, &c, "x.bin", b"payload")).await;
    let id: uuid::Uuid = ev["id"].as_str().unwrap().parse().unwrap();
    let err = sqlx::query("UPDATE evidence SET sha256 = repeat('0', 64) WHERE id = $1")
        .bind(id)
        .execute(&st.db)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("evidence"), "{err}");
}

#[tokio::test]
async fn summary_without_key_is_503_and_metrics_answer() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    let inc = incident(&app, &c).await;
    let (s, _, b) = send(
        &app,
        json_req(
            "POST",
            &format!("/api/incidents/{inc}/summary"),
            Some(&c),
            "{}",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");

    let (s, _, m) = send(&app, get_with("/api/metrics", &c)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(m["false_positive_rate"].get("definition").is_some());
    assert!(m["mttd_seconds"].get("n").is_some());
}
