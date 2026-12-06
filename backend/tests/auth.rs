mod common;
use axum::http::StatusCode;
use common::{TEST_PASSWORD, cookie_of, create_user, json_req, login, rand_ip, send};
use redis::AsyncCommands;

#[tokio::test]
async fn login_ok_sets_cookie() {
    let (app, st) = common::test_app().await;
    let (_, name) = create_user(&st, "analyst").await;
    let (s, h, b) = send(&app, login(&name, TEST_PASSWORD, &rand_ip())).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let c = h.get("set-cookie").unwrap().to_str().unwrap();
    assert!(
        c.contains("ares_session=") && c.contains("HttpOnly") && c.contains("SameSite=Strict"),
        "{c}"
    );
    assert!(!c.contains("Secure"), "{c}");
    assert_eq!(b["role"], "analyst");
}

#[tokio::test]
async fn login_bad_password_401_and_audited() {
    let (app, st) = common::test_app().await;
    let (_, name) = create_user(&st, "analyst").await;
    let (s, _, _) = send(&app, login(&name, "wrong-password-123", &rand_ip())).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (action, reason): (String, String) = sqlx::query_as(
        "SELECT action, details->>'reason' FROM audit_log WHERE actor_username = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&name)
    .fetch_one(&st.db)
    .await
    .unwrap();
    assert_eq!(
        (action.as_str(), reason.as_str()),
        ("login_failure", "bad_password")
    );
}

#[tokio::test]
async fn login_unknown_user_same_body() {
    let (app, st) = common::test_app().await;
    let (_, name) = create_user(&st, "analyst").await;
    let (_, _, bad) = send(&app, login(&name, "wrong-password-123", &rand_ip())).await;
    let (s, _, unknown) = send(
        &app,
        login("ares-test-nobody", "wrong-password-123", &rand_ip()),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(bad, unknown);
}

#[tokio::test]
async fn login_case_insensitive() {
    let (app, st) = common::test_app().await;
    let (_, name) = create_user(&st, "analyst").await;
    let (s, _, _) = send(&app, login(&name.to_uppercase(), TEST_PASSWORD, &rand_ip())).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn login_inactive_401() {
    let (app, st) = common::test_app().await;
    let (id, name) = create_user(&st, "analyst").await;
    sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
        .bind(id)
        .execute(&st.db)
        .await
        .unwrap();
    let (s, _, _) = send(&app, login(&name, TEST_PASSWORD, &rand_ip())).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sixth_attempt_429() {
    let (app, st) = common::test_app().await;
    let (_, name) = create_user(&st, "analyst").await;
    let ip = rand_ip();
    for _ in 0..5 {
        let (s, _, _) = send(&app, login(&name, "wrong-password-123", &ip)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let (s, _, _) = send(&app, login(&name, TEST_PASSWORD, &ip)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE actor_username = $1 AND action = 'login_blocked'",
    )
    .bind(&name)
    .fetch_one(&st.db)
    .await
    .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn per_ip_limit_429() {
    let (app, st) = common::test_app().await;
    let ip = rand_ip();
    for i in 0..30 {
        let (s, _, _) = send(
            &app,
            login(&format!("ares-test-ghost-{i}"), "wrong-password-123", &ip),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let (_, name) = create_user(&st, "analyst").await;
    let (s, _, _) = send(&app, login(&name, TEST_PASSWORD, &ip)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn me_requires_session() {
    let (app, st) = common::test_app().await;
    let (s, _, _) = send(&app, common::get("/api/auth/me")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (_, name) = create_user(&st, "read_only").await;
    let (_, h, _) = send(&app, login(&name, TEST_PASSWORD, &rand_ip())).await;
    let (s, _, b) = send(&app, common::get_with("/api/auth/me", &cookie_of(&h))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        (b["username"].as_str().unwrap(), b["role"].as_str().unwrap()),
        (name.as_str(), "read_only")
    );
}

#[tokio::test]
async fn logout_revokes() {
    let (app, st) = common::test_app().await;
    let (_, name) = create_user(&st, "analyst").await;
    let (_, h, _) = send(&app, login(&name, TEST_PASSWORD, &rand_ip())).await;
    let c = cookie_of(&h);
    let (s, h2, _) = send(&app, json_req("POST", "/api/auth/logout", Some(&c), "{}")).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(
        h2.get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let (s, _, _) = send(&app, common::get_with("/api/auth/me", &c)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn session_absolute_cap() {
    let (app, st) = common::test_app().await;
    let (id, name) = create_user(&st, "analyst").await;
    let raw = format!("cap-{}", uuid::Uuid::new_v4());
    let data = serde_json::json!({
        "user_id": id, "username": name, "role": "analyst",
        "created_at": chrono::Utc::now().timestamp() - 12 * 3600 - 1,
    });
    let _: () = st
        .redis
        .clone()
        .set_ex(
            ares_backend::auth::session::key(&raw),
            data.to_string(),
            600,
        )
        .await
        .unwrap();
    let (s, _, _) = send(
        &app,
        common::get_with("/api/auth/me", &format!("ares_session={raw}")),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn password_change_revokes_others() {
    let (app, st) = common::test_app().await;
    let (_, name) = create_user(&st, "analyst").await;
    let (_, ha, _) = send(&app, login(&name, TEST_PASSWORD, &rand_ip())).await;
    let (_, hb, _) = send(&app, login(&name, TEST_PASSWORD, &rand_ip())).await;
    let body = format!(
        r#"{{"current_password":"{TEST_PASSWORD}","new_password":"another-long-password"}}"#
    );
    let (s, hn, _) = send(
        &app,
        json_req("POST", "/api/auth/password", Some(&cookie_of(&ha)), &body),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _, _) = send(&app, common::get_with("/api/auth/me", &cookie_of(&hb))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = send(&app, common::get_with("/api/auth/me", &cookie_of(&hn))).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn password_too_short_400() {
    let (app, st) = common::test_app().await;
    let (_, name) = create_user(&st, "analyst").await;
    let (_, h, _) = send(&app, login(&name, TEST_PASSWORD, &rand_ip())).await;
    let body = format!(r#"{{"current_password":"{TEST_PASSWORD}","new_password":"short"}}"#);
    let (s, _, _) = send(
        &app,
        json_req("POST", "/api/auth/password", Some(&cookie_of(&h)), &body),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn non_json_login_415() {
    let (app, _) = common::test_app().await;
    let req = axum::http::Request::post("/api/auth/login")
        .body(axum::body::Body::from("username=a&password=b"))
        .unwrap();
    let (s, _, _) = send(&app, req).await;
    assert_eq!(s, StatusCode::UNSUPPORTED_MEDIA_TYPE);
}
