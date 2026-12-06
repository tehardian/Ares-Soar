mod common;
use axum::http::StatusCode;
use common::{TEST_PASSWORD, get_with, json_req, send, session_for};

fn uname() -> String {
    format!("ares-test-{}", uuid::Uuid::new_v4())
}

#[tokio::test]
async fn read_only_forbidden_on_admin_routes() {
    let (app, st) = common::test_app().await;
    let (id, _, c) = session_for(&app, &st, "read_only").await;
    let body = format!(
        r#"{{"username":"{}","password":"{TEST_PASSWORD}","role":"analyst"}}"#,
        uname()
    );
    let reqs = [
        get_with("/api/users", &c),
        json_req("POST", "/api/users", Some(&c), &body),
        json_req(
            "PATCH",
            &format!("/api/users/{id}"),
            Some(&c),
            r#"{"role":"admin"}"#,
        ),
        json_req(
            "POST",
            &format!("/api/users/{id}/password"),
            Some(&c),
            r#"{"new_password":"another-long-password"}"#,
        ),
        get_with("/api/audit", &c),
    ];
    for r in reqs {
        let uri = r.uri().to_string();
        let (s, _, _) = send(&app, r).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{uri}");
    }
}

#[tokio::test]
async fn analyst_can_read_audit_not_users() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "analyst").await;
    assert_eq!(
        send(&app, get_with("/api/audit", &c)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, get_with("/api/users", &c)).await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn admin_creates_user_and_list_hides_hash() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "admin").await;
    let n = uname();
    let body = format!(r#"{{"username":"{n}","password":"{TEST_PASSWORD}","role":"analyst"}}"#);
    let (s, _, b) = send(&app, json_req("POST", "/api/users", Some(&c), &body)).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_eq!(b["role"], "analyst");
    let (s, _, list) = send(&app, get_with("/api/users", &c)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .any(|u| u["username"] == n.as_str())
    );
    assert!(!list.to_string().contains("password_hash"));
    assert!(!b.to_string().contains("password_hash"));
}

#[tokio::test]
async fn duplicate_username_409() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "admin").await;
    let body = format!(
        r#"{{"username":"{}","password":"{TEST_PASSWORD}","role":"analyst"}}"#,
        uname()
    );
    assert_eq!(
        send(&app, json_req("POST", "/api/users", Some(&c), &body))
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        send(&app, json_req("POST", "/api/users", Some(&c), &body))
            .await
            .0,
        StatusCode::CONFLICT
    );
}

async fn patch_revokes(change: &str) {
    let (app, st) = common::test_app().await;
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    let (uid, _, uc) = session_for(&app, &st, "analyst").await;
    let (s, _, b) = send(
        &app,
        json_req("PATCH", &format!("/api/users/{uid}"), Some(&admin), change),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(
        send(&app, get_with("/api/auth/me", &uc)).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn deactivate_revokes_sessions() {
    patch_revokes(r#"{"is_active":false}"#).await;
}

#[tokio::test]
async fn role_change_revokes_sessions() {
    patch_revokes(r#"{"role":"read_only"}"#).await;
}

#[tokio::test]
async fn admin_cannot_demote_or_deactivate_self_400() {
    let (app, st) = common::test_app().await;
    let (id, _, c) = session_for(&app, &st, "admin").await;
    for change in [r#"{"role":"analyst"}"#, r#"{"is_active":false}"#] {
        let (s, _, _) = send(
            &app,
            json_req("PATCH", &format!("/api/users/{id}"), Some(&c), change),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{change}");
    }
    let (role, active): (String, bool) =
        sqlx::query_as("SELECT role, is_active FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&st.db)
            .await
            .unwrap();
    assert_eq!((role.as_str(), active), ("admin", true));
    assert_eq!(
        send(&app, get_with("/api/auth/me", &c)).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn admin_password_reset_revokes() {
    let (app, st) = common::test_app().await;
    let (_, _, admin) = session_for(&app, &st, "admin").await;
    let (uid, name, uc) = session_for(&app, &st, "analyst").await;
    let body = r#"{"new_password":"brand-new-password-1"}"#;
    let (s, _, _) = send(
        &app,
        json_req(
            "POST",
            &format!("/api/users/{uid}/password"),
            Some(&admin),
            body,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        send(&app, get_with("/api/auth/me", &uc)).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (s, _, _) = send(
        &app,
        common::login(&name, "brand-new-password-1", &common::rand_ip()),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn patch_unknown_user_404() {
    let (app, st) = common::test_app().await;
    let (_, _, c) = session_for(&app, &st, "admin").await;
    let uri = format!("/api/users/{}", uuid::Uuid::new_v4());
    let (s, _, _) = send(
        &app,
        json_req("PATCH", &uri, Some(&c), r#"{"role":"analyst"}"#),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// If the audit row can't be written, the admin change must not stick either.
#[tokio::test]
async fn admin_change_rolls_back_when_audit_fails() {
    let (app, st) = common::test_app().await;
    // Test-only constraint in ares_test: rejects one audit action for marked actors.
    let owner = sqlx::PgPool::connect(st.config.migration_database_url.expose())
        .await
        .unwrap();
    let _ = sqlx::query(
        "ALTER TABLE audit_log ADD CONSTRAINT test_audit_fail CHECK
         (NOT (actor_username LIKE 'ares-test-auditfail-%' AND action = 'user_role_changed')) NOT VALID",
    )
    .execute(&owner)
    .await; // already exists on later runs

    let name = format!("ares-test-auditfail-{}", uuid::Uuid::new_v4());
    let hash = ares_backend::auth::password::hash(TEST_PASSWORD).unwrap();
    sqlx::query("INSERT INTO users (username, password_hash, role) VALUES ($1, $2, 'admin')")
        .bind(&name)
        .bind(hash)
        .execute(&st.db)
        .await
        .unwrap();
    let (s, h, _) = send(
        &app,
        common::login(&name, TEST_PASSWORD, &common::rand_ip()),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let admin = common::cookie_of(&h);

    let (uid, _) = common::create_user(&st, "analyst").await;
    let (s, _, _) = send(
        &app,
        json_req(
            "PATCH",
            &format!("/api/users/{uid}"),
            Some(&admin),
            r#"{"role":"read_only"}"#,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    let role: String = sqlx::query_scalar("SELECT role FROM users WHERE id = $1")
        .bind(uid)
        .fetch_one(&st.db)
        .await
        .unwrap();
    assert_eq!(role, "analyst", "change must roll back with its audit row");
}
