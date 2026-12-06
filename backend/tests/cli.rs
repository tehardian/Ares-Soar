mod common;
use ares_backend::cli::create_admin;
use ares_backend::error::AppError;

fn name() -> String {
    format!("ares-test-{}", uuid::Uuid::new_v4())
}

#[tokio::test]
async fn creates_admin_and_audits() {
    let (_, st) = common::test_app().await;
    let n = name();
    // force: the shared test DB may already hold an admin.
    let id = create_admin(&st.db, &n, "a-long-dev-password", true)
        .await
        .unwrap();
    let role: String = sqlx::query_scalar("SELECT role FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&st.db)
        .await
        .unwrap();
    assert_eq!(role, "admin");
    let actor: String = sqlx::query_scalar(
        "SELECT actor_username FROM audit_log WHERE action = 'admin_created_cli' AND target_id = $1",
    )
    .bind(id.to_string())
    .fetch_one(&st.db)
    .await
    .unwrap();
    assert_eq!(actor, "system");
}

#[tokio::test]
async fn rejects_short_password() {
    let (_, st) = common::test_app().await;
    let r = create_admin(&st.db, &name(), "short", true).await;
    assert!(matches!(r, Err(AppError::BadRequest(_))));
}

#[tokio::test]
async fn refuses_second_admin_without_force() {
    let (_, st) = common::test_app().await;
    create_admin(&st.db, &name(), "a-long-dev-password", true)
        .await
        .unwrap();
    let r = create_admin(&st.db, &name(), "a-long-dev-password", false).await;
    assert!(matches!(r, Err(AppError::Conflict(ref m)) if m == "admin already exists"));
}

#[tokio::test]
async fn force_never_modifies_existing() {
    let (_, st) = common::test_app().await;
    let (id, n) = common::create_user(&st, "analyst").await;
    let before: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&st.db)
        .await
        .unwrap();
    let r = create_admin(&st.db, &n, "a-long-dev-password", true).await;
    assert!(matches!(r, Err(AppError::Conflict(ref m)) if m == "username taken"));
    let (after, role): (String, String) =
        sqlx::query_as("SELECT password_hash, role FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&st.db)
            .await
            .unwrap();
    assert_eq!((after, role.as_str()), (before, "analyst"));
}
