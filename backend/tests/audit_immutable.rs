mod common;
use sqlx::PgPool;

async fn insert_row(db: &PgPool) {
    sqlx::query("INSERT INTO audit_log (actor_username, action, outcome) VALUES ('t', 'test_event', 'success')")
        .execute(db)
        .await
        .expect("app can insert");
}

#[tokio::test]
async fn app_cannot_update_audit() {
    let (_, st) = common::test_app().await;
    insert_row(&st.db).await;
    let r = sqlx::query("UPDATE audit_log SET action = 'x'")
        .execute(&st.db)
        .await;
    assert!(r.is_err());
}

#[tokio::test]
async fn app_cannot_delete_or_truncate_audit() {
    let (_, st) = common::test_app().await;
    assert!(
        sqlx::query("DELETE FROM audit_log")
            .execute(&st.db)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("TRUNCATE audit_log")
            .execute(&st.db)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn owner_update_blocked_by_trigger() {
    let (_, st) = common::test_app().await;
    insert_row(&st.db).await;
    let owner = PgPool::connect(st.config.migration_database_url.expose())
        .await
        .unwrap();
    let err = sqlx::query("UPDATE audit_log SET action = 'x'")
        .execute(&owner)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("append-only"), "{err}");
    let err = sqlx::query("TRUNCATE audit_log")
        .execute(&owner)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("append-only"), "{err}");
}
