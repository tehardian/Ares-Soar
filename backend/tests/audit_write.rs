mod common;
use ares_backend::audit::{AuditEntry, Outcome, record};

#[tokio::test]
async fn record_inserts_row() {
    let (_, st) = common::test_app().await;
    let who = format!("ares-test-{}", uuid::Uuid::new_v4());
    record(
        &st.db,
        AuditEntry {
            actor_user_id: None,
            actor_username: &who,
            action: "test_event",
            target_type: Some("thing"),
            target_id: Some("42".into()),
            outcome: Outcome::Success,
            source_ip: Some("9.9.9.9".parse().unwrap()),
            details: serde_json::json!({ "k": "v" }),
        },
    )
    .await
    .unwrap();

    let (outcome, ip, k): (String, String, String) = sqlx::query_as(
        "SELECT outcome, host(source_ip), details->>'k' FROM audit_log WHERE actor_username = $1",
    )
    .bind(&who)
    .fetch_one(&st.db)
    .await
    .expect("row exists");
    assert_eq!(
        (outcome.as_str(), ip.as_str(), k.as_str()),
        ("success", "9.9.9.9", "v")
    );
}
