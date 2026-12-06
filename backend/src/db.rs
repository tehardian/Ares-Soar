use sqlx::postgres::PgPoolOptions;

use crate::config::Secret;

/// Runs migrations as the owner role over a short-lived pool, then closes it.
pub async fn migrate(owner_url: &Secret) -> anyhow::Result<()> {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(owner_url.expose())
        .await
        .map_err(|e| anyhow::anyhow!("postgres (migration role) unreachable: {e}"))?;
    sqlx::migrate!("../migrations").run(&pool).await?;
    pool.close().await;
    Ok(())
}
