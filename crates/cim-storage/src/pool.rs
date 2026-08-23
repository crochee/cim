use sqlx::{mysql::MySqlPoolOptions, MySqlPool};
use tracing::info;

use cim_slo::Result;

pub async fn connection_manager(
    uri: &str,
    max_size: u32,
    min_idle: u32,
    run_migrations: bool,
) -> Result<MySqlPool> {
    let pool = MySqlPoolOptions::new()
        .max_connections(max_size)
        .min_connections(min_idle)
        .connect(uri)
        .await?;

    if run_migrations {
        info!("migrations enabled, running...");
        sqlx::migrate!().run(&pool).await?;
    }

    Ok(pool)
}
