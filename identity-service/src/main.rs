use std::sync::Arc;

use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;

use identity_service::{
    api::build_router,
    config::AppConfig,
    infrastructure::{email::LogEmailSender, keystore::LocalEncryptedKeyStore},
    modules::tokens::KeyManager,
    state::AppState,
    telemetry::init_tracing,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Arc::new(AppConfig::from_env()?);
    init_tracing(&config.log_format);

    tracing::info!(
        addr = %config.server_addr,
        issuer = %config.issuer_url,
        "Starting Identity & Access Management Platform"
    );

    let db = PgPoolOptions::new()
        .max_connections(config.database_max_connections)
        .connect(&config.database_url)
        .await?;

    tracing::info!("Running database migrations");
    sqlx::migrate!("./migrations").run(&db).await?;

    let key_store = Arc::new(LocalEncryptedKeyStore::new(
        &config.key_store_dir,
        config.key_encryption_key,
    ));
    KeyManager::ensure_active_key(&db, &key_store).await?;

    let email_sender = Arc::new(LogEmailSender);
    let state = AppState::new(db, Arc::clone(&config), key_store, email_sender);
    let app = build_router(state);

    let listener = TcpListener::bind(config.server_addr).await?;
    tracing::info!(addr = %config.server_addr, "Listening for HTTP requests");

    axum::serve(listener, app).await?;
    Ok(())
}
