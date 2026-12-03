use sqlx::PgPool;
use std::sync::Arc;

use crate::{
    config::AppConfig,
    infrastructure::{email::EmailSender, keystore::LocalEncryptedKeyStore},
};

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub config: Arc<AppConfig>,
    pub key_store: Arc<LocalEncryptedKeyStore>,
    pub email_sender: Arc<dyn EmailSender>,
}

impl AppState {
    pub fn new(
        db: PgPool,
        config: Arc<AppConfig>,
        key_store: Arc<LocalEncryptedKeyStore>,
        email_sender: Arc<dyn EmailSender>,
    ) -> Self {
        Self {
            db,
            config,
            key_store,
            email_sender,
        }
    }
}
