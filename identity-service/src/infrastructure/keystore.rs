use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::fs;

use crate::{
    error::AppError,
    security::keys::{decrypt_private_key_to_pem, generate_rsa_signing_key},
};

/// Encrypted key envelope stored outside the primary database.
#[derive(Debug, Serialize, Deserialize)]
struct KeyEnvelope {
    kid: String,
    nonce: Vec<u8>,
    encrypted_private_key: Vec<u8>,
}

/// Abstract private key store so dev uses local encrypted files and prod can use AWS KMS / Secrets Manager.
/// Private signing keys are NEVER stored in ordinary PostgreSQL tables.
#[derive(Clone)]
pub struct LocalEncryptedKeyStore {
    base_dir: PathBuf,
    kek: [u8; 32],
}

pub struct StoredKeyMaterial {
    pub kid: String,
    pub public_key_pem: String,
    pub key_backend: &'static str,
    pub key_ref: String,
}

impl LocalEncryptedKeyStore {
    pub fn new(base_dir: impl AsRef<Path>, kek: [u8; 32]) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
            kek,
        }
    }

    /// Generate a new RS256 keypair, encrypt the private key with AES-256-GCM, and persist it on disk.
    pub async fn generate_and_store(&self) -> Result<StoredKeyMaterial, AppError> {
        fs::create_dir_all(&self.base_dir)
            .await
            .map_err(|e| AppError::Internal(format!("failed to create key store dir: {e}")))?;

        let generated = generate_rsa_signing_key(&self.kek)?;
        let file_path = self.key_path(&generated.kid);

        let envelope = KeyEnvelope {
            kid: generated.kid.clone(),
            nonce: generated.nonce,
            encrypted_private_key: generated.encrypted_private_key,
        };
        let bytes = serde_json::to_vec(&envelope)
            .map_err(|e| AppError::Internal(format!("failed to serialize key envelope: {e}")))?;

        fs::write(&file_path, bytes)
            .await
            .map_err(|e| AppError::Internal(format!("failed to write key file: {e}")))?;

        Ok(StoredKeyMaterial {
            kid: generated.kid,
            public_key_pem: generated.public_key_pem,
            key_backend: "local_vault",
            key_ref: file_path.to_string_lossy().to_string(),
        })
    }

    /// Load and decrypt the private key PEM for a given `kid`.
    pub async fn load_private_key_pem(&self, kid: &str) -> Result<String, AppError> {
        let file_path = self.key_path(kid);
        let bytes = fs::read(&file_path)
            .await
            .map_err(|e| AppError::Internal(format!("failed to read key file for {kid}: {e}")))?;

        let envelope: KeyEnvelope = serde_json::from_slice(&bytes)
            .map_err(|e| AppError::Internal(format!("invalid key envelope for {kid}: {e}")))?;

        decrypt_private_key_to_pem(&self.kek, &envelope.encrypted_private_key, &envelope.nonce)
    }

    fn key_path(&self, kid: &str) -> PathBuf {
        self.base_dir.join(format!("{kid}.key.json"))
    }
}
