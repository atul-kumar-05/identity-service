use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};

use crate::error::AppError;

fn argon2_instance() -> Result<Argon2<'static>, AppError> {
    // OWASP recommended baseline: 19 MiB memory, 2 iterations, 1 parallelism
    let params = Params::new(19 * 1024, 2, 1, None)
        .map_err(|e| AppError::Internal(format!("invalid Argon2 parameters: {e}")))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Hash a plaintext password or client secret using Argon2id.
pub fn hash_password_sync(password: &str) -> Result<String, AppError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = argon2_instance()?;
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| AppError::Internal(format!("password hashing failed: {e}")))?;
    Ok(hash.to_string())
}

/// Verify a plaintext password or client secret against a stored PHC hash.
pub fn verify_password_sync(password: &str, phc_hash: &str) -> Result<bool, AppError> {
    let parsed_hash = PasswordHash::new(phc_hash)
        .map_err(|e| AppError::Internal(format!("invalid stored password hash: {e}")))?;
    let argon2 = argon2_instance()?;
    Ok(argon2
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok())
}

/// Async wrapper running Argon2id hashing on Tokio's blocking thread pool.
pub async fn hash_password(password: String) -> Result<String, AppError> {
    tokio::task::spawn_blocking(move || hash_password_sync(&password))
        .await
        .map_err(|e| AppError::Internal(format!("password hash task failed: {e}")))?
}

/// Async wrapper running Argon2id verification on Tokio's blocking thread pool.
pub async fn verify_password(password: String, phc_hash: String) -> Result<bool, AppError> {
    tokio::task::spawn_blocking(move || verify_password_sync(&password, &phc_hash))
        .await
        .map_err(|e| AppError::Internal(format!("password verify task failed: {e}")))?
}
