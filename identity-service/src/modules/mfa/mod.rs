use base64::{engine::general_purpose::STANDARD, Engine};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

use crate::{
    error::AppError,
    security::tokens::{generate_opaque_token, hash_token},
};

type HmacSha1 = Hmac<Sha256>;

/// Generate a random 20-byte TOTP secret (base64 encoded for transport/storage) and 8 recovery codes.
pub fn generate_totp_enrollment() -> (Vec<u8>, Vec<String>, Vec<String>) {
    let mut secret = vec![0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut secret);

    let mut plain_codes = Vec::with_capacity(8);
    let mut hashed_codes = Vec::with_capacity(8);
    for _ in 0..8 {
        let code = generate_opaque_token("rc_", 8);
        hashed_codes.push(hash_token(&code));
        plain_codes.push(code);
    }

    (secret, plain_codes, hashed_codes)
}

/// Compute an RFC 6238 6-digit TOTP code for a given secret and 30-second time step.
pub fn compute_totp_code(secret: &[u8], unix_time_seconds: u64) -> Result<String, AppError> {
    let counter = unix_time_seconds / 30;
    let mut mac = HmacSha1::new_from_slice(secret)
        .map_err(|e| AppError::Internal(format!("TOTP HMAC init failed: {e}")))?;
    mac.update(&counter.to_be_bytes());
    let result = mac.finalize().into_bytes();

    let offset = (result[result.len() - 1] & 0x0f) as usize;
    let bin_code = ((u32::from(result[offset]) & 0x7f) << 24)
        | (u32::from(result[offset + 1]) << 16)
        | (u32::from(result[offset + 2]) << 8)
        | u32::from(result[offset + 3]);

    let otp = bin_code % 1_000_000;
    Ok(format!("{otp:06}"))
}

/// Verify a 6-digit TOTP code within a +/- 1 step (30s) clock-skew window.
pub fn verify_totp_code(
    secret: &[u8],
    code: &str,
    unix_time_seconds: u64,
) -> Result<bool, AppError> {
    for delta in [-30i64, 0, 30] {
        let ts = (unix_time_seconds as i64 + delta).max(0) as u64;
        if compute_totp_code(secret, ts)? == code.trim() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn encode_secret_b64(secret: &[u8]) -> String {
    STANDARD.encode(secret)
}
