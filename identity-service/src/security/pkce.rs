use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Validate PKCE `code_verifier` syntax per RFC 7636 Section 4.1 (43..=128 unreserved chars).
pub fn is_valid_code_verifier(verifier: &str) -> bool {
    let len = verifier.len();
    if !(43..=128).contains(&len) {
        return false;
    }
    verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Verify PKCE `S256` challenge against a `code_verifier` in constant time.
pub fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
    if !is_valid_code_verifier(code_verifier) {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(code_verifier.as_bytes());
    let digest = hasher.finalize();
    let computed = URL_SAFE_NO_PAD.encode(digest);
    computed.len() == expected_challenge.len()
        && bool::from(computed.as_bytes().ct_eq(expected_challenge.as_bytes()))
}
