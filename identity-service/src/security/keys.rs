use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use rsa::{traits::PublicKeyParts, RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::AppError;

/// JWK representation of an RSA public key (RFC 7517).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Jwk {
    pub kty: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub alg: String,
    pub kid: String,
    pub n: String,
    pub e: String,
}

/// JWKS document served at `/.well-known/jwks.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<Jwk>,
}

/// Generated RSA signing keypair with AES-256-GCM encrypted private key.
pub struct GeneratedSigningKey {
    pub kid: String,
    pub public_key_pem: String,
    pub encrypted_private_key: Vec<u8>,
    pub nonce: Vec<u8>,
}

/// Generate a new RSA-2048 signing keypair and encrypt the PKCS#8 DER private key using AES-256-GCM.
pub fn generate_rsa_signing_key(kek: &[u8; 32]) -> Result<GeneratedSigningKey, AppError> {
    let mut rng = rand::rngs::OsRng;
    let private_key = RsaPrivateKey::new(&mut rng, 2048)
        .map_err(|e| AppError::Internal(format!("RSA key generation failed: {e}")))?;
    let public_key = RsaPublicKey::from(&private_key);

    let public_key_pem = public_key
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| AppError::Internal(format!("RSA public key PEM encoding failed: {e}")))?;

    let private_der = private_key
        .to_pkcs8_der()
        .map_err(|e| AppError::Internal(format!("RSA private key PKCS#8 encoding failed: {e}")))?;

    let (encrypted_private_key, nonce) = encrypt_private_key(kek, private_der.as_bytes())?;
    let kid = Uuid::now_v7().to_string();

    Ok(GeneratedSigningKey {
        kid,
        public_key_pem,
        encrypted_private_key,
        nonce,
    })
}

/// Encrypt raw PKCS#8 private key bytes with AES-256-GCM (`ring::aead`).
pub fn encrypt_private_key(
    kek: &[u8; 32],
    plaintext_der: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), AppError> {
    let unbound = UnboundKey::new(&AES_256_GCM, kek)
        .map_err(|e| AppError::Internal(format!("AES-GCM key init failed: {e}")))?;
    let key = LessSafeKey::new(unbound);

    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = plaintext_der.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
        .map_err(|e| AppError::Internal(format!("private key encryption failed: {e}")))?;

    Ok((in_out, nonce_bytes.to_vec()))
}

/// Decrypt an AES-256-GCM encrypted PKCS#8 DER private key into PEM format for `jsonwebtoken`.
pub fn decrypt_private_key_to_pem(
    kek: &[u8; 32],
    ciphertext: &[u8],
    nonce_bytes: &[u8],
) -> Result<String, AppError> {
    let nonce_arr: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| AppError::Internal("invalid AES-GCM nonce length".to_string()))?;

    let unbound = UnboundKey::new(&AES_256_GCM, kek)
        .map_err(|e| AppError::Internal(format!("AES-GCM key init failed: {e}")))?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_arr);

    let mut in_out = ciphertext.to_vec();
    let plaintext_der = key
        .open_in_place(nonce, Aad::empty(), &mut in_out)
        .map_err(|e| AppError::Internal(format!("private key decryption failed: {e}")))?;

    let private_key = RsaPrivateKey::from_pkcs8_der(plaintext_der)
        .map_err(|e| AppError::Internal(format!("PKCS#8 DER decode failed: {e}")))?;
    let pem = private_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| AppError::Internal(format!("PKCS#8 PEM encode failed: {e}")))?;

    Ok(pem.to_string())
}

/// Build an RFC 7517 JWK from an RSA public key PEM and key ID (`kid`).
pub fn public_pem_to_jwk(kid: &str, public_key_pem: &str) -> Result<Jwk, AppError> {
    use pkcs8::DecodePublicKey;
    let public_key = RsaPublicKey::from_public_key_pem(public_key_pem)
        .map_err(|e| AppError::Internal(format!("RSA public key PEM decode failed: {e}")))?;

    let n = URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be());
    let e = URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be());

    Ok(Jwk {
        kty: "RSA".to_string(),
        key_use: "sig".to_string(),
        alg: "RS256".to_string(),
        kid: kid.to_string(),
        n,
        e,
    })
}
