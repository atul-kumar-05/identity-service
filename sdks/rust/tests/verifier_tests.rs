use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use identity_sdk::{
    AccessTokenClaims, BoxFuture, Jwk, JwksDocument, JwksProvider, JwtVerifier, VerifierConfig,
};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use pkcs8::{EncodePrivateKey, LineEnding};
use rsa::{traits::PublicKeyParts, RsaPrivateKey, RsaPublicKey};

struct StaticJwksProvider {
    doc: std::sync::Mutex<JwksDocument>,
    calls: AtomicUsize,
}

impl JwksProvider for StaticJwksProvider {
    fn fetch_jwks(&self) -> BoxFuture<'_, Result<JwksDocument, identity_sdk::SdkError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.doc.lock().expect("lock").clone())
        })
    }
}

fn gen_key(kid: &str) -> (String, Jwk) {
    let mut rng = rand::rngs::OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("keygen");
    let pub_key = RsaPublicKey::from(&priv_key);
    let pem = priv_key
        .to_pkcs8_pem(LineEnding::LF)
        .expect("pem")
        .to_string();
    let jwk = Jwk {
        kty: "RSA".to_string(),
        key_use: Some("sig".to_string()),
        alg: Some("RS256".to_string()),
        kid: kid.to_string(),
        n: URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be()),
        e: URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be()),
    };
    (pem, jwk)
}

#[tokio::test]
async fn verifies_cached_jwks_and_refreshes_on_key_rotation() {
    let (pem1, jwk1) = gen_key("kid-1");
    let (pem2, jwk2) = gen_key("kid-2");

    let provider = Arc::new(StaticJwksProvider {
        doc: std::sync::Mutex::new(JwksDocument {
            keys: vec![jwk1.clone()],
        }),
        calls: AtomicUsize::new(0),
    });

    let verifier = JwtVerifier::new(
        provider.clone(),
        VerifierConfig {
            expected_issuer: "https://identity.example.com".to_string(),
            expected_audience: "orders-api".to_string(),
            cache_ttl: Duration::from_secs(300),
            refresh_cooldown: Duration::from_secs(0),
        },
    );

    let now = 2_000_000_000i64;
    let claims = AccessTokenClaims {
        iss: "https://identity.example.com".to_string(),
        sub: "user-1".to_string(),
        aud: vec!["orders-api".to_string()],
        exp: now + 900,
        iat: now,
        nbf: None,
        jti: "jti-1".to_string(),
        client_id: "web".to_string(),
        token_use: "access".to_string(),
        scope: "orders:read".to_string(),
        roles: vec!["USER".to_string()],
        permissions: vec!["orders:read".to_string()],
    };

    let mut h1 = Header::new(Algorithm::RS256);
    h1.kid = Some("kid-1".to_string());
    let t1 = encode(
        &h1,
        &claims,
        &EncodingKey::from_rsa_pem(pem1.as_bytes()).expect("enc"),
    )
    .expect("sign");

    // First verification fetches JWKS once; second uses cache
    assert_eq!(
        verifier.verify_access_token(&t1).await.expect("v1").sub,
        "user-1"
    );
    assert_eq!(
        verifier.verify_access_token(&t1).await.expect("v2").sub,
        "user-1"
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);

    // Simulate key rotation on IdP: add kid-2 to JWKS
    *provider.doc.lock().expect("lock") = JwksDocument {
        keys: vec![jwk1, jwk2],
    };

    let mut h2 = Header::new(Algorithm::RS256);
    h2.kid = Some("kid-2".to_string());
    let t2 = encode(
        &h2,
        &claims,
        &EncodingKey::from_rsa_pem(pem2.as_bytes()).expect("enc"),
    )
    .expect("sign2");

    // Unknown kid triggers JWKS refresh
    assert_eq!(
        verifier.verify_access_token(&t2).await.expect("v3").sub,
        "user-1"
    );
    assert_eq!(provider.calls.load(Ordering::SeqCst), 2);
}
