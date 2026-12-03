use std::collections::HashMap;

use chrono::Utc;
use identity_service::{
    infrastructure::keystore::LocalEncryptedKeyStore,
    security::{
        jwt::{sign_rs256_jwt, verify_access_token, AccessTokenClaims},
        keys::{decrypt_private_key_to_pem, generate_rsa_signing_key, public_pem_to_jwk},
        password::{hash_password, verify_password},
        pkce::verify_pkce_s256,
        tokens::{constant_time_eq, generate_opaque_token, hash_token},
    },
};

#[tokio::test]
async fn argon2id_hash_and_verify_roundtrip() {
    let password = "CorrectHorseBatteryStaple!2026".to_string();
    let hash = hash_password(password.clone()).await.expect("hash");

    assert!(hash.starts_with("$argon2id$"));
    assert!(verify_password(password, hash.clone())
        .await
        .expect("verify"));
    assert!(!verify_password("WrongPassword".to_string(), hash)
        .await
        .expect("verify wrong"));
}

#[test]
fn opaque_token_and_hash_properties() {
    let t1 = generate_opaque_token("rt_", 32);
    let t2 = generate_opaque_token("rt_", 32);

    assert!(t1.starts_with("rt_"));
    assert_ne!(t1, t2);
    assert_eq!(hash_token(&t1).len(), 64);
    assert!(constant_time_eq(b"secret", b"secret"));
    assert!(!constant_time_eq(b"secret", b"Secret"));
}

#[test]
fn pkce_s256_verification() {
    // RFC 7636 Appendix B test vector
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    assert!(verify_pkce_s256(verifier, challenge));
    assert!(!verify_pkce_s256("too_short", challenge));
    assert!(!verify_pkce_s256(verifier, "wrong_challenge"));
}

#[test]
fn rsa_key_generation_encryption_jwk_and_jwt_roundtrip() {
    let kek = [42u8; 32];
    let generated = generate_rsa_signing_key(&kek).expect("generate rsa key");

    let private_pem =
        decrypt_private_key_to_pem(&kek, &generated.encrypted_private_key, &generated.nonce)
            .expect("decrypt private key");

    // Wrong KEK must fail decryption
    let wrong_kek = [99u8; 32];
    assert!(decrypt_private_key_to_pem(
        &wrong_kek,
        &generated.encrypted_private_key,
        &generated.nonce
    )
    .is_err());

    let jwk = public_pem_to_jwk(&generated.kid, &generated.public_key_pem).expect("jwk");
    assert_eq!(jwk.kty, "RSA");
    assert_eq!(jwk.alg, "RS256");
    assert_eq!(jwk.key_use, "sig");
    assert_eq!(jwk.kid, generated.kid);
    assert!(!jwk.n.is_empty());
    assert!(!jwk.e.is_empty());

    let now = Utc::now().timestamp();
    let claims = AccessTokenClaims {
        iss: "https://auth.example.com".to_string(),
        sub: "user-123".to_string(),
        aud: vec!["orders-api".to_string()],
        exp: now + 900,
        iat: now,
        jti: "jti-1".to_string(),
        client_id: "nextjs-web".to_string(),
        token_use: "access".to_string(),
        scope: "openid profile orders:read".to_string(),
        roles: vec!["user".to_string()],
        permissions: vec!["orders:read".to_string()],
        resource_grants: HashMap::new(),
    };

    let jwt = sign_rs256_jwt(&generated.kid, &private_pem, &claims).expect("sign jwt");
    let header = jsonwebtoken::decode_header(&jwt).expect("decode header");
    assert_eq!(header.kid.as_deref(), Some(generated.kid.as_str()));

    let verified = verify_access_token(
        &jwt,
        &generated.public_key_pem,
        "https://auth.example.com",
        Some("orders-api"),
    )
    .expect("verify jwt");
    assert_eq!(verified, claims);

    // Wrong issuer or audience must fail
    assert!(verify_access_token(
        &jwt,
        &generated.public_key_pem,
        "https://evil.example.com",
        Some("orders-api"),
    )
    .is_err());

    assert!(verify_access_token(
        &jwt,
        &generated.public_key_pem,
        "https://auth.example.com",
        Some("billing-api"),
    )
    .is_err());
}

#[tokio::test]
async fn local_encrypted_keystore_roundtrip() {
    let temp_dir = std::env::temp_dir().join(format!("id_svc_ks_{}", uuid::Uuid::new_v4()));
    let kek = [7u8; 32];
    let store = LocalEncryptedKeyStore::new(&temp_dir, kek);

    let stored = store
        .generate_and_store()
        .await
        .expect("generate and store");
    assert_eq!(stored.key_backend, "local_vault");

    let private_pem = store
        .load_private_key_pem(&stored.kid)
        .await
        .expect("load private key");

    let now = Utc::now().timestamp();
    let claims = AccessTokenClaims {
        iss: "https://identity.example.com".to_string(),
        sub: "user-1".to_string(),
        aud: vec!["api".to_string()],
        exp: now + 300,
        iat: now,
        jti: "jti-ks".to_string(),
        client_id: "test".to_string(),
        token_use: "access".to_string(),
        scope: "profile:read".to_string(),
        roles: vec!["USER".to_string()],
        permissions: vec![],
        resource_grants: HashMap::new(),
    };
    let jwt = sign_rs256_jwt(&stored.kid, &private_pem, &claims).expect("sign");
    let decoded = verify_access_token(
        &jwt,
        &stored.public_key_pem,
        "https://identity.example.com",
        Some("api"),
    )
    .expect("verify");
    assert_eq!(decoded.sub, "user-1");

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn totp_generation_and_verification_window() {
    use identity_service::modules::mfa::{
        compute_totp_code, generate_totp_enrollment, verify_totp_code,
    };

    let (secret, plain_codes, hashed_codes) = generate_totp_enrollment();
    assert_eq!(secret.len(), 20);
    assert_eq!(plain_codes.len(), 8);
    assert_eq!(hashed_codes.len(), 8);

    let ts = 1_700_000_000u64;
    let code = compute_totp_code(&secret, ts).expect("totp");
    assert_eq!(code.len(), 6);

    assert!(verify_totp_code(&secret, &code, ts).expect("exact"));
    assert!(verify_totp_code(&secret, &code, ts + 29).expect("skew"));
    assert!(!verify_totp_code(&secret, "000000", ts + 120).expect("expired"));
}

#[test]
fn oidc_discovery_and_grant_policy_checks() {
    use identity_service::modules::{clients::OAuthClientRepository, oidc::OidcService};

    let doc = OidcService::discovery_document("https://identity.example.com/");
    assert_eq!(doc.issuer, "https://identity.example.com");
    assert_eq!(
        doc.jwks_uri,
        "https://identity.example.com/.well-known/jwks.json"
    );
    assert!(doc.code_challenge_methods_supported.contains(&"S256"));
    assert!(doc.id_token_signing_alg_values_supported.contains(&"RS256"));
    assert!(!doc.grant_types_supported.contains(&"implicit"));
    assert!(!doc.grant_types_supported.contains(&"password"));

    assert!(OAuthClientRepository::validate_grants(&["implicit".to_string()]).is_err());
    assert!(OAuthClientRepository::validate_grants(&["password".to_string()]).is_err());
    assert!(OAuthClientRepository::validate_grants(&[
        "authorization_code".to_string(),
        "refresh_token".to_string(),
    ])
    .is_ok());
}

#[test]
fn google_oidc_url_and_rbac_guards() {
    use identity_service::{
        middleware::auth::AuthenticatedUser,
        modules::{
            authentication::google::GoogleAuthService,
            authorization::{require_permission, require_scope},
        },
    };

    let g = GoogleAuthService::build_authorization_url(
        "google-client-123",
        "https://identity.example.com/api/v1/auth/google/callback",
    )
    .expect("google url");
    assert!(g
        .authorization_url
        .starts_with("https://accounts.google.com/o/oauth2/v2/auth"));
    assert!(g.authorization_url.contains("response_type=code"));

    let auth_user = AuthenticatedUser {
        user_id: uuid::Uuid::new_v4(),
        claims: AccessTokenClaims {
            iss: "https://identity.example.com".to_string(),
            sub: "u1".to_string(),
            aud: vec!["api".to_string()],
            exp: 2_000_000_000,
            iat: 1_999_999_000,
            jti: "jti".to_string(),
            client_id: "web".to_string(),
            token_use: "access".to_string(),
            scope: "openid profile products:read".to_string(),
            roles: vec!["USER".to_string()],
            permissions: vec!["product:read".to_string()],
            resource_grants: HashMap::new(),
        },
    };

    assert!(require_scope(&auth_user, "products:read").is_ok());
    assert!(require_scope(&auth_user, "admin:write").is_err());
    assert!(require_permission(&auth_user, "product:read").is_ok());
    assert!(require_permission(&auth_user, "user:delete").is_err());
}

#[test]
fn https_only_cookie_attributes_and_extraction() {
    use axum::http::{header::COOKIE, HeaderMap, HeaderValue};
    use identity_service::{
        api::v1::auth::{
            build_refresh_cookie, clear_refresh_cookie, extract_cookie_value, REFRESH_COOKIE_NAME,
        },
        config::{AppConfig, LogFormat},
    };

    let config = AppConfig {
        server_addr: "127.0.0.1:8080".parse().expect("addr"),
        log_format: LogFormat::Pretty,
        database_url: "postgres://localhost/db".to_string(),
        database_max_connections: 5,
        issuer_url: "https://identity.example.com".to_string(),
        default_tenant_id: uuid::Uuid::new_v4(),
        access_token_ttl_seconds: 900,
        id_token_ttl_seconds: 900,
        refresh_token_ttl_seconds: 3600,
        auth_code_ttl_seconds: 300,
        max_failed_login_attempts: 5,
        lockout_duration_seconds: 900,
        key_encryption_key: [1u8; 32],
        key_store_dir: std::path::PathBuf::from("./data/keys"),
        login_ui_url: None,
        cors_allowed_origins: vec![],
        cookie_secure: true,
        cookie_domain: Some("identity.example.com".to_string()),
    };

    let set_cookie = build_refresh_cookie("rt_abc123", 3600, &config);
    assert!(set_cookie.contains("id_refresh=rt_abc123"));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("Domain=identity.example.com"));

    let cleared = clear_refresh_cookie(&config);
    assert!(cleared.contains("id_refresh=;"));
    assert!(cleared.contains("Max-Age=0"));
    assert!(cleared.contains("Secure"));

    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        HeaderValue::from_static("other=1; id_refresh=rt_abc123; theme=dark"),
    );
    assert_eq!(
        extract_cookie_value(&headers, REFRESH_COOKIE_NAME).as_deref(),
        Some("rt_abc123")
    );
}

#[test]
fn expired_and_tampered_jwt_are_rejected() {
    let kek = [11u8; 32];
    let generated = generate_rsa_signing_key(&kek).expect("gen");
    let private_pem =
        decrypt_private_key_to_pem(&kek, &generated.encrypted_private_key, &generated.nonce)
            .expect("decrypt");

    let past = Utc::now().timestamp() - 3600;
    let expired_claims = AccessTokenClaims {
        iss: "https://identity.example.com".to_string(),
        sub: "user-1".to_string(),
        aud: vec!["orders-api".to_string()],
        exp: past,
        iat: past - 900,
        jti: "jti-exp".to_string(),
        client_id: "web".to_string(),
        token_use: "access".to_string(),
        scope: "orders:read".to_string(),
        roles: vec!["USER".to_string()],
        permissions: vec![],
        resource_grants: HashMap::new(),
    };

    let expired_jwt = sign_rs256_jwt(&generated.kid, &private_pem, &expired_claims).expect("sign");
    assert!(verify_access_token(
        &expired_jwt,
        &generated.public_key_pem,
        "https://identity.example.com",
        Some("orders-api"),
    )
    .is_err());

    // Tamper with payload segment
    let mut parts: Vec<&str> = expired_jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    parts[1] = "eyJzdWIiOiJhdHRhY2tlciJ9";
    let tampered = parts.join(".");
    assert!(verify_access_token(
        &tampered,
        &generated.public_key_pem,
        "https://identity.example.com",
        Some("orders-api"),
    )
    .is_err());
}

#[test]
fn email_and_password_validation_rules() {
    use identity_service::modules::authentication::{
        normalize_and_validate_email, validate_password_strength,
    };

    assert_eq!(
        normalize_and_validate_email("  Alice@Example.COM ").expect("valid"),
        "alice@example.com"
    );
    assert!(normalize_and_validate_email("not-an-email").is_err());
    assert!(normalize_and_validate_email("@example.com").is_err());

    assert!(validate_password_strength("short").is_err());
    assert!(validate_password_strength("ValidLongPassphrase123!").is_ok());
}
