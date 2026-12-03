# Identity & Access Management (IAM) Platform — Architecture & Strategy

## 1. OAuth 2.0 & OpenID Connect Implementation Strategy Evaluation

### Rust Ecosystem Assessment
A critical architectural requirement is to **avoid a simplified custom OAuth protocol** and evaluate maintained libraries before choosing an approach:

| Crate | Role | Maturity & Axum 0.8 Compatibility | Verdict |
| :--- | :--- | :--- | :--- |
| `oauth2` | OAuth 2.0 **client** | Mature, actively maintained | Use for **Google OAuth/OIDC client** & **conformance testing** |
| `openidconnect` | OIDC **client** | Mature, actively maintained | Use for **Google OIDC ID token verification** & **conformance testing** |
| `oxide-auth` / `oxide-auth-axum` | OAuth 2.0 **server** | Built for older HTTP/Axum versions; lacks native OIDC ID tokens, PKCE S256 enforcement, refresh token reuse detection, and multi-tenant JWKS rotation | **Not sufficient** as a complete OIDC/OAuth 2.1 server |
| `jsonwebtoken` + `rsa` + `pkcs8` + `argon2` + `ring` + `subtle` | Cryptographic primitives | Audited, actively maintained, widely deployed | **Selected** for all cryptographic operations (no custom crypto) |

### Decision
We implement the **OAuth 2.0 (RFC 6749, RFC 7636 PKCE, RFC 7009 Revocation, RFC 7662 Introspection)** and **OpenID Connect Core 1.0 / Discovery 1.0 / JWKS (RFC 7517)** protocol state machines directly in `identity-service/src/modules/{oauth,oidc,tokens}/` using strongly-typed `serde` contracts, backed 100% by audited cryptographic crates (`jsonwebtoken`, `rsa`, `argon2`, `ring`, `sha2`, `subtle`), and verified end-to-end against the official `oauth2` and `openidconnect` client crates.

### Explicit Scope & Limitations (Production-Readiness Transparency)
- **Supported**: Authorization Code + PKCE (`S256` required for public clients), Client Credentials, Refresh Token (with rotation & family reuse detection), Token Revocation, Token Introspection, OIDC Discovery, JWKS (`kid` rotation), UserInfo, Google OIDC federation.
- **Explicitly Disallowed**: Implicit grant (`response_type=token`) and Resource Owner Password Credentials (`grant_type=password`) per OAuth 2.0 Security Best Current Practice (RFC 9700).
- **Remaining for Production**: External security audit/pen-test, WAF/TLS termination at ingress, AWS KMS / Secrets Manager integration for the `KeyStore` backend, and automated load testing.

---

## 2. Monorepo Structure

```text
identity-platform/
├── identity-service/          # Core Rust + Axum IAM server
│   ├── src/
│   │   ├── config/            # Centralized typed configuration
│   │   ├── api/               # Versioned HTTP routers & OpenAPI specs
│   │   ├── modules/           # Logically independent domain modules
│   │   │   ├── authentication/
│   │   │   ├── authorization/
│   │   │   ├── users/
│   │   │   ├── oauth/
│   │   │   ├── oidc/
│   │   │   ├── clients/
│   │   │   ├── tokens/
│   │   │   ├── sessions/
│   │   │   ├── roles/
│   │   │   ├── permissions/
│   │   │   ├── mfa/
│   │   │   └── audit/
│   │   ├── infrastructure/    # Postgres, Redis, KeyStore, Email
│   │   ├── middleware/        # Auth guards, rate limiting, request IDs
│   │   ├── errors/            # Standardized API & RFC 6749 errors
│   │   ├── state/             # Shared AppState
│   │   └── main.rs
│   ├── migrations/            # SQLx PostgreSQL migrations
│   └── tests/                 # Unit, integration & security tests
├── sdks/                      # Rust, Python, Java verification SDKs
├── admin-dashboard/           # Next.js + TypeScript + Tailwind admin UI
├── examples/                  # Rust, Python, Java, Next.js integration demos
├── infrastructure/            # Dockerfiles, Prometheus/Grafana, AWS Terraform/ECS notes
├── docs/                      # Architecture, API, OAuth, Security docs
└── docker-compose.yml
```

---

## 3. Security & Database Decisions

1. **Private Signing Keys Never Stored in Ordinary DB Tables**:
   - PostgreSQL stores only `signing_keys_metadata` (`kid`, `algorithm`, `public_key_pem`, `key_backend`, `key_ref`, `status`, `created_at`, `expires_at`).
   - Private keys are stored encrypted-at-rest in a dedicated `KeyStore` (`KEY_STORE_DIR` using AES-256-GCM envelope encryption via `ring::aead` in dev/self-hosted, or AWS KMS / Secrets Manager in production).
2. **Logical Tenant Isolation**:
   - Every user, OAuth client, role, permission, scope, session, and audit log is scoped by `tenant_id` (`UUID REFERENCES tenants(id)`).
   - Queries always include `WHERE tenant_id = $1` to prevent cross-tenant data leakage.
3. **Zero Plaintext Credentials**:
   - User passwords and confidential `client_secret` values use **Argon2id** (PHC format).
   - Refresh tokens, authorization codes, email verification tokens, password reset tokens, and TOTP recovery codes are stored as **SHA-256** hashes.
4. **Refresh Token Rotation & Reuse Detection**:
   - Refresh tokens belong to a `family_id`. Presenting an already-used token immediately revokes the entire `family_id` and its associated session.
5. **JWT Contract (`RS256` Only)**:
   - Downstream SDKs enforce an explicit `RS256` algorithm allowlist, validate `iss`, `aud`, `exp`, `nbf`, `token_use`, and refresh their JWKS cache when an unknown `kid` is encountered.
