# Architectural Decision Records (ADRs)

## ADR-001: Modular Monolith in Rust/Axum vs. Microservices
- **Decision**: Implement all 12 IAM modules (`authentication`, `authorization`, `users`, `oauth`, `oidc`, `clients`, `tokens`, `sessions`, `roles`, `permissions`, `mfa`, `audit`) as logically independent modules inside a single `identity-service` binary.
- **Rationale**: Avoids distributed transaction complexity across auth/token/session state, keeps latency low, and simplifies deployment while preserving clean module boundaries.

## ADR-002: External KeyStore for Private Signing Keys
- **Decision**: Store only public key metadata in `signing_keys_metadata` in PostgreSQL; store encrypted private keys in a pluggable `KeyStore` (local encrypted key vault in dev, AWS KMS / Secrets Manager in production).
- **Rationale**: Prevents database backups or SQL read compromises from exposing RS256 signing keys.

## ADR-003: Direct RFC Protocol Layer + Audited Crypto Primitives
- **Decision**: Implement OAuth 2.0 / OIDC endpoints directly in Axum using `serde` DTOs, `jsonwebtoken`, `rsa`, `argon2`, `ring`, `sha2`, and `subtle`, and validate protocol compliance using `oauth2` and `openidconnect` client crates in automated tests.
- **Rationale**: Existing Rust OAuth server crates lack Axum 0.8 + OIDC + PKCE S256 + refresh token reuse detection support.

## ADR-004: Multi-Tenant Logical Isolation
- **Decision**: Scope `applications`, `users`, `oauth_clients`, `roles`, `permissions`, `oauth_scopes`, `user_sessions`, and `audit_logs` by `tenant_id`.
- **Rationale**: Enables GlowWise and future applications/tenants to share one IAM deployment without cross-tenant data exposure.
