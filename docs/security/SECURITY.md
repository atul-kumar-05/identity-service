# Security & Production Readiness Checklist

## Implemented Controls
- **Argon2id** password and confidential client secret hashing (OWASP baseline parameters).
- **Zero plaintext secrets** in PostgreSQL: refresh tokens, authorization codes, email verification tokens, and password reset tokens are SHA-256 hashed before storage.
- **External Private Key Store**: Private RS256 keys are AES-256-GCM envelope-encrypted outside PostgreSQL (`LocalEncryptedKeyStore`), with only public key metadata stored in `signing_keys_metadata`.
- **Refresh Token Rotation & Reuse Detection**: Token families (`family_id`) automatically revoke all tokens and the linked session if a used refresh token is replayed.
- **PKCE S256** required for public clients; `implicit` and `password` grants explicitly disallowed.
- **Algorithm Allowlist**: Both `identity-service` and all SDKs (`sdks/rust`, `sdks/python`, `sdks/java`) enforce `RS256` explicitly.

## Remaining Requirements Before Production Deployment
1. **External Key Management**: Replace `LocalEncryptedKeyStore` with an AWS KMS / Secrets Manager backend so the KEK/private keys never reside on container ephemeral/local disks.
2. **Distributed Rate Limiting**: Connect Redis (`REDIS_URL`) to tower/Axum middleware for distributed brute-force & `/oauth2/token` rate limiting.
3. **TLS Termination**: Deploy behind an HTTPS-enforcing ALB / reverse proxy with HSTS and secure cookie flags.
4. **Security Audit**: Conduct an independent penetration test and `cargo audit` dependency scan prior to production traffic.
