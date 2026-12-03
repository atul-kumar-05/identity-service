-- 18. User Sessions (active sessions, IP/UA, device logout)
CREATE TABLE user_sessions (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip_address  TEXT,
    user_agent  TEXT,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_user_sessions_user ON user_sessions (user_id, revoked_at);

-- 19. Refresh Tokens (SHA-256 hashed, family_id for rotation & reuse detection)
CREATE TABLE refresh_tokens (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    session_id UUID REFERENCES user_sessions(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    family_id  UUID NOT NULL,
    parent_id  UUID REFERENCES refresh_tokens(id) ON DELETE SET NULL,
    user_id    UUID REFERENCES users(id) ON DELETE CASCADE,
    client_id  TEXT NOT NULL,
    scope      TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_refresh_tokens_family ON refresh_tokens (family_id);
CREATE INDEX idx_refresh_tokens_user ON refresh_tokens (user_id);

-- 20. Signing Keys Metadata ONLY (private keys are NEVER stored in PostgreSQL)
CREATE TYPE signing_key_status AS ENUM (
    'active',
    'retiring',
    'revoked'
);

CREATE TABLE signing_keys_metadata (
    kid            TEXT PRIMARY KEY,
    algorithm      TEXT NOT NULL DEFAULT 'RS256',
    public_key_pem TEXT NOT NULL,
    key_backend    TEXT NOT NULL DEFAULT 'local_vault', -- 'local_vault' | 'aws_kms'
    key_ref        TEXT NOT NULL,                       -- file path or KMS Key ARN
    status         signing_key_status NOT NULL DEFAULT 'active',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at     TIMESTAMPTZ
);

CREATE INDEX idx_signing_keys_status ON signing_keys_metadata (status);
