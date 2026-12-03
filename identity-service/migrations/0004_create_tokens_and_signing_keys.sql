CREATE TYPE oauth_client_type AS ENUM (
    'public',
    'confidential'
);

-- 14. OAuth Clients (tenant & optional application scoped)
CREATE TABLE oauth_clients (
    id                       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    application_id           UUID REFERENCES applications(id) ON DELETE SET NULL,
    client_id                TEXT NOT NULL UNIQUE,
    client_secret_hash       TEXT,
    client_type              oauth_client_type NOT NULL,
    name                     TEXT NOT NULL,
    allowed_grants           TEXT[] NOT NULL DEFAULT '{}',
    allowed_audiences        TEXT[] NOT NULL DEFAULT '{}',
    access_token_ttl_seconds INT,
    refresh_token_ttl_seconds INT,
    is_active                BOOLEAN NOT NULL DEFAULT TRUE,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_confidential_secret CHECK (
        (client_type = 'confidential' AND client_secret_hash IS NOT NULL)
        OR (client_type = 'public')
    )
);

CREATE INDEX idx_oauth_clients_tenant ON oauth_clients (tenant_id);

-- 15. OAuth Redirect URIs (normalized)
CREATE TABLE oauth_redirect_uris (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id  UUID NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    uri        TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (client_id, uri)
);

-- 16. Client <-> Scope mapping
CREATE TABLE client_scopes (
    client_id  UUID NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    scope_id   UUID NOT NULL REFERENCES oauth_scopes(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (client_id, scope_id)
);

-- Client <-> Role mapping for M2M client_credentials grants
CREATE TABLE client_roles (
    client_id   UUID NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    role_id     UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (client_id, role_id)
);

-- 17. Authorization Codes (SHA-256 hashed, single-use, short-lived)
CREATE TABLE authorization_codes (
    code_hash             TEXT PRIMARY KEY,
    tenant_id             UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    client_id             TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    user_id               UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redirect_uri          TEXT NOT NULL,
    scope                 TEXT NOT NULL,
    code_challenge        TEXT,
    code_challenge_method TEXT,
    nonce                 TEXT,
    auth_time             TIMESTAMPTZ NOT NULL,
    expires_at            TIMESTAMPTZ NOT NULL,
    consumed_at           TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_auth_codes_expires ON authorization_codes (expires_at);
