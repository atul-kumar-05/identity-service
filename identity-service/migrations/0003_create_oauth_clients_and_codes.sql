-- 9. Roles (tenant-scoped)
CREATE TABLE roles (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT,
    is_system   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, name)
);

-- 10. Permissions (tenant-scoped)
CREATE TABLE permissions (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, name)
);

-- 11. Role <-> Permission mapping
CREATE TABLE role_permissions (
    role_id       UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (role_id, permission_id)
);

-- 12. User <-> Role mapping
CREATE TABLE user_roles (
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id     UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, role_id)
);

-- 13. OAuth Scopes (tenant-scoped)
CREATE TABLE oauth_scopes (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT,
    is_default  BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, name)
);

-- Seed default tenant roles, permissions, and standard OIDC scopes
INSERT INTO roles (tenant_id, name, description, is_system) VALUES
    ('00000000-0000-0000-0000-000000000001', 'SUPER_ADMIN', 'Full identity platform administrator', TRUE),
    ('00000000-0000-0000-0000-000000000001', 'ADMIN', 'Tenant administrator', TRUE),
    ('00000000-0000-0000-0000-000000000001', 'USER', 'Standard authenticated user', TRUE),
    ('00000000-0000-0000-0000-000000000001', 'SERVICE', 'Machine-to-machine service account', TRUE);

INSERT INTO permissions (tenant_id, name, description) VALUES
    ('00000000-0000-0000-0000-000000000001', 'user:read', 'Read user accounts'),
    ('00000000-0000-0000-0000-000000000001', 'user:update', 'Update user accounts'),
    ('00000000-0000-0000-0000-000000000001', 'user:delete', 'Deactivate or delete user accounts'),
    ('00000000-0000-0000-0000-000000000001', 'client:manage', 'Manage OAuth 2.0 clients'),
    ('00000000-0000-0000-0000-000000000001', 'role:manage', 'Manage roles and permissions'),
    ('00000000-0000-0000-0000-000000000001', 'key:manage', 'Manage signing key metadata and rotation'),
    ('00000000-0000-0000-0000-000000000001', 'audit:read', 'Read security audit logs');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.tenant_id = r.tenant_id
WHERE r.name = 'SUPER_ADMIN';

INSERT INTO oauth_scopes (tenant_id, name, description, is_default) VALUES
    ('00000000-0000-0000-0000-000000000001', 'openid', 'OpenID Connect subject identifier', TRUE),
    ('00000000-0000-0000-0000-000000000001', 'profile', 'User profile claims', TRUE),
    ('00000000-0000-0000-0000-000000000001', 'email', 'User email claims', TRUE),
    ('00000000-0000-0000-0000-000000000001', 'offline_access', 'Issue refresh tokens', FALSE);
