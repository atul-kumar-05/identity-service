-- 21. Security Audit Logs
CREATE TABLE audit_logs (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  UUID REFERENCES tenants(id) ON DELETE SET NULL,
    actor_id   UUID,
    actor_type TEXT NOT NULL, -- 'user', 'client', 'system'
    event_type TEXT NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    metadata   JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_logs_tenant_time ON audit_logs (tenant_id, created_at DESC);
CREATE INDEX idx_audit_logs_actor ON audit_logs (actor_id);
CREATE INDEX idx_audit_logs_event ON audit_logs (event_type, created_at DESC);
