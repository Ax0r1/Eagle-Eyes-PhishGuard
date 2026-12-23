-- Eagle-Eyes PhishGuard v5 — PostgreSQL + pgvector schema.
-- Apply:  psql "$PHISHGUARD_DATABASE_URL" -f migrations/001_postgres.sql
-- Requires PostgreSQL 14+ and the pgvector extension package.

CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------- tenants
CREATE TABLE IF NOT EXISTS tenants (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    retention_days INTEGER NOT NULL DEFAULT 365
);

CREATE TABLE IF NOT EXISTS api_keys (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    key_hash    TEXT NOT NULL UNIQUE,          -- SHA-256 hex, never plaintext
    role        TEXT NOT NULL CHECK (role IN ('viewer','analyst','admin')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id);

-- ------------------------------------------------------------------ cases
CREATE TABLE IF NOT EXISTS cases (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   UUID REFERENCES tenants(id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    channel     TEXT,
    verdict     TEXT NOT NULL,
    score       INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
    severity    TEXT,
    confidence  DOUBLE PRECISION,
    summary     TEXT,
    report      JSONB NOT NULL,
    embedding   vector(384)                    -- case-summary embedding
);
CREATE INDEX IF NOT EXISTS idx_cases_tenant_time
    ON cases(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_cases_verdict ON cases(verdict);
-- Approximate nearest-neighbour over case embeddings (cosine).
CREATE INDEX IF NOT EXISTS idx_cases_embedding_ivfflat
    ON cases USING ivfflat (embedding vector_cosine_ops) WITH (lists = 100);

-- ------------------------------------------------------------ threat graph
CREATE TABLE IF NOT EXISTS graph_nodes (
    id          TEXT PRIMARY KEY,              -- "<type>:<value>"
    tenant_id   UUID REFERENCES tenants(id) ON DELETE CASCADE,
    type        TEXT NOT NULL,
    value       TEXT NOT NULL,
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    seen_count  INTEGER NOT NULL DEFAULT 1,
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    embedding   vector(384)
);
CREATE INDEX IF NOT EXISTS idx_nodes_type_value ON graph_nodes(type, value);
CREATE INDEX IF NOT EXISTS idx_nodes_embedding_ivfflat
    ON graph_nodes USING ivfflat (embedding vector_cosine_ops) WITH (lists = 100);

CREATE TABLE IF NOT EXISTS graph_edges (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   UUID REFERENCES tenants(id) ON DELETE CASCADE,
    source_id   TEXT NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    target_id   TEXT NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    relation    TEXT NOT NULL,
    confidence  DOUBLE PRECISION NOT NULL DEFAULT 0.8,
    provenance  TEXT,
    case_id     BIGINT REFERENCES cases(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_edges_source ON graph_edges(source_id);
CREATE INDEX IF NOT EXISTS idx_edges_target ON graph_edges(target_id);
CREATE INDEX IF NOT EXISTS idx_edges_case ON graph_edges(case_id);

-- Campaign correlation: case pairs sharing a strong indicator node
-- (domain/ip/phone/hash/email/url) inside a time window. A shared
-- indicator is correlation evidence, NOT proof of a shared actor.
CREATE OR REPLACE VIEW campaign_case_pairs AS
SELECT e1.case_id AS case_a, e2.case_id AS case_b,
       n.type AS shared_type, n.value AS shared_value,
       COUNT(*) AS shared_indicators
FROM graph_edges e1
JOIN graph_edges e2
  ON e1.target_id = e2.target_id AND e1.case_id < e2.case_id
JOIN graph_nodes n ON n.id = e1.target_id
WHERE n.type IN ('domain','ip','phone','hash','email','url')
  AND e1.case_id IS NOT NULL AND e2.case_id IS NOT NULL
GROUP BY e1.case_id, e2.case_id, n.type, n.value;

-- ------------------------------------------------------- threat indicators
CREATE TABLE IF NOT EXISTS ti_indicators (
    key         TEXT PRIMARY KEY,              -- "<type>:<value>"
    type        TEXT NOT NULL,
    value       TEXT NOT NULL,
    source      TEXT NOT NULL,
    confidence  DOUBLE PRECISION NOT NULL DEFAULT 0.8,
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ,
    tags        JSONB NOT NULL DEFAULT '[]'::jsonb,
    seen_count  INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_ti_type_value ON ti_indicators(type, value);
CREATE INDEX IF NOT EXISTS idx_ti_expiry ON ti_indicators(expires_at);

CREATE TABLE IF NOT EXISTS ti_history (
    id          BIGSERIAL PRIMARY KEY,
    key         TEXT NOT NULL,
    event       TEXT NOT NULL,
    source      TEXT NOT NULL,
    confidence  DOUBLE PRECISION,
    at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    detail      TEXT
);
CREATE INDEX IF NOT EXISTS idx_ti_history_key ON ti_history(key, at DESC);

-- ------------------------------------------------------------------- audit
CREATE TABLE IF NOT EXISTS audit_log (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   UUID REFERENCES tenants(id) ON DELETE SET NULL,
    actor       TEXT,
    action      TEXT NOT NULL,
    detail      JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash   TEXT,
    entry_hash  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
