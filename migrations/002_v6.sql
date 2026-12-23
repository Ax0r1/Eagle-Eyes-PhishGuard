-- Eagle-Eyes PhishGuard v6 — jobs, certificates, visual refs, eval runs.
-- Apply after 001_postgres.sql. Requires pgvector (001 creates it).

CREATE TABLE IF NOT EXISTS schema_migrations (
    version     TEXT PRIMARY KEY,
    checksum    TEXT NOT NULL,          -- SHA-256 hex of the file applied
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------------- job queue
-- Durable record of async jobs; Redis is the transport, this is the ledger.
CREATE TABLE IF NOT EXISTS jobs (
    id              TEXT PRIMARY KEY,   -- uuid4 hex from app.jobs
    tenant_id       UUID REFERENCES tenants(id) ON DELETE CASCADE,
    org_id          TEXT NOT NULL DEFAULT 'default',
    type            TEXT NOT NULL CHECK (type IN ('analyse','feed_ingest','report')),
    status          TEXT NOT NULL DEFAULT 'queued'
                    CHECK (status IN ('queued','running','succeeded','failed','dead')),
    idempotency_key TEXT,
    payload         JSONB NOT NULL DEFAULT '{}'::jsonb,
    result          JSONB,
    error           TEXT,
    attempts        INTEGER NOT NULL DEFAULT 0,
    max_attempts    INTEGER NOT NULL DEFAULT 3,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_idempotency
    ON jobs(org_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_jobs_org_status ON jobs(org_id, status, created_at DESC);

-- ---------------------------------------------------------- certificates
-- TLS certificates observed for domains (threat-graph infrastructure nodes).
CREATE TABLE IF NOT EXISTS certificates (
    id            TEXT PRIMARY KEY,     -- 'certificate:<sha256 fingerprint>'
    tenant_id     UUID REFERENCES tenants(id) ON DELETE CASCADE,
    org_id        TEXT NOT NULL DEFAULT 'default',
    fingerprint   TEXT NOT NULL,        -- SHA-256 hex of DER
    subject       TEXT,
    issuer        TEXT,
    sans          JSONB NOT NULL DEFAULT '[]'::jsonb,
    not_before    TIMESTAMPTZ,
    not_after     TIMESTAMPTZ,
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    seen_count    INTEGER NOT NULL DEFAULT 1,
    metadata      JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_certs_org_fp ON certificates(org_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_certs_issuer ON certificates(issuer);

-- ------------------------------------------------------- visual references
-- Reference screenshots/logos for visual brand-impersonation comparison.
CREATE TABLE IF NOT EXISTS visual_refs (
    id            BIGSERIAL PRIMARY KEY,
    tenant_id     UUID REFERENCES tenants(id) ON DELETE CASCADE,
    org_id        TEXT NOT NULL DEFAULT 'default',
    brand         TEXT NOT NULL,
    kind          TEXT NOT NULL DEFAULT 'screenshot'
                  CHECK (kind IN ('screenshot','logo','login_page')),
    phash         TEXT,                 -- perceptual hash hex (aHash/dHash)
    dominant_colors JSONB NOT NULL DEFAULT '[]'::jsonb,
    embedding     vector(384),
    source        TEXT,                 -- provenance, never a live lure URL
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_visual_refs_org_brand
    ON visual_refs(org_id, brand);
CREATE INDEX IF NOT EXISTS idx_visual_refs_embedding_ivfflat
    ON visual_refs USING ivfflat (embedding vector_cosine_ops) WITH (lists = 100);

-- ------------------------------------------------------------ eval runs
-- Independent evaluation bookkeeping (dataset identity + honest metrics).
CREATE TABLE IF NOT EXISTS eval_runs (
    id            BIGSERIAL PRIMARY KEY,
    org_id        TEXT NOT NULL DEFAULT 'default',
    dataset_name  TEXT NOT NULL,
    dataset_hash  TEXT,                 -- SHA-256 of the case file evaluated
    split         TEXT,                 -- e.g. unseen / adversarial / campaign-separated
    cases         INTEGER NOT NULL DEFAULT 0,
    metrics       JSONB NOT NULL DEFAULT '{}'::jsonb,
    caveat        TEXT NOT NULL DEFAULT
        'Curated-set metrics are not a real-world accuracy claim.',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_eval_runs_dataset
    ON eval_runs(dataset_name, created_at DESC);
