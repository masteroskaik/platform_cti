-- ============================================================
-- 001_init.sql : schema initial de la plateforme CTI (J1)
-- ============================================================
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- ---------- RBAC ----------
CREATE TABLE roles (
    id          SMALLINT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    label       TEXT NOT NULL,
    description TEXT
);

INSERT INTO roles (id, name, label, description) VALUES
    (1, 'admin',       'Administrateur',               'Gere les utilisateurs, les sources et la configuration'),
    (2, 'cti_analyst', 'Analyste CTI',                 'Collecte, enrichit, correle et exporte le renseignement'),
    (3, 'soc_analyst', 'Analyste SOC',                 'Traite les alertes et investigue les evenements'),
    (4, 'ciso',        'Responsable securite (RSSI)',  'Consulte les tableaux de bord et les rapports');

CREATE TABLE users (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email         TEXT NOT NULL,
    full_name     TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role_id       SMALLINT NOT NULL REFERENCES roles(id),
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX idx_users_email_lower ON users (lower(email));

-- ---------- Sources et collectes ----------
CREATE TABLE threat_sources (
    id              SMALLINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    kind            TEXT NOT NULL CHECK (kind IN ('vulnerability','ioc','framework','reputation','community')),
    base_url        TEXT,
    reliability     SMALLINT NOT NULL DEFAULT 50 CHECK (reliability BETWEEN 0 AND 100),
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    daily_quota     INTEGER,
    requests_today  INTEGER NOT NULL DEFAULT 0,
    quota_reset_at  TIMESTAMPTZ,
    config          JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_success_at TIMESTAMPTZ,
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO threat_sources (name, kind, base_url, reliability, enabled) VALUES
    ('nvd',            'vulnerability', 'https://services.nvd.nist.gov/rest/json/cves/2.0', 90, TRUE),
    ('cisa_kev',       'vulnerability', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 95, TRUE),
    ('mitre_attack',   'framework',     'https://github.com/mitre-attack/attack-stix-data', 95, TRUE),
    ('threatfox',      'ioc',           'https://threatfox-api.abuse.ch/api/v1/', 70, TRUE),
    ('urlhaus',        'ioc',           'https://urlhaus-api.abuse.ch/v1/', 70, TRUE),
    ('abuseipdb',      'reputation',    'https://api.abuseipdb.com/api/v2', 60, FALSE),
    ('alienvault_otx', 'community',     'https://otx.alienvault.com/api/v1', 55, FALSE);

CREATE TABLE collection_jobs (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_id     SMALLINT NOT NULL REFERENCES threat_sources(id),
    trigger_type  TEXT NOT NULL DEFAULT 'manual' CHECK (trigger_type IN ('schedule','manual','api')),
    triggered_by  BIGINT REFERENCES users(id) ON DELETE SET NULL,
    status        TEXT NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending','running','success','partial','failed','quota_exceeded')),
    started_at    TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ,
    items_fetched INTEGER NOT NULL DEFAULT 0,
    items_new     INTEGER NOT NULL DEFAULT 0,
    items_updated INTEGER NOT NULL DEFAULT 0,
    error         TEXT,
    details       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_jobs_source_created ON collection_jobs (source_id, created_at DESC);

-- ---------- Renseignement ----------
CREATE TABLE iocs (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    type           TEXT NOT NULL CHECK (type IN ('ipv4','ipv6','domain','url','md5','sha1','sha256','email')),
    value          TEXT NOT NULL,
    source_id      SMALLINT NOT NULL REFERENCES threat_sources(id),
    confidence     SMALLINT NOT NULL DEFAULT 50 CHECK (confidence BETWEEN 0 AND 100),
    status         TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','expired','false_positive')),
    threat_type    TEXT,
    malware_family TEXT,
    tags           TEXT[] NOT NULL DEFAULT '{}',
    first_seen     TIMESTAMPTZ,
    last_seen      TIMESTAMPTZ,
    collected_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ,
    job_id         BIGINT REFERENCES collection_jobs(id) ON DELETE SET NULL,
    raw            JSONB,
    UNIQUE (type, value, source_id)
);
CREATE INDEX idx_iocs_value_trgm ON iocs USING gin (value gin_trgm_ops);
CREATE INDEX idx_iocs_status_last_seen ON iocs (status, last_seen DESC);
CREATE INDEX idx_iocs_malware ON iocs (malware_family);

CREATE TABLE vulnerabilities (
    id                 BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id             TEXT NOT NULL UNIQUE,
    description        TEXT,
    cvss_score         NUMERIC(3,1) CHECK (cvss_score BETWEEN 0 AND 10),
    cvss_vector        TEXT,
    severity           TEXT CHECK (severity IN ('none','low','medium','high','critical')),
    published_at       TIMESTAMPTZ,
    modified_at        TIMESTAMPTZ,
    vendor             TEXT,
    product            TEXT,
    affected           JSONB NOT NULL DEFAULT '[]'::jsonb,
    references_urls    JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_kev             BOOLEAN NOT NULL DEFAULT FALSE,
    kev_added_at       DATE,
    kev_due_date       DATE,
    kev_ransomware_use BOOLEAN,
    source_id          SMALLINT REFERENCES threat_sources(id),
    raw                JSONB,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_vuln_kev ON vulnerabilities (is_kev) WHERE is_kev;
CREATE INDEX idx_vuln_cvss ON vulnerabilities (cvss_score DESC);
CREATE INDEX idx_vuln_product_trgm ON vulnerabilities USING gin ((coalesce(vendor,'') || ' ' || coalesce(product,'')) gin_trgm_ops);

CREATE TABLE attack_techniques (
    id               BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    technique_id     TEXT NOT NULL,
    name             TEXT NOT NULL,
    description      TEXT,
    tactics          TEXT[] NOT NULL DEFAULT '{}',
    is_subtechnique  BOOLEAN NOT NULL DEFAULT FALSE,
    stix_id          TEXT,
    attack_version   TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (technique_id, attack_version)
);

CREATE TABLE threat_actors (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name        TEXT NOT NULL,
    aliases     TEXT[] NOT NULL DEFAULT '{}',
    description TEXT,
    stix_id     TEXT UNIQUE,
    source_id   SMALLINT REFERENCES threat_sources(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE malwares (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name         TEXT NOT NULL,
    aliases      TEXT[] NOT NULL DEFAULT '{}',
    malware_type TEXT,
    description  TEXT,
    stix_id      TEXT UNIQUE,
    source_id    SMALLINT REFERENCES threat_sources(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE campaigns (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT,
    first_seen  TIMESTAMPTZ,
    last_seen   TIMESTAMPTZ,
    stix_id     TEXT UNIQUE,
    source_id   SMALLINT REFERENCES threat_sources(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Relations entre entites (graphe de menaces). Chaque relation est justifiee.
CREATE TABLE ioc_relationships (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    from_type     TEXT NOT NULL CHECK (from_type IN ('ioc','vulnerability','malware','threat_actor','campaign','technique','asset','event')),
    from_id       BIGINT NOT NULL,
    to_type       TEXT NOT NULL CHECK (to_type   IN ('ioc','vulnerability','malware','threat_actor','campaign','technique','asset','event')),
    to_id         BIGINT NOT NULL,
    relation_type TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'suspected' CHECK (status IN ('confirmed','suspected')),
    confidence    SMALLINT NOT NULL DEFAULT 50 CHECK (confidence BETWEEN 0 AND 100),
    justification TEXT NOT NULL,
    source_id     SMALLINT REFERENCES threat_sources(id),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (from_type, from_id, to_type, to_id, relation_type)
);
CREATE INDEX idx_rel_from ON ioc_relationships (from_type, from_id);
CREATE INDEX idx_rel_to   ON ioc_relationships (to_type, to_id);

CREATE TABLE enrichments (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ioc_id     BIGINT NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    provider   TEXT NOT NULL,
    data       JSONB NOT NULL DEFAULT '{}'::jsonb,
    limits     TEXT,
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (ioc_id, provider)
);

CREATE TABLE threat_scores (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    entity_type       TEXT NOT NULL CHECK (entity_type IN ('ioc','vulnerability','asset','alert')),
    entity_id         BIGINT NOT NULL,
    score             NUMERIC(5,2) NOT NULL CHECK (score BETWEEN 0 AND 100),
    factors           JSONB NOT NULL DEFAULT '{}'::jsonb,
    algorithm_version TEXT NOT NULL DEFAULT 'v1',
    computed_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_type, entity_id)
);

-- ---------- Contexte interne (SOC) ----------
CREATE TABLE internal_assets (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    hostname    TEXT NOT NULL UNIQUE,
    ip_address  INET,
    os_name     TEXT,
    os_version  TEXT,
    services    JSONB NOT NULL DEFAULT '[]'::jsonb,
    software    JSONB NOT NULL DEFAULT '[]'::jsonb,
    criticality SMALLINT NOT NULL DEFAULT 3 CHECK (criticality BETWEEN 1 AND 5),
    is_exposed  BOOLEAN NOT NULL DEFAULT FALSE,
    owner       TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE security_events (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    asset_id    BIGINT REFERENCES internal_assets(id) ON DELETE SET NULL,
    event_time  TIMESTAMPTZ NOT NULL,
    log_type    TEXT NOT NULL DEFAULT 'other'
                CHECK (log_type IN ('auth','web','host_alert','network_alert','firewall','other')),
    src_ip      INET,
    dst_ip      INET,
    username    TEXT,
    url         TEXT,
    message     TEXT,
    raw         JSONB,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_events_time ON security_events (event_time DESC);
CREATE INDEX idx_events_src_ip ON security_events (src_ip);
CREATE INDEX idx_events_asset ON security_events (asset_id);

CREATE TABLE alerts (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    title           TEXT NOT NULL,
    description     TEXT,
    alert_type      TEXT,
    severity        TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
    status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','resolved','false_positive')),
    entity_type     TEXT,
    entity_id       BIGINT,
    asset_id        BIGINT REFERENCES internal_assets(id) ON DELETE SET NULL,
    event_id        BIGINT REFERENCES security_events(id) ON DELETE SET NULL,
    score           NUMERIC(5,2) CHECK (score BETWEEN 0 AND 100),
    recommendations JSONB NOT NULL DEFAULT '[]'::jsonb,
    assigned_to     BIGINT REFERENCES users(id) ON DELETE SET NULL,
    thehive_case_id TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_alerts_status_sev ON alerts (status, severity, created_at DESC);

CREATE TABLE investigations (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title       TEXT NOT NULL,
    description TEXT,
    query       JSONB NOT NULL DEFAULT '{}'::jsonb,
    findings    JSONB NOT NULL DEFAULT '[]'::jsonb,
    status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE intelligence_reports (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    author_id     BIGINT REFERENCES users(id) ON DELETE SET NULL,
    title         TEXT NOT NULL,
    report_type   TEXT NOT NULL DEFAULT 'custom',
    format        TEXT NOT NULL DEFAULT 'pdf' CHECK (format IN ('pdf','docx','stix','json')),
    content       JSONB NOT NULL DEFAULT '{}'::jsonb,
    cited_sources JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_logs (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id       BIGINT REFERENCES users(id) ON DELETE SET NULL,
    action        TEXT NOT NULL,
    resource_type TEXT,
    resource_id   TEXT,
    ip_address    INET,
    user_agent    TEXT,
    details       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_created ON audit_logs (created_at DESC);
CREATE INDEX idx_audit_user ON audit_logs (user_id, created_at DESC);

-- ---------- Base de connaissances (RAG) ----------
-- La dimension du vecteur (1024) correspond a EMBEDDING_DIM. Si tu changes de
-- modele d'embeddings avec une autre dimension, il faut une nouvelle migration.
CREATE TABLE knowledge_chunks (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    entity_type TEXT NOT NULL,
    entity_id   BIGINT NOT NULL,
    chunk_index INTEGER NOT NULL DEFAULT 0,
    ref         TEXT NOT NULL,
    source_id   SMALLINT REFERENCES threat_sources(id),
    content     TEXT NOT NULL,
    content_tsv TSVECTOR GENERATED ALWAYS AS (to_tsvector('simple', content)) STORED,
    embedding   vector(1024),
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (entity_type, entity_id, chunk_index)
);
CREATE INDEX idx_chunks_tsv ON knowledge_chunks USING gin (content_tsv);
CREATE INDEX idx_chunks_embedding ON knowledge_chunks USING hnsw (embedding vector_cosine_ops);
