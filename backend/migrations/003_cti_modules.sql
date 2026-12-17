-- 003 : modules CTI (IOC, corrélation, alertes, démo)

-- Un malware = un nom (insensible à la casse), partagé entre MITRE ATT&CK et les flux d'IOC
CREATE UNIQUE INDEX idx_malwares_name_lower ON malwares (lower(name));

-- Marquage des données de démonstration (pour les retirer proprement)
ALTER TABLE iocs            ADD COLUMN is_demo BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE internal_assets ADD COLUMN is_demo BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE security_events ADD COLUMN is_demo BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE alerts          ADD COLUMN is_demo BOOLEAN NOT NULL DEFAULT FALSE;

-- Alertes : clé de déduplication et contexte détaillé
ALTER TABLE alerts ADD COLUMN dedup_key TEXT;
ALTER TABLE alerts ADD COLUMN details JSONB NOT NULL DEFAULT '{}'::jsonb;
CREATE UNIQUE INDEX idx_alerts_dedup ON alerts (dedup_key) WHERE dedup_key IS NOT NULL;

CREATE INDEX idx_events_dst_ip ON security_events (dst_ip);
CREATE INDEX idx_vuln_norm ON vulnerabilities (
    regexp_replace(lower(coalesce(vendor, '')),  '[^a-z0-9]', '', 'g'),
    regexp_replace(lower(coalesce(product, '')), '[^a-z0-9]', '', 'g')
);

-- Règles d'alerte configurables
CREATE TABLE alert_rules (
    code        TEXT PRIMARY KEY,
    label       TEXT NOT NULL,
    description TEXT,
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    min_score   SMALLINT NOT NULL DEFAULT 0 CHECK (min_score BETWEEN 0 AND 100)
);
INSERT INTO alert_rules (code, label, description, enabled, min_score) VALUES
    ('kev_on_asset',  'CVE exploitée sur un actif',
     'Une CVE du catalogue CISA KEV correspond à un logiciel installé sur un actif inventorié.', TRUE, 0),
    ('ioc_in_logs',   'Indicateur détecté dans les journaux',
     'Un indicateur actif (IP, domaine, URL) correspond exactement à un événement interne.', TRUE, 0),
    ('vuln_on_asset', 'Vulnérabilité à score élevé sur un actif',
     'Une CVE non KEV dont le score de risque dépasse le seuil affecte un actif inventorié.', TRUE, 60);

-- Sources internes (jamais collectées automatiquement)
INSERT INTO threat_sources (name, kind, base_url, reliability, enabled) VALUES
    ('demo',        'community', NULL, 50, FALSE),
    ('stix_import', 'community', NULL, 50, FALSE);

-- Paramètres de collecte, rétention et quotas quotidiens conservateurs
UPDATE threat_sources SET daily_quota = 500, config = config || '{"requests_note": "NVD : 5 req/30 s sans cle, 50 avec"}'::jsonb WHERE name = 'nvd';
UPDATE threat_sources SET daily_quota = 50  WHERE name = 'cisa_kev';
UPDATE threat_sources SET daily_quota = 20  WHERE name = 'mitre_attack';
UPDATE threat_sources SET daily_quota = 100, config = '{"days": 1, "retention_days": 90, "purge_days": 90}'::jsonb WHERE name = 'threatfox';
UPDATE threat_sources SET daily_quota = 100, config = '{"limit": 1000, "retention_days": 30, "purge_days": 60}'::jsonb WHERE name = 'urlhaus';
