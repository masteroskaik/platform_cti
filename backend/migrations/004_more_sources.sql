-- 004 : sources communautaires complémentaires (AbuseIPDB, AlienVault OTX, flux MISP/CIRCL)
INSERT INTO threat_sources (name, kind, base_url, reliability, enabled, daily_quota, config) VALUES
    ('misp_circl', 'community', 'https://www.circl.lu/doc/misp/feed-osint/', 65, TRUE, 100,
     '{"max_events": 15, "max_iocs": 3000, "retention_days": 60, "purge_days": 60}')
ON CONFLICT (name) DO NOTHING;

UPDATE threat_sources SET enabled = TRUE, daily_quota = 50, reliability = 60,
    config = '{"confidence_minimum": 90, "limit": 2000, "retention_days": 14, "purge_days": 30}'
WHERE name = 'abuseipdb';

UPDATE threat_sources SET enabled = TRUE, daily_quota = 100, reliability = 60,
    config = '{"limit": 50, "max_pages": 4, "lookback_days": 7, "retention_days": 60, "purge_days": 60}'
WHERE name = 'alienvault_otx';
