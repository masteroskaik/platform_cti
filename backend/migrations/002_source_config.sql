-- Paramètres par défaut des collecteurs (modifiables en base sans toucher au code)
UPDATE threat_sources
SET config = '{"lookback_days": 7, "max_window_days": 14, "max_pages": 10}'::jsonb
WHERE name = 'nvd';
