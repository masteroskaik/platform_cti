"""AbuseIPDB : liste noire des adresses IP les plus signalées par la communauté."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import psycopg

from app.collectors.base import BaseConnector, CollectResult
from app.collectors.ioc_store import apply_retention, upsert_iocs
from app.ioc import normalize_ioc

API_URL = "https://api.abuseipdb.com/api/v2/blacklist"


def _dt(value: str | None) -> datetime | None:
    try:
        parsed = datetime.fromisoformat((value or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def parse_item(item: dict, retention_days: int) -> dict | None:
    normalized = normalize_ioc("ip", item.get("ipAddress"))
    if normalized is None:
        return None
    last_seen = _dt(item.get("lastReportedAt")) or datetime.now(timezone.utc)
    tags = ["abuseipdb"] + ([str(item["countryCode"]).lower()] if item.get("countryCode") else [])
    try:
        confidence = max(0, min(100, int(item.get("abuseConfidenceScore"))))
    except (TypeError, ValueError):
        confidence = 50
    return {"type": normalized[0], "value": normalized[1], "confidence": confidence, "threat_type": "abuse_report", "malware_family": None,
            "tags": tags, "first_seen": None, "last_seen": last_seen, "expires_at": last_seen + timedelta(days=retention_days)}


class AbuseIpdbConnector(BaseConnector):
    name = "abuseipdb"
    required_key = "abuseipdb_api_key"

    def run(self, conn: psycopg.Connection) -> CollectResult:
        key = self.settings.abuseipdb_api_key
        if not key:
            raise RuntimeError("ABUSEIPDB_API_KEY manquante : créez une clé gratuite sur abuseipdb.com et ajoutez-la à la configuration.")
        cfg = self.config
        data = self.get_json(API_URL, params={"confidenceMinimum": int(cfg.get("confidence_minimum", 90)), "limit": int(cfg.get("limit", 2000))},
                             headers={"Key": key, "Accept": "application/json"})
        items = data.get("data") or []
        retention = int(cfg.get("retention_days", 14))
        rows = [r for r in (parse_item(i, retention) for i in items if isinstance(i, dict)) if r]
        new, updated = upsert_iocs(conn, self.source["id"], rows, self.job_id)
        result = CollectResult(fetched=len(rows), new=new, updated=updated, details={"invalid_skipped": len(items) - len(rows), "generated_at": (data.get("meta") or {}).get("generatedAt")})
        result.details["retention"] = apply_retention(conn, self.source["id"], int(cfg.get("purge_days", 30)))
        return result
