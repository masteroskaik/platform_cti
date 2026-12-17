"""URLhaus (abuse.ch) : URLs de distribution de malwares récemment signalées."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import psycopg

from app.collectors.base import BaseConnector, CollectResult
from app.collectors.ioc_store import apply_retention, parse_abusech_datetime, upsert_iocs
from app.ioc import normalize_ioc

API_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{limit}/"


def parse_urlhaus_item(item: dict, retention_days: int) -> dict | None:
    normalized = normalize_ioc("url", item.get("url"))
    if normalized is None:
        return None
    online = (item.get("url_status") or "").lower() == "online"
    first_seen = parse_abusech_datetime(item.get("date_added")) or datetime.now(timezone.utc)
    last_seen = parse_abusech_datetime(item.get("last_online")) or first_seen
    # Une URL déjà hors ligne est moins utile : confiance réduite et expiration plus rapide.
    ttl = retention_days if online else min(retention_days, 14)
    tags = [str(t).lower()[:40] for t in (item.get("tags") or [])][:15]
    return {
        "type": "url", "value": normalized[1], "confidence": 80 if online else 45,
        "threat_type": item.get("threat") or "malware_download", "malware_family": None, "tags": tags,
        "first_seen": first_seen, "last_seen": last_seen, "expires_at": last_seen + timedelta(days=ttl),
    }


class UrlhausConnector(BaseConnector):
    name = "urlhaus"
    required_key = "abusech_auth_key"

    def run(self, conn: psycopg.Connection) -> CollectResult:
        key = self.settings.abusech_auth_key
        if not key:
            raise RuntimeError("ABUSECH_AUTH_KEY manquante : créez une clé gratuite sur auth.abuse.ch et ajoutez-la à la configuration.")
        limit = max(1, min(1000, int(self.config.get("limit", 1000))))
        data = self.get_json(API_URL.format(limit=limit), headers={"Auth-Key": key})
        status = data.get("query_status")
        result = CollectResult(details={"query_status": status})
        if status == "no_results":
            return result
        if status != "ok":
            raise RuntimeError(f"URLhaus a refusé la requête (query_status={status}).")

        items = data.get("urls") or []
        retention = int(self.config.get("retention_days", 30))
        rows = [r for r in (parse_urlhaus_item(i, retention) for i in items if isinstance(i, dict)) if r]
        result.details["invalid_skipped"] = len(items) - len(rows)
        new, updated = upsert_iocs(conn, self.source["id"], rows, self.job_id)
        result.fetched, result.new, result.updated = len(rows), new, updated
        result.details["retention"] = apply_retention(conn, self.source["id"], int(self.config.get("purge_days", 60)))
        return result
