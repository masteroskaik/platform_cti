"""ThreatFox (abuse.ch) : indicateurs récents liés à des familles de malwares."""
from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone

import psycopg

from app.collectors.base import BaseConnector, CollectResult
from app.collectors.ioc_store import apply_retention, link_malware_families, parse_abusech_datetime, upsert_iocs
from app.ioc import normalize_ioc

API_URL = "https://threatfox-api.abuse.ch/api/v1/"


def parse_threatfox_item(item: dict, retention_days: int) -> dict | None:
    normalized = normalize_ioc(item.get("ioc_type"), item.get("ioc"))
    if normalized is None:
        return None
    first_seen = parse_abusech_datetime(item.get("first_seen")) or datetime.now(timezone.utc)
    last_seen = parse_abusech_datetime(item.get("last_seen")) or first_seen
    malware = (item.get("malware_printable") or "").strip()
    if malware.lower() in ("", "unknown malware", "unknown"):
        malware = None
    try:
        confidence = max(0, min(100, int(item.get("confidence_level"))))
    except (TypeError, ValueError):
        confidence = 50
    tags = [str(t).lower()[:40] for t in (item.get("tags") or [])][:15]
    return {
        "type": normalized[0], "value": normalized[1], "confidence": confidence,
        "threat_type": item.get("threat_type"), "malware_family": malware, "tags": tags,
        "first_seen": first_seen, "last_seen": last_seen, "expires_at": last_seen + timedelta(days=retention_days),
    }


class ThreatFoxConnector(BaseConnector):
    name = "threatfox"
    required_key = "abusech_auth_key"

    def run(self, conn: psycopg.Connection) -> CollectResult:
        key = self.settings.abusech_auth_key
        if not key:
            raise RuntimeError("ABUSECH_AUTH_KEY manquante : créez une clé gratuite sur auth.abuse.ch et ajoutez-la à la configuration.")
        retention = int(self.config.get("retention_days", 90))

        # Incrémental : on demande les jours écoulés depuis le dernier succès (l'API accepte 1 à 7 jours).
        days = int(self.config.get("days", 1))
        last = self.source.get("last_success_at")
        if last:
            days = math.ceil((datetime.now(timezone.utc) - last).total_seconds() / 86400) + 0
        days = max(1, min(7, days))

        data = self.request_json("POST", API_URL, headers={"Auth-Key": key}, json={"query": "get_iocs", "days": days})
        status = data.get("query_status")
        result = CollectResult(details={"days_requested": days, "query_status": status})
        if status == "no_result":
            return result
        if status != "ok":
            raise RuntimeError(f"ThreatFox a refusé la requête (query_status={status}).")

        items = data.get("data") or []
        rows = [r for r in (parse_threatfox_item(i, retention) for i in items if isinstance(i, dict)) if r]
        result.details["invalid_skipped"] = len(items) - len(rows)
        new, updated = upsert_iocs(conn, self.source["id"], rows, self.job_id)
        link_malware_families(conn, self.source["id"], self.job_id)
        result.fetched, result.new, result.updated = len(rows), new, updated
        result.details["retention"] = apply_retention(conn, self.source["id"], int(self.config.get("purge_days", 90)))
        return result
