"""AlienVault OTX : indicateurs des « pulses » auxquels le compte est abonné."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import psycopg

from app.collectors.base import BaseConnector, CollectResult
from app.collectors.ioc_store import apply_retention, link_malware_families, upsert_iocs
from app.ioc import normalize_ioc

API_URL = "https://otx.alienvault.com/api/v1/pulses/subscribed"
TYPES = {"ipv4": "ipv4", "ipv6": "ipv6", "domain": "domain", "hostname": "domain", "url": "url", "uri": "url",
         "filehash-md5": "md5", "filehash-sha1": "sha1", "filehash-sha256": "sha256", "email": "email"}


def _dt(value: str | None) -> datetime | None:
    try:
        parsed = datetime.fromisoformat((value or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def parse_pulse(pulse: dict, retention_days: int) -> list[dict]:
    families = [m.get("display_name") if isinstance(m, dict) else m for m in pulse.get("malware_families") or []]
    family = next((str(f) for f in families if f), None)
    tags = [str(t).lower()[:40] for t in (pulse.get("tags") or [])][:10]
    if pulse.get("adversary"):
        tags.append(str(pulse["adversary"]).lower()[:40])
    pulse_created = _dt(pulse.get("created")) or datetime.now(timezone.utc)
    rows = []
    for ind in pulse.get("indicators") or []:
        kind = TYPES.get(str(ind.get("type", "")).lower())
        if not kind or ind.get("is_active") in (0, False):
            continue
        normalized = normalize_ioc(kind, ind.get("indicator"))
        if normalized is None:
            continue
        seen = _dt(ind.get("created")) or pulse_created
        expiry = _dt(ind.get("expiration")) or (seen + timedelta(days=retention_days))
        rows.append({"type": normalized[0], "value": normalized[1], "confidence": 55, "threat_type": None, "malware_family": family, "tags": tags,
                     "first_seen": seen, "last_seen": _dt(pulse.get("modified")) or seen, "expires_at": expiry})
    return rows


class OtxConnector(BaseConnector):
    name = "alienvault_otx"
    required_key = "otx_api_key"

    def run(self, conn: psycopg.Connection) -> CollectResult:
        key = self.settings.otx_api_key
        if not key:
            raise RuntimeError("OTX_API_KEY manquante : créez un compte gratuit sur otx.alienvault.com, abonnez-vous à des pulses, puis ajoutez la clé à la configuration.")
        cfg = self.config
        last = self.source.get("last_success_at")
        since = last - timedelta(hours=1) if last else datetime.now(timezone.utc) - timedelta(days=int(cfg.get("lookback_days", 7)))
        limit, max_pages = int(cfg.get("limit", 50)), int(cfg.get("max_pages", 4))
        retention = int(cfg.get("retention_days", 60))

        rows, pulses, page, truncated = [], 0, 1, False
        while True:
            data = self.get_json(API_URL, params={"limit": limit, "page": page, "modified_since": since.isoformat()}, headers={"X-OTX-API-KEY": key})
            for pulse in data.get("results") or []:
                pulses += 1
                rows += parse_pulse(pulse, retention)
            if not data.get("next"):
                break
            if page >= max_pages:
                truncated = True
                break
            page += 1

        new, updated = upsert_iocs(conn, self.source["id"], rows, self.job_id)
        link_malware_families(conn, self.source["id"], self.job_id)
        result = CollectResult(fetched=len(rows), new=new, updated=updated, truncated=truncated, details={"pulses": pulses, "pages": page})
        result.details["retention"] = apply_retention(conn, self.source["id"], int(cfg.get("purge_days", 60)))
        if pulses == 0:
            result.details["note"] = "Aucun pulse : abonnez-vous à des pulses ou à des utilisateurs sur otx.alienvault.com."
        return result
