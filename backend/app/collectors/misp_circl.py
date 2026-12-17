"""Flux communautaire MISP du CIRCL (format de flux MISP : manifest.json + un fichier JSON par événement)."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import psycopg

from app.collectors.base import BaseConnector, CollectResult
from app.collectors.ioc_store import apply_retention, link_malware_families, upsert_iocs
from app.ioc import normalize_ioc

BASE_URL = "https://www.circl.lu/doc/misp/feed-osint/"
TYPES = {"ip-src": "ip", "ip-dst": "ip", "domain": "domain", "hostname": "domain", "url": "url", "md5": "md5", "sha1": "sha1", "sha256": "sha256",
         "email-src": "email", "email-dst": "email"}
COMPOSITE = {"filename|md5": "md5", "filename|sha1": "sha1", "filename|sha256": "sha256"}
GALAXY_RE = re.compile(r'^misp-galaxy:(?:malpedia|mitre-malware|mitre-tool|ransomware|tool)="([^"]+)"', re.I)
MAX_PER_EVENT = 500


def _epoch(value) -> datetime | None:
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (TypeError, ValueError, OSError):
        return None


def parse_event(event: dict, retention_days: int) -> list[dict]:
    tag_names = [t.get("name", "") for t in event.get("Tag") or []]
    family = None
    for name in tag_names:
        m = GALAXY_RE.match(name)
        if m:
            family = m.group(1).split(" - ")[0].strip()[:80]
            break
    tags = ["circl-osint"] + [n.lower()[:40] for n in tag_names if n and not n.lower().startswith(("tlp:", "misp-galaxy:", "type:"))][:5]
    attrs = list(event.get("Attribute") or [])
    for obj in event.get("Object") or []:
        attrs += obj.get("Attribute") or []
    event_time = _epoch(event.get("timestamp")) or datetime.now(timezone.utc)

    rows = []
    for a in attrs[:MAX_PER_EVENT * 2]:
        if str(a.get("to_ids")).lower() not in ("1", "true"):
            continue
        kind, value = TYPES.get(a.get("type")), a.get("value")
        if a.get("type") in COMPOSITE and "|" in str(value):
            kind, value = COMPOSITE[a["type"]], str(value).split("|", 1)[1]
        if not kind:
            continue
        normalized = normalize_ioc(kind, value)
        if normalized is None:
            continue
        seen = _epoch(a.get("timestamp")) or event_time
        rows.append({"type": normalized[0], "value": normalized[1], "confidence": 60,
                     "threat_type": "payload_delivery" if a.get("category") == "Payload delivery" else None, "malware_family": family, "tags": tags,
                     "first_seen": seen, "last_seen": seen, "expires_at": seen + timedelta(days=retention_days)})
        if len(rows) >= MAX_PER_EVENT:
            break
    return rows


class MispCirclConnector(BaseConnector):
    name = "misp_circl"

    def run(self, conn: psycopg.Connection) -> CollectResult:
        cfg = self.config
        manifest = self.get_json(BASE_URL + "manifest.json", timeout=90)
        last = self.source.get("last_success_at")
        threshold = (last - timedelta(days=1)) if last else None
        events = sorted(((uuid, int(meta.get("timestamp", 0))) for uuid, meta in manifest.items() if isinstance(meta, dict)), key=lambda x: x[1], reverse=True)
        if threshold:
            events = [e for e in events if e[1] > threshold.timestamp()]
        selected = events[: int(cfg.get("max_events", 15))]

        retention, cap = int(cfg.get("retention_days", 60)), int(cfg.get("max_iocs", 3000))
        rows: list[dict] = []
        for uuid, _ts in selected:
            data = self.get_json(f"{BASE_URL}{uuid}.json", timeout=90)
            rows += parse_event(data.get("Event") or {}, retention)
            if len(rows) >= cap:
                rows = rows[:cap]
                break
        new, updated = upsert_iocs(conn, self.source["id"], rows, self.job_id)
        link_malware_families(conn, self.source["id"], self.job_id)
        result = CollectResult(fetched=len(rows), new=new, updated=updated, details={"events_in_manifest": len(manifest), "events_read": len(selected)})
        result.details["retention"] = apply_retention(conn, self.source["id"], int(cfg.get("purge_days", 60)))
        return result
