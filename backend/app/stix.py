"""Export / import STIX 2.1 (IOC, vulnérabilités, techniques ATT&CK, malwares et leurs relations)."""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

NS = uuid.UUID("6f2d7a9e-3b1c-4f58-9a52-0c6e1d7b4a10")
CREATOR = f"identity--{uuid.uuid5(NS, 'plateforme-cti')}"
PATTERNS = {
    "ipv4": "ipv4-addr:value", "ipv6": "ipv6-addr:value", "domain": "domain-name:value", "url": "url:value", "email": "email-addr:value",
    "md5": "file:hashes.MD5", "sha1": "file:hashes.'SHA-1'", "sha256": "file:hashes.'SHA-256'",
}
PATTERN_RE = re.compile(r"^\[\s*([a-z0-9-]+:[A-Za-z0-9.'\-]+)\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]$")
REVERSE = {v: k for k, v in PATTERNS.items()}


def ts(value: datetime | None) -> str:
    value = value or datetime.now(timezone.utc)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def sid(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(NS, f'{kind}:{key}')}"


def esc(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def indicator(ioc: dict) -> dict:
    now = ts(ioc["collected_at"])
    obj = {"type": "indicator", "spec_version": "2.1", "id": sid("indicator", f"{ioc['type']}:{ioc['value']}"), "created_by_ref": CREATOR,
           "created": now, "modified": now, "name": f"{ioc['type']} {ioc['value']}"[:200], "pattern": f"[{PATTERNS[ioc['type']]} = '{esc(ioc['value'])}']",
           "pattern_type": "stix", "valid_from": ts(ioc["first_seen"] or ioc["collected_at"]), "confidence": int(ioc["confidence"]),
           "indicator_types": ["malicious-activity"]}
    if ioc.get("expires_at"):
        obj["valid_until"] = ts(ioc["expires_at"])
    labels = [t for t in [ioc.get("threat_type")] + list(ioc.get("tags") or []) if t]
    if labels:
        obj["labels"] = labels[:10]
    return obj


def malware(m: dict) -> dict:
    now = ts(m["created_at"])
    return {"type": "malware", "spec_version": "2.1", "id": m["stix_id"] or sid("malware", m["name"].lower()), "created_by_ref": CREATOR, "created": now, "modified": now,
            "name": m["name"], "is_family": True, **({"aliases": m["aliases"][:10]} if m.get("aliases") else {})}


def vulnerability(v: dict) -> dict:
    now = ts(v["modified_at"] or v["published_at"])
    return {"type": "vulnerability", "spec_version": "2.1", "id": sid("vulnerability", v["cve_id"]), "created_by_ref": CREATOR, "created": ts(v["published_at"]), "modified": now,
            "name": v["cve_id"], **({"description": v["description"]} if v.get("description") else {}),
            "external_references": [{"source_name": "cve", "external_id": v["cve_id"], "url": f"https://nvd.nist.gov/vuln/detail/{v['cve_id']}"}]}


def attack_pattern(t: dict) -> dict:
    now = ts(t["created_at"])
    return {"type": "attack-pattern", "spec_version": "2.1", "id": t["stix_id"] or sid("attack-pattern", t["technique_id"]), "created_by_ref": CREATOR, "created": now, "modified": now,
            "name": t["name"], **({"description": t["description"]} if t.get("description") else {}),
            "external_references": [{"source_name": "mitre-attack", "external_id": t["technique_id"], "url": f"https://attack.mitre.org/techniques/{t['technique_id'].replace('.', '/')}/"}],
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": p} for p in t["tactics"]]}


def relationship(src: str, dst: str, kind: str, why: str, confidence: int) -> dict:
    now = ts(None)
    return {"type": "relationship", "spec_version": "2.1", "id": sid("relationship", f"{src}|{kind}|{dst}"), "created_by_ref": CREATOR, "created": now, "modified": now,
            "relationship_type": kind, "source_ref": src, "target_ref": dst, "description": why[:500], "confidence": confidence}


def identity() -> dict:
    now = "2026-01-01T00:00:00.000Z"
    return {"type": "identity", "spec_version": "2.1", "id": CREATOR, "created": now, "modified": now, "name": "Plateforme CTI", "identity_class": "system"}


def bundle(objects: list[dict]) -> dict:
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


def parse_pattern(pattern: str) -> tuple[str, str] | None:
    """Ne comprend que les motifs simples (une seule comparaison d'égalité) : le reste est ignoré, jamais interprété."""
    m = PATTERN_RE.match(pattern.strip())
    if not m or m.group(1) not in REVERSE:
        return None
    return REVERSE[m.group(1)], m.group(2).replace("\\'", "'").replace("\\\\", "\\")
