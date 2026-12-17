"""Résolution lisible des entités et relations (graphe de menaces)."""
from __future__ import annotations

from app.db import fetch_all

TYPES = ("ioc", "vulnerability", "malware", "threat_actor", "campaign", "technique", "asset", "event")

_QUERIES = {
    "ioc": "SELECT id, type || ' ' || value AS label, value AS sub FROM iocs WHERE id = ANY(%s)",
    "vulnerability": "SELECT id, cve_id AS label, cvss_score::text AS sub FROM vulnerabilities WHERE id = ANY(%s)",
    "malware": "SELECT id, name AS label, malware_type AS sub FROM malwares WHERE id = ANY(%s)",
    "threat_actor": "SELECT id, name AS label, NULL AS sub FROM threat_actors WHERE id = ANY(%s)",
    "campaign": "SELECT id, name AS label, NULL AS sub FROM campaigns WHERE id = ANY(%s)",
    "technique": "SELECT id, technique_id || ' ' || name AS label, technique_id AS sub FROM attack_techniques WHERE id = ANY(%s)",
    "asset": "SELECT id, hostname AS label, host(ip_address) AS sub FROM internal_assets WHERE id = ANY(%s)",
    "event": "SELECT id, 'Événement ' || log_type || ' du ' || to_char(event_time AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS label, NULL AS sub FROM security_events WHERE id = ANY(%s)",
}


async def resolve_entities(pairs: set[tuple[str, int]]) -> dict[tuple[str, int], dict]:
    out: dict[tuple[str, int], dict] = {}
    for kind in TYPES:
        ids = [i for t, i in pairs if t == kind]
        if ids:
            for r in await fetch_all(_QUERIES[kind], (ids,)):
                out[(kind, r["id"])] = {"type": kind, "id": r["id"], "label": r["label"], "sub": r["sub"]}
    return out


async def relations_of(kind: str, entity_id: int, limit: int = 60) -> list[dict]:
    rows = await fetch_all(
        """SELECT id, from_type, from_id, to_type, to_id, relation_type, status, confidence, justification
           FROM ioc_relationships WHERE (from_type = %s AND from_id = %s) OR (to_type = %s AND to_id = %s)
           ORDER BY (status = 'confirmed') DESC, confidence DESC LIMIT %s""",
        (kind, entity_id, kind, entity_id, limit),
    )
    pairs = {(r["from_type"], r["from_id"]) for r in rows} | {(r["to_type"], r["to_id"]) for r in rows}
    labels = await resolve_entities(pairs)
    result = []
    for r in rows:
        outgoing = r["from_type"] == kind and r["from_id"] == entity_id
        other = (r["to_type"], r["to_id"]) if outgoing else (r["from_type"], r["from_id"])
        result.append({"direction": "out" if outgoing else "in", "relation_type": r["relation_type"], "status": r["status"],
                       "confidence": r["confidence"], "justification": r["justification"],
                       "other": labels.get(other, {"type": other[0], "id": other[1], "label": f"{other[0]} #{other[1]}", "sub": None})})
    return result


async def score_of(kind: str, entity_id: int) -> dict | None:
    rows = await fetch_all("SELECT score, factors, algorithm_version, computed_at FROM threat_scores WHERE entity_type = %s AND entity_id = %s", (kind, entity_id))
    return rows[0] if rows else None
