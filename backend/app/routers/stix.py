from __future__ import annotations

import json
import re

import stix2
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from psycopg.types.json import Jsonb

from app import stix as S
from app.audit import log_action
from app.db import fetch_all, fetch_one, get_pool
from app.deps import ANALYSTS, CTI_WRITE, CurrentUser, require_roles
from app.ioc import normalize_ioc

router = APIRouter(tags=["stix"])
STIX_MEDIA = "application/stix+json;version=2.1"
MAX_OBJECTS = 2000


async def build_objects(min_score: float | None = None, limit: int = 500, added_after: str | None = None) -> list[dict]:
    p: list = []
    where = ["i.status = 'active'"]
    if min_score is not None:
        where.append("ts.score >= %s"); p.append(min_score)
    if added_after:
        where.append("i.collected_at > %s::timestamptz"); p.append(added_after)
    iocs = await fetch_all(
        f"""SELECT i.id, i.type, i.value, i.confidence, i.threat_type, i.tags, i.first_seen, i.collected_at, i.expires_at FROM iocs i
            LEFT JOIN threat_scores ts ON ts.entity_type = 'ioc' AND ts.entity_id = i.id WHERE {' AND '.join(where)} ORDER BY ts.score DESC NULLS LAST LIMIT %s""", [*p, limit])
    ioc_ids = [i["id"] for i in iocs]
    rels = await fetch_all("SELECT from_type, from_id, to_type, to_id, relation_type, justification, confidence FROM ioc_relationships WHERE from_type = 'ioc' AND from_id = ANY(%s) AND to_type = 'malware'", (ioc_ids,)) if ioc_ids else []
    malware_ids = {r["to_id"] for r in rels}
    malwares = await fetch_all("SELECT id, name, aliases, stix_id, created_at FROM malwares WHERE id = ANY(%s)", (list(malware_ids),)) if malware_ids else []
    tech_rels = await fetch_all("SELECT from_id, to_id, justification, confidence FROM ioc_relationships WHERE from_type = 'malware' AND from_id = ANY(%s) AND to_type = 'technique' AND relation_type = 'uses'", (list(malware_ids),)) if malware_ids else []
    techs = await fetch_all("SELECT id, technique_id, name, description, tactics, stix_id, created_at FROM attack_techniques WHERE id = ANY(%s)", ([r["to_id"] for r in tech_rels] or [0],))
    vulns = await fetch_all("SELECT cve_id, description, published_at, modified_at FROM vulnerabilities WHERE is_kev ORDER BY kev_added_at DESC NULLS LAST LIMIT 200")

    objects: list[dict] = [S.identity()]
    ind_ref = {i["id"]: S.indicator(i) for i in iocs}
    objects += ind_ref.values()
    mal_ref = {m["id"]: S.malware(m) for m in malwares}
    objects += mal_ref.values()
    tech_ref = {t["id"]: S.attack_pattern(t) for t in techs}
    objects += list(tech_ref.values())
    objects += [S.vulnerability(v) for v in vulns]
    for r in rels:
        if r["from_id"] in ind_ref and r["to_id"] in mal_ref:
            objects.append(S.relationship(ind_ref[r["from_id"]]["id"], mal_ref[r["to_id"]]["id"], "indicates", r["justification"], r["confidence"]))
    for r in tech_rels:
        if r["from_id"] in mal_ref and r["to_id"] in tech_ref:
            objects.append(S.relationship(mal_ref[r["from_id"]]["id"], tech_ref[r["to_id"]]["id"], "uses", r["justification"], r["confidence"]))
    return objects[:MAX_OBJECTS]


@router.get("/stix/export")
async def export(request: Request, min_score: float | None = Query(default=None, ge=0, le=100), limit: int = Query(default=500, ge=1, le=1500),
                 user: CurrentUser = Depends(require_roles(*ANALYSTS))) -> Response:
    objects = await build_objects(min_score, limit)
    await log_action(request, user.id, "stix_exported", details={"objects": len(objects)})
    return Response(json.dumps(S.bundle(objects), ensure_ascii=False), media_type=STIX_MEDIA,
                    headers={"Content-Disposition": 'attachment; filename="cti-export.stix.json"'})


@router.post("/stix/import")
async def import_bundle(request: Request, user: CurrentUser = Depends(require_roles(*CTI_WRITE))) -> dict:
    if int(request.headers.get("content-length", 0)) > 5_000_000:
        raise HTTPException(status_code=413, detail="Bundle trop volumineux (5 Mo maximum).")
    try:
        data = await request.json()
        parsed = stix2.parse(data, allow_custom=True)  # validation stricte de la structure STIX
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=f"Bundle STIX invalide : {str(exc)[:160]}") from None
    objects = data.get("objects", [])
    if len(objects) > MAX_OBJECTS:
        raise HTTPException(status_code=413, detail=f"{MAX_OBJECTS} objets maximum par import.")

    counts = {"indicators": 0, "malwares": 0, "vulnerabilities": 0, "relationships": 0, "ignored": 0}
    source = (await fetch_one("SELECT id FROM threat_sources WHERE name = 'stix_import'"))["id"]
    ioc_ids: dict[str, int] = {}
    mal_ids: dict[str, int] = {}
    async with get_pool().connection() as conn:
        async with conn.transaction():
            for o in objects:
                kind = o.get("type")
                if kind == "indicator" and o.get("pattern_type") == "stix":
                    parsed_pat = S.parse_pattern(str(o.get("pattern", "")))
                    norm = normalize_ioc(*parsed_pat, allow_private=True) if parsed_pat else None
                    if not norm:
                        counts["ignored"] += 1
                        continue
                    cur = await conn.execute(
                        """INSERT INTO iocs (type, value, source_id, confidence, status, threat_type, tags, first_seen, last_seen)
                           VALUES (%s, %s, %s, %s, 'active', %s, %s, now(), now())
                           ON CONFLICT (type, value, source_id) DO UPDATE SET last_seen = now() RETURNING id""",
                        (norm[0], norm[1], source, max(0, min(100, int(o.get("confidence", 50)))), (o.get("labels") or [None])[0], [str(x)[:40] for x in (o.get("labels") or [])][:10]))
                    ioc_ids[o["id"]] = (await cur.fetchone())[0]
                    counts["indicators"] += 1
                elif kind == "malware" and o.get("name"):
                    cur = await conn.execute(
                        "INSERT INTO malwares (name, source_id) VALUES (%s, %s) ON CONFLICT (lower(name)) DO UPDATE SET name = malwares.name RETURNING id", (str(o["name"])[:120], source))
                    mal_ids[o["id"]] = (await cur.fetchone())[0]
                    counts["malwares"] += 1
                elif kind == "vulnerability" and re.match(r"^CVE-\d{4}-\d{4,}$", str(o.get("name", "")), re.I):
                    await conn.execute("INSERT INTO vulnerabilities (cve_id, description, source_id) VALUES (%s, %s, %s) ON CONFLICT (cve_id) DO NOTHING",
                                       (o["name"].upper(), str(o.get("description", ""))[:4000] or None, source))
                    counts["vulnerabilities"] += 1
                elif kind not in ("relationship", "identity", "bundle"):
                    counts["ignored"] += 1
            for o in objects:
                if o.get("type") == "relationship" and o.get("relationship_type") == "indicates" and o.get("source_ref") in ioc_ids and o.get("target_ref") in mal_ids:
                    await conn.execute(
                        """INSERT INTO ioc_relationships (from_type, from_id, to_type, to_id, relation_type, status, confidence, justification, source_id)
                           VALUES ('ioc', %s, 'malware', %s, 'indicates', 'suspected', 50, 'Relation importée depuis un bundle STIX externe, non vérifiée.', %s) ON CONFLICT DO NOTHING""",
                        (ioc_ids[o["source_ref"]], mal_ids[o["target_ref"]], source))
                    counts["relationships"] += 1
    await log_action(request, user.id, "stix_imported", details=counts)
    return counts
