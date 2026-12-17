from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from app.db import fetch_all
from app.deps import CurrentUser, get_current_user
from app.relations import TYPES, resolve_entities

router = APIRouter(prefix="/graph", tags=["graph"])


@router.get("")
async def graph(type: str, id: int, depth: int = Query(default=1, ge=1, le=2), limit: int = Query(default=60, ge=5, le=150),
                _: CurrentUser = Depends(get_current_user)) -> dict:
    if type not in TYPES:
        raise HTTPException(status_code=422, detail="Type d'entité inconnu.")
    nodes: set[tuple[str, int]] = {(type, id)}
    frontier = {(type, id)}
    edges: dict[int, dict] = {}
    events_kept = 0
    for _level in range(depth):
        if not frontier or len(nodes) >= limit:
            break
        types, ids = [t for t, _i in frontier], [i for _t, i in frontier]
        rows = await fetch_all(
            """SELECT id, from_type, from_id, to_type, to_id, relation_type, status, confidence, justification FROM ioc_relationships
               WHERE (from_type, from_id) IN (SELECT * FROM unnest(%s::text[], %s::bigint[]))
                  OR (to_type, to_id) IN (SELECT * FROM unnest(%s::text[], %s::bigint[]))
               ORDER BY (status = 'confirmed') DESC, confidence DESC LIMIT 300""", (types, ids, types, ids))
        new_frontier: set[tuple[str, int]] = set()
        for r in rows:
            a, b = (r["from_type"], r["from_id"]), (r["to_type"], r["to_id"])
            for end in (a, b):
                if end not in nodes:
                    if end[0] == "event":
                        if events_kept >= 6:
                            break
                        events_kept += 1
                    if len(nodes) >= limit:
                        break
                    nodes.add(end)
                    new_frontier.add(end)
            if a in nodes and b in nodes:
                edges[r["id"]] = {"id": r["id"], "from": f"{a[0]}:{a[1]}", "to": f"{b[0]}:{b[1]}", "relation_type": r["relation_type"],
                                  "status": r["status"], "confidence": r["confidence"], "justification": r["justification"]}
        frontier = {n for n in new_frontier if n[0] != "event"}

    labels = await resolve_entities(nodes)
    scores = {}
    for kind in ("ioc", "vulnerability"):
        ids = [i for t, i in nodes if t == kind]
        if ids:
            for r in await fetch_all("SELECT entity_id, score FROM threat_scores WHERE entity_type = %s AND entity_id = ANY(%s)", (kind, ids)):
                scores[(kind, r["entity_id"])] = float(r["score"])
    return {
        "center": f"{type}:{id}",
        "nodes": [{"id": f"{t}:{i}", "type": t, "entity_id": i, "label": labels.get((t, i), {}).get("label", f"{t} #{i}"), "score": scores.get((t, i))} for t, i in nodes],
        "edges": list(edges.values()),
    }


@router.get("/search")
async def search(q: str = Query(min_length=2, max_length=100), _: CurrentUser = Depends(get_current_user)) -> list[dict]:
    like = f"%{q.strip()}%"
    return await fetch_all(
        """(SELECT 'ioc' AS type, id, type || ' ' || value AS label FROM iocs WHERE value ILIKE %(q)s ORDER BY id DESC LIMIT 5)
           UNION ALL (SELECT 'vulnerability', id, cve_id FROM vulnerabilities WHERE cve_id ILIKE %(q)s ORDER BY id DESC LIMIT 5)
           UNION ALL (SELECT 'malware', id, name FROM malwares WHERE name ILIKE %(q)s LIMIT 5)
           UNION ALL (SELECT 'threat_actor', id, name FROM threat_actors WHERE name ILIKE %(q)s OR %(q)s ILIKE ANY (SELECT '%%' || a || '%%' FROM unnest(aliases) a) LIMIT 5)
           UNION ALL (SELECT 'asset', id, hostname FROM internal_assets WHERE hostname ILIKE %(q)s LIMIT 5)
           UNION ALL (SELECT 'technique', id, technique_id || ' ' || name FROM attack_techniques WHERE name ILIKE %(q)s OR technique_id ILIKE %(q)s LIMIT 5)""",
        {"q": like})
