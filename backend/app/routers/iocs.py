from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app.audit import log_action
from app.db import fetch_all, fetch_one
from app.deps import CTI_WRITE, CurrentUser, get_current_user, rate_limit, require_roles
from app.enrichment import enrich_ioc
from app.relations import relations_of, score_of
from app.syncdb import run_with_conn

router = APIRouter(prefix="/iocs", tags=["iocs"])
SORTS = {"score_desc": "ts.score DESC NULLS LAST, i.id DESC", "last_seen_desc": "i.last_seen DESC NULLS LAST, i.id DESC", "confidence_desc": "i.confidence DESC, i.id DESC"}
COLUMNS = """i.id, i.type, i.value, i.confidence, i.status, i.threat_type, i.malware_family, i.tags, i.first_seen, i.last_seen,
             i.expires_at, i.is_demo, s.name AS source, ts.score"""
FROM = """FROM iocs i JOIN threat_sources s ON s.id = i.source_id
          LEFT JOIN threat_scores ts ON ts.entity_type = 'ioc' AND ts.entity_id = i.id"""


@router.get("")
async def list_iocs(
    q: str | None = Query(default=None, max_length=200),
    type: str | None = Query(default=None, pattern="^(ipv4|ipv6|domain|url|md5|sha1|sha256|email)$"),
    source: str | None = Query(default=None, max_length=40),
    status: str | None = Query(default="active", pattern="^(active|expired|false_positive|all)$"),
    min_score: float | None = Query(default=None, ge=0, le=100),
    sort: str = "score_desc", limit: int = Query(default=25, ge=1, le=100), offset: int = Query(default=0, ge=0),
    _: CurrentUser = Depends(get_current_user),
) -> dict:
    if sort not in SORTS:
        raise HTTPException(status_code=422, detail="Tri inconnu.")
    where, params = ["TRUE"], []
    if q:
        where.append("(i.value ILIKE %s OR i.malware_family ILIKE %s)")
        params += [f"%{q.strip()}%"] * 2
    for cond, val in (("i.type = %s", type), ("s.name = %s", source), ("ts.score >= %s", min_score)):
        if val is not None:
            where.append(cond)
            params.append(val)
    if status and status != "all":
        where.append("i.status = %s")
        params.append(status)
    clause = " AND ".join(where)
    total = (await fetch_one(f"SELECT count(*) AS n {FROM} WHERE {clause}", params))["n"]
    items = await fetch_all(f"SELECT {COLUMNS} {FROM} WHERE {clause} ORDER BY {SORTS[sort]} LIMIT %s OFFSET %s", [*params, limit, offset])
    return {"total": total, "items": items, "limit": limit, "offset": offset}


@router.get("/{ioc_id}")
async def get_ioc(ioc_id: int, _: CurrentUser = Depends(get_current_user)) -> dict:
    row = await fetch_one(f"SELECT {COLUMNS} {FROM} WHERE i.id = %s", (ioc_id,))
    if row is None:
        raise HTTPException(status_code=404, detail="Indicateur introuvable.")
    row["score_detail"] = await score_of("ioc", ioc_id)
    row["relations"] = await relations_of("ioc", ioc_id)
    row["enrichments"] = await fetch_all("SELECT provider, data, limits, fetched_at FROM enrichments WHERE ioc_id = %s ORDER BY provider", (ioc_id,))
    return row


class StatusUpdate(BaseModel):
    status: str = Field(pattern="^(active|expired|false_positive)$")


@router.patch("/{ioc_id}")
async def update_status(ioc_id: int, payload: StatusUpdate, request: Request, user: CurrentUser = Depends(require_roles(*CTI_WRITE))) -> dict:
    row = await fetch_one("UPDATE iocs SET status = %s WHERE id = %s RETURNING id, status", (payload.status, ioc_id))
    if row is None:
        raise HTTPException(status_code=404, detail="Indicateur introuvable.")
    await log_action(request, user.id, "ioc_status_changed", "ioc", ioc_id, {"status": payload.status})
    return row


@router.post("/{ioc_id}/enrich")
async def enrich(ioc_id: int, request: Request, force: bool = False, user: CurrentUser = Depends(require_roles(*CTI_WRITE)),
                 _: None = Depends(rate_limit("enrich", 20, 60))) -> dict:
    ioc = await fetch_one("SELECT id, type, value FROM iocs WHERE id = %s", (ioc_id,))
    if ioc is None:
        raise HTTPException(status_code=404, detail="Indicateur introuvable.")
    results = await run_with_conn(enrich_ioc, ioc, client=getattr(request.app.state, "enrich_client", None), force=force)
    await log_action(request, user.id, "ioc_enriched", "ioc", ioc_id, {"providers": list(results)})
    return {"results": results}
