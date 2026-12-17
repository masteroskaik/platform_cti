from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from app.db import fetch_all, fetch_one
from app.deps import CurrentUser, get_current_user
from app.relations import relations_of, score_of

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])

LIST_COLUMNS = """
    v.cve_id, v.description, v.cvss_score, v.severity, v.published_at, v.modified_at, v.vendor, v.product,
    v.is_kev, v.kev_added_at, v.kev_due_date, v.kev_ransomware_use, ts.score
"""
FROM = "FROM vulnerabilities v LEFT JOIN threat_scores ts ON ts.entity_type = 'vulnerability' AND ts.entity_id = v.id"

# Liste blanche : jamais de colonne de tri construite à partir de la saisie.
SORTS = {
    "published_desc": "v.published_at DESC NULLS LAST, v.id DESC",
    "modified_desc": "v.modified_at DESC NULLS LAST, v.id DESC",
    "cvss_desc": "v.cvss_score DESC NULLS LAST, v.id DESC",
    "kev_added_desc": "v.kev_added_at DESC NULLS LAST, v.id DESC",
    "score_desc": "ts.score DESC NULLS LAST, v.id DESC",
}


@router.get("")
async def list_vulnerabilities(
    q: str | None = Query(default=None, max_length=100),
    severity: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    kev: bool | None = None,
    min_cvss: float | None = Query(default=None, ge=0, le=10),
    min_score: float | None = Query(default=None, ge=0, le=100),
    sort: str = Query(default="published_desc"),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _: CurrentUser = Depends(get_current_user),
) -> dict:
    if sort not in SORTS:
        raise HTTPException(status_code=422, detail="Tri inconnu.")

    where, params = ["TRUE"], []
    if q:
        like = f"%{q.strip()}%"
        where.append("(v.cve_id ILIKE %s OR v.description ILIKE %s OR v.vendor ILIKE %s OR v.product ILIKE %s)")
        params += [like, like, like, like]
    if severity:
        where.append("v.severity = %s")
        params.append(severity)
    if kev is not None:
        where.append("v.is_kev = %s")
        params.append(kev)
    if min_cvss is not None:
        where.append("v.cvss_score >= %s")
        params.append(min_cvss)
    if min_score is not None:
        where.append("ts.score >= %s")
        params.append(min_score)
    clause = " AND ".join(where)

    total = (await fetch_one(f"SELECT count(*) AS n {FROM} WHERE {clause}", params))["n"]
    items = await fetch_all(
        f"SELECT {LIST_COLUMNS} {FROM} WHERE {clause} ORDER BY {SORTS[sort]} LIMIT %s OFFSET %s",
        [*params, limit, offset],
    )
    return {"total": total, "items": items, "limit": limit, "offset": offset}


@router.get("/{cve_id}")
async def get_vulnerability(cve_id: str, _: CurrentUser = Depends(get_current_user)) -> dict:
    row = await fetch_one(
        """
        SELECT v.id, v.cve_id, v.description, v.cvss_score, v.cvss_vector, v.severity, v.published_at, v.modified_at,
               v.vendor, v.product, v.affected, v.references_urls, v.is_kev, v.kev_added_at, v.kev_due_date,
               v.kev_ransomware_use, v.raw -> 'kev' AS kev, s.name AS source
        FROM vulnerabilities v LEFT JOIN threat_sources s ON s.id = v.source_id
        WHERE v.cve_id = %s
        """,
        (cve_id.upper(),),
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Vulnérabilité introuvable.")
    vid = (await fetch_one("SELECT id FROM vulnerabilities WHERE cve_id = %s", (row["cve_id"],)))["id"]
    row["score_detail"] = await score_of("vulnerability", vid)
    row["relations"] = await relations_of("vulnerability", vid)
    return row
