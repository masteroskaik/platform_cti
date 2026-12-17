from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from psycopg.types.json import Jsonb

from app.audit import log_action
from app.config import get_settings
from app.db import fetch_all, fetch_one
from app.deps import ANALYSTS, CurrentUser, get_current_user, require_roles
from app.rag.embeddings import EmbeddingClient, vector_literal

router = APIRouter(tags=["hunting"])
KINDS = {"ioc", "vulnerability", "technique"}


@router.get("/hunting/search")
async def search(
    request: Request, q: str | None = Query(default=None, max_length=200), kinds: str = "ioc,vulnerability,technique",
    ioc_type: str | None = Query(default=None, pattern="^(ipv4|ipv6|domain|url|md5|sha1|sha256|email)$"), source: str | None = Query(default=None, max_length=40),
    min_score: float | None = Query(default=None, ge=0, le=100), tactic: str | None = Query(default=None, pattern="^[a-z-]{3,30}$"),
    since: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$"), until: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
    mode: str = Query(default="hybrid", pattern="^(text|semantic|hybrid)$"), limit: int = Query(default=30, ge=1, le=100),
    _: CurrentUser = Depends(get_current_user),
) -> dict:
    wanted = {k for k in kinds.split(",") if k in KINDS} or KINDS
    like = f"%{q.strip()}%" if q else None
    results: list[dict] = []
    per = max(5, limit // len(wanted))

    if "ioc" in wanted and mode != "semantic":
        where, p = ["i.status = 'active'"], []
        if like:
            where.append("(i.value ILIKE %s OR i.malware_family ILIKE %s OR %s ILIKE ANY (SELECT '%%' || t || '%%' FROM unnest(i.tags) t))"); p += [like, like, q.strip()]
        for cond, val in (("i.type = %s", ioc_type), ("s.name = %s", source), ("ts.score >= %s", min_score), ("i.last_seen >= %s::date", since), ("i.last_seen < %s::date + 1", until)):
            if val is not None:
                where.append(cond); p.append(val)
        if tactic:
            where.append("EXISTS (SELECT 1 FROM ioc_relationships r JOIN attack_techniques t ON r.to_type = 'technique' AND r.to_id = t.id WHERE r.from_type = 'ioc' AND r.from_id = i.id AND %s = ANY(t.tactics))"); p.append(tactic)
        for r in await fetch_all(
            f"""SELECT i.id, i.type, i.value, i.malware_family, i.threat_type, i.last_seen, s.name AS source, ts.score FROM iocs i JOIN threat_sources s ON s.id = i.source_id
                LEFT JOIN threat_scores ts ON ts.entity_type = 'ioc' AND ts.entity_id = i.id WHERE {' AND '.join(where)} ORDER BY ts.score DESC NULLS LAST LIMIT %s""", [*p, per]):
            results.append({"kind": "ioc", "key": str(r["id"]), "title": f"{r['type']} {r['value']}", "snippet": f"{r['threat_type'] or ''} {r['malware_family'] or ''}".strip(), "score": r["score"], "source": r["source"], "date": r["last_seen"], "match": "text"})

    if "vulnerability" in wanted and mode != "semantic":
        where, p = ["TRUE"], []
        if like:
            where.append("(v.cve_id ILIKE %s OR v.description ILIKE %s OR v.vendor ILIKE %s OR v.product ILIKE %s)"); p += [like] * 4
        for cond, val in (("ts.score >= %s", min_score), ("v.published_at >= %s::date", since), ("v.published_at < %s::date + 1", until)):
            if val is not None:
                where.append(cond); p.append(val)
        if tactic:
            where.append("EXISTS (SELECT 1 FROM ioc_relationships r JOIN attack_techniques t ON r.to_type = 'technique' AND r.to_id = t.id WHERE r.from_type = 'vulnerability' AND r.from_id = v.id AND %s = ANY(t.tactics))"); p.append(tactic)
        for r in await fetch_all(
            f"""SELECT v.cve_id, v.description, v.published_at, v.is_kev, ts.score FROM vulnerabilities v LEFT JOIN threat_scores ts ON ts.entity_type = 'vulnerability' AND ts.entity_id = v.id
                WHERE {' AND '.join(where)} ORDER BY ts.score DESC NULLS LAST, v.published_at DESC NULLS LAST LIMIT %s""", [*p, per]):
            results.append({"kind": "vulnerability", "key": r["cve_id"], "title": r["cve_id"] + (" (exploitée)" if r["is_kev"] else ""), "snippet": (r["description"] or "")[:160], "score": r["score"], "source": "nvd/cisa_kev", "date": r["published_at"], "match": "text"})

    if "technique" in wanted and mode != "semantic":
        where, p = ["t.attack_version = (SELECT attack_version FROM attack_techniques ORDER BY created_at DESC LIMIT 1)"], []
        if like:
            where.append("(t.name ILIKE %s OR t.technique_id ILIKE %s OR t.description ILIKE %s)"); p += [like] * 3
        if tactic:
            where.append("%s = ANY(t.tactics)"); p.append(tactic)
        for r in await fetch_all(f"SELECT t.technique_id, t.name, t.description, t.tactics FROM attack_techniques t WHERE {' AND '.join(where)} ORDER BY t.technique_id LIMIT %s", [*p, per]):
            results.append({"kind": "technique", "key": r["technique_id"], "title": f"{r['technique_id']} {r['name']}", "snippet": (r["description"] or "")[:160], "score": None, "source": "mitre_attack", "date": None, "match": "text"})

    semantic_available = False
    embedder = getattr(request.app.state, "assistant_embedder", None) or EmbeddingClient(get_settings())
    if q and mode in ("semantic", "hybrid") and embedder.available:
        try:
            vec = (await run_in_threadpool(embedder.embed, [q], True))[0]
            semantic_available = True
            known = {(r["kind"], r["key"]): r for r in results}
            for c in await fetch_all("SELECT ref, content, metadata->>'kind' AS kind FROM knowledge_chunks WHERE embedding IS NOT NULL ORDER BY embedding <=> %s::vector LIMIT 8", (vector_literal(vec),)):
                kind = "vulnerability" if c["kind"] == "vulnerability" else "technique" if c["kind"] == "technique" else None
                if kind and kind in wanted:
                    if (kind, c["ref"]) in known:
                        known[(kind, c["ref"])]["match"] = "both"
                    else:
                        results.append({"kind": kind, "key": c["ref"], "title": c["ref"], "snippet": c["content"][:160], "score": None, "source": "recherche sémantique", "date": None, "match": "semantic"})
        except Exception:  # noqa: BLE001
            semantic_available = False
    return {"items": results[:limit], "semantic": semantic_available}


class InvestigationIn(BaseModel):
    title: str = Field(min_length=2, max_length=160)
    description: str | None = Field(default=None, max_length=4000)
    query: dict = Field(default_factory=dict)
    findings: list[dict] = Field(default_factory=list, max_length=200)


class InvestigationPatch(BaseModel):
    title: str | None = Field(default=None, min_length=2, max_length=160)
    description: str | None = Field(default=None, max_length=4000)
    query: dict | None = None
    findings: list[dict] | None = Field(default=None, max_length=200)
    status: str | None = Field(default=None, pattern="^(open|closed)$")


@router.get("/investigations")
async def list_investigations(user: CurrentUser = Depends(get_current_user)) -> list[dict]:
    mine = "" if user.role == "admin" else "WHERE i.user_id = %s"
    return await fetch_all(
        f"""SELECT i.id, i.title, i.description, i.status, i.created_at, i.updated_at, u.full_name AS author, jsonb_array_length(i.findings) AS findings_count
            FROM investigations i JOIN users u ON u.id = i.user_id {mine} ORDER BY i.updated_at DESC LIMIT 100""", () if user.role == "admin" else (user.id,))


@router.post("/investigations", status_code=201)
async def create_investigation(payload: InvestigationIn, request: Request, user: CurrentUser = Depends(require_roles(*ANALYSTS))) -> dict:
    row = await fetch_one("INSERT INTO investigations (user_id, title, description, query, findings) VALUES (%s, %s, %s, %s, %s) RETURNING id",
                          (user.id, payload.title, payload.description, Jsonb(payload.query), Jsonb(payload.findings)))
    await log_action(request, user.id, "investigation_created", "investigation", row["id"])
    return row


@router.get("/investigations/{inv_id}")
async def get_investigation(inv_id: int, user: CurrentUser = Depends(get_current_user)) -> dict:
    row = await fetch_one("SELECT id, user_id, title, description, query, findings, status, created_at, updated_at FROM investigations WHERE id = %s", (inv_id,))
    if row is None or (row["user_id"] != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Investigation introuvable.")
    return row


@router.patch("/investigations/{inv_id}")
async def patch_investigation(inv_id: int, payload: InvestigationPatch, request: Request, user: CurrentUser = Depends(require_roles(*ANALYSTS))) -> dict:
    row = await fetch_one("SELECT user_id FROM investigations WHERE id = %s", (inv_id,))
    if row is None or (row["user_id"] != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Investigation introuvable.")
    fields = payload.model_dump(exclude_none=True)
    if not fields:
        raise HTTPException(status_code=400, detail="Aucune modification fournie.")
    sets = ", ".join(f"{k} = %s" for k in fields)
    values = [Jsonb(v) if k in ("query", "findings") else v for k, v in fields.items()]
    await fetch_one(f"UPDATE investigations SET {sets}, updated_at = now() WHERE id = %s RETURNING id", [*values, inv_id])
    await log_action(request, user.id, "investigation_updated", "investigation", inv_id, {"fields": list(fields)})
    return {"id": inv_id}
