from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from app.audit import log_action
from app.collectors import REGISTRY
from app.collectors.runner import create_job, execute_job
from app.config import get_settings
from app.db import execute, fetch_all, fetch_one
from app.deps import ADMIN, CTI, CurrentUser, get_current_user, require_roles

router = APIRouter(tags=["sources"])

JOB_COLUMNS = """
    j.id, s.name AS source, j.trigger_type, j.status, j.started_at, j.finished_at, j.created_at,
    j.items_fetched, j.items_new, j.items_updated, j.error, j.details
"""


@router.get("/sources")
async def list_sources(_: CurrentUser = Depends(get_current_user)) -> list[dict]:
    rows = await fetch_all(
        """
        SELECT id, name, kind, reliability, enabled, last_success_at, last_error, daily_quota, requests_today
        FROM threat_sources WHERE name NOT IN ('demo', 'stix_import') ORDER BY id
        """
    )
    for row in rows:
        row["has_connector"] = row["name"] in REGISTRY
        row["actions_only"] = row["name"] in REGISTRY and REGISTRY[row["name"]].heavy
        key = REGISTRY[row["name"]].required_key if row["name"] in REGISTRY else None
        row["key_missing"] = bool(key and not getattr(get_settings(), key, ""))
    return rows


class SourceUpdate(BaseModel):
    enabled: bool


@router.patch("/sources/{source_id}")
async def update_source(
    source_id: int, payload: SourceUpdate, request: Request, admin: CurrentUser = Depends(require_roles(ADMIN))
) -> dict:
    row = await fetch_one(
        "UPDATE threat_sources SET enabled = %s WHERE id = %s RETURNING id, name, enabled", (payload.enabled, source_id)
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Source introuvable.")
    await log_action(request, admin.id, "source_updated", "source", source_id, {"enabled": payload.enabled})
    return row


@router.post("/sources/{name}/collect", status_code=202)
async def trigger_collection(
    name: str,
    request: Request,
    background: BackgroundTasks,
    user: CurrentUser = Depends(require_roles(ADMIN, CTI)),
) -> dict:
    source = await fetch_one("SELECT id, name, enabled FROM threat_sources WHERE name = %s", (name,))
    if source is None:
        raise HTTPException(status_code=404, detail="Source introuvable.")
    if name not in REGISTRY:
        raise HTTPException(status_code=400, detail="Aucun connecteur n'est encore disponible pour cette source.")
    if not source["enabled"]:
        raise HTTPException(status_code=400, detail="Cette source est désactivée.")
    if REGISTRY[name].heavy:
        raise HTTPException(status_code=400, detail="Cette collecte est lourde : lancez-la depuis GitHub Actions (workflow « Collecte CTI »).")

    # Une seule collecte à la fois par source (les jobs bloqués depuis plus de 15 min sont ignorés).
    busy = await fetch_one(
        "SELECT id FROM collection_jobs WHERE source_id = %s AND status IN ('pending','running') AND created_at > %s",
        (source["id"], datetime.now(timezone.utc) - timedelta(minutes=15)),
    )
    if busy:
        raise HTTPException(status_code=409, detail="Une collecte est déjà en cours pour cette source.")

    dsn = get_settings().database_url
    job_id = await run_in_threadpool(create_job, dsn, name, "manual", user.id)
    background.add_task(execute_job, dsn, job_id)
    await log_action(request, user.id, "collection_triggered", "source", name, {"job_id": job_id})
    return {"job_id": job_id, "status": "pending"}


@router.get("/jobs")
async def list_jobs(
    limit: int = Query(default=30, ge=1, le=100), _: CurrentUser = Depends(get_current_user)
) -> list[dict]:
    return await fetch_all(
        f"SELECT {JOB_COLUMNS} FROM collection_jobs j JOIN threat_sources s ON s.id = j.source_id "
        "ORDER BY j.id DESC LIMIT %s",
        (limit,),
    )


@router.get("/jobs/{job_id}")
async def get_job(job_id: int, _: CurrentUser = Depends(get_current_user)) -> dict:
    row = await fetch_one(
        f"SELECT {JOB_COLUMNS} FROM collection_jobs j JOIN threat_sources s ON s.id = j.source_id WHERE j.id = %s",
        (job_id,),
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Job introuvable.")
    return row
