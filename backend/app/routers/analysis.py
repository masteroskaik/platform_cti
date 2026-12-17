from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from app.analysis import run_analysis_conn
from app.audit import log_action
from app.db import fetch_one
from app.demo import clear_demo, load_demo
from app.deps import ADMIN, ANALYSTS, CurrentUser, get_current_user, rate_limit, require_roles
from app.syncdb import run_with_conn

router = APIRouter(tags=["analysis"])


@router.post("/analysis/run")
async def run(request: Request, user: CurrentUser = Depends(require_roles(*ANALYSTS)), _: None = Depends(rate_limit("analysis", 6, 60))) -> dict:
    result = await run_with_conn(run_analysis_conn)
    await log_action(request, user.id, "analysis_run", details=result)
    return result


@router.get("/demo/status")
async def demo_status(_: CurrentUser = Depends(get_current_user)) -> dict:
    return await fetch_one(
        "SELECT (SELECT count(*) FROM internal_assets WHERE is_demo) AS assets, (SELECT count(*) FROM security_events WHERE is_demo) AS events, "
        "(SELECT count(*) FROM iocs WHERE is_demo) AS iocs, (SELECT count(*) FROM alerts WHERE is_demo) AS alerts")


@router.post("/demo/load")
async def demo_load(request: Request, user: CurrentUser = Depends(require_roles(ADMIN))) -> dict:
    result = await run_with_conn(load_demo)
    await log_action(request, user.id, "demo_loaded", details=result)
    return result


@router.delete("/demo")
async def demo_clear(request: Request, user: CurrentUser = Depends(require_roles(ADMIN))) -> dict:
    result = await run_with_conn(clear_demo)
    await log_action(request, user.id, "demo_cleared")
    return result
