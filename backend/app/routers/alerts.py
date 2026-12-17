from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app import thehive
from app.audit import log_action
from app.config import get_settings
from app.db import fetch_all, fetch_one
from app.deps import ADMIN, ANALYSTS, SOC_WRITE, CurrentUser, get_current_user, require_roles
from app.relations import relations_of, score_of

router = APIRouter(tags=["alerts"])
SEV_ORDER = "CASE a.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END"
COLUMNS = """a.id, a.title, a.description, a.alert_type, a.severity, a.status, a.entity_type, a.entity_id, a.asset_id, a.score,
             a.recommendations, a.thehive_case_id, a.created_at, a.updated_at, a.is_demo, s.hostname"""


@router.get("/alerts")
async def list_alerts(status: str | None = Query(default=None, pattern="^(open|acknowledged|resolved|false_positive)$"),
                      severity: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
                      limit: int = Query(default=25, ge=1, le=100), offset: int = Query(default=0, ge=0),
                      _: CurrentUser = Depends(get_current_user)) -> dict:
    where, params = ["TRUE"], []
    for cond, val in (("a.status = %s", status), ("a.severity = %s", severity)):
        if val:
            where.append(cond)
            params.append(val)
    clause = " AND ".join(where)
    total = (await fetch_one(f"SELECT count(*) AS n FROM alerts a WHERE {clause}", params))["n"]
    items = await fetch_all(
        f"SELECT {COLUMNS} FROM alerts a LEFT JOIN internal_assets s ON s.id = a.asset_id WHERE {clause} "
        f"ORDER BY (a.status = 'open') DESC, {SEV_ORDER} DESC, a.created_at DESC LIMIT %s OFFSET %s", [*params, limit, offset])
    return {"total": total, "items": items, "limit": limit, "offset": offset}


@router.get("/alerts/{alert_id}")
async def get_alert(alert_id: int, _: CurrentUser = Depends(get_current_user)) -> dict:
    row = await fetch_one(f"SELECT {COLUMNS}, a.details FROM alerts a LEFT JOIN internal_assets s ON s.id = a.asset_id WHERE a.id = %s", (alert_id,))
    if row is None:
        raise HTTPException(status_code=404, detail="Alerte introuvable.")
    if row["entity_type"] and row["entity_id"]:
        row["score_detail"] = await score_of(row["entity_type"], row["entity_id"])
        row["relations"] = await relations_of(row["entity_type"], row["entity_id"], 25)
    return row


class AlertUpdate(BaseModel):
    status: str = Field(pattern="^(open|acknowledged|resolved|false_positive)$")


@router.patch("/alerts/{alert_id}")
async def update_alert(alert_id: int, payload: AlertUpdate, request: Request, user: CurrentUser = Depends(require_roles(*ANALYSTS))) -> dict:
    row = await fetch_one("UPDATE alerts SET status = %s, updated_at = now() WHERE id = %s RETURNING id, status", (payload.status, alert_id))
    if row is None:
        raise HTTPException(status_code=404, detail="Alerte introuvable.")
    await log_action(request, user.id, "alert_status_changed", "alert", alert_id, {"status": payload.status})
    return row


@router.post("/alerts/{alert_id}/thehive")
async def send_to_thehive(alert_id: int, request: Request, user: CurrentUser = Depends(require_roles(*SOC_WRITE))) -> dict:
    alert = await fetch_one(f"SELECT {COLUMNS} FROM alerts a LEFT JOIN internal_assets s ON s.id = a.asset_id WHERE a.id = %s", (alert_id,))
    if alert is None:
        raise HTTPException(status_code=404, detail="Alerte introuvable.")
    ioc = await fetch_one("SELECT type, value FROM iocs WHERE id = %s", (alert["entity_id"],)) if alert["entity_type"] == "ioc" else None
    try:
        created = await thehive.push_alert(alert, ioc, get_settings(), getattr(request.app.state, "thehive_transport", None))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except (ConnectionError, RuntimeError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from None
    ref = str(created.get("_id") or created.get("id") or "")
    await fetch_one("UPDATE alerts SET thehive_case_id = %s WHERE id = %s RETURNING id", (ref or None, alert_id))
    await log_action(request, user.id, "alert_sent_thehive", "alert", alert_id, {"thehive_id": ref})
    return {"thehive_id": ref}


@router.get("/alert-rules")
async def list_rules(_: CurrentUser = Depends(get_current_user)) -> list[dict]:
    return await fetch_all("SELECT code, label, description, enabled, min_score FROM alert_rules ORDER BY code")


class RuleUpdate(BaseModel):
    enabled: bool | None = None
    min_score: int | None = Field(default=None, ge=0, le=100)


@router.patch("/alert-rules/{code}")
async def update_rule(code: str, payload: RuleUpdate, request: Request, admin: CurrentUser = Depends(require_roles(ADMIN))) -> dict:
    row = await fetch_one(
        "UPDATE alert_rules SET enabled = COALESCE(%s, enabled), min_score = COALESCE(%s, min_score) WHERE code = %s RETURNING code, enabled, min_score",
        (payload.enabled, payload.min_score, code))
    if row is None:
        raise HTTPException(status_code=404, detail="Règle introuvable.")
    await log_action(request, admin.id, "alert_rule_updated", "alert_rule", code, payload.model_dump(exclude_none=True))
    return row
