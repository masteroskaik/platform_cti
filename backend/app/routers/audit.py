from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from app.db import fetch_all, fetch_one
from app.deps import ADMIN, CurrentUser, require_roles

router = APIRouter(prefix="/audit-logs", tags=["audit"])


@router.get("")
async def list_audit_logs(
    action: str | None = Query(default=None, max_length=60),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _: CurrentUser = Depends(require_roles(ADMIN)),
) -> dict:
    where, params = "", []
    if action:
        where, params = "WHERE a.action = %s", [action]
    total = (await fetch_one(f"SELECT count(*) AS n FROM audit_logs a {where}", params))["n"]
    items = await fetch_all(
        f"""
        SELECT a.id, a.created_at, a.action, a.resource_type, a.resource_id, a.ip_address, a.details,
               u.email AS user_email
        FROM audit_logs a LEFT JOIN users u ON u.id = a.user_id
        {where}
        ORDER BY a.created_at DESC, a.id DESC
        LIMIT %s OFFSET %s
        """,
        [*params, limit, offset],
    )
    return {"total": total, "items": items, "limit": limit, "offset": offset}
