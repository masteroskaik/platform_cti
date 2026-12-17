from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field, IPvAnyAddress
from psycopg.types.json import Jsonb

from app.audit import log_action
from app.db import fetch_all, fetch_one, get_pool
from app.deps import SOC_WRITE, CurrentUser, get_current_user, require_roles

router = APIRouter(tags=["assets"])


class Software(BaseModel):
    vendor: str = Field(max_length=80)
    product: str = Field(max_length=80)
    version: str | None = Field(default=None, max_length=40)


class AssetIn(BaseModel):
    hostname: str = Field(min_length=1, max_length=120)
    ip_address: IPvAnyAddress | None = None
    os_name: str | None = Field(default=None, max_length=60)
    os_version: str | None = Field(default=None, max_length=40)
    services: list[dict] = Field(default_factory=list, max_length=50)
    software: list[Software] = Field(default_factory=list, max_length=100)
    criticality: int = Field(default=3, ge=1, le=5)
    is_exposed: bool = False
    owner: str | None = Field(default=None, max_length=80)


class EventIn(BaseModel):
    event_time: str
    log_type: str = Field(default="other", pattern="^(auth|web|host_alert|network_alert|firewall|other)$")
    asset_hostname: str | None = None
    src_ip: IPvAnyAddress | None = None
    dst_ip: IPvAnyAddress | None = None
    username: str | None = Field(default=None, max_length=80)
    url: str | None = Field(default=None, max_length=2048)
    message: str | None = Field(default=None, max_length=1000)
    raw: dict = Field(default_factory=dict)


@router.get("/assets")
async def list_assets(_: CurrentUser = Depends(get_current_user)) -> list[dict]:
    return await fetch_all(
        """SELECT a.id, a.hostname, host(a.ip_address) AS ip_address, a.os_name, a.os_version, a.services, a.software, a.criticality, a.is_exposed, a.owner, a.is_demo,
                  (SELECT count(*) FROM alerts al WHERE al.asset_id = a.id AND al.status = 'open') AS open_alerts
           FROM internal_assets a ORDER BY a.criticality DESC, a.hostname""")


@router.post("/assets/import", status_code=201)
async def import_assets(items: list[AssetIn], request: Request, user: CurrentUser = Depends(require_roles(*SOC_WRITE))) -> dict:
    if len(items) > 500:
        from fastapi import HTTPException
        raise HTTPException(status_code=413, detail="500 actifs maximum par import.")
    async with get_pool().connection() as conn:
        async with conn.transaction():
            for a in items:
                await conn.execute(
                    """INSERT INTO internal_assets (hostname, ip_address, os_name, os_version, services, software, criticality, is_exposed, owner)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (hostname) DO UPDATE SET ip_address = EXCLUDED.ip_address, os_name = EXCLUDED.os_name, os_version = EXCLUDED.os_version,
                           services = EXCLUDED.services, software = EXCLUDED.software, criticality = EXCLUDED.criticality,
                           is_exposed = EXCLUDED.is_exposed, owner = EXCLUDED.owner, updated_at = now()""",
                    (a.hostname, str(a.ip_address) if a.ip_address else None, a.os_name, a.os_version, Jsonb(a.services),
                     Jsonb([s.model_dump() for s in a.software]), a.criticality, a.is_exposed, a.owner))
    await log_action(request, user.id, "assets_imported", "asset", None, {"count": len(items)})
    return {"imported": len(items)}


@router.get("/events")
async def list_events(asset_id: int | None = None, limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
                      _: CurrentUser = Depends(get_current_user)) -> dict:
    where, params = ("WHERE e.asset_id = %s", [asset_id]) if asset_id else ("", [])
    total = (await fetch_one(f"SELECT count(*) AS n FROM security_events e {where}", params))["n"]
    items = await fetch_all(
        f"""SELECT e.id, e.event_time, e.log_type, host(e.src_ip) AS src_ip, host(e.dst_ip) AS dst_ip, e.username, e.url, e.message, a.hostname
            FROM security_events e LEFT JOIN internal_assets a ON a.id = e.asset_id {where}
            ORDER BY e.event_time DESC LIMIT %s OFFSET %s""", [*params, limit, offset])
    return {"total": total, "items": items, "limit": limit, "offset": offset}


@router.post("/events/import", status_code=201)
async def import_events(items: list[EventIn], request: Request, user: CurrentUser = Depends(require_roles(*SOC_WRITE))) -> dict:
    from fastapi import HTTPException
    from datetime import datetime, timezone

    if len(items) > 5000:
        raise HTTPException(status_code=413, detail="5000 événements maximum par import.")
    hosts = {r["hostname"]: r["id"] for r in await fetch_all("SELECT id, hostname FROM internal_assets")}
    rows = []
    for e in items:
        try:
            when = datetime.fromisoformat(e.event_time.replace("Z", "+00:00"))
        except ValueError:
            raise HTTPException(status_code=422, detail=f"Date invalide : {e.event_time[:40]}") from None
        rows.append((hosts.get(e.asset_hostname), when if when.tzinfo else when.replace(tzinfo=timezone.utc), e.log_type,
                     str(e.src_ip) if e.src_ip else None, str(e.dst_ip) if e.dst_ip else None, e.username, e.url, e.message, Jsonb(e.raw)))
    async with get_pool().connection() as conn:
        async with conn.transaction():
            async with conn.cursor() as cur:
                await cur.executemany(
                    "INSERT INTO security_events (asset_id, event_time, log_type, src_ip, dst_ip, username, url, message, raw) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)", rows)
    await log_action(request, user.id, "events_imported", "event", None, {"count": len(rows)})
    return {"imported": len(rows)}
