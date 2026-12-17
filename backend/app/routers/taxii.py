"""Interface TAXII 2.1 en lecture seule (découverte, collections, objets)."""
from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from app.deps import ANALYSTS, CurrentUser, require_roles
from app.routers.stix import build_objects

router = APIRouter(prefix="/taxii2", tags=["taxii"])
TAXII = "application/taxii+json;version=2.1"
NS = uuid.UUID("0c8e5f4a-77b1-4d62-8d5e-3a9a1f6b2c11")
COLLECTIONS = {
    str(uuid.uuid5(NS, "indicateurs")): {"title": "Indicateurs de compromission", "description": "Indicateurs actifs (STIX indicator) et leurs relations.", "types": {"indicator", "relationship", "identity"}},
    str(uuid.uuid5(NS, "contexte")): {"title": "Contexte de menace", "description": "Malwares, techniques ATT&CK et vulnérabilités exploitées.", "types": {"malware", "attack-pattern", "vulnerability", "relationship", "identity"}},
}


def reply(payload: dict) -> Response:
    return Response(json.dumps(payload, ensure_ascii=False), media_type=TAXII)


@router.get("/")
async def discovery(_: CurrentUser = Depends(require_roles(*ANALYSTS))) -> Response:
    return reply({"title": "Plateforme CTI - TAXII 2.1", "description": "Accès en lecture seule au renseignement de la plateforme.", "default": "/taxii2/root/", "api_roots": ["/taxii2/root/"]})


@router.get("/root/")
async def api_root(_: CurrentUser = Depends(require_roles(*ANALYSTS))) -> Response:
    return reply({"title": "Racine API", "versions": [TAXII], "max_content_length": 10485760})


def describe(cid: str, meta: dict) -> dict:
    return {"id": cid, "title": meta["title"], "description": meta["description"], "can_read": True, "can_write": False, "media_types": ["application/stix+json;version=2.1"]}


@router.get("/root/collections/")
async def collections(_: CurrentUser = Depends(require_roles(*ANALYSTS))) -> Response:
    return reply({"collections": [describe(cid, m) for cid, m in COLLECTIONS.items()]})


@router.get("/root/collections/{cid}/")
async def collection(cid: str, _: CurrentUser = Depends(require_roles(*ANALYSTS))) -> Response:
    if cid not in COLLECTIONS:
        raise HTTPException(status_code=404, detail="Collection inconnue.")
    return reply(describe(cid, COLLECTIONS[cid]))


@router.get("/root/collections/{cid}/objects/")
async def objects(cid: str, request: Request, limit: int = Query(default=100, ge=1, le=500), next: int = Query(default=0, ge=0),
                  added_after: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}"), _: CurrentUser = Depends(require_roles(*ANALYSTS))) -> Response:
    if cid not in COLLECTIONS:
        raise HTTPException(status_code=404, detail="Collection inconnue.")
    wanted = set(request.query_params.get("match[type]", "").split(",")) - {""}
    allowed = COLLECTIONS[cid]["types"] & (wanted or COLLECTIONS[cid]["types"])
    items = [o for o in await build_objects(None, 1500, added_after) if o["type"] in allowed]
    page = items[next:next + limit]
    payload: dict = {"objects": page}
    if next + limit < len(items):
        payload.update({"more": True, "next": str(next + limit)})
    return reply(payload)
