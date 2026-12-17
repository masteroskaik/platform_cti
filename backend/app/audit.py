"""Journal d'audit : qui a fait quoi, quand, depuis quelle IP."""
from __future__ import annotations

import ipaddress
import logging

from fastapi import Request
from psycopg.types.json import Jsonb

from app.db import execute

logger = logging.getLogger("cti.audit")


def client_ip(request: Request | None) -> str | None:
    if request is None or request.client is None:
        return None
    try:
        return str(ipaddress.ip_address(request.client.host))
    except ValueError:
        return None


async def log_action(
    request: Request | None,
    user_id: int | None,
    action: str,
    resource_type: str | None = None,
    resource_id: str | int | None = None,
    details: dict | None = None,
) -> None:
    """Ne doit jamais faire échouer la requête : une erreur d'audit est seulement journalisée."""
    try:
        await execute(
            """
            INSERT INTO audit_logs (user_id, action, resource_type, resource_id, ip_address, user_agent, details)
            VALUES (%s, %s, %s, %s, %s::inet, %s, %s)
            """,
            (
                user_id,
                action,
                resource_type,
                None if resource_id is None else str(resource_id),
                client_ip(request),
                (request.headers.get("user-agent", "")[:300] if request else None),
                Jsonb(details or {}),
            ),
        )
    except Exception:  # noqa: BLE001
        logger.exception("Echec de l'ecriture du journal d'audit (action=%s)", action)
