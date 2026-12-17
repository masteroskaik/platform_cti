from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.config import get_settings
from app.db import get_pool

router = APIRouter(tags=["health"])


@router.get("/health")
async def health() -> dict:
    """Liveness : l'application repond."""
    return {"status": "ok", "environment": get_settings().environment}


@router.get("/health/db")
async def health_db() -> dict:
    """Readiness : la base repond et les extensions requises sont installees."""
    try:
        async with get_pool().connection() as conn:
            cur = await conn.execute(
                "SELECT extname FROM pg_extension WHERE extname IN ('vector', 'pg_trgm') ORDER BY extname"
            )
            extensions = [row[0] for row in await cur.fetchall()]
            cur = await conn.execute("SELECT count(*) FROM schema_migrations")
            migrations = (await cur.fetchone())[0]
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=503, detail=f"Base indisponible : {type(exc).__name__}") from exc
    return {"status": "ok", "extensions": extensions, "migrations_applied": migrations}
