"""Pool de connexions PostgreSQL (psycopg 3, asynchrone)."""
from __future__ import annotations

from psycopg.types.numeric import FloatLoader
from psycopg_pool import AsyncConnectionPool

pool: AsyncConnectionPool | None = None


async def _configure(conn) -> None:
    # Les scores (NUMERIC) sont renvoyés comme des nombres JSON, pas comme des chaînes.
    conn.adapters.register_loader("numeric", FloatLoader)


async def open_pool(dsn: str) -> AsyncConnectionPool:
    global pool
    pool = AsyncConnectionPool(
        dsn,
        min_size=1,
        max_size=5,
        open=False,
        configure=_configure,
        # prepare_threshold=None : compatible avec le pooler (PgBouncer) de Neon
        kwargs={"autocommit": True, "prepare_threshold": None},
    )
    await pool.open()
    await pool.wait()
    return pool


async def close_pool() -> None:
    global pool
    if pool is not None:
        await pool.close()
        pool = None


def get_pool() -> AsyncConnectionPool:
    if pool is None:
        raise RuntimeError("Le pool de connexions n'est pas initialise.")
    return pool


# ---------- Aides de requetes (retournent des dictionnaires) ----------
from psycopg.rows import dict_row  # noqa: E402


async def fetch_all(sql: str, params=None) -> list[dict]:
    async with get_pool().connection() as conn:
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(sql, params)
            return await cur.fetchall()


async def fetch_one(sql: str, params=None) -> dict | None:
    async with get_pool().connection() as conn:
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(sql, params)
            return await cur.fetchone()


async def execute(sql: str, params=None) -> None:
    async with get_pool().connection() as conn:
        await conn.execute(sql, params)
