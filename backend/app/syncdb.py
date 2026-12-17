"""Accès synchrone à la base pour les traitements lourds (exécutés dans un thread)."""
from __future__ import annotations

from collections.abc import Callable
from typing import TypeVar

import psycopg
from fastapi.concurrency import run_in_threadpool
from psycopg.rows import dict_row
from psycopg.types.numeric import FloatLoader

from app.config import get_settings

T = TypeVar("T")


def sync_conn() -> psycopg.Connection:
    conn = psycopg.connect(get_settings().database_url, autocommit=True, prepare_threshold=None, row_factory=dict_row)
    conn.adapters.register_loader("numeric", FloatLoader)
    return conn


async def run_with_conn(fn: Callable[..., T], *args, **kwargs) -> T:
    def job() -> T:
        with sync_conn() as conn:
            return fn(conn, *args, **kwargs)

    return await run_in_threadpool(job)
