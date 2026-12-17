"""Applique les migrations SQL de backend/migrations/ (ordre alphabetique, une seule fois).

Usage :  python -m app.migrate
"""
from __future__ import annotations

import pathlib
import sys

import psycopg

from app.config import get_settings

MIGRATIONS_DIR = pathlib.Path(__file__).resolve().parent.parent / "migrations"


def run_migrations(dsn: str) -> list[str]:
    applied_now: list[str] = []
    with psycopg.connect(dsn, autocommit=True, prepare_threshold=None) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                filename   TEXT PRIMARY KEY,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
            """
        )
        done = {row[0] for row in conn.execute("SELECT filename FROM schema_migrations")}
        for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
            if path.name in done:
                continue
            sql = path.read_text(encoding="utf-8")
            with conn.transaction():
                conn.execute(sql)
                conn.execute("INSERT INTO schema_migrations (filename) VALUES (%s)", (path.name,))
            applied_now.append(path.name)
    return applied_now


def main() -> int:
    settings = get_settings()
    if not settings.database_url:
        print("ERREUR : DATABASE_URL est manquant.", file=sys.stderr)
        return 1
    applied = run_migrations(settings.database_url)
    if applied:
        print("Migrations appliquees : " + ", ".join(applied))
    else:
        print("Base deja a jour.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
