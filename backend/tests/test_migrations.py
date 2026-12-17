import os

import psycopg
import pytest

from app.migrate import run_migrations

DSN = os.environ.get("DATABASE_URL", "")

EXPECTED_TABLES = {
    "roles", "users", "threat_sources", "collection_jobs", "iocs", "vulnerabilities",
    "attack_techniques", "threat_actors", "malwares", "campaigns", "ioc_relationships",
    "enrichments", "threat_scores", "internal_assets", "security_events", "alerts",
    "investigations", "intelligence_reports", "audit_logs", "knowledge_chunks",
}


def _db_available() -> bool:
    if not DSN:
        return False
    try:
        psycopg.connect(DSN, connect_timeout=3).close()
        return True
    except Exception:  # noqa: BLE001
        return False


pytestmark = pytest.mark.skipif(not _db_available(), reason="Base PostgreSQL non disponible")


def test_migrations_create_schema_and_are_idempotent():
    run_migrations(DSN)
    assert run_migrations(DSN) == []  # deuxieme passage : rien a faire

    with psycopg.connect(DSN) as conn:
        tables = {r[0] for r in conn.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")}
        assert EXPECTED_TABLES <= tables

        roles = {r[0] for r in conn.execute("SELECT name FROM roles")}
        assert roles == {"admin", "cti_analyst", "soc_analyst", "ciso"}

        exts = {r[0] for r in conn.execute("SELECT extname FROM pg_extension")}
        assert {"vector", "pg_trgm"} <= exts
