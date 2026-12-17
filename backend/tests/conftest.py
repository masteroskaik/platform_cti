import os
import uuid

os.environ.setdefault("JWT_SECRET", "test-secret-test-secret-test-secret-1234")
os.environ.setdefault("THEHIVE_API_KEY", "test-thehive-key")

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.migrate import run_migrations
from app.security import hash_password

DSN = os.environ.get("DATABASE_URL", "")
PASSWORD = "MotDePasseTest-2026"


def db_available() -> bool:
    if not DSN:
        return False
    try:
        psycopg.connect(DSN, connect_timeout=3).close()
        return True
    except Exception:  # noqa: BLE001
        return False


requires_db = pytest.mark.skipif(not db_available(), reason="Base PostgreSQL non disponible")


@pytest.fixture(scope="session")
def migrated():
    if db_available():
        run_migrations(DSN)


@pytest.fixture(scope="module")
def client(migrated):
    from app.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture
def make_user():
    """Crée un utilisateur de test et retourne (email, mot de passe)."""

    def _make(role: str = "cti_analyst", active: bool = True) -> tuple[str, str]:
        email = f"test-{uuid.uuid4().hex[:10]}@example.com"
        with psycopg.connect(DSN, autocommit=True) as conn:
            conn.execute(
                "INSERT INTO users (email, full_name, password_hash, role_id, is_active) "
                "SELECT %s, %s, %s, id, %s FROM roles WHERE name = %s",
                (email, f"Test {role}", hash_password(PASSWORD), active, role),
            )
        return email, PASSWORD

    return _make


@pytest.fixture
def auth_headers(client, make_user):
    def _headers(role: str) -> dict:
        email, pw = make_user(role)
        r = client.post("/auth/login", json={"email": email, "password": pw})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    return _headers
