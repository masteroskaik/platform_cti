import time
import uuid

import jwt
import psycopg
import pytest

from app.config import Settings, get_settings
from app.routers import auth as auth_router
from tests.conftest import DSN, PASSWORD, requires_db

pytestmark = requires_db


def forged(payload: dict, secret: str | None = None, algorithm: str = "HS256") -> str:
    return jwt.encode(payload, secret or get_settings().jwt_secret, algorithm=algorithm)


def token_for(client, make_user, role="admin"):
    email, pw = make_user(role)
    data = client.post("/auth/login", json={"email": email, "password": pw}).json()
    return data["access_token"], data["user"]["id"], email


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_forged_and_unsigned_tokens_are_rejected(client, make_user):
    token, uid, _ = token_for(client, make_user, "ciso")
    now = int(time.time())
    assert client.get("/users", headers=bearer(token)).status_code == 403  # le vrai jeton fonctionne mais le rôle limite
    payload = {"sub": str(uid), "role": "admin", "iat": now, "exp": now + 3600}
    assert client.get("/users", headers=bearer(forged(payload, secret="mauvais-secret-" * 4))).status_code == 401  # mauvaise signature
    none_token = jwt.encode(payload, key=None, algorithm="none")
    assert client.get("/users", headers=bearer(none_token)).status_code == 401  # algorithme « none »
    tampered = token.rsplit(".", 1)[0] + ".AAAA"
    assert client.get("/auth/me", headers=bearer(tampered)).status_code == 401  # signature altérée


def test_role_in_token_cannot_escalate_privileges(client, make_user):
    _, uid, _ = token_for(client, make_user, "ciso")
    now = int(time.time())
    admin_claim = forged({"sub": str(uid), "role": "admin", "iat": now, "exp": now + 3600})  # signé avec le vrai secret
    assert client.get("/users", headers=bearer(admin_claim)).status_code == 403  # le rôle est relu en base


def test_expired_token_and_disabled_account(client, make_user):
    token, uid, _ = token_for(client, make_user, "admin")
    now = int(time.time())
    expired = forged({"sub": str(uid), "iat": now - 7200, "exp": now - 3600})
    assert client.get("/auth/me", headers=bearer(expired)).status_code == 401
    assert client.get("/auth/me", headers=bearer(token)).status_code == 200
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("UPDATE users SET is_active = FALSE WHERE id = %s", (uid,))
    assert client.get("/auth/me", headers=bearer(token)).status_code == 401  # le retrait d'accès est immédiat


def test_login_is_throttled_per_ip_across_many_emails(client):
    auth_router = auth_router_module()
    auth_router.ip_limiter._failures.clear()
    try:
        for _ in range(20):
            assert client.post("/auth/login", json={"email": f"{uuid.uuid4().hex}@example.com", "password": "x"}).status_code == 401
        blocked = client.post("/auth/login", json={"email": f"{uuid.uuid4().hex}@example.com", "password": "x"})
        assert blocked.status_code == 429
    finally:
        auth_router.ip_limiter._failures.clear()


def auth_router_module():
    return auth_router


def test_cors_only_allows_declared_origins(client):
    evil = client.options("/auth/login", headers={"Origin": "https://site-malveillant.example", "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in evil.headers
    good = client.options("/auth/login", headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "POST"})
    assert good.headers.get("access-control-allow-origin") == "http://localhost:5173"


def test_oversized_body_is_refused_before_processing(client):
    r = client.post("/auth/login", content=b"x" * 6_100_000, headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_error_responses_do_not_leak_internals(client, make_user):
    token, *_ = token_for(client, make_user, "admin")
    r = client.get("/vulnerabilities/CVE-0000-0000", headers=bearer(token))
    assert r.status_code == 404 and "Traceback" not in r.text and "psycopg" not in r.text
    r = client.post("/auth/login", json={"email": "a" * 400, "password": "x"})
    assert r.status_code == 422 and "Traceback" not in r.text


def test_documentation_is_off_in_production_by_default():
    base = dict(_env_file=None, database_url="x", jwt_secret="a" * 40)
    assert Settings(environment="production", **base).docs_enabled is False
    assert Settings(environment="production", enable_docs=True, **base).docs_enabled is True
    assert Settings(environment="development", **base).docs_enabled is True
