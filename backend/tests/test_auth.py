import uuid

import psycopg

from tests.conftest import DSN, PASSWORD, requires_db

pytestmark = requires_db


def test_login_success_returns_token_and_role(client, make_user):
    email, pw = make_user("soc_analyst")
    r = client.post("/auth/login", json={"email": email.upper(), "password": pw})
    assert r.status_code == 200
    body = r.json()
    assert body["user"]["role"] == "soc_analyst"
    assert body["token_type"] == "bearer"
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert me.status_code == 200 and me.json()["email"] == email


def test_wrong_password_and_unknown_user_look_identical(client, make_user):
    email, _ = make_user()
    a = client.post("/auth/login", json={"email": email, "password": "mauvais-mot-de-passe"})
    b = client.post("/auth/login", json={"email": f"{uuid.uuid4().hex}@example.com", "password": "x"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_inactive_user_cannot_login(client, make_user):
    email, pw = make_user(active=False)
    assert client.post("/auth/login", json={"email": email, "password": pw}).status_code == 401


def test_protected_routes_need_a_valid_token(client):
    assert client.get("/auth/me").status_code == 401
    assert client.get("/auth/me", headers={"Authorization": "Bearer pas.un.jeton"}).status_code == 401
    assert client.get("/vulnerabilities").status_code == 401


def test_login_is_rate_limited(client, make_user):
    email, pw = make_user()
    for _ in range(5):
        assert client.post("/auth/login", json={"email": email, "password": "faux"}).status_code == 401
    # Même avec le bon mot de passe, le compte est temporairement bloqué
    assert client.post("/auth/login", json={"email": email, "password": pw}).status_code == 429


def test_rbac_ciso_cannot_manage_users_and_denial_is_audited(client, auth_headers):
    ciso = auth_headers("ciso")
    assert client.get("/users", headers=ciso).status_code == 403
    admin = auth_headers("admin")
    logs = client.get("/audit-logs?action=access_denied", headers=admin).json()
    assert logs["total"] >= 1


def test_admin_creates_user_who_can_login(client, auth_headers):
    admin = auth_headers("admin")
    email = f"new-{uuid.uuid4().hex[:8]}@example.com"
    r = client.post(
        "/users", headers=admin,
        json={"email": email, "full_name": "Nouvel Analyste", "password": "UnMotDePasse-Solide1", "role": "cti_analyst"},
    )
    assert r.status_code == 201 and r.json()["role"] == "cti_analyst"
    assert "password_hash" not in r.json()
    assert client.post("/auth/login", json={"email": email, "password": "UnMotDePasse-Solide1"}).status_code == 200


def test_weak_password_and_unknown_role_are_rejected(client, auth_headers):
    admin = auth_headers("admin")
    base = {"email": "a@example.com", "full_name": "Test User", "password": "court", "role": "cti_analyst"}
    assert client.post("/users", headers=admin, json=base).status_code == 422
    assert client.post("/users", headers=admin, json={**base, "password": "UnMotDePasse-Solide1", "role": "root"}).status_code == 422


def test_admin_cannot_lock_themselves_out(client, make_user):
    email, pw = make_user("admin")
    token = client.post("/auth/login", json={"email": email, "password": pw}).json()
    headers = {"Authorization": f"Bearer {token['access_token']}"}
    uid = token["user"]["id"]
    assert client.patch(f"/users/{uid}", headers=headers, json={"is_active": False}).status_code == 400
    assert client.patch(f"/users/{uid}", headers=headers, json={"role": "ciso"}).status_code == 400


def test_login_events_are_audited(client, make_user):
    email, pw = make_user()
    client.post("/auth/login", json={"email": email, "password": "faux"})
    client.post("/auth/login", json={"email": email, "password": pw})
    with psycopg.connect(DSN) as conn:
        actions = {r[0] for r in conn.execute(
            "SELECT action FROM audit_logs WHERE details->>'email' = %s OR user_id = (SELECT id FROM users WHERE email = %s)",
            (email, email),
        )}
    assert {"login_failed", "login_success"} <= actions
