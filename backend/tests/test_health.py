from fastapi.testclient import TestClient

from app.main import app


def test_health_liveness():
    # Sans "with", le lifespan (connexion DB) n'est pas execute.
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
