import psycopg
import pytest

from tests.conftest import DSN, requires_db

pytestmark = requires_db


@pytest.fixture
def sample(migrated):
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DELETE FROM vulnerabilities WHERE cve_id LIKE 'CVE-2098-%'")
        c.execute(
            """
            INSERT INTO vulnerabilities (cve_id, description, cvss_score, severity, vendor, product, is_kev, published_at) VALUES
            ('CVE-2098-0001', 'Injection SQL dans Zebra', 9.8, 'critical', 'zebra', 'shop', TRUE, now()),
            ('CVE-2098-0002', 'XSS dans Zebra', 5.4, 'medium', 'zebra', 'shop', FALSE, now() - interval '1 day'),
            ('CVE-2098-0003', 'Fuite mémoire', 3.1, 'low', 'other', 'lib', FALSE, now() - interval '2 day')
            """
        )
        yield
        c.execute("DELETE FROM vulnerabilities WHERE cve_id LIKE 'CVE-2098-%'")


def test_filters_and_sorting(client, auth_headers, sample):
    h = auth_headers("ciso")  # lecture ouverte à tous les rôles connectés
    r = client.get("/vulnerabilities?q=CVE-2098&sort=cvss_desc", headers=h).json()
    assert [i["cve_id"] for i in r["items"]] == ["CVE-2098-0001", "CVE-2098-0002", "CVE-2098-0003"]
    assert client.get("/vulnerabilities?q=zebra&kev=true", headers=h).json()["total"] == 1
    assert client.get("/vulnerabilities?q=CVE-2098&severity=low", headers=h).json()["total"] == 1
    assert client.get("/vulnerabilities?q=CVE-2098&min_cvss=5", headers=h).json()["total"] == 2
    assert client.get("/vulnerabilities?limit=1&q=CVE-2098", headers=h).json()["total"] == 3


def test_invalid_sort_and_injection_attempts(client, auth_headers, sample):
    h = auth_headers("cti_analyst")
    assert client.get("/vulnerabilities?sort=id;DROP TABLE users", headers=h).status_code == 422
    r = client.get("/vulnerabilities", params={"q": "' OR 1=1 --"}, headers=h)
    assert r.status_code == 200 and r.json()["total"] == 0


def test_detail_and_not_found(client, auth_headers, sample):
    h = auth_headers("soc_analyst")
    assert client.get("/vulnerabilities/cve-2098-0001", headers=h).json()["is_kev"] is True
    assert client.get("/vulnerabilities/CVE-2098-9999", headers=h).status_code == 404


def test_overview_counts(client, auth_headers, sample):
    body = client.get("/stats/overview", headers=auth_headers("ciso")).json()
    assert body["counts"]["vulnerabilities"] >= 3 and body["counts"]["kev"] >= 1
