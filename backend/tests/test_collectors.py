import httpx
import psycopg
import pytest
from psycopg.rows import dict_row

from app.collectors.cisa_kev import CisaKevConnector, parse_kev_item
from app.collectors.nvd import NvdConnector, parse_cve
from app.collectors.runner import create_job, execute_job
from app.config import get_settings
from tests.conftest import DSN, requires_db

KEV_CATALOG = {
    "catalogVersion": "2026.12.01",
    "dateReleased": "2026-12-01T10:00:00Z",
    "vulnerabilities": [
        {"cveID": "CVE-2099-0001", "vendorProject": "Acme", "product": "Gateway", "shortDescription": "RCE dans Gateway.",
         "dateAdded": "2026-11-30", "dueDate": "2026-12-21", "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2099-0002", "vendorProject": "Acme", "product": "Portal", "shortDescription": "Contournement d'authentification.",
         "dateAdded": "2026-11-29", "dueDate": "2026-12-20", "knownRansomwareCampaignUse": "Unknown"},
        {"cveID": "pas-un-cve", "vendorProject": "X", "product": "Y"},
    ],
}

NVD_PAGE = {
    "totalResults": 2,
    "vulnerabilities": [
        {"cve": {
            "id": "CVE-2099-0001", "published": "2026-11-20T10:00:00.000", "lastModified": "2026-12-01T08:00:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "es", "value": "ignorer"}, {"lang": "en", "value": "Remote code execution in Gateway."}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseSeverity": "CRITICAL"}}]},
            "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:gateway:1.0:*:*:*:*:*:*:*"}]}]}],
            "references": [{"url": "https://example.com/advisory"}],
        }},
        {"cve": {"id": "CVE-2099-0003", "vulnStatus": "Rejected", "descriptions": [{"lang": "en", "value": "** REJECT **"}]}},
    ],
}


def mock_client(payload: dict) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=payload)))


def test_parse_kev_item_filters_invalid_ids():
    assert parse_kev_item({"cveID": "nope"}, 1) is None
    row = parse_kev_item(KEV_CATALOG["vulnerabilities"][0], 1)
    assert row["cve_id"] == "CVE-2099-0001" and row["ransomware"] is True and str(row["due"]) == "2026-12-21"


def test_parse_cve_extracts_cvss_and_product_and_skips_rejected():
    parsed = parse_cve(NVD_PAGE["vulnerabilities"][0], 1)
    assert parsed["cvss_score"] == 9.8 and parsed["severity"] == "critical"
    assert parsed["description"] == "Remote code execution in Gateway."
    assert (parsed["vendor"], parsed["product"]) == ("acme", "gateway")
    assert parse_cve(NVD_PAGE["vulnerabilities"][1], 1) is None


@pytest.fixture
def conn(migrated):
    with psycopg.connect(DSN, autocommit=True, row_factory=dict_row) as c:
        c.execute("DELETE FROM vulnerabilities WHERE cve_id LIKE 'CVE-2099-%'")
        c.execute("UPDATE threat_sources SET requests_today = 0, quota_reset_at = NULL")
        yield c
        c.execute("DELETE FROM vulnerabilities WHERE cve_id LIKE 'CVE-2099-%'")


def source(conn, name):
    return conn.execute("SELECT * FROM threat_sources WHERE name = %s", (name,)).fetchone()


@requires_db
def test_kev_collection_inserts_then_updates(conn):
    connector = CisaKevConnector(source(conn, "cisa_kev"), get_settings(), client=mock_client(KEV_CATALOG))
    first = connector.run(conn)
    assert (first.fetched, first.new, first.updated) == (2, 2, 0)
    second = connector.run(conn)
    assert (second.new, second.updated) == (0, 2)
    row = conn.execute("SELECT is_kev, kev_ransomware_use, vendor FROM vulnerabilities WHERE cve_id = 'CVE-2099-0001'").fetchone()
    assert row == {"is_kev": True, "kev_ransomware_use": True, "vendor": "Acme"}


@requires_db
def test_nvd_enrichment_keeps_kev_flag(conn):
    CisaKevConnector(source(conn, "cisa_kev"), get_settings(), client=mock_client(KEV_CATALOG)).run(conn)
    result = NvdConnector(source(conn, "nvd"), get_settings(), client=mock_client(NVD_PAGE)).run(conn)
    assert result.fetched == 1 and result.updated == 1 and not result.truncated
    row = conn.execute("SELECT is_kev, cvss_score, severity, vendor FROM vulnerabilities WHERE cve_id = 'CVE-2099-0001'").fetchone()
    assert row["is_kev"] is True and float(row["cvss_score"]) == 9.8 and row["severity"] == "critical"
    assert row["vendor"] == "Acme"  # le nom d'origine (KEV) est conservé


@requires_db
def test_runner_records_job_success_and_failure(conn):
    job_id = create_job(DSN, "cisa_kev", "manual", None)
    assert execute_job(DSN, job_id, client=mock_client(KEV_CATALOG)) == "success"
    job = conn.execute("SELECT status, items_new, items_updated FROM collection_jobs WHERE id = %s", (job_id,)).fetchone()
    assert job["status"] == "success" and job["items_new"] + job["items_updated"] == 2

    broken = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404, json={})))
    failing_id = create_job(DSN, "cisa_kev", "manual", None)
    assert execute_job(DSN, failing_id, client=broken) == "failed"
    failed = conn.execute("SELECT status, error FROM collection_jobs WHERE id = %s", (failing_id,)).fetchone()
    assert failed["status"] == "failed" and failed["error"]


@requires_db
def test_collect_endpoint_permissions_and_validation(client, auth_headers):
    assert client.post("/sources/cisa_kev/collect", headers=auth_headers("ciso")).status_code == 403
    assert client.post("/sources/cisa_kev/collect", headers=auth_headers("soc_analyst")).status_code == 403
    cti = auth_headers("cti_analyst")
    with psycopg.connect(DSN, autocommit=True) as c:  # une source désactivée ne se lance pas
        c.execute("UPDATE threat_sources SET enabled = FALSE WHERE name = 'urlhaus'")
        try:
            assert client.post("/sources/urlhaus/collect", headers=cti).status_code == 400
        finally:
            c.execute("UPDATE threat_sources SET enabled = TRUE WHERE name = 'urlhaus'")
    heavy = client.post("/sources/mitre_attack/collect", headers=cti)
    assert heavy.status_code == 400 and "GitHub Actions" in heavy.json()["detail"]
    assert client.post("/sources/inconnue/collect", headers=cti).status_code == 404
