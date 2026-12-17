import httpx
import psycopg
import pytest
from psycopg.rows import dict_row

from app.collectors import REGISTRY
from app.collectors.abuseipdb import AbuseIpdbConnector
from app.collectors.misp_circl import MispCirclConnector, parse_event
from app.collectors.otx import OtxConnector, parse_pulse
from app.collectors.run import main as run_main
from app.config import get_settings
from app.enrichment import enrich_ioc
from tests.conftest import DSN, requires_db


def routed(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def fixed(payload):
    return routed(lambda r: httpx.Response(200, json=payload))


@pytest.fixture
def conn(migrated):
    with psycopg.connect(DSN, autocommit=True, row_factory=dict_row) as c:
        c.execute("UPDATE threat_sources SET requests_today = 0, quota_reset_at = NULL")
        yield c
        c.execute("DELETE FROM iocs WHERE source_id IN (SELECT id FROM threat_sources WHERE name IN ('abuseipdb', 'alienvault_otx', 'misp_circl'))")
        c.execute("DELETE FROM malwares WHERE name IN ('TestFamilyOtx', 'TestFamilyCircl')")


def source(conn, name):
    return conn.execute("SELECT * FROM threat_sources WHERE name = %s", (name,)).fetchone()


def test_all_eight_sources_have_a_connector(migrated):
    assert set(REGISTRY) == {"cisa_kev", "nvd", "mitre_attack", "threatfox", "urlhaus", "abuseipdb", "alienvault_otx", "misp_circl"}


def test_otx_parsing_filters_types_and_inactive():
    pulse = {"created": "2026-12-01T10:00:00", "modified": "2026-12-02T10:00:00", "tags": ["Botnet"], "malware_families": [{"display_name": "TestFamilyOtx"}], "adversary": "APT-Test",
             "indicators": [{"type": "IPv4", "indicator": "8.8.4.4", "is_active": 1}, {"type": "domain", "indicator": "bad.example.com"}, {"type": "FileHash-SHA256", "indicator": "a" * 64},
                            {"type": "CVE", "indicator": "CVE-2021-44228"}, {"type": "IPv4", "indicator": "9.9.9.9", "is_active": 0}, {"type": "IPv4", "indicator": "10.0.0.1"}]}
    rows = parse_pulse(pulse, 60)
    assert {(r["type"], r["value"]) for r in rows} == {("ipv4", "8.8.4.4"), ("domain", "bad.example.com"), ("sha256", "a" * 64)}
    assert rows[0]["malware_family"] == "TestFamilyOtx" and "apt-test" in rows[0]["tags"]


@requires_db
def test_otx_collection_paginates_and_requires_key(conn, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "otx_api_key", "")
    with pytest.raises(RuntimeError, match="OTX_API_KEY"):
        OtxConnector(source(conn, "alienvault_otx"), settings, client=fixed({})).run(conn)
    monkeypatch.setattr(settings, "otx_api_key", "k")
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.params["page"], request.headers["x-otx-api-key"]))
        page = request.url.params["page"]
        pulse = {"created": "2026-12-01T10:00:00", "malware_families": ["TestFamilyOtx"], "indicators": [{"type": "IPv4" if page == "1" else "domain", "indicator": "8.8.4.4" if page == "1" else "bad.example.com"}]}
        return httpx.Response(200, json={"results": [pulse], "next": "https://otx.alienvault.com/next" if page == "1" else None})

    result = OtxConnector(source(conn, "alienvault_otx"), settings, client=routed(handler)).run(conn)
    assert result.fetched == 2 and result.new == 2 and seen == [("1", "k"), ("2", "k")]
    assert conn.execute("SELECT count(*) AS n FROM ioc_relationships r JOIN iocs i ON i.id = r.from_id WHERE i.malware_family = 'TestFamilyOtx' AND r.to_type = 'malware'").fetchone()["n"] == 2
    empty = OtxConnector(source(conn, "alienvault_otx"), settings, client=fixed({"results": [], "next": None})).run(conn)
    assert "abonnez-vous" in empty.details["note"]


@requires_db
def test_abuseipdb_blacklist_collection(conn, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "abuseipdb_api_key", "k")
    payload = {"meta": {"generatedAt": "2026-12-09T10:00:00+00:00"}, "data": [
        {"ipAddress": "8.8.4.4", "abuseConfidenceScore": 100, "countryCode": "CN", "lastReportedAt": "2026-12-09T09:00:00+00:00"},
        {"ipAddress": "192.168.1.5", "abuseConfidenceScore": 100}]}
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured.update(request.url.params, key=request.headers["key"])
        return httpx.Response(200, json=payload)

    result = AbuseIpdbConnector(source(conn, "abuseipdb"), settings, client=routed(handler)).run(conn)
    assert (result.fetched, result.new, result.details["invalid_skipped"]) == (1, 1, 1)
    assert captured["confidenceMinimum"] == "90" and captured["key"] == "k"
    row = conn.execute("SELECT confidence, tags FROM iocs WHERE value = '8.8.4.4' AND source_id = %s", (source(conn, "abuseipdb")["id"],)).fetchone()
    assert row["confidence"] == 100 and "cn" in row["tags"]


def test_misp_event_parsing():
    event = {"timestamp": "1764576000", "Tag": [{"name": "tlp:white"}, {"name": 'misp-galaxy:malpedia="TestFamilyCircl - extra"'}],
             "Attribute": [{"type": "ip-dst", "value": "8.8.4.4", "to_ids": True, "category": "Network activity"},
                           {"type": "ip-dst", "value": "9.9.9.9", "to_ids": False},
                           {"type": "filename|sha256", "value": "evil.exe|" + "b" * 64, "to_ids": "1", "category": "Payload delivery"},
                           {"type": "comment", "value": "texte libre", "to_ids": True}],
             "Object": [{"Attribute": [{"type": "domain", "value": "bad.example.com", "to_ids": True}]}]}
    rows = parse_event(event, 60)
    assert {(r["type"], r["value"]) for r in rows} == {("ipv4", "8.8.4.4"), ("sha256", "b" * 64), ("domain", "bad.example.com")}
    assert all(r["malware_family"] == "TestFamilyCircl" and "tlp:white" not in r["tags"] for r in rows)
    assert next(r for r in rows if r["type"] == "sha256")["threat_type"] == "payload_delivery"


@requires_db
def test_misp_circl_collection_reads_most_recent_events(conn):
    manifest = {"old-event": {"timestamp": "100"}, "new-event": {"timestamp": "200"}}
    event = {"Event": {"timestamp": "1764576000", "Attribute": [{"type": "domain", "value": "bad.example.com", "to_ids": True}]}}
    fetched = []

    def handler(request: httpx.Request) -> httpx.Response:
        fetched.append(request.url.path.rsplit("/", 1)[-1])
        return httpx.Response(200, json=manifest if request.url.path.endswith("manifest.json") else event)

    src = {**source(conn, "misp_circl"), "config": {"max_events": 1, "retention_days": 60}}
    result = MispCirclConnector(src, get_settings(), client=routed(handler)).run(conn)
    assert fetched == ["manifest.json", "new-event.json"] and result.new == 1  # seul l'événement le plus récent est lu


@requires_db
def test_cli_skips_sources_without_key(conn, monkeypatch, capsys):
    import sys

    settings = get_settings()
    for key in ("otx_api_key", "abuseipdb_api_key", "abusech_auth_key"):
        monkeypatch.setattr(settings, key, "")
    monkeypatch.setattr(sys, "argv", ["run"])
    conn.execute("UPDATE threat_sources SET enabled = FALSE WHERE name IN ('nvd', 'cisa_kev', 'misp_circl')")  # évite tout appel réseau
    try:
        assert run_main() == 0
    finally:
        conn.execute("UPDATE threat_sources SET enabled = TRUE WHERE name IN ('nvd', 'cisa_kev', 'misp_circl')")
    out = capsys.readouterr().out
    assert "[alienvault_otx] ignorée" in out and "[abuseipdb] ignorée" in out and "[threatfox] ignorée" in out and "[urlhaus] ignorée" in out


@requires_db
def test_abuseipdb_enrichment_when_key_present(conn, monkeypatch):
    monkeypatch.setattr(get_settings(), "abuseipdb_api_key", "k")
    src = source(conn, "threatfox")["id"]
    ioc_id = conn.execute("INSERT INTO iocs (type, value, source_id, confidence) VALUES ('ipv4', '93.184.216.34', %s, 70) RETURNING id", (src,)).fetchone()["id"]

    def handler(request: httpx.Request) -> httpx.Response:
        if "abuseipdb" in request.url.host:
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": 87, "totalReports": 12, "countryCode": "US"}})
        return httpx.Response(200, json={"status": "success", "country": "États-Unis"})

    try:
        res = enrich_ioc(conn, {"id": ioc_id, "type": "ipv4", "value": "93.184.216.34"}, client=routed(handler))
        assert res["abuseipdb"]["data"]["abuseConfidenceScore"] == 87 and res["ip-api"]["data"]["country"] == "États-Unis"
    finally:
        conn.execute("DELETE FROM iocs WHERE id = %s", (ioc_id,))


@requires_db
def test_sources_api_reports_missing_key(client, auth_headers, monkeypatch):
    monkeypatch.setattr(get_settings(), "otx_api_key", "")
    rows = {r["name"]: r for r in client.get("/sources", headers=auth_headers("ciso")).json()}
    assert rows["alienvault_otx"]["key_missing"] is True and rows["misp_circl"]["key_missing"] is False and rows["alienvault_otx"]["has_connector"]
