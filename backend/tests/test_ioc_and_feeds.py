from datetime import datetime, timedelta, timezone

import httpx
import psycopg
import pytest
from psycopg.rows import dict_row

from app.collectors.ioc_store import apply_retention
from app.collectors.mitre import MitreAttackConnector
from app.collectors.runner import create_job, execute_job
from app.collectors.threatfox import ThreatFoxConnector, parse_threatfox_item
from app.collectors.urlhaus import UrlhausConnector, parse_urlhaus_item
from app.config import get_settings
from app.enrichment import enrich_ioc
from app.ioc import normalize_ioc
from tests.conftest import DSN, requires_db


def mock(payload, status=200):
    return httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(status, json=payload)))


def test_normalization_rules():
    assert normalize_ioc("ip:port", "93.184.216.34:443") == ("ipv4", "93.184.216.34")
    assert normalize_ioc("ip", "10.0.0.5") is None  # adresse privée refusée
    assert normalize_ioc("ip", "10.0.0.5", allow_private=True) == ("ipv4", "10.0.0.5")
    assert normalize_ioc("url", "hxxp://Evil[.]Example.COM/Path?a=1#frag") == ("url", "http://evil.example.com/Path?a=1")
    assert normalize_ioc("domain", "Evil-Update.Example.NET.") == ("domain", "evil-update.example.net")
    assert normalize_ioc("md5_hash", "D41D8CD98F00B204E9800998ECF8427E") == ("md5", "d41d8cd98f00b204e9800998ecf8427e")
    assert normalize_ioc("sha256_hash", "abc") is None
    assert normalize_ioc("domain", "pas un domaine") is None
    assert normalize_ioc("url", "javascript:alert(1)") is None
    assert normalize_ioc(None, "x" * 3000) is None


def test_feed_item_parsing():
    tf = parse_threatfox_item({"ioc": "93.184.216.34:443", "ioc_type": "ip:port", "threat_type": "botnet_cc", "malware_printable": "Emotet",
                               "confidence_level": 90, "first_seen": "2026-12-01 10:00:00 UTC", "tags": ["Emotet", "C2"]}, 90)
    assert tf["type"] == "ipv4" and tf["malware_family"] == "Emotet" and tf["confidence"] == 90 and tf["tags"] == ["emotet", "c2"]
    assert parse_threatfox_item({"ioc": "pas valide", "ioc_type": "domain"}, 90) is None
    off = parse_urlhaus_item({"url": "http://bad.example.com/a.exe", "url_status": "offline", "date_added": "2026-12-01 10:00:00 UTC"}, 30)
    on = parse_urlhaus_item({"url": "http://bad.example.com/a.exe", "url_status": "online", "date_added": "2026-12-01 10:00:00 UTC"}, 30)
    assert off["confidence"] < on["confidence"] and off["expires_at"] < on["expires_at"]


@pytest.fixture
def conn(migrated):
    with psycopg.connect(DSN, autocommit=True, row_factory=dict_row) as c:
        c.execute("UPDATE threat_sources SET requests_today = 0, quota_reset_at = NULL")
        yield c
        c.execute("DELETE FROM iocs WHERE value IN ('93.184.216.34', 'http://bad.example.com/a.exe') OR value LIKE 'old-%.example.com'")


def source(conn, name, **extra):
    row = conn.execute("SELECT * FROM threat_sources WHERE name = %s", (name,)).fetchone()
    return {**row, **extra}


@requires_db
def test_threatfox_collection_and_missing_key(conn, monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "abusech_auth_key", "")
    with pytest.raises(RuntimeError, match="ABUSECH_AUTH_KEY"):
        ThreatFoxConnector(source(conn, "threatfox"), settings, client=mock({})).run(conn)
    monkeypatch.setattr(settings, "abusech_auth_key", "k")
    payload = {"query_status": "ok", "data": [
        {"ioc": "93.184.216.34:443", "ioc_type": "ip:port", "threat_type": "botnet_cc", "malware_printable": "Emotet", "confidence_level": 80, "first_seen": "2026-12-01 10:00:00 UTC"},
        {"ioc": "invalide", "ioc_type": "domain"}]}
    result = ThreatFoxConnector(source(conn, "threatfox"), settings, client=mock(payload)).run(conn)
    assert (result.fetched, result.new, result.details["invalid_skipped"]) == (1, 1, 1)
    again = ThreatFoxConnector(source(conn, "threatfox"), settings, client=mock(payload)).run(conn)
    assert (again.new, again.updated) == (0, 1)  # dédupliqué
    assert conn.execute("SELECT count(*) AS n FROM ioc_relationships r JOIN iocs i ON i.id = r.from_id WHERE i.value = '93.184.216.34' AND r.to_type = 'malware'").fetchone()["n"] == 1
    assert ThreatFoxConnector(source(conn, "threatfox"), settings, client=mock({"query_status": "no_result"})).run(conn).fetched == 0


@requires_db
def test_urlhaus_collection(conn, monkeypatch):
    monkeypatch.setattr(get_settings(), "abusech_auth_key", "k")
    payload = {"query_status": "ok", "urls": [{"url": "http://bad.example.com/a.exe", "url_status": "online", "date_added": "2026-12-01 10:00:00 UTC", "threat": "malware_download", "tags": ["exe"]}]}
    result = UrlhausConnector(source(conn, "urlhaus"), get_settings(), client=mock(payload)).run(conn)
    assert result.new == 1


@requires_db
def test_retention_expires_then_purges_but_keeps_evidence(conn):
    src = source(conn, "threatfox")["id"]
    past = datetime.now(timezone.utc) - timedelta(days=200)
    for v in ("old-a.example.com", "old-b.example.com"):
        conn.execute("INSERT INTO iocs (type, value, source_id, confidence, status, expires_at) VALUES ('domain', %s, %s, 50, 'active', %s)", (v, src, past))
    keep_id = conn.execute("SELECT id FROM iocs WHERE value = 'old-b.example.com'").fetchone()["id"]
    ev = conn.execute("INSERT INTO security_events (event_time, log_type) VALUES (now(), 'web') RETURNING id").fetchone()["id"]
    conn.execute("INSERT INTO ioc_relationships (from_type, from_id, to_type, to_id, relation_type, status, justification) VALUES ('ioc', %s, 'event', %s, 'observed_in', 'confirmed', 'test')", (keep_id, ev))
    result = apply_retention(conn, src, purge_days=90)
    assert result["expired"] >= 2 and result["purged"] == 1  # old-b est conservé : il a été vu dans nos journaux
    assert conn.execute("SELECT status FROM iocs WHERE value = 'old-b.example.com'").fetchone()["status"] == "expired"
    conn.execute("DELETE FROM ioc_relationships WHERE to_type = 'event' AND to_id = %s", (ev,))
    conn.execute("DELETE FROM security_events WHERE id = %s", (ev,))


@requires_db
def test_quota_blocks_collection(conn):
    conn.execute("UPDATE threat_sources SET daily_quota = 1, requests_today = 1, quota_reset_at = now() + interval '1 day' WHERE name = 'cisa_kev'")
    try:
        job = create_job(DSN, "cisa_kev", "manual", None)
        assert execute_job(DSN, job, client=mock({"vulnerabilities": []})) == "quota_exceeded"
    finally:
        conn.execute("UPDATE threat_sources SET daily_quota = 50, requests_today = 0, quota_reset_at = NULL WHERE name = 'cisa_kev'")


@requires_db
def test_enrichment_uses_cache_and_survives_provider_failure(conn):
    src = source(conn, "threatfox")["id"]
    ioc_id = conn.execute("INSERT INTO iocs (type, value, source_id, confidence) VALUES ('ipv4', '93.184.216.34', %s, 70) RETURNING id", (src,)).fetchone()["id"]
    ioc = {"id": ioc_id, "type": "ipv4", "value": "93.184.216.34"}
    ok = mock({"status": "success", "country": "États-Unis", "as": "AS15133 Edgecast"})
    first = enrich_ioc(conn, ioc, client=ok)
    assert first["ip-api"]["data"]["country"] == "États-Unis" and first["ip-api"]["cached"] is False
    assert enrich_ioc(conn, ioc, client=mock({}, 500))["ip-api"]["cached"] is True  # le cache évite l'appel
    failing = enrich_ioc(conn, ioc, client=mock({}, 500), force=True)
    assert "error" in failing["ip-api"]


@requires_db
def test_mitre_import_and_demo_replacement(conn):
    bundle = {"type": "bundle", "objects": [
        {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "x_mitre_version": "test-1.0"},
        {"type": "attack-pattern", "id": "attack-pattern--aaaa0000-0000-4000-8000-000000000001", "name": "Test Technique", "description": "Technique de test.",
         "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}], "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}]},
        {"type": "attack-pattern", "id": "attack-pattern--aaaa0000-0000-4000-8000-000000000002", "name": "Révoquée", "revoked": True, "external_references": [{"source_name": "mitre-attack", "external_id": "T9998"}]},
        {"type": "malware", "id": "malware--aaaa0000-0000-4000-8000-000000000003", "name": "TestMalwareXyz", "x_mitre_aliases": ["TMX"]},
        {"type": "relationship", "id": "relationship--1", "relationship_type": "uses", "source_ref": "malware--aaaa0000-0000-4000-8000-000000000003", "target_ref": "attack-pattern--aaaa0000-0000-4000-8000-000000000001"},
    ]}
    try:
        result = MitreAttackConnector(source(conn, "mitre_attack"), get_settings(), client=mock(bundle)).run(conn)
        assert result.details["techniques"] == 1 and result.details["relationships"] == 1 and result.details["attack_version"] == "test-1.0"
        assert conn.execute("SELECT count(*) AS n FROM attack_techniques WHERE technique_id = 'T9998'").fetchone()["n"] == 0  # révoquée ignorée
    finally:
        conn.execute("DELETE FROM ioc_relationships WHERE to_type = 'technique' AND to_id IN (SELECT id FROM attack_techniques WHERE attack_version = 'test-1.0')")
        conn.execute("DELETE FROM attack_techniques WHERE attack_version = 'test-1.0'")
        conn.execute("DELETE FROM malwares WHERE name = 'TestMalwareXyz'")
