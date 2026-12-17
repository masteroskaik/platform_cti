"""Corrélation : relie les indicateurs, les vulnérabilités, les actifs et les événements internes.

Chaque relation est stockée avec un statut (confirmée / supposée), une confiance et une justification lisible.
"""
from __future__ import annotations

import re

import psycopg
from psycopg.types.json import Jsonb


def norm(value: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def cpe_versions(affected: list, vendor: str, product: str) -> set[str]:
    """Versions explicitement citées dans les CPE pour ce couple éditeur/produit."""
    versions = set()
    for cpe in affected or []:
        parts = str(cpe).split(":")
        if len(parts) > 5 and norm(parts[3]) == vendor and norm(parts[4]) == product and parts[5] not in ("*", "-", ""):
            versions.add(parts[5].lower())
    return versions


UPSERT_REL = """
INSERT INTO ioc_relationships (from_type, from_id, to_type, to_id, relation_type, status, confidence, justification)
VALUES (%(ft)s, %(fi)s, %(tt)s, %(ti)s, %(rel)s, %(status)s, %(conf)s, %(why)s)
ON CONFLICT (from_type, from_id, to_type, to_id, relation_type) DO UPDATE SET
    status = EXCLUDED.status, confidence = EXCLUDED.confidence, justification = EXCLUDED.justification
"""


def correlate_iocs_events(conn: psycopg.Connection) -> int:
    """IOC actif (IP, URL, domaine) retrouvé à l'identique dans un événement interne."""
    total = 0
    cols = "(from_type, from_id, to_type, to_id, relation_type, status, confidence, justification)"
    tail = """ON CONFLICT (from_type, from_id, to_type, to_id, relation_type) DO UPDATE SET
                confidence = EXCLUDED.confidence, justification = EXCLUDED.justification"""
    total += conn.execute(
        f"""
        WITH ip_iocs AS MATERIALIZED (
            SELECT i.id, i.value::inet AS ip, i.confidence, s.name AS source
            FROM iocs i JOIN threat_sources s ON s.id = i.source_id
            WHERE i.type IN ('ipv4', 'ipv6') AND i.status = 'active')
        INSERT INTO ioc_relationships {cols}
        SELECT 'ioc', c.id, 'event', e.id, 'observed_in', 'confirmed', c.confidence,
               'Correspondance exacte : l''adresse ' || host(c.ip) || ' (indicateur ' || c.source || ') est '
               || CASE WHEN e.src_ip = c.ip THEN 'la source' ELSE 'la destination' END
               || ' de l''événement du ' || to_char(e.event_time AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC.'
        FROM ip_iocs c JOIN security_events e ON e.src_ip = c.ip OR e.dst_ip = c.ip
        {tail}
        """
    ).rowcount
    total += conn.execute(
        f"""
        INSERT INTO ioc_relationships {cols}
        SELECT 'ioc', i.id, 'event', e.id, 'observed_in', 'confirmed', i.confidence,
               'Correspondance exacte : l''URL de l''indicateur (' || s.name || ') figure dans l''événement du '
               || to_char(e.event_time AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC.'
        FROM iocs i JOIN threat_sources s ON s.id = i.source_id
        JOIN security_events e ON e.url = i.value
        WHERE i.type = 'url' AND i.status = 'active'
        {tail}
        """
    ).rowcount
    total += conn.execute(
        f"""
        INSERT INTO ioc_relationships {cols}
        SELECT 'ioc', i.id, 'event', e.id, 'observed_in', 'confirmed', i.confidence,
               'Correspondance exacte : le domaine ' || i.value || ' (indicateur ' || s.name || ') est le serveur contacté dans l''événement du '
               || to_char(e.event_time AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC.'
        FROM iocs i JOIN threat_sources s ON s.id = i.source_id
        JOIN security_events e ON lower(substring(e.url from '^[a-zA-Z][a-zA-Z0-9+.-]*://([^/:?#]+)')) = i.value
        WHERE i.type = 'domain' AND i.status = 'active'
        {tail}
        """
    ).rowcount
    return total


def correlate_vulns_assets(conn: psycopg.Connection) -> dict:
    """CVE <-> actif d'après les logiciels inventoriés. Confirmée si la version est explicitement listée, sinon supposée."""
    assets = conn.execute("SELECT id, hostname, software FROM internal_assets").fetchall()
    keep: set[tuple[int, int]] = set()
    confirmed = suspected = 0
    for asset in assets:
        for sw in asset["software"] or []:
            vendor, product = norm(sw.get("vendor")), norm(sw.get("product"))
            version = str(sw.get("version") or "").lower()
            if not vendor or not product:
                continue
            vulns = conn.execute(
                """SELECT id, cve_id, affected FROM vulnerabilities
                   WHERE regexp_replace(lower(coalesce(vendor, '')),  '[^a-z0-9]', '', 'g') = %s
                     AND regexp_replace(lower(coalesce(product, '')), '[^a-z0-9]', '', 'g') = %s""",
                (vendor, product),
            ).fetchall()
            label = f"{sw.get('vendor')} {sw.get('product')} {sw.get('version') or ''}".strip()
            for v in vulns:
                listed = cpe_versions(v["affected"], vendor, product)
                if version and version in listed:
                    status, conf = "confirmed", 90
                    why = f"La version {sw.get('version')} de {sw.get('vendor')} {sw.get('product')} est explicitement listée comme vulnérable ({v['cve_id']})."
                    confirmed += 1
                elif listed:
                    status, conf = "suspected", 35
                    why = f"Même produit ({label}) mais la version installée n'est pas listée explicitement : plages de versions non vérifiées."
                    suspected += 1
                else:
                    status, conf = "suspected", 50
                    why = f"Produit correspondant ({label}) ; les versions affectées ne sont pas précisées dans les données collectées."
                    suspected += 1
                conn.execute(UPSERT_REL, {"ft": "vulnerability", "fi": v["id"], "tt": "asset", "ti": asset["id"], "rel": "affects",
                                          "status": status, "conf": conf, "why": why})
                keep.add((v["id"], asset["id"]))

    stale = [
        r["id"] for r in conn.execute(
            "SELECT id, from_id, to_id FROM ioc_relationships WHERE relation_type = 'affects' AND from_type = 'vulnerability' AND to_type = 'asset'"
        ).fetchall() if (r["from_id"], r["to_id"]) not in keep
    ]
    if stale:
        conn.execute("DELETE FROM ioc_relationships WHERE id = ANY(%s)", (stale,))
    return {"confirmed": confirmed, "suspected": suspected, "removed": len(stale)}


def _technique_id(conn: psycopg.Connection, tid: str) -> int | None:
    row = conn.execute("SELECT id FROM attack_techniques WHERE technique_id = %s ORDER BY created_at DESC LIMIT 1", (tid,)).fetchone()
    return row["id"] if row else None


def correlate_techniques(conn: psycopg.Connection) -> int:
    """Règles simples reliant ce qui est observé à des techniques ATT&CK (toujours « supposées », jamais confirmées)."""
    created = 0

    t1190 = _technique_id(conn, "T1190")
    if t1190:
        rows = conn.execute(
            """SELECT DISTINCT r.from_id AS vuln_id, v.cve_id, a.hostname
               FROM ioc_relationships r JOIN vulnerabilities v ON v.id = r.from_id
               JOIN internal_assets a ON a.id = r.to_id
               WHERE r.relation_type = 'affects' AND r.from_type = 'vulnerability' AND r.to_type = 'asset' AND a.is_exposed"""
        ).fetchall()
        for r in rows:
            conn.execute(UPSERT_REL, {"ft": "vulnerability", "fi": r["vuln_id"], "tt": "technique", "ti": t1190, "rel": "enables", "status": "suspected", "conf": 60,
                                      "why": f"{r['cve_id']} touche {r['hostname']}, un actif exposé : exploitation possible via T1190 (Exploit Public-Facing Application)."})
            created += 1

    t1110 = _technique_id(conn, "T1110")
    if t1110:
        rows = conn.execute(
            """SELECT r.from_id AS ioc_id, i.value, count(*) AS n
               FROM ioc_relationships r JOIN iocs i ON i.id = r.from_id JOIN security_events e ON e.id = r.to_id
               WHERE r.relation_type = 'observed_in' AND r.from_type = 'ioc' AND r.to_type = 'event' AND e.log_type = 'auth'
                 AND (e.raw->>'outcome' = 'failure' OR e.message ILIKE '%%fail%%')
               GROUP BY r.from_id, i.value"""
        ).fetchall()
        for r in rows:
            conn.execute(UPSERT_REL, {"ft": "ioc", "fi": r["ioc_id"], "tt": "technique", "ti": t1110, "rel": "suggests", "status": "suspected", "conf": 55,
                                      "why": f"{r['value']} est à l'origine de {r['n']} échec(s) d'authentification : comportement compatible avec T1110 (Brute Force)."})
            created += 1

    t1071 = _technique_id(conn, "T1071")
    if t1071:
        rows = conn.execute(
            """SELECT DISTINCT r.from_id AS ioc_id, i.value
               FROM ioc_relationships r JOIN iocs i ON i.id = r.from_id
               WHERE r.relation_type = 'observed_in' AND r.from_type = 'ioc' AND i.threat_type = 'botnet_cc'"""
        ).fetchall()
        for r in rows:
            conn.execute(UPSERT_REL, {"ft": "ioc", "fi": r["ioc_id"], "tt": "technique", "ti": t1071, "rel": "suggests", "status": "suspected", "conf": 60,
                                      "why": f"{r['value']} est un serveur de commande et contrôle connu et il est contacté depuis le réseau : compatible avec T1071 (Application Layer Protocol)."})
            created += 1
    return created


def run_correlation(conn: psycopg.Connection) -> dict:
    return {
        "iocs_events": correlate_iocs_events(conn),
        "vulns_assets": correlate_vulns_assets(conn),
        "techniques": correlate_techniques(conn),
    }
