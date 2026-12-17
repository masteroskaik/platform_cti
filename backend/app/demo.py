"""Jeu de données de démonstration cohérent (actifs, journaux, indicateurs, CVE) et son retrait."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import psycopg
from psycopg.types.json import Jsonb

from app.analysis import run_analysis_conn
from app.collectors.ioc_store import link_malware_families, upsert_iocs

ASSETS = [
    ("demo-web-01", "10.20.0.11", "Ubuntu", "22.04", [{"port": 80, "name": "http"}, {"port": 443, "name": "https"}, {"port": 22, "name": "ssh"}],
     [{"vendor": "apache", "product": "http_server", "version": "2.4.49"}, {"vendor": "openbsd", "product": "openssh", "version": "9.2"}], 4, True),
    ("demo-app-01", "10.20.0.21", "Debian", "12", [{"port": 8080, "name": "http-alt"}],
     [{"vendor": "apache", "product": "log4j", "version": "2.14.1"}], 5, False),
    ("demo-db-01", "10.20.0.31", "Debian", "12", [{"port": 5432, "name": "postgresql"}],
     [{"vendor": "postgresql", "product": "postgresql", "version": "16.2"}], 5, False),
]

VULNS = [
    ("CVE-2021-41773", "Traversée de répertoire et exécution de code possibles dans Apache HTTP Server 2.4.49 (jeu de démonstration simplifié).",
     7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "high", "apache", "http_server", ["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"], True, "2021-11-03", "2021-11-17", "2021-10-05"),
    ("CVE-2021-44228", "Exécution de code à distance via la bibliothèque de journalisation Apache Log4j 2 (Log4Shell, jeu de démonstration simplifié).",
     10.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "critical", "apache", "log4j", ["cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"], True, "2021-12-10", "2021-12-24", "2021-12-10"),
    ("CVE-2024-6387", "Situation de compétition dans le démon OpenSSH pouvant mener à l'exécution de code à distance (jeu de démonstration simplifié).",
     8.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "high", "openbsd", "openssh", ["cpe:2.3:a:openbsd:openssh:9.2:*:*:*:*:*:*:*"], False, None, None, "2024-07-01"),
]

TECHNIQUES = [
    ("T1190", "Exploit Public-Facing Application", "Exploitation d'une faiblesse d'une application exposée sur Internet pour obtenir un accès initial.", ["initial-access"]),
    ("T1110", "Brute Force", "Tentatives répétées de devinette de mots de passe pour accéder à des comptes (force brute).", ["credential-access"]),
    ("T1078", "Valid Accounts", "Utilisation de comptes légitimes compromis pour accéder au système.", ["defense-evasion", "persistence", "privilege-escalation", "initial-access"]),
    ("T1059", "Command and Scripting Interpreter", "Exécution de commandes et de scripts via un interpréteur (shell, PowerShell, etc.).", ["execution"]),
    ("T1071", "Application Layer Protocol", "Communication avec un serveur de commande et contrôle via des protocoles applicatifs courants (HTTP, DNS).", ["command-and-control"]),
    ("T1105", "Ingress Tool Transfer", "Téléchargement d'outils ou de fichiers malveillants depuis un serveur externe vers le système compromis.", ["command-and-control"]),
]

IOCS = [  # type, valeur, confiance, type de menace, famille, tags (adresses de documentation RFC 5737 / domaines .example)
    ("ipv4", "203.0.113.50", 80, "botnet_cc", None, ["ssh", "bruteforce"]),
    ("ipv4", "203.0.113.99", 90, "botnet_cc", "Cobalt Strike", ["c2"]),
    ("url", "http://malware-host.example.org/payload.exe", 85, "payload_delivery", "Emotet", ["exe", "dropper"]),
    ("domain", "evil-update.example.net", 75, "botnet_cc", "Cobalt Strike", ["c2"]),
]


def _source_id(conn: psycopg.Connection, name: str) -> int:
    return conn.execute("SELECT id FROM threat_sources WHERE name = %s", (name,)).fetchone()["id"]


def load_demo(conn: psycopg.Connection) -> dict:
    now = datetime.now(timezone.utc)
    demo_src = _source_id(conn, "demo")

    for h, ip, os_name, os_ver, services, software, crit, exposed in ASSETS:
        conn.execute(
            """INSERT INTO internal_assets (hostname, ip_address, os_name, os_version, services, software, criticality, is_exposed, owner, is_demo)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'Démonstration', TRUE) ON CONFLICT (hostname) DO NOTHING""",
            (h, ip, os_name, os_ver, Jsonb(services), Jsonb(software), crit, exposed),
        )
    ids = {r["hostname"]: r["id"] for r in conn.execute("SELECT id, hostname FROM internal_assets WHERE is_demo").fetchall()}

    for cve, desc, cvss, vec, sev, vendor, product, affected, kev, kev_add, kev_due, pub in VULNS:
        conn.execute(
            """INSERT INTO vulnerabilities (cve_id, description, cvss_score, cvss_vector, severity, published_at, modified_at, vendor, product,
                                            affected, is_kev, kev_added_at, kev_due_date, kev_ransomware_use, source_id)
               VALUES (%s, %s, %s, %s, %s, %s, now() - interval '2 days', %s, %s, %s, %s, %s, %s, FALSE, %s) ON CONFLICT (cve_id) DO NOTHING""",
            (cve, desc, cvss, vec, sev, pub, vendor, product, Jsonb(affected), kev, kev_add, kev_due, demo_src),
        )

    if conn.execute("SELECT 1 FROM attack_techniques LIMIT 1").fetchone() is None:
        for tid, name, desc, tactics in TECHNIQUES:
            conn.execute(
                """INSERT INTO attack_techniques (technique_id, name, description, tactics, attack_version)
                   VALUES (%s, %s, %s, %s, 'demo') ON CONFLICT DO NOTHING""", (tid, name, desc, tactics))

    rows = [{"type": t, "value": v, "confidence": c, "threat_type": tt, "malware_family": m, "tags": tags,
             "first_seen": now - timedelta(days=3), "last_seen": now - timedelta(hours=2), "expires_at": now + timedelta(days=30)}
            for t, v, c, tt, m, tags in IOCS]
    upsert_iocs(conn, demo_src, rows, job_id=None, is_demo=True)
    link_malware_families(conn, demo_src, None)

    # Relations malware -> technique (jeu de démonstration, remplacées par ATT&CK si le référentiel est importé)
    tech = {r["technique_id"]: r["id"] for r in conn.execute("SELECT technique_id, id FROM attack_techniques WHERE attack_version = 'demo'").fetchall()}
    for malware, tids in {"Cobalt Strike": ["T1071", "T1059"], "Emotet": ["T1105", "T1059"]}.items():
        m = conn.execute("SELECT id FROM malwares WHERE lower(name) = lower(%s)", (malware,)).fetchone()
        for tid in tids:
            if m and tid in tech:
                conn.execute(
                    """INSERT INTO ioc_relationships (from_type, from_id, to_type, to_id, relation_type, status, confidence, justification, source_id)
                       VALUES ('malware', %s, 'technique', %s, 'uses', 'confirmed', 90, 'Relation issue du jeu de démonstration (simplification d''ATT&CK).', %s)
                       ON CONFLICT DO NOTHING""", (m["id"], tech[tid], demo_src))

    events = []
    web, app = ids["demo-web-01"], ids["demo-app-01"]
    for k in range(12):  # force brute SSH
        events.append((web, now - timedelta(hours=2, minutes=-5 * k), "auth", "203.0.113.50", "10.20.0.11", ["root", "admin", "ubuntu"][k % 3], None,
                       f"Failed password for {['root', 'admin', 'ubuntu'][k % 3]} from 203.0.113.50 port {40000 + k} ssh2", {"outcome": "failure", "service": "sshd"}))
    events.append((web, now - timedelta(hours=1), "web", "198.51.100.23", "10.20.0.11", None, "http://demo-web-01/cgi-bin/.%2e/.%2e/.%2e/bin/sh",
                   "GET /cgi-bin/.%2e/.%2e/.%2e/bin/sh 200", {"outcome": "success"}))
    events.append((app, now - timedelta(minutes=50), "firewall", "10.20.0.21", "203.0.113.99", None, None, "ALLOW tcp 10.20.0.21:51544 -> 203.0.113.99:443", {"action": "allow"}))
    events.append((app, now - timedelta(minutes=45), "web", "10.20.0.21", None, None, "http://malware-host.example.org/payload.exe", "GET payload.exe 200", {"outcome": "success"}))
    events.append((app, now - timedelta(minutes=40), "web", "10.20.0.21", None, None, "http://evil-update.example.net/check", "GET /check 200", {"outcome": "success"}))
    for k in range(8):  # bruit normal
        events.append((ids["demo-db-01"], now - timedelta(minutes=15 * k), "auth", "10.20.0.21", "10.20.0.31", "app_user", None, "Accepted password for app_user", {"outcome": "success"}))
    with conn.cursor() as cur:
        cur.executemany(
            """INSERT INTO security_events (asset_id, event_time, log_type, src_ip, dst_ip, username, url, message, raw, is_demo)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, TRUE)""",
            [(a, t, lt, s, d, u, url, msg, Jsonb(raw)) for a, t, lt, s, d, u, url, msg, raw in events])

    result = run_analysis_conn(conn)
    try:
        from app.rag.chunks import build_chunks
        result["chunks"] = build_chunks(conn)
    except ImportError:
        pass
    return result


def clear_demo(conn: psycopg.Connection) -> dict:
    demo_src = _source_id(conn, "demo")
    conn.execute("DELETE FROM alerts WHERE is_demo")
    conn.execute(
        """DELETE FROM ioc_relationships WHERE source_id = %s
           OR (from_type = 'ioc' AND from_id IN (SELECT id FROM iocs WHERE is_demo))
           OR (to_type = 'ioc' AND to_id IN (SELECT id FROM iocs WHERE is_demo))
           OR (to_type = 'event' AND to_id IN (SELECT id FROM security_events WHERE is_demo))
           OR (to_type = 'asset' AND to_id IN (SELECT id FROM internal_assets WHERE is_demo))
           OR (to_type = 'technique' AND to_id IN (SELECT id FROM attack_techniques WHERE attack_version = 'demo'))""", (demo_src,))
    conn.execute("DELETE FROM threat_scores WHERE entity_type = 'ioc' AND entity_id IN (SELECT id FROM iocs WHERE is_demo)")
    conn.execute("DELETE FROM security_events WHERE is_demo")
    conn.execute("DELETE FROM internal_assets WHERE is_demo")
    conn.execute("DELETE FROM iocs WHERE is_demo")
    conn.execute("DELETE FROM attack_techniques WHERE attack_version = 'demo'")
    conn.execute("DELETE FROM malwares WHERE source_id = %s AND stix_id IS NULL", (demo_src,))
    ids = [r["id"] for r in conn.execute("SELECT id FROM vulnerabilities WHERE source_id = %s", (demo_src,)).fetchall()]
    if ids:
        conn.execute("DELETE FROM ioc_relationships WHERE (from_type = 'vulnerability' AND from_id = ANY(%s)) OR (to_type = 'vulnerability' AND to_id = ANY(%s))", (ids, ids))
        conn.execute("DELETE FROM threat_scores WHERE entity_type = 'vulnerability' AND entity_id = ANY(%s)", (ids,))
        conn.execute("DELETE FROM knowledge_chunks WHERE entity_type = 'vulnerability' AND entity_id = ANY(%s)", (ids,))
        conn.execute("DELETE FROM vulnerabilities WHERE id = ANY(%s)", (ids,))
    conn.execute("DELETE FROM knowledge_chunks WHERE entity_type = 'alert' AND entity_id NOT IN (SELECT id FROM alerts)")
    return {"cleared": True}
