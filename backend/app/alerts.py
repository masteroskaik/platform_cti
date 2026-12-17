"""Génération d'alertes (règles configurables) avec recommandations d'action."""
from __future__ import annotations

import psycopg
from psycopg.types.json import Jsonb

from app.scoring import bucket

UPSERT = """
INSERT INTO alerts (title, description, alert_type, severity, entity_type, entity_id, asset_id, event_id, score,
                    recommendations, dedup_key, details, is_demo)
VALUES (%(title)s, %(description)s, %(alert_type)s, %(severity)s, %(entity_type)s, %(entity_id)s, %(asset_id)s, %(event_id)s,
        %(score)s, %(recommendations)s, %(dedup_key)s, %(details)s, %(is_demo)s)
ON CONFLICT (dedup_key) WHERE dedup_key IS NOT NULL DO UPDATE SET
    title = EXCLUDED.title, description = EXCLUDED.description, severity = EXCLUDED.severity, score = EXCLUDED.score,
    recommendations = EXCLUDED.recommendations, details = EXCLUDED.details, updated_at = now()
RETURNING (xmax = 0) AS inserted
"""

BLOCK_TARGET = {"ipv4": "l'adresse IP", "ipv6": "l'adresse IP", "domain": "le domaine", "url": "l'URL", "md5": "le hachage", "sha1": "le hachage", "sha256": "le hachage", "email": "l'adresse e-mail"}
BLOCK_WHERE = {"ipv4": "au pare-feu périmétrique", "ipv6": "au pare-feu périmétrique", "domain": "sur le DNS / proxy", "url": "sur le proxy web", "md5": "dans l'EDR / antivirus", "sha1": "dans l'EDR / antivirus", "sha256": "dans l'EDR / antivirus", "email": "sur la passerelle de messagerie"}


def rec(kind: str, text: str, validation: bool = False) -> dict:
    return {"type": kind, "action": text, "requires_validation": validation}


def recs_for_vuln(v: dict) -> list[dict]:
    out = [rec("patch", f"Appliquer le correctif du fournisseur pour {v['cve_id']} sur {v['hostname']} ({v.get('vendor') or ''} {v.get('product') or ''}).".replace("  ", " "))]
    if v.get("kev_due_date"):
        out[0]["action"] += f" Échéance CISA : {v['kev_due_date']}."
    if v.get("is_exposed"):
        out.append(rec("block", f"Limiter temporairement l'exposition de {v['hostname']} (règle WAF ou filtrage réseau) tant que le correctif n'est pas appliqué.", True))
    out.append(rec("investigate", f"Rechercher des signes d'exploitation de {v['cve_id']} dans les journaux de {v['hostname']} (requêtes inhabituelles, processus enfants, connexions sortantes)."))
    return out


def recs_for_ioc(i: dict) -> list[dict]:
    out = [rec("block", f"Bloquer {BLOCK_TARGET.get(i['type'], 'l\'indicateur')} {i['value']} {BLOCK_WHERE.get(i['type'], '')}.".strip(), True)]
    if i.get("hostname"):
        out.append(rec("investigate", f"Examiner {i['hostname']} : processus, connexions sortantes et comptes utilisés autour de {i['last']:%Y-%m-%d %H:%M} UTC."))
        if i.get("has_auth"):
            out.append(rec("investigate", f"Vérifier si une authentification réussie a suivi les échecs depuis {i['value']} ; réinitialiser les comptes ciblés si besoin."))
        out.append(rec("isolate", f"Isoler {i['hostname']} du réseau uniquement si une compromission est confirmée.", True))
    return out


def _rules(conn: psycopg.Connection) -> dict:
    return {r["code"]: r for r in conn.execute("SELECT code, enabled, min_score FROM alert_rules").fetchall()}


def generate_alerts(conn: psycopg.Connection) -> dict:
    rules, created, updated = _rules(conn), 0, 0

    def save(a: dict) -> None:
        nonlocal created, updated
        a = {"event_id": None, "asset_id": None, "score": None, **a}
        a["recommendations"], a["details"] = Jsonb(a["recommendations"]), Jsonb(a["details"])
        inserted = conn.execute(UPSERT, a).fetchone()["inserted"]
        created, updated = created + inserted, updated + (not inserted)

    base_q = """
        SELECT v.id AS vid, v.cve_id, v.kev_due_date, v.is_kev, v.vendor, v.product, a.id AS aid, a.hostname, a.is_exposed, a.is_demo,
               r.status, r.justification, ts.score
        FROM ioc_relationships r JOIN vulnerabilities v ON v.id = r.from_id JOIN internal_assets a ON a.id = r.to_id
        LEFT JOIN threat_scores ts ON ts.entity_type = 'vulnerability' AND ts.entity_id = v.id
        WHERE r.relation_type = 'affects' AND r.from_type = 'vulnerability' AND r.to_type = 'asset'"""

    if rules.get("kev_on_asset", {}).get("enabled"):
        for r in conn.execute(base_q + " AND v.is_kev").fetchall():
            sev = "critical" if r["status"] == "confirmed" or r["is_exposed"] else "high"
            save({"title": f"{r['cve_id']} (exploitée activement) sur {r['hostname']}",
                  "description": f"{r['cve_id']} figure au catalogue CISA KEV (exploitation active). {r['justification']}",
                  "alert_type": "kev_on_asset", "severity": sev, "entity_type": "vulnerability", "entity_id": r["vid"], "asset_id": r["aid"],
                  "score": r["score"], "recommendations": recs_for_vuln(r), "dedup_key": f"kev_asset:{r['cve_id']}:{r['aid']}",
                  "details": {"cve_id": r["cve_id"], "hostname": r["hostname"], "relation": r["status"], "exposed": r["is_exposed"]}, "is_demo": r["is_demo"]})

    rule = rules.get("vuln_on_asset", {})
    if rule.get("enabled"):
        for r in conn.execute(base_q + " AND NOT v.is_kev AND r.status = 'confirmed'").fetchall():
            if (r["score"] or 0) < rule["min_score"]:
                continue
            save({"title": f"{r['cve_id']} sur {r['hostname']}", "description": f"Score de risque {r['score']}/100. {r['justification']}",
                  "alert_type": "vuln_on_asset", "severity": bucket(r["score"]), "entity_type": "vulnerability", "entity_id": r["vid"], "asset_id": r["aid"],
                  "score": r["score"], "recommendations": recs_for_vuln(r), "dedup_key": f"vuln_asset:{r['cve_id']}:{r['aid']}",
                  "details": {"cve_id": r["cve_id"], "hostname": r["hostname"], "relation": r["status"], "exposed": r["is_exposed"]}, "is_demo": r["is_demo"]})

    if rules.get("ioc_in_logs", {}).get("enabled"):
        for r in conn.execute(
            """SELECT i.id AS iid, i.type, i.value, i.is_demo AS ioc_demo, s.name AS source, e.asset_id AS aid, a.hostname, a.is_demo AS asset_demo,
                      count(*) AS n, min(e.event_time) AS first, max(e.event_time) AS last, min(e.id) AS event_id,
                      bool_or(e.log_type = 'auth') AS has_auth, ts.score
               FROM ioc_relationships r JOIN iocs i ON i.id = r.from_id JOIN threat_sources s ON s.id = i.source_id
               JOIN security_events e ON e.id = r.to_id LEFT JOIN internal_assets a ON a.id = e.asset_id
               LEFT JOIN threat_scores ts ON ts.entity_type = 'ioc' AND ts.entity_id = i.id
               WHERE r.relation_type = 'observed_in' AND r.from_type = 'ioc' AND r.to_type = 'event' AND i.status = 'active'
               GROUP BY i.id, s.name, e.asset_id, a.hostname, a.is_demo, ts.score"""
        ).fetchall():
            where = f" sur {r['hostname']}" if r["hostname"] else ""
            save({"title": f"Indicateur {r['value']} détecté{where}",
                  "description": f"L'indicateur {r['value']} ({r['type']}, source {r['source']}) apparaît {r['n']} fois dans les journaux{where}, du {r['first']:%Y-%m-%d %H:%M} au {r['last']:%Y-%m-%d %H:%M} UTC.",
                  "alert_type": "ioc_in_logs", "severity": "critical" if (r["score"] or 0) >= 80 else "high", "entity_type": "ioc", "entity_id": r["iid"],
                  "asset_id": r["aid"], "event_id": r["event_id"], "score": r["score"], "recommendations": recs_for_ioc(r),
                  "dedup_key": f"ioc_log:{r['iid']}:{r['aid'] or 0}", "details": {"value": r["value"], "events": r["n"], "hostname": r["hostname"]},
                  "is_demo": bool(r["ioc_demo"] or r["asset_demo"])})
    return {"created": created, "updated": updated}
