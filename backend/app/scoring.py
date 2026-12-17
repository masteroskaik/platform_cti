"""Score de risque explicable (0-100) : somme pondérée de 6 critères, chacun détaillé et justifié."""
from __future__ import annotations

from datetime import date, datetime, timezone

import psycopg
from psycopg.types.json import Jsonb

ALGORITHM_VERSION = "v1"
WEIGHTS = {"source_reliability": 15, "confidence": 15, "severity": 20, "freshness": 15, "exploitation": 20, "internal_relevance": 15}
LABELS = {
    "source_reliability": "Fiabilité de la source",
    "confidence": "Confiance dans l'information",
    "severity": "Gravité technique",
    "freshness": "Fraîcheur",
    "exploitation": "Menace avérée",
    "internal_relevance": "Pertinence pour notre système d'information",
}
THREAT_SEVERITY = {"botnet_cc": 1.0, "ransomware": 1.0, "payload_delivery": 0.85, "malware_download": 0.85, "phishing": 0.7}
RELEVANCE = {("confirmed", True): 1.0, ("confirmed", False): 0.8, ("suspected", True): 0.5, ("suspected", False): 0.35}


def bucket(score: float | None) -> str:
    if score is None:
        return "medium"
    return "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 40 else "low"


def _f(key: str, value: float, detail: str) -> dict:
    value = max(0.0, min(1.0, value))
    return {"key": key, "label": LABELS[key], "weight": WEIGHTS[key], "value": round(value, 2), "points": round(WEIGHTS[key] * value, 1), "detail": detail}


def _fresh(ref: datetime | date | None, half_life: float, now: datetime) -> tuple[float, str]:
    if ref is None:
        return 0.3, "Date inconnue : valeur prudente de 0,3."
    if not isinstance(ref, datetime):
        ref = datetime(ref.year, ref.month, ref.day, tzinfo=timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    days = max(0.0, (now - ref).total_seconds() / 86400)
    return 0.5 ** (days / half_life), f"Dernière activité il y a {days:.0f} jour(s) ; la valeur est divisée par deux tous les {half_life:.0f} jours."


def _crit_factor(crit: int | None) -> float:
    return 0.6 + 0.4 * (crit or 3) / 5


def score_vulnerability(v: dict, reliability: float, rel: dict | None, now: datetime) -> tuple[float, list[dict]]:
    refs = [d for d in (v.get("modified_at"), v.get("published_at"), v.get("kev_added_at")) if d]
    ref = max((r if isinstance(r, datetime) else datetime(r.year, r.month, r.day, tzinfo=timezone.utc)) for r in refs) if refs else None
    fresh, fresh_detail = _fresh(ref, 30, now)
    cvss = v.get("cvss_score")
    if rel:
        rv = RELEVANCE[(rel["status"], rel["exposed"])] * _crit_factor(rel["crit"])
        rel_detail = f"Relation {'confirmée' if rel['status'] == 'confirmed' else 'supposée'} avec un actif {'exposé' if rel['exposed'] else 'interne'} de criticité {rel['crit']}/5."
    else:
        rv, rel_detail = 0.0, "Aucun actif inventorié n'est concerné."
    factors = [
        _f("source_reliability", reliability, f"Fiabilité de la source : {reliability * 100:.0f}/100."),
        _f("confidence", 1.0 if cvss is not None else (0.9 if v.get("is_kev") else 0.5),
           "Analyse CVSS disponible." if cvss is not None else "Pas d'analyse CVSS ; présence au catalogue KEV." if v.get("is_kev") else "Pas d'analyse CVSS disponible."),
        _f("severity", (float(cvss) / 10) if cvss is not None else 0.3, f"Score CVSS {cvss}/10." if cvss is not None else "CVSS indisponible : valeur prudente de 0,3."),
        _f("freshness", fresh, fresh_detail),
        _f("exploitation", 1.0 if v.get("is_kev") else 0.0,
           "Exploitation active confirmée (catalogue CISA KEV)." + (" Utilisée dans des rançongiciels." if v.get("kev_ransomware_use") else "") if v.get("is_kev") else "Non présente au catalogue KEV."),
        _f("internal_relevance", rv, rel_detail),
    ]
    return round(sum(f["points"] for f in factors), 1), factors


def score_ioc(i: dict, reliability: float, seen: dict | None, malware_known: bool | None, now: datetime) -> tuple[float, list[dict]]:
    base = THREAT_SEVERITY.get((i.get("threat_type") or "").lower(), 0.5)
    sev = min(1.0, base + (0.1 if i.get("malware_family") else 0.0))
    fresh, fresh_detail = _fresh(i.get("last_seen") or i.get("collected_at"), 14, now)
    if malware_known:
        expl, expl_detail = 1.0, f"Famille « {i.get('malware_family')} » connue du référentiel MITRE ATT&CK."
    elif i.get("malware_family"):
        expl, expl_detail = 0.6, f"Associé à la famille « {i['malware_family']} » par la source."
    else:
        expl, expl_detail = 0.0, "Aucune famille de malware associée."
    if seen:
        rv = _crit_factor(seen["crit"])
        rel_detail = f"Observé {seen['n']} fois dans nos journaux (actif de criticité {seen['crit']}/5)."
    else:
        rv, rel_detail = 0.0, "Jamais observé dans nos journaux."
    factors = [
        _f("source_reliability", reliability, f"Fiabilité de la source : {reliability * 100:.0f}/100."),
        _f("confidence", (i.get("confidence") or 50) / 100, f"Confiance annoncée par la source : {i.get('confidence')}/100."),
        _f("severity", sev, f"Type de menace : {i.get('threat_type') or 'inconnu'}."),
        _f("freshness", fresh, fresh_detail),
        _f("exploitation", expl, expl_detail),
        _f("internal_relevance", rv, rel_detail),
    ]
    return round(sum(f["points"] for f in factors), 1), factors


UPSERT = """INSERT INTO threat_scores (entity_type, entity_id, score, factors, algorithm_version, computed_at)
            VALUES (%s, %s, %s, %s, %s, now())
            ON CONFLICT (entity_type, entity_id) DO UPDATE SET score = EXCLUDED.score, factors = EXCLUDED.factors,
                algorithm_version = EXCLUDED.algorithm_version, computed_at = now()"""


def _store(conn: psycopg.Connection, kind: str, scored: list[tuple[int, float, list[dict]]]) -> None:
    if scored:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.executemany(UPSERT, [(kind, eid, score, Jsonb(factors), ALGORITHM_VERSION) for eid, score, factors in scored])


def compute_scores(conn: psycopg.Connection) -> dict:
    now = datetime.now(timezone.utc)
    rel = {r["name"]: r["reliability"] / 100 for r in conn.execute("SELECT name, reliability FROM threat_sources").fetchall()}

    # --- vulnérabilités ---
    best: dict[int, dict] = {}
    for r in conn.execute(
        """SELECT r.from_id AS vid, r.status, a.is_exposed AS exposed, a.criticality AS crit
           FROM ioc_relationships r JOIN internal_assets a ON a.id = r.to_id
           WHERE r.relation_type = 'affects' AND r.from_type = 'vulnerability' AND r.to_type = 'asset'"""
    ).fetchall():
        val = RELEVANCE[(r["status"], r["exposed"])] * _crit_factor(r["crit"])
        if r["vid"] not in best or val > best[r["vid"]]["val"]:
            best[r["vid"]] = {"status": r["status"], "exposed": r["exposed"], "crit": r["crit"], "val": val}
    n_v, last = 0, 0
    while True:
        rows = conn.execute(
            """SELECT id, cvss_score, is_kev, kev_ransomware_use, published_at, modified_at, kev_added_at, source_id
               FROM vulnerabilities WHERE id > %s AND (is_kev OR cvss_score >= 7 OR id = ANY(%s)) ORDER BY id LIMIT 2000""",
            (last, list(best)),
        ).fetchall()
        if not rows:
            break
        last = rows[-1]["id"]
        scored = []
        for v in rows:
            reliability = max(rel.get("nvd", 0.9) if v["cvss_score"] is not None else 0, rel.get("cisa_kev", 0.95) if v["is_kev"] else 0) or rel.get("nvd", 0.9)
            score, factors = score_vulnerability(v, reliability, best.get(v["id"]), now)
            scored.append((v["id"], score, factors))
        _store(conn, "vulnerability", scored)
        n_v += len(scored)

    # --- indicateurs ---
    seen = {r["ioc_id"]: r for r in conn.execute(
        """SELECT r.from_id AS ioc_id, count(*) AS n, max(coalesce(a.criticality, 3)) AS crit
           FROM ioc_relationships r JOIN security_events e ON e.id = r.to_id LEFT JOIN internal_assets a ON a.id = e.asset_id
           WHERE r.relation_type = 'observed_in' AND r.from_type = 'ioc' AND r.to_type = 'event' GROUP BY r.from_id"""
    ).fetchall()}
    known = {r["ioc_id"]: r["known"] for r in conn.execute(
        """SELECT r.from_id AS ioc_id, bool_or(m.stix_id IS NOT NULL) AS known
           FROM ioc_relationships r JOIN malwares m ON m.id = r.to_id
           WHERE r.from_type = 'ioc' AND r.to_type = 'malware' GROUP BY r.from_id"""
    ).fetchall()}
    src_names = {r["id"]: r["name"] for r in conn.execute("SELECT id, name FROM threat_sources").fetchall()}
    n_i, last = 0, 0
    while True:
        rows = conn.execute(
            """SELECT id, source_id, confidence, threat_type, malware_family, last_seen, collected_at
               FROM iocs WHERE id > %s AND status = 'active' ORDER BY id LIMIT 2000""", (last,)
        ).fetchall()
        if not rows:
            break
        last = rows[-1]["id"]
        scored = []
        for i in rows:
            score, factors = score_ioc(i, rel.get(src_names.get(i["source_id"], ""), 0.5), seen.get(i["id"]), known.get(i["id"]), now)
            scored.append((i["id"], score, factors))
        _store(conn, "ioc", scored)
        n_i += len(scored)
    return {"vulnerabilities": n_v, "iocs": n_i}
