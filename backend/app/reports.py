"""Rapports de renseignement : contenu structuré avec traçabilité des sources, rendu PDF et Word."""
from __future__ import annotations

import io
from datetime import datetime, timezone

import psycopg


def pdf_safe(text: object) -> str:
    return str(text).replace("≥", ">=").replace("≤", "<=").replace("→", "->").encode("cp1252", "replace").decode("cp1252")


def _origins(conn: psycopg.Connection) -> list[dict]:
    return [{"ref": r["name"], "origin": r["kind"], "detail": f"Dernière collecte réussie : {r['last_success_at']:%Y-%m-%d %H:%M} UTC" if r["last_success_at"] else "Aucune collecte réussie enregistrée"}
            for r in conn.execute("SELECT name, kind, last_success_at FROM threat_sources WHERE enabled AND name NOT IN ('demo', 'stix_import') ORDER BY id").fetchall()]


def build_synthesis(conn: psycopg.Connection) -> dict:
    c = conn.execute("""SELECT (SELECT count(*) FROM vulnerabilities) AS vulns, (SELECT count(*) FROM vulnerabilities WHERE is_kev) AS kev,
                        (SELECT count(*) FROM iocs WHERE status = 'active') AS iocs, (SELECT count(*) FROM alerts WHERE status = 'open') AS open_alerts""").fetchone()
    vulns = conn.execute("""SELECT v.cve_id, ts.score, v.is_kev, v.vendor, v.product FROM threat_scores ts JOIN vulnerabilities v ON v.id = ts.entity_id
                            WHERE ts.entity_type = 'vulnerability' ORDER BY ts.score DESC LIMIT 8""").fetchall()
    alerts = conn.execute("SELECT id, severity, title, score FROM alerts WHERE status = 'open' ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC, created_at DESC LIMIT 10").fetchall()
    iocs = conn.execute("""SELECT i.type, i.value, ts.score, s.name AS source FROM threat_scores ts JOIN iocs i ON i.id = ts.entity_id JOIN threat_sources s ON s.id = i.source_id
                           WHERE ts.entity_type = 'ioc' AND i.status = 'active' ORDER BY ts.score DESC LIMIT 8""").fetchall()
    return {"title": "Synthèse de la situation de menace", "sections": [
        {"heading": "Chiffres clés", "paragraphs": [f"{c['vulns']} vulnérabilités suivies dont {c['kev']} activement exploitées (catalogue CISA KEV) ; {c['iocs']} indicateurs actifs ; {c['open_alerts']} alertes ouvertes."]},
        {"heading": "Vulnérabilités les plus à risque", "table": {"columns": ["CVE", "Score", "Exploitée", "Produit"], "rows": [[v["cve_id"], v["score"], "oui" if v["is_kev"] else "non", f"{v['vendor'] or ''} {v['product'] or ''}".strip()] for v in vulns]}},
        {"heading": "Indicateurs les plus à risque", "table": {"columns": ["Type", "Valeur", "Score", "Source"], "rows": [[i["type"], i["value"], i["score"], i["source"]] for i in iocs]}},
        {"heading": "Alertes ouvertes", "table": {"columns": ["N°", "Gravité", "Titre", "Score"], "rows": [[f"ALERT-{a['id']}", a["severity"], a["title"], a["score"] if a["score"] is not None else "-"] for a in alerts]}},
    ], "sources": _origins(conn)}


def build_alert_report(conn: psycopg.Connection, alert_id: int) -> dict | None:
    a = conn.execute("SELECT a.*, s.hostname FROM alerts a LEFT JOIN internal_assets s ON s.id = a.asset_id WHERE a.id = %s", (alert_id,)).fetchone()
    if not a:
        return None
    score = conn.execute("SELECT score, factors FROM threat_scores WHERE entity_type = %s AND entity_id = %s", (a["entity_type"], a["entity_id"])).fetchone() if a["entity_type"] else None
    sections = [{"heading": "Résumé", "paragraphs": [f"Gravité : {a['severity']} - Statut : {a['status']} - Actif : {a['hostname'] or 'non précisé'}", a["description"] or ""]}]
    if score:
        sections.append({"heading": f"Score de risque : {score['score']}/100", "table": {"columns": ["Critère", "Poids", "Valeur", "Points", "Justification"],
                         "rows": [[f["label"], f["weight"], f["value"], f["points"], f["detail"]] for f in score["factors"]]}})
    rels = conn.execute("""SELECT relation_type, status, confidence, justification FROM ioc_relationships WHERE (from_type = %(t)s AND from_id = %(i)s) OR (to_type = %(t)s AND to_id = %(i)s)
                           ORDER BY (status = 'confirmed') DESC, confidence DESC LIMIT 12""", {"t": a["entity_type"], "i": a["entity_id"]}).fetchall() if a["entity_type"] else []
    if rels:
        sections.append({"heading": "Relations et justifications", "table": {"columns": ["Relation", "Statut", "Confiance", "Justification"], "rows": [[r["relation_type"], "confirmée" if r["status"] == "confirmed" else "supposée", r["confidence"], r["justification"]] for r in rels]}})
    sections.append({"heading": "Actions recommandées", "table": {"columns": ["Type", "Action", "Validation humaine"], "rows": [[r["type"], r["action"], "oui" if r.get("requires_validation") else "non"] for r in a["recommendations"]]}})
    return {"title": f"Rapport d'alerte ALERT-{a['id']}", "sections": sections, "sources": _origins(conn)}


def render_pdf(report: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    cell = styles["BodyText"].clone("cell", fontSize=8, leading=10)
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.8 * cm, rightMargin=1.8 * cm, topMargin=1.8 * cm, bottomMargin=1.8 * cm, title=pdf_safe(report["title"]))
    story = [Paragraph(pdf_safe(report["title"]), styles["Title"]), Paragraph(pdf_safe(f"Généré le {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC"), styles["Italic"]), Spacer(1, 12)]

    def table(columns: list, rows: list) -> Table:
        data = [[Paragraph(f"<b>{pdf_safe(c)}</b>", cell) for c in columns]] + [[Paragraph(pdf_safe(x).replace("&", "&amp;").replace("<", "&lt;"), cell) for x in row] for row in rows]
        t = Table(data, repeatRows=1, hAlign="LEFT")
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dcebee")), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return t

    for s in report["sections"]:
        story.append(Paragraph(pdf_safe(s["heading"]), styles["Heading2"]))
        for p in s.get("paragraphs", []):
            story.append(Paragraph(pdf_safe(p).replace("&", "&amp;").replace("<", "&lt;"), styles["BodyText"]))
        if s.get("table") and s["table"]["rows"]:
            story += [table(s["table"]["columns"], s["table"]["rows"]), Spacer(1, 8)]
    story.append(Paragraph("Sources et traçabilité", styles["Heading2"]))
    story.append(table(["Source", "Nature", "Détail"], [[x["ref"], x["origin"], x["detail"]] for x in report["sources"]]) if report["sources"] else Paragraph("Aucune source enregistrée.", styles["BodyText"]))
    doc.build(story)
    return buf.getvalue()


def render_docx(report: dict) -> bytes:
    from docx import Document

    doc = Document()
    doc.add_heading(report["title"], 0)
    doc.add_paragraph(f"Généré le {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC")

    def table(columns: list, rows: list) -> None:
        t = doc.add_table(rows=1, cols=len(columns))
        t.style = "Light Grid Accent 1"
        for i, c in enumerate(columns):
            t.rows[0].cells[i].text = str(c)
        for row in rows:
            cells = t.add_row().cells
            for i, x in enumerate(row):
                cells[i].text = str(x)

    for s in report["sections"]:
        doc.add_heading(s["heading"], 1)
        for p in s.get("paragraphs", []):
            doc.add_paragraph(p)
        if s.get("table") and s["table"]["rows"]:
            table(s["table"]["columns"], s["table"]["rows"])
    doc.add_heading("Sources et traçabilité", 1)
    table(["Source", "Nature", "Détail"], [[x["ref"], x["origin"], x["detail"]] for x in report["sources"]])
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()
