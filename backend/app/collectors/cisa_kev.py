"""CISA KEV : catalogue des vulnérabilités activement exploitées."""
from __future__ import annotations

from datetime import date

import psycopg
from psycopg.types.json import Jsonb

from app.collectors.base import CVE_RE, BaseConnector, CollectResult

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

UPSERT_SQL = """
INSERT INTO vulnerabilities
    (cve_id, description, vendor, product, is_kev, kev_added_at, kev_due_date, kev_ransomware_use, source_id, raw)
VALUES
    (%(cve_id)s, %(description)s, %(vendor)s, %(product)s, TRUE, %(added)s, %(due)s, %(ransomware)s, %(source_id)s, %(raw)s)
ON CONFLICT (cve_id) DO UPDATE SET
    is_kev = TRUE,
    kev_added_at = EXCLUDED.kev_added_at,
    kev_due_date = EXCLUDED.kev_due_date,
    kev_ransomware_use = EXCLUDED.kev_ransomware_use,
    vendor = COALESCE(vulnerabilities.vendor, EXCLUDED.vendor),
    product = COALESCE(vulnerabilities.product, EXCLUDED.product),
    description = COALESCE(vulnerabilities.description, EXCLUDED.description),
    raw = COALESCE(vulnerabilities.raw, '{}'::jsonb) || EXCLUDED.raw,
    updated_at = now()
"""


def _date(value: str | None) -> date | None:
    try:
        return date.fromisoformat(value) if value else None
    except ValueError:
        return None


def parse_kev_item(item: dict, source_id: int) -> dict | None:
    cve_id = (item.get("cveID") or "").strip().upper()
    if not CVE_RE.match(cve_id):
        return None
    return {
        "cve_id": cve_id,
        "description": item.get("shortDescription"),
        "vendor": item.get("vendorProject"),
        "product": item.get("product"),
        "added": _date(item.get("dateAdded")),
        "due": _date(item.get("dueDate")),
        "ransomware": (item.get("knownRansomwareCampaignUse") or "").lower() == "known",
        "source_id": source_id,
        "raw": Jsonb({"kev": item}),
    }


class CisaKevConnector(BaseConnector):
    name = "cisa_kev"

    def run(self, conn: psycopg.Connection) -> CollectResult:
        data = self.get_json(KEV_URL)
        rows = [r for r in (parse_kev_item(i, self.source["id"]) for i in data.get("vulnerabilities", [])) if r]
        result = CollectResult(
            fetched=len(rows),
            details={"catalog_version": data.get("catalogVersion"), "date_released": data.get("dateReleased")},
        )
        if not rows:
            return result
        existing = self.existing_cve_ids(conn, [r["cve_id"] for r in rows])
        with conn.transaction():
            with conn.cursor() as cur:
                cur.executemany(UPSERT_SQL, rows)
        result.new = len(rows) - len(existing)
        result.updated = len(existing)
        return result
