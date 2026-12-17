"""NVD (NIST) : base nationale des vulnérabilités, API 2.0, collecte incrémentale."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import psycopg
from psycopg.types.json import Jsonb

from app.collectors.base import CVE_RE, BaseConnector, CollectResult

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
SEVERITIES = {"none", "low", "medium", "high", "critical"}

UPSERT_SQL = """
INSERT INTO vulnerabilities
    (cve_id, description, cvss_score, cvss_vector, severity, published_at, modified_at,
     vendor, product, affected, references_urls, source_id)
VALUES
    (%(cve_id)s, %(description)s, %(cvss_score)s, %(cvss_vector)s, %(severity)s, %(published_at)s, %(modified_at)s,
     %(vendor)s, %(product)s, %(affected)s, %(references_urls)s, %(source_id)s)
ON CONFLICT (cve_id) DO UPDATE SET
    description = COALESCE(EXCLUDED.description, vulnerabilities.description),
    cvss_score = EXCLUDED.cvss_score,
    cvss_vector = EXCLUDED.cvss_vector,
    severity = EXCLUDED.severity,
    published_at = EXCLUDED.published_at,
    modified_at = EXCLUDED.modified_at,
    vendor = COALESCE(vulnerabilities.vendor, EXCLUDED.vendor),
    product = COALESCE(vulnerabilities.product, EXCLUDED.product),
    affected = EXCLUDED.affected,
    references_urls = EXCLUDED.references_urls,
    source_id = EXCLUDED.source_id,
    updated_at = now()
"""


def _dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _best_cvss(metrics: dict) -> tuple[float | None, str | None, str | None]:
    """Prend la meilleure version disponible : v4.0, puis v3.1, v3.0, v2."""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData", {})
        severity = (data.get("baseSeverity") or entry.get("baseSeverity") or "").lower()
        return data.get("baseScore"), data.get("vectorString"), severity if severity in SEVERITIES else None
    return None, None, None


def _cpe_info(configurations: list) -> tuple[str | None, str | None, list[str]]:
    criteria: list[str] = []
    for conf in configurations or []:
        for node in conf.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if match.get("vulnerable") and match.get("criteria"):
                    criteria.append(match["criteria"])
    criteria = list(dict.fromkeys(criteria))[:50]
    vendor = product = None
    if criteria:
        parts = criteria[0].split(":")
        if len(parts) > 4:
            vendor = parts[3] if parts[3] not in ("*", "-") else None
            product = parts[4] if parts[4] not in ("*", "-") else None
    return vendor, product, criteria


def parse_cve(item: dict, source_id: int) -> dict | None:
    cve = item.get("cve") or {}
    cve_id = (cve.get("id") or "").upper()
    if not CVE_RE.match(cve_id) or cve.get("vulnStatus") == "Rejected":
        return None
    description = next((d.get("value") for d in cve.get("descriptions", []) if d.get("lang") == "en"), None)
    score, vector, severity = _best_cvss(cve.get("metrics") or {})
    vendor, product, affected = _cpe_info(cve.get("configurations") or [])
    refs = [r["url"] for r in cve.get("references", []) if r.get("url")][:30]
    return {
        "cve_id": cve_id,
        "description": description,
        "cvss_score": score,
        "cvss_vector": vector,
        "severity": severity,
        "published_at": _dt(cve.get("published")),
        "modified_at": _dt(cve.get("lastModified")),
        "vendor": vendor,
        "product": product,
        "affected": Jsonb(affected),
        "references_urls": Jsonb(refs),
        "source_id": source_id,
    }


class NvdConnector(BaseConnector):
    name = "nvd"
    retry_statuses = (403, 429, 500, 502, 503, 504)  # NVD répond 403 quand le débit est dépassé
    backoff_seconds = 10.0

    def _window(self) -> tuple[datetime, datetime]:
        cfg = self.source.get("config") or {}
        end = datetime.now(timezone.utc)
        last = self.source.get("last_success_at")
        start = last - timedelta(hours=1) if last else end - timedelta(days=int(cfg.get("lookback_days", 7)))
        # Fenêtre plafonnée (l'API refuse plus de 120 jours ; on reste bien en dessous)
        start = max(start, end - timedelta(days=min(int(cfg.get("max_window_days", 14)), 120)))
        return start, end

    def run(self, conn: psycopg.Connection) -> CollectResult:
        cfg = self.source.get("config") or {}
        max_pages = int(cfg.get("max_pages", 10))
        api_key = self.settings.nvd_api_key
        headers = {"apiKey": api_key} if api_key else {}
        delay = 0.8 if api_key else 6.5  # limites NVD : 50 req/30 s avec clé, 5 req/30 s sans

        start, end = self._window()
        fmt = "%Y-%m-%dT%H:%M:%S.000"
        result = CollectResult(details={"window_start": start.isoformat(), "window_end": end.isoformat(), "api_key": bool(api_key)})

        index, pages = 0, 0
        while True:
            data = self.get_json(
                NVD_URL,
                params={
                    "lastModStartDate": start.strftime(fmt),
                    "lastModEndDate": end.strftime(fmt),
                    "resultsPerPage": PAGE_SIZE,
                    "startIndex": index,
                },
                headers=headers,
            )
            pages += 1
            total = int(data.get("totalResults", 0))
            rows = [r for r in (parse_cve(i, self.source["id"]) for i in data.get("vulnerabilities", [])) if r]
            if rows:
                existing = self.existing_cve_ids(conn, [r["cve_id"] for r in rows])
                with conn.transaction():
                    with conn.cursor() as cur:
                        cur.executemany(UPSERT_SQL, rows)
                result.fetched += len(rows)
                result.new += len(rows) - len(existing)
                result.updated += len(existing)

            index += PAGE_SIZE
            if index >= total:
                break
            if pages >= max_pages:
                result.truncated = True
                break
            time.sleep(delay)

        result.details.update({"total_in_window": total, "pages": pages})
        return result
