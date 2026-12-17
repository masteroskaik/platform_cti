from __future__ import annotations

from fastapi import APIRouter, Depends

from app.db import fetch_all, fetch_one
from app.deps import CurrentUser, get_current_user

router = APIRouter(prefix="/stats", tags=["stats"])


@router.get("/overview")
async def overview(_: CurrentUser = Depends(get_current_user)) -> dict:
    counts = await fetch_one(
        """
        SELECT
            (SELECT count(*) FROM vulnerabilities)                       AS vulnerabilities,
            (SELECT count(*) FROM vulnerabilities WHERE is_kev)          AS kev,
            (SELECT count(*) FROM vulnerabilities WHERE cvss_score >= 9) AS critical,
            (SELECT count(*) FROM iocs WHERE status = 'active')          AS iocs,
            (SELECT count(*) FROM alerts WHERE status = 'open')          AS open_alerts
        """
    )
    last_jobs = await fetch_all(
        """
        SELECT DISTINCT ON (s.id) s.name AS source, j.status, j.finished_at, j.created_at, j.items_new, j.items_updated
        FROM threat_sources s JOIN collection_jobs j ON j.source_id = s.id
        ORDER BY s.id, j.id DESC
        """
    )
    extra = {
        "alerts_by_severity": await fetch_all("SELECT severity, count(*) AS n FROM alerts WHERE status = 'open' GROUP BY severity"),
        "vulns_by_severity": await fetch_all("SELECT coalesce(severity, 'none') AS severity, count(*) AS n FROM vulnerabilities GROUP BY 1"),
        "iocs_by_type": await fetch_all("SELECT type, count(*) AS n FROM iocs WHERE status = 'active' GROUP BY type ORDER BY n DESC"),
        "top_vulnerabilities": await fetch_all(
            """SELECT v.cve_id, v.is_kev, ts.score FROM threat_scores ts JOIN vulnerabilities v ON v.id = ts.entity_id
               WHERE ts.entity_type = 'vulnerability' ORDER BY ts.score DESC LIMIT 5"""),
        "top_iocs": await fetch_all(
            """SELECT i.id, i.type, i.value, ts.score FROM threat_scores ts JOIN iocs i ON i.id = ts.entity_id
               WHERE ts.entity_type = 'ioc' AND i.status = 'active' ORDER BY ts.score DESC LIMIT 5"""),
        "iocs_per_day": await fetch_all(
            """SELECT d::date AS day, count(i.id) AS n FROM generate_series(current_date - 13, current_date, interval '1 day') d
               LEFT JOIN iocs i ON i.collected_at::date = d::date GROUP BY 1 ORDER BY 1"""),
        "tactics": await fetch_all(
            """SELECT tac AS tactic, count(DISTINCT r.id) AS n FROM ioc_relationships r JOIN attack_techniques t ON r.to_type = 'technique' AND r.to_id = t.id,
               unnest(t.tactics) tac WHERE r.source_id IS NULL GROUP BY tac ORDER BY n DESC"""),
        "exposed_assets_at_risk": (await fetch_one(
            "SELECT count(DISTINCT asset_id) AS n FROM alerts WHERE status = 'open' AND asset_id IN (SELECT id FROM internal_assets WHERE is_exposed)"))["n"],
        "mean_open_alert_score": (await fetch_one("SELECT round(avg(score), 1) AS m FROM alerts WHERE status = 'open' AND score IS NOT NULL"))["m"],
    }
    return {"counts": counts, "last_jobs": last_jobs, **extra}
