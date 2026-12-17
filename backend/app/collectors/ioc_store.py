"""Stockage commun des IOC : déduplication, rétention, rattachement aux familles de malwares."""
from __future__ import annotations

from datetime import datetime

import psycopg
from psycopg.rows import tuple_row
from psycopg.types.json import Jsonb  # noqa: F401  (réexport pratique)

UPSERT_SQL = """
INSERT INTO iocs (type, value, source_id, confidence, status, threat_type, malware_family, tags,
                  first_seen, last_seen, expires_at, job_id, is_demo)
VALUES (%(type)s, %(value)s, %(source_id)s, %(confidence)s, 'active', %(threat_type)s, %(malware_family)s, %(tags)s,
        %(first_seen)s, %(last_seen)s, %(expires_at)s, %(job_id)s, %(is_demo)s)
ON CONFLICT (type, value, source_id) DO UPDATE SET
    confidence     = EXCLUDED.confidence,
    status         = CASE WHEN iocs.status = 'false_positive' THEN 'false_positive' ELSE 'active' END,
    threat_type    = COALESCE(EXCLUDED.threat_type, iocs.threat_type),
    malware_family = COALESCE(EXCLUDED.malware_family, iocs.malware_family),
    tags           = ARRAY(SELECT DISTINCT t FROM unnest(iocs.tags || EXCLUDED.tags) AS t),
    first_seen     = LEAST(iocs.first_seen, EXCLUDED.first_seen),
    last_seen      = GREATEST(iocs.last_seen, EXCLUDED.last_seen),
    expires_at     = GREATEST(iocs.expires_at, EXCLUDED.expires_at),
    job_id         = EXCLUDED.job_id
"""


def upsert_iocs(conn: psycopg.Connection, source_id: int, rows: list[dict], job_id: int | None, is_demo: bool = False) -> tuple[int, int]:
    """Insère ou met à jour des IOC déjà normalisés. Retourne (nouveaux, mis à jour)."""
    unique: dict[tuple[str, str], dict] = {}
    for r in rows:
        key = (r["type"], r["value"])
        if key not in unique or r["confidence"] > unique[key]["confidence"]:
            unique[key] = r
    rows = list(unique.values())
    if not rows:
        return 0, 0

    with conn.cursor(row_factory=tuple_row) as cur:
        cur.execute("SELECT type, value FROM iocs WHERE source_id = %s AND value = ANY(%s)", (source_id, [r["value"] for r in rows]))
        existing = set(cur.fetchall())

    params = [
        {**{"threat_type": None, "malware_family": None, "tags": [], "first_seen": None, "last_seen": None, "expires_at": None},
         **r, "source_id": source_id, "job_id": job_id, "is_demo": is_demo}
        for r in rows
    ]
    with conn.transaction():
        with conn.cursor() as cur:
            cur.executemany(UPSERT_SQL, params)
    already = sum(1 for r in rows if (r["type"], r["value"]) in existing)
    return len(rows) - already, already


def link_malware_families(conn: psycopg.Connection, source_id: int, job_id: int | None) -> None:
    """Crée les malwares cités par les IOC et la relation « l'IOC indique ce malware » (confirmée par la source)."""
    with conn.transaction():
        conn.execute(
            """
            INSERT INTO malwares (name, source_id)
            SELECT DISTINCT ON (lower(malware_family)) malware_family, %s
            FROM iocs WHERE source_id = %s AND malware_family IS NOT NULL AND job_id IS NOT DISTINCT FROM %s
            ON CONFLICT (lower(name)) DO NOTHING
            """,
            (source_id, source_id, job_id),
        )
        conn.execute(
            """
            INSERT INTO ioc_relationships
                (from_type, from_id, to_type, to_id, relation_type, status, confidence, justification, source_id)
            SELECT 'ioc', i.id, 'malware', m.id, 'indicates', 'confirmed', i.confidence,
                   'La source associe directement cet indicateur à la famille ' || i.malware_family || '.', i.source_id
            FROM iocs i JOIN malwares m ON lower(m.name) = lower(i.malware_family)
            WHERE i.source_id = %s AND i.job_id IS NOT DISTINCT FROM %s
            ON CONFLICT (from_type, from_id, to_type, to_id, relation_type) DO NOTHING
            """,
            (source_id, job_id),
        )


def apply_retention(conn: psycopg.Connection, source_id: int, purge_days: int = 90) -> dict:
    """Politique de rétention : expire les IOC périmés, purge les très anciens (sauf ceux vus dans nos journaux)."""
    with conn.transaction():
        expired = conn.execute(
            "UPDATE iocs SET status = 'expired' WHERE source_id = %s AND status = 'active' "
            "AND expires_at IS NOT NULL AND expires_at < now()",
            (source_id,),
        ).rowcount
        victims = """
            SELECT i.id FROM iocs i
            WHERE i.source_id = %s AND i.status = 'expired' AND i.is_demo = FALSE
              AND i.expires_at < now() - make_interval(days => %s)
              AND NOT EXISTS (SELECT 1 FROM ioc_relationships r
                              WHERE r.from_type = 'ioc' AND r.from_id = i.id AND r.relation_type = 'observed_in')
        """
        conn.execute(f"DELETE FROM ioc_relationships WHERE (from_type = 'ioc' AND from_id IN ({victims})) "
                     f"OR (to_type = 'ioc' AND to_id IN ({victims}))", (source_id, purge_days, source_id, purge_days))
        conn.execute(f"DELETE FROM threat_scores WHERE entity_type = 'ioc' AND entity_id IN ({victims})", (source_id, purge_days))
        purged = conn.execute(f"DELETE FROM iocs WHERE id IN ({victims})", (source_id, purge_days)).rowcount
    return {"expired": expired, "purged": purged}


def parse_abusech_datetime(value: str | None) -> datetime | None:
    """« 2026-12-01 10:00:00 UTC » -> datetime (UTC)."""
    from datetime import timezone

    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace(" UTC", "").strip()).replace(tzinfo=timezone.utc)
    except ValueError:
        return None
