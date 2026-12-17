"""Exécution d'une collecte : création du job, contrôle du quota, appel du connecteur, mise à jour du statut."""
from __future__ import annotations

import logging

import httpx
import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from app.collectors import REGISTRY
from app.config import get_settings

logger = logging.getLogger("cti.collect")


def _connect(dsn: str) -> psycopg.Connection:
    return psycopg.connect(dsn, autocommit=True, prepare_threshold=None, row_factory=dict_row)


def create_job(dsn: str, source_name: str, trigger_type: str = "manual", triggered_by: int | None = None) -> int:
    with _connect(dsn) as conn:
        row = conn.execute(
            """
            INSERT INTO collection_jobs (source_id, trigger_type, triggered_by, status)
            SELECT id, %s, %s, 'pending' FROM threat_sources WHERE name = %s
            RETURNING id
            """,
            (trigger_type, triggered_by, source_name),
        ).fetchone()
        if row is None:
            raise ValueError(f"Source inconnue : {source_name}")
        return row["id"]


def _load_source(conn: psycopg.Connection, job_id: int) -> dict:
    """Charge la source du job après remise à zéro éventuelle du compteur quotidien de requêtes."""
    conn.execute(
        """
        UPDATE threat_sources s SET requests_today = 0,
            quota_reset_at = (date_trunc('day', now() AT TIME ZONE 'UTC') + interval '1 day') AT TIME ZONE 'UTC'
        FROM collection_jobs j
        WHERE j.id = %s AND s.id = j.source_id AND (s.quota_reset_at IS NULL OR s.quota_reset_at <= now())
        """,
        (job_id,),
    )
    return conn.execute(
        "SELECT s.* FROM threat_sources s JOIN collection_jobs j ON j.source_id = s.id WHERE j.id = %s", (job_id,)
    ).fetchone()


def execute_job(dsn: str, job_id: int, client: httpx.Client | None = None) -> str:
    """Exécute le job et retourne son statut final. Ne lève pas d'exception : l'erreur est stockée dans le job."""
    settings = get_settings()
    with _connect(dsn) as conn:
        source = _load_source(conn, job_id)
        conn.execute("UPDATE collection_jobs SET status = 'running', started_at = now() WHERE id = %s", (job_id,))

        status, error, result, requests_made = "failed", None, None, 0
        try:
            connector_cls = REGISTRY.get(source["name"])
            if connector_cls is None:
                raise RuntimeError(f"Aucun connecteur pour la source '{source['name']}'.")
            if not source["enabled"]:
                raise RuntimeError(f"La source '{source['name']}' est désactivée.")
            if source["daily_quota"] and source["requests_today"] >= source["daily_quota"]:
                status = "quota_exceeded"
                error = f"Quota quotidien atteint ({source['requests_today']}/{source['daily_quota']} requêtes)."
            else:
                connector = connector_cls(source, settings, client=client, job_id=job_id)
                try:
                    result = connector.run(conn)
                finally:
                    requests_made = connector.requests_made
                status = "partial" if result.truncated else "success"
        except Exception as exc:  # noqa: BLE001
            logger.exception("Collecte %s en échec", source["name"])
            error = f"{type(exc).__name__}: {str(exc)[:500]}"

        conn.execute(
            """
            UPDATE collection_jobs
            SET status = %s, finished_at = now(), items_fetched = %s, items_new = %s, items_updated = %s,
                error = %s, details = %s
            WHERE id = %s
            """,
            (
                status,
                result.fetched if result else 0,
                result.new if result else 0,
                result.updated if result else 0,
                error,
                Jsonb(result.details if result else {}),
                job_id,
            ),
        )
        if requests_made:
            conn.execute("UPDATE threat_sources SET requests_today = requests_today + %s WHERE id = %s", (requests_made, source["id"]))
        # Un job partiel n'avance pas le curseur de collecte incrémentale.
        if status == "success":
            conn.execute("UPDATE threat_sources SET last_success_at = now(), last_error = NULL WHERE id = %s", (source["id"],))
        elif status in ("failed", "quota_exceeded"):
            conn.execute("UPDATE threat_sources SET last_error = %s WHERE id = %s", (error, source["id"]))
        return status
