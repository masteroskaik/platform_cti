"""Enchaînement d'analyse : corrélation -> scoring -> alertes. Utilisable en ligne de commande (GitHub Actions)."""
from __future__ import annotations

import sys

import psycopg
from psycopg.rows import dict_row

from app.alerts import generate_alerts
from app.config import get_settings
from app.correlation import run_correlation
from app.scoring import compute_scores


def run_analysis_conn(conn: psycopg.Connection) -> dict:
    correlation = run_correlation(conn)
    scores = compute_scores(conn)
    alerts = generate_alerts(conn)
    return {"correlation": correlation, "scores": scores, "alerts": alerts}


def run_analysis(dsn: str) -> dict:
    with psycopg.connect(dsn, autocommit=True, prepare_threshold=None, row_factory=dict_row) as conn:
        return run_analysis_conn(conn)


def main() -> int:
    dsn = get_settings().database_url
    if not dsn:
        print("ERREUR : DATABASE_URL est manquant.")
        return 1
    print(run_analysis(dsn))
    return 0


if __name__ == "__main__":
    sys.exit(main())
