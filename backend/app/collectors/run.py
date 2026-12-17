"""Lance des collectes en ligne de commande (utilisé par GitHub Actions).

Usage :  python -m app.collectors.run [--trigger schedule|manual] [source ...]
Sans nom de source : toutes les sources actives qui ont un connecteur (hors collectes lourdes comme mitre_attack).
"""
from __future__ import annotations

import argparse
import sys

import psycopg

from app.collectors import REGISTRY
from app.collectors.runner import create_job, execute_job
from app.config import get_settings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("sources", nargs="*")
    parser.add_argument("--trigger", choices=["schedule", "manual"], default="manual")
    args = parser.parse_args()

    dsn = get_settings().database_url
    if not dsn:
        print("ERREUR : DATABASE_URL est manquant.")
        return 1

    names = args.sources
    if not names or names == ["all"]:
        with psycopg.connect(dsn, prepare_threshold=None) as conn:
            rows = conn.execute("SELECT name FROM threat_sources WHERE enabled ORDER BY id").fetchall()
        names = []
        for (name,) in rows:
            cls = REGISTRY.get(name)
            if cls is None or cls.heavy:
                continue
            if cls.required_key and not getattr(get_settings(), cls.required_key, ""):
                print(f"[{name}] ignorée : clé d'API absente ({cls.required_key.upper()})")
                continue
            names.append(name)

    failures = 0
    for name in names:
        if name not in REGISTRY:
            print(f"[{name}] aucun connecteur disponible")
            failures += 1
            continue
        job_id = create_job(dsn, name, trigger_type=args.trigger)
        status = execute_job(dsn, job_id)
        print(f"[{name}] job #{job_id} -> {status}")
        failures += status == "failed"
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
