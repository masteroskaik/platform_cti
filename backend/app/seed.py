"""Crée les comptes initiaux (idempotent : n'écrase jamais un compte existant).

- ADMIN_EMAIL + ADMIN_PASSWORD : crée le premier administrateur.
- DEMO_PASSWORD : crée 4 comptes de démonstration (un par rôle). A NE PAS utiliser en production.
Usage : python -m app.seed
"""
from __future__ import annotations

import psycopg

from app.config import get_settings
from app.security import hash_password

DEMO_USERS = [
    ("admin.demo@cti.local", "Admin", "admin"),
    ("cti.demo@cti.local", "Analyste CTI Démo", "cti_analyst"),
    ("soc.demo@cti.local", "Analyste SOC Démo", "soc_analyst"),
    ("rssi.demo@cti.local", "RSSI Démo", "ciso"),
]


def _create(conn: psycopg.Connection, email: str, name: str, password: str, role: str) -> bool:
    row = conn.execute(
        """
        INSERT INTO users (email, full_name, password_hash, role_id)
        SELECT %s, %s, %s, id FROM roles WHERE name = %s
        ON CONFLICT (lower(email)) DO NOTHING
        RETURNING id
        """,
        (email.lower(), name, hash_password(password), role),
    ).fetchone()
    return row is not None


def main() -> int:
    s = get_settings()
    if not s.database_url:
        print("ERREUR : DATABASE_URL est manquant.")
        return 1
    created: list[str] = []
    with psycopg.connect(s.database_url, autocommit=True, prepare_threshold=None) as conn:
        if s.admin_email and s.admin_password:
            if len(s.admin_password) < 10:
                print("ERREUR : ADMIN_PASSWORD doit contenir au moins 10 caractères.")
                return 1
            if _create(conn, s.admin_email, s.admin_name, s.admin_password, "admin"):
                created.append(f"{s.admin_email} (admin)")
        if s.demo_password:
            if len(s.demo_password) < 10:
                print("ERREUR : DEMO_PASSWORD doit contenir au moins 10 caractères.")
                return 1
            for email, name, role in DEMO_USERS:
                if _create(conn, email, name, s.demo_password, role):
                    created.append(f"{email} ({role})")
            # Ancien libellé du compte administrateur de démonstration : renommé sur les bases déjà créées.
            conn.execute("UPDATE users SET full_name = 'Admin' WHERE lower(email) = 'admin.demo@cti.local' AND full_name = 'Admin Démo'")
    print("Comptes créés : " + ", ".join(created) if created else "Aucun compte à créer.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
