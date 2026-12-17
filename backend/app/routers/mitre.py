from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from app.db import fetch_all, fetch_one
from app.deps import CurrentUser, get_current_user
from app.relations import relations_of

router = APIRouter(prefix="/mitre", tags=["mitre"])

TACTICS = [
    ("reconnaissance", "Reconnaissance"), ("resource-development", "Développement de ressources"), ("initial-access", "Accès initial"),
    ("execution", "Exécution"), ("persistence", "Persistance"), ("privilege-escalation", "Élévation de privilèges"),
    ("defense-evasion", "Évasion des défenses"), ("credential-access", "Accès aux identifiants"), ("discovery", "Découverte"),
    ("lateral-movement", "Mouvement latéral"), ("collection", "Collecte"), ("command-and-control", "Commande et contrôle"),
    ("exfiltration", "Exfiltration"), ("impact", "Impact"),
]


async def latest_version() -> str | None:
    row = await fetch_one("SELECT attack_version FROM attack_techniques ORDER BY created_at DESC LIMIT 1")
    return row["attack_version"] if row else None


@router.get("/matrix")
async def matrix(_: CurrentUser = Depends(get_current_user)) -> dict:
    version = await latest_version()
    if version is None:
        return {"version": None, "tactics": []}
    rows = await fetch_all(
        """SELECT t.id, t.technique_id, t.name, t.tactics,
                  count(r.id) FILTER (WHERE r.source_id IS NULL) AS observed,
                  count(r.id) FILTER (WHERE r.source_id IS NOT NULL) AS referenced
           FROM attack_techniques t LEFT JOIN ioc_relationships r ON r.to_type = 'technique' AND r.to_id = t.id
           WHERE t.attack_version = %s AND NOT t.is_subtechnique GROUP BY t.id ORDER BY t.technique_id""", (version,))
    tactics = [{"id": tid, "label": label, "techniques": [r for r in rows if tid in r["tactics"]]} for tid, label in TACTICS]
    return {"version": version, "tactics": [t for t in tactics if t["techniques"]]}


@router.get("/techniques/{technique_id}")
async def technique(technique_id: str, _: CurrentUser = Depends(get_current_user)) -> dict:
    row = await fetch_one("SELECT id, technique_id, name, description, tactics, attack_version FROM attack_techniques WHERE technique_id = %s ORDER BY created_at DESC LIMIT 1", (technique_id.upper(),))
    if row is None:
        raise HTTPException(status_code=404, detail="Technique introuvable.")
    row["subtechniques"] = await fetch_all(
        "SELECT technique_id, name FROM attack_techniques WHERE attack_version = %s AND technique_id LIKE %s ORDER BY technique_id", (row["attack_version"], f"{row['technique_id']}.%"))
    row["relations"] = await relations_of("technique", row["id"], 80)
    return row
