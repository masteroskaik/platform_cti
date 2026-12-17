"""MITRE ATT&CK (Enterprise, format STIX 2.1) : techniques, groupes, logiciels et relations « uses »."""
from __future__ import annotations

import psycopg
from psycopg.rows import tuple_row

from app.collectors.base import BaseConnector, CollectResult

STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
DESC_MAX = 2500


def _external_id(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def _short(text: str | None) -> str | None:
    return text[:DESC_MAX] if text else None


class MitreAttackConnector(BaseConnector):
    name = "mitre_attack"
    heavy = True  # ~40 Mo de JSON : à lancer depuis GitHub Actions, pas depuis l'hébergement gratuit

    def run(self, conn: psycopg.Connection) -> CollectResult:
        bundle = self.get_json(STIX_URL, timeout=240)
        objects = [o for o in bundle.get("objects", []) if not o.get("revoked") and not o.get("x_mitre_deprecated")]
        version = next((o.get("x_mitre_version") for o in bundle.get("objects", []) if o.get("type") == "x-mitre-collection"), None) or "unknown"
        source_id = self.source["id"]

        techniques, actors, malwares = [], [], []
        for o in objects:
            kind = o.get("type")
            if kind == "attack-pattern" and _external_id(o):
                techniques.append({
                    "tid": _external_id(o), "name": o["name"], "description": _short(o.get("description")),
                    "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"],
                    "sub": bool(o.get("x_mitre_is_subtechnique")), "stix": o["id"], "version": version,
                })
            elif kind == "intrusion-set":
                actors.append({"name": o["name"], "aliases": o.get("aliases", [])[:20], "description": _short(o.get("description")), "stix": o["id"], "source_id": source_id})
            elif kind in ("malware", "tool"):
                malwares.append({"name": o["name"], "aliases": o.get("x_mitre_aliases", [])[:20], "type": kind, "description": _short(o.get("description")), "stix": o["id"], "source_id": source_id})

        with conn.transaction():
            with conn.cursor() as cur:
                cur.executemany(
                    """INSERT INTO attack_techniques (technique_id, name, description, tactics, is_subtechnique, stix_id, attack_version)
                       VALUES (%(tid)s, %(name)s, %(description)s, %(tactics)s, %(sub)s, %(stix)s, %(version)s)
                       ON CONFLICT (technique_id, attack_version) DO UPDATE SET
                           name = EXCLUDED.name, description = EXCLUDED.description, tactics = EXCLUDED.tactics,
                           is_subtechnique = EXCLUDED.is_subtechnique, stix_id = EXCLUDED.stix_id""", techniques)
                cur.executemany(
                    """INSERT INTO threat_actors (name, aliases, description, stix_id, source_id)
                       VALUES (%(name)s, %(aliases)s, %(description)s, %(stix)s, %(source_id)s)
                       ON CONFLICT (stix_id) DO UPDATE SET name = EXCLUDED.name, aliases = EXCLUDED.aliases,
                           description = EXCLUDED.description""", actors)
                cur.executemany(
                    """INSERT INTO malwares (name, aliases, malware_type, description, stix_id, source_id)
                       VALUES (%(name)s, %(aliases)s, %(type)s, %(description)s, %(stix)s, %(source_id)s)
                       ON CONFLICT (lower(name)) DO UPDATE SET
                           stix_id = COALESCE(malwares.stix_id, EXCLUDED.stix_id), aliases = EXCLUDED.aliases,
                           malware_type = COALESCE(malwares.malware_type, EXCLUDED.malware_type),
                           description = COALESCE(EXCLUDED.description, malwares.description)""", malwares)

        ids: dict[str, tuple[str, int]] = {}
        with conn.cursor(row_factory=tuple_row) as cur:
            cur.execute("SELECT stix_id, id FROM attack_techniques WHERE attack_version = %s", (version,))
            ids.update({s: ("technique", i) for s, i in cur.fetchall()})
            cur.execute("SELECT stix_id, id FROM threat_actors WHERE stix_id IS NOT NULL")
            ids.update({s: ("threat_actor", i) for s, i in cur.fetchall()})
            cur.execute("SELECT stix_id, id FROM malwares WHERE stix_id IS NOT NULL")
            ids.update({s: ("malware", i) for s, i in cur.fetchall()})

        rels = []
        for o in objects:
            if o.get("type") != "relationship" or o.get("relationship_type") != "uses":
                continue
            src, dst = ids.get(o.get("source_ref")), ids.get(o.get("target_ref"))
            if not src or not dst or src[0] == "technique" or dst[0] == "threat_actor":
                continue
            rels.append({"ft": src[0], "fi": src[1], "tt": dst[0], "ti": dst[1], "source_id": source_id,
                         "why": f"Relation « uses » publiée dans le référentiel MITRE ATT&CK v{version}."})
        with conn.transaction():
            with conn.cursor() as cur:
                cur.executemany(
                    """INSERT INTO ioc_relationships (from_type, from_id, to_type, to_id, relation_type, status, confidence, justification, source_id)
                       VALUES (%(ft)s, %(fi)s, %(tt)s, %(ti)s, 'uses', 'confirmed', 95, %(why)s, %(source_id)s)
                       ON CONFLICT (from_type, from_id, to_type, to_id, relation_type) DO UPDATE SET justification = EXCLUDED.justification""", rels)
            # Les techniques du jeu de démonstration sont remplacées par le vrai référentiel.
            conn.execute("DELETE FROM ioc_relationships WHERE to_type = 'technique' AND to_id IN (SELECT id FROM attack_techniques WHERE attack_version = 'demo')")
            conn.execute("DELETE FROM attack_techniques WHERE attack_version = 'demo'")

        return CollectResult(
            fetched=len(techniques) + len(actors) + len(malwares), new=len(techniques), updated=0,
            details={"attack_version": version, "techniques": len(techniques), "groups": len(actors), "software": len(malwares), "relationships": len(rels)},
        )
