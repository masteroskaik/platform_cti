"""Construction de la base de connaissances : extraits citables (CVE, techniques ATT&CK, alertes) + embeddings."""
from __future__ import annotations

import psycopg

from app.rag.embeddings import EmbeddingClient, vector_literal

UPSERT = """
INSERT INTO knowledge_chunks (entity_type, entity_id, chunk_index, ref, content, metadata)
SELECT %(etype)s, id, 0, ref, content, meta FROM ({query}) q(id, ref, content, meta)
ON CONFLICT (entity_type, entity_id, chunk_index) DO UPDATE SET
    ref = EXCLUDED.ref, metadata = EXCLUDED.metadata,
    embedding = CASE WHEN knowledge_chunks.content = EXCLUDED.content THEN knowledge_chunks.embedding ELSE NULL END,
    content = EXCLUDED.content
"""

VULN = """SELECT v.id, v.cve_id, v.cve_id || ' - ' || coalesce(v.vendor, '') || ' ' || coalesce(v.product, '') || ' - ' || coalesce(v.description, '')
          || ' | CVSS ' || coalesce(v.cvss_score::text, 'n/a') || ' | Exploitée activement (CISA KEV) : ' || CASE WHEN v.is_kev THEN 'oui' ELSE 'non' END
          || coalesce(' | Score de risque : ' || ts.score::text || '/100', ''),
          jsonb_build_object('kind', 'vulnerability')
          FROM vulnerabilities v LEFT JOIN threat_scores ts ON ts.entity_type = 'vulnerability' AND ts.entity_id = v.id
          WHERE v.is_kev OR v.cvss_score >= 9 OR EXISTS (SELECT 1 FROM ioc_relationships r WHERE r.from_type = 'vulnerability' AND r.from_id = v.id)
          ORDER BY v.is_kev DESC, v.cvss_score DESC NULLS LAST LIMIT 5000"""
TECH = """SELECT t.id, t.technique_id, t.technique_id || ' ' || t.name || ' : ' || left(coalesce(t.description, ''), 1200)
          || ' | Tactiques : ' || array_to_string(t.tactics, ', '), jsonb_build_object('kind', 'technique')
          FROM attack_techniques t WHERE t.attack_version = (SELECT attack_version FROM attack_techniques ORDER BY created_at DESC LIMIT 1)"""
ALERT = """SELECT a.id, 'ALERT-' || a.id, 'ALERT-' || a.id || ' [' || a.severity || '] ' || a.title || ' - ' || coalesce(a.description, '')
           || ' | Actions recommandées : ' || coalesce((SELECT string_agg(x->>'action', ' ; ') FROM jsonb_array_elements(a.recommendations) x), ''),
           jsonb_build_object('kind', 'alert') FROM alerts a"""


def build_chunks(conn: psycopg.Connection) -> int:
    for etype, query in (("vulnerability", VULN), ("technique", TECH), ("alert", ALERT)):
        conn.execute(UPSERT.format(query=query), {"etype": etype})
    return conn.execute("SELECT count(*) AS n FROM knowledge_chunks").fetchone()["n"]


def embed_missing(conn: psycopg.Connection, client: EmbeddingClient, max_chunks: int = 500) -> int:
    if not client.available:
        return 0
    done = 0
    while done < max_chunks:
        rows = conn.execute("SELECT id, content FROM knowledge_chunks WHERE embedding IS NULL ORDER BY id LIMIT %s", (min(32, max_chunks - done),)).fetchall()
        if not rows:
            break
        vectors = client.embed([r["content"] for r in rows])
        with conn.transaction():
            for r, vec in zip(rows, vectors):
                conn.execute("UPDATE knowledge_chunks SET embedding = %s::vector WHERE id = %s", (vector_literal(vec), r["id"]))
        done += len(rows)
    return done
