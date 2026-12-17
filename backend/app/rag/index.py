"""Reconstruit la base de connaissances : python -m app.rag.index"""
from __future__ import annotations

import sys

import psycopg
from psycopg.rows import dict_row

from app.config import get_settings
from app.rag.chunks import build_chunks, embed_missing
from app.rag.embeddings import EmbeddingClient


def main() -> int:
    s = get_settings()
    with psycopg.connect(s.database_url, autocommit=True, prepare_threshold=None, row_factory=dict_row) as conn:
        total = build_chunks(conn)
        client = EmbeddingClient(s)
        embedded = embed_missing(conn, client)
    print(f"{total} extraits ; {embedded} embeddings calculés" + ("" if client.available else " (aucune clé d'embeddings : recherche en texte intégral uniquement)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
