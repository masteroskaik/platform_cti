"""Embeddings via API (Mistral ou Cohere). Sans clé : renvoie None et la recherche se limite au texte intégral."""
from __future__ import annotations

import httpx

from app.config import Settings

BATCH = 32
MAX_CHARS = 2000


def vector_literal(vec: list[float]) -> str:
    return "[" + ",".join(f"{x:.6f}" for x in vec) + "]"


class EmbeddingClient:
    def __init__(self, settings: Settings, client: httpx.Client | None = None) -> None:
        self.s = settings
        self.client = client or httpx.Client(timeout=30)

    @property
    def available(self) -> bool:
        return bool(self.s.mistral_api_key if self.s.embedding_provider == "mistral" else self.s.cohere_api_key)

    def embed(self, texts: list[str], query: bool = False) -> list[list[float]]:
        texts = [t[:MAX_CHARS] for t in texts]
        out: list[list[float]] = []
        for i in range(0, len(texts), BATCH):
            out.extend(self._call(texts[i:i + BATCH], query))
        if any(len(v) != self.s.embedding_dim for v in out):
            raise RuntimeError(f"Dimension d'embedding inattendue (attendu {self.s.embedding_dim}) : vérifiez EMBEDDING_MODEL et EMBEDDING_DIM.")
        return out

    def _call(self, batch: list[str], query: bool) -> list[list[float]]:
        if self.s.embedding_provider == "mistral":
            r = self.client.post("https://api.mistral.ai/v1/embeddings", headers={"Authorization": f"Bearer {self.s.mistral_api_key}"},
                                 json={"model": self.s.embedding_model, "input": batch})
            r.raise_for_status()
            return [d["embedding"] for d in r.json()["data"]]
        r = self.client.post("https://api.cohere.com/v2/embed", headers={"Authorization": f"Bearer {self.s.cohere_api_key}"},
                             json={"model": self.s.embedding_model, "texts": batch, "input_type": "search_query" if query else "search_document", "embedding_types": ["float"]})
        r.raise_for_status()
        return r.json()["embeddings"]["float"]
