from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.audit import log_action
from app.config import get_settings
from app.deps import CTI_WRITE, EVERYONE, CurrentUser, rate_limit, require_roles
from app.rag.assistant import ask, get_llm
from app.rag.chunks import build_chunks, embed_missing
from app.rag.embeddings import EmbeddingClient
from app.syncdb import run_with_conn

router = APIRouter(prefix="/assistant", tags=["assistant"])


class Question(BaseModel):
    question: str = Field(min_length=3, max_length=500)


@router.post("/ask")
async def ask_question(payload: Question, request: Request, user: CurrentUser = Depends(require_roles(*EVERYONE)),
                       _: None = Depends(rate_limit("assistant", 12, 60))) -> dict:
    settings = get_settings()
    llm = getattr(request.app.state, "assistant_llm", None) or get_llm(settings)
    if llm is None:
        raise HTTPException(status_code=503, detail="L'assistant IA n'est pas configuré (GROQ_API_KEY manquante).")
    embedder = getattr(request.app.state, "assistant_embedder", None) or EmbeddingClient(settings)
    try:
        result = await run_with_conn(ask, payload.question, settings, llm=llm, embedder=embedder)
    except Exception as exc:  # noqa: BLE001  (erreur fournisseur : message générique, jamais de clé ni de trace)
        raise HTTPException(status_code=502, detail=f"Le service d'IA a échoué ({type(exc).__name__}). Réessayez dans un instant.") from None
    await log_action(request, user.id, "assistant_question", details={"question": payload.question[:200], "refused": result["refused"], "sources": [s["ref"] for s in result["sources"]]})
    return result


@router.post("/reindex")
async def reindex(request: Request, user: CurrentUser = Depends(require_roles(*CTI_WRITE)), _: None = Depends(rate_limit("reindex", 3, 300))) -> dict:
    embedder = getattr(request.app.state, "assistant_embedder", None) or EmbeddingClient(get_settings())

    def job(conn):
        total = build_chunks(conn)
        return {"chunks": total, "embedded": embed_missing(conn, embedder), "embeddings_available": embedder.available}

    result = await run_with_conn(job)
    await log_action(request, user.id, "assistant_reindex", details=result)
    return result
