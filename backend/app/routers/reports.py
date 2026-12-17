from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from psycopg.types.json import Jsonb

from app import reports as R
from app.audit import log_action
from app.db import fetch_all, fetch_one
from app.deps import EVERYONE, CurrentUser, rate_limit, require_roles
from app.syncdb import run_with_conn

router = APIRouter(prefix="/reports", tags=["reports"])


class ReportRequest(BaseModel):
    kind: str = Field(pattern="^(synthese|alerte|assistant)$")
    alert_id: int | None = None
    title: str | None = Field(default=None, max_length=160)
    question: str | None = Field(default=None, max_length=500)
    answer: str | None = Field(default=None, max_length=6000)
    sources: list[str] = Field(default_factory=list, max_length=30)


@router.post("", status_code=201)
async def create_report(payload: ReportRequest, request: Request, user: CurrentUser = Depends(require_roles(*EVERYONE)), _: None = Depends(rate_limit("reports", 10, 60))) -> dict:
    if payload.kind == "synthese":
        content = await run_with_conn(R.build_synthesis)
    elif payload.kind == "alerte":
        if not payload.alert_id:
            raise HTTPException(status_code=422, detail="alert_id est obligatoire pour un rapport d'alerte.")
        content = await run_with_conn(R.build_alert_report, payload.alert_id)
        if content is None:
            raise HTTPException(status_code=404, detail="Alerte introuvable.")
    else:
        if not payload.answer:
            raise HTTPException(status_code=422, detail="La réponse de l'assistant est obligatoire.")
        origins = await run_with_conn(lambda c: R._origins(c))
        content = {"title": payload.title or "Réponse de l'assistant d'analyse", "sections": [
            {"heading": "Question", "paragraphs": [payload.question or "-"]}, {"heading": "Réponse", "paragraphs": [payload.answer]},
            {"heading": "Références citées", "paragraphs": [", ".join(payload.sources) or "Aucune référence."]},
            {"heading": "Avertissement", "paragraphs": ["Réponse générée par un modèle de langage à partir de la base de la plateforme : à valider par un analyste avant diffusion."]}], "sources": origins}
    if payload.title:
        content["title"] = payload.title
    row = await fetch_one("INSERT INTO intelligence_reports (author_id, title, report_type, format, content, cited_sources) VALUES (%s, %s, %s, 'pdf', %s, %s) RETURNING id, title",
                          (user.id, content["title"], payload.kind, Jsonb(content), Jsonb(content["sources"])))
    await log_action(request, user.id, "report_created", "report", row["id"], {"kind": payload.kind})
    return row


@router.get("")
async def list_reports(user: CurrentUser = Depends(require_roles(*EVERYONE))) -> list[dict]:
    return await fetch_all("SELECT r.id, r.title, r.report_type, r.created_at, u.full_name AS author FROM intelligence_reports r LEFT JOIN users u ON u.id = r.author_id ORDER BY r.created_at DESC LIMIT 100")


@router.get("/{report_id}/download")
async def download(report_id: int, request: Request, format: str = Query(default="pdf", pattern="^(pdf|docx)$"), user: CurrentUser = Depends(require_roles(*EVERYONE))) -> Response:
    row = await fetch_one("SELECT title, content FROM intelligence_reports WHERE id = %s", (report_id,))
    if row is None:
        raise HTTPException(status_code=404, detail="Rapport introuvable.")
    data = R.render_pdf(row["content"]) if format == "pdf" else R.render_docx(row["content"])
    await log_action(request, user.id, "report_downloaded", "report", report_id, {"format": format})
    media = "application/pdf" if format == "pdf" else "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    return Response(data, media_type=media, headers={"Content-Disposition": f'attachment; filename="rapport-{report_id}.{format}"'})
