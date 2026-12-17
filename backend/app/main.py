from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.db import close_pool, open_pool
from app.routers import alerts, analysis, assets, assistant, audit, auth, graph, health, hunting, iocs, mitre, reports, sources, stats, stix, taxii, users, vulnerabilities

logger = logging.getLogger("cti")
logging.basicConfig(level=logging.INFO)


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings = get_settings()

    errors = settings.startup_errors()
    if errors:
        raise RuntimeError(
            "Configuration invalide :\n - " + "\n - ".join(errors) + "\nVerifie ton fichier .env."
        )
    missing = settings.missing_optional_keys()
    if missing:
        logger.warning("Cles optionnelles non renseignees (modules concernes desactives) : %s", ", ".join(missing))

    await open_pool(settings.database_url)
    logger.info("Plateforme CTI demarree (%s).", settings.environment)
    yield
    await close_pool()


app = FastAPI(
    title="Plateforme CTI",
    description="Plateforme de Cyber Threat Intelligence - PFE ENI",
    version="0.1.0",
    lifespan=lifespan,
    docs_url="/docs" if get_settings().docs_enabled else None,
    redoc_url=None,
    openapi_url="/openapi.json" if get_settings().docs_enabled else None,
)

MAX_BODY_BYTES = 6_000_000  # les imports les plus gros (bundle STIX) sont limités à 5 Mo

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

@app.middleware("http")
async def security_headers(request, call_next):
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        return JSONResponse({"detail": "Corps de requête trop volumineux."}, status_code=413)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cache-Control", "no-store")
    if get_settings().environment == "production":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


app.include_router(health.router)
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(audit.router)
app.include_router(sources.router)
app.include_router(vulnerabilities.router)
app.include_router(stats.router)
for module in (iocs, assets, alerts, analysis, mitre, graph, assistant, hunting, stix, taxii, reports):
    app.include_router(module.router)
