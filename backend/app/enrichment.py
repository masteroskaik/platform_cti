"""Enrichissement d'un IOC (DNS, géolocalisation/ASN) avec mise en cache et limites documentées."""
from __future__ import annotations

import socket
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import httpx
import psycopg
from psycopg.types.json import Jsonb

from app.config import get_settings

CACHE_HOURS = 24
IPAPI_URL = "http://ip-api.com/json/{ip}"
IPAPI_FIELDS = "status,message,country,countryCode,regionName,city,as,asname,isp,org,hosting,proxy"
LIMITS = {
    "dns": "Résolution DNS faite depuis le serveur de la plateforme : le résultat peut différer selon le résolveur.",
    "abuseipdb": "AbuseIPDB (offre gratuite) : 1 000 vérifications par jour ; le score reflète des signalements communautaires, pas une preuve.",
    "ip-api": "ip-api.com (offre gratuite) : 45 requêtes par minute, HTTP uniquement, usage non commercial. Données indicatives.",
}


def _resolve(host: str) -> dict:
    infos = socket.getaddrinfo(host, None)
    a = sorted({i[4][0] for i in infos if i[0] == socket.AF_INET})
    aaaa = sorted({i[4][0] for i in infos if i[0] == socket.AF_INET6})
    return {"host": host, "a": a[:10], "aaaa": aaaa[:10]}


def _host_of(ioc: dict) -> str | None:
    if ioc["type"] == "domain":
        return ioc["value"]
    if ioc["type"] == "url":
        try:
            return urlsplit(ioc["value"]).hostname
        except ValueError:
            return None
    return None


def enrich_ioc(conn: psycopg.Connection, ioc: dict, client: httpx.Client | None = None, resolver=_resolve, force: bool = False) -> dict:
    """Enrichit un IOC. Retourne {provider: {"data":..., "cached":bool} | {"error":...}}."""
    plan: list[str] = []
    if ioc["type"] in ("ipv4", "ipv6"):
        plan.append("ip-api")
        if get_settings().abuseipdb_api_key:
            plan.append("abuseipdb")
    if _host_of(ioc):
        plan.append("dns")
    if not plan:
        return {}

    results: dict = {}
    fresh_after = datetime.now(timezone.utc) - timedelta(hours=CACHE_HOURS)
    own_client = client or httpx.Client(timeout=10)
    for provider in plan:
        cached = conn.execute("SELECT data, fetched_at FROM enrichments WHERE ioc_id = %s AND provider = %s", (ioc["id"], provider)).fetchone()
        if cached and not force and cached["fetched_at"] > fresh_after:
            results[provider] = {"data": cached["data"], "cached": True}
            continue
        try:
            if provider == "abuseipdb":
                response = own_client.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ioc["value"], "maxAgeInDays": 90},
                                          headers={"Key": get_settings().abuseipdb_api_key, "Accept": "application/json"})
                response.raise_for_status()
                d = response.json().get("data") or {}
                data = {k: d.get(k) for k in ("abuseConfidenceScore", "totalReports", "numDistinctUsers", "lastReportedAt", "countryCode", "usageType", "isp", "domain", "isWhitelisted")}
            elif provider == "ip-api":
                response = own_client.get(IPAPI_URL.format(ip=ioc["value"]), params={"fields": IPAPI_FIELDS})
                response.raise_for_status()
                data = response.json()
                if data.get("status") != "success":
                    raise RuntimeError(data.get("message") or "réponse négative du fournisseur")
            else:
                data = resolver(_host_of(ioc))
        except Exception as exc:  # noqa: BLE001  (un fournisseur en échec ne doit pas bloquer les autres)
            results[provider] = {"error": f"{type(exc).__name__}: {str(exc)[:160]}"}
            continue
        conn.execute(
            """INSERT INTO enrichments (ioc_id, provider, data, limits, fetched_at) VALUES (%s, %s, %s, %s, now())
               ON CONFLICT (ioc_id, provider) DO UPDATE SET data = EXCLUDED.data, limits = EXCLUDED.limits, fetched_at = now()""",
            (ioc["id"], provider, Jsonb(data), LIMITS[provider]),
        )
        results[provider] = {"data": data, "cached": False}
    return results
