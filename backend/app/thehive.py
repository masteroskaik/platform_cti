"""Envoi d'une alerte vers TheHive 5 (API REST)."""
from __future__ import annotations

import httpx

from app.config import Settings

SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}
DATATYPE = {"ipv4": "ip", "ipv6": "ip", "domain": "domain", "url": "url", "md5": "hash", "sha1": "hash", "sha256": "hash", "email": "mail"}


def build_payload(alert: dict, ioc: dict | None) -> dict:
    steps = "\n".join(f"- [{r['type']}] {r['action']}" + (" (validation humaine requise)" if r.get("requires_validation") else "") for r in alert.get("recommendations") or [])
    payload = {
        "type": "cti-platform", "source": "plateforme-cti", "sourceRef": f"cti-alert-{alert['id']}",
        "title": alert["title"], "description": f"{alert.get('description') or ''}\n\n**Actions recommandées**\n{steps}",
        "severity": SEVERITY.get(alert["severity"], 2), "tlp": 2, "pap": 2,
        "tags": ["cti-platform", alert.get("alert_type") or "alert", alert["severity"]],
        "observables": [],
    }
    if ioc and ioc["type"] in DATATYPE:
        payload["observables"].append({"dataType": DATATYPE[ioc["type"]], "data": ioc["value"], "message": "Indicateur issu de la plateforme CTI", "tlp": 2, "ioc": True})
    if alert.get("hostname"):
        payload["observables"].append({"dataType": "fqdn", "data": alert["hostname"], "message": "Actif concerné", "tlp": 2})
    return payload


async def push_alert(alert: dict, ioc: dict | None, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> dict:
    if not settings.thehive_api_key:
        raise ValueError("THEHIVE_API_KEY n'est pas configurée.")
    async with httpx.AsyncClient(timeout=15, transport=transport) as client:
        try:
            response = await client.post(f"{settings.thehive_url.rstrip('/')}/api/v1/alert", json=build_payload(alert, ioc),
                                         headers={"Authorization": f"Bearer {settings.thehive_api_key}"})
        except httpx.TransportError as exc:
            raise ConnectionError(f"TheHive est injoignable ({type(exc).__name__}).") from exc
    if response.status_code == 400 and "already exist" in response.text.lower():
        raise ValueError("Cette alerte a déjà été transmise à TheHive.")
    if response.status_code >= 400:
        raise RuntimeError(f"TheHive a répondu {response.status_code}.")
    return response.json()
