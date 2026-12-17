"""Normalisation et validation syntaxique des indicateurs de compromission (IOC)."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

MAX_LEN = 2048
HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}
HEX_RE = re.compile(r"^[0-9a-f]+$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$"
)
EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]{1,64}@([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

TYPE_ALIASES = {
    "ip": "ip", "ip:port": "ip", "ipv4": "ipv4", "ipv6": "ipv6", "ipv4-addr": "ipv4", "ipv6-addr": "ipv6",
    "domain": "domain", "domain-name": "domain", "fqdn": "domain", "hostname": "domain",
    "url": "url", "uri": "url",
    "md5": "md5", "md5_hash": "md5", "sha1": "sha1", "sha1_hash": "sha1", "sha256": "sha256", "sha256_hash": "sha256",
    "email": "email", "email-addr": "email", "email_address": "email",
}


def refang(value: str) -> str:
    """Remet en forme un indicateur « défangé » (hxxp://exemple[.]com)."""
    v = value.strip()
    v = re.sub(r"^hxxp", "http", v, flags=re.I)
    for old, new in (("[.]", "."), ("(.)", "."), ("[:]", ":"), ("[@]", "@"), ("[at]", "@")):
        v = v.replace(old, new)
    return v


def _normalize_ip(raw: str, allow_private: bool) -> tuple[str, str] | None:
    value = raw
    if value.startswith("["):  # [::1]:443
        value = value[1:].split("]")[0]
    elif value.count(":") == 1:  # 1.2.3.4:443
        value = value.split(":")[0]
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if not allow_private and not ip.is_global:
        return None
    return ("ipv4" if ip.version == 4 else "ipv6"), str(ip)


def _normalize_url(raw: str, allow_private: bool) -> tuple[str, str] | None:
    try:
        parts = urlsplit(raw)
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https", "ftp") or not host:
        return None
    try:
        ip = ipaddress.ip_address(host)
        if not allow_private and not ip.is_global:
            return None
    except ValueError:
        if not DOMAIN_RE.match(host.lower()):
            return None
    netloc = host.lower() if ":" not in host else f"[{host}]"
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    return "url", urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, ""))


def normalize_ioc(type_hint: str | None, value: str | None, allow_private: bool = False) -> tuple[str, str] | None:
    """Retourne (type, valeur normalisée) ou None si l'indicateur est invalide.

    Les adresses privées/réservées sont rejetées (sauf allow_private) : elles ne sont pas des indicateurs publics.
    """
    if not value or len(value) > MAX_LEN:
        return None
    raw = refang(str(value))
    kind = TYPE_ALIASES.get((type_hint or "").lower().strip(), None) if type_hint else None
    if kind is None:
        kind = detect_type(raw)
        if kind is None:
            return None

    if kind in ("ip", "ipv4", "ipv6"):
        result = _normalize_ip(raw, allow_private)
        if result and kind in ("ipv4", "ipv6") and result[0] != kind:
            return None
        return result
    if kind == "url":
        return _normalize_url(raw, allow_private)
    if kind == "domain":
        domain = raw.lower().rstrip(".")
        if "/" in domain or ":" in domain or not DOMAIN_RE.match(domain):
            return None
        return "domain", domain
    if kind in HASH_LENGTHS:
        h = raw.lower()
        return (kind, h) if len(h) == HASH_LENGTHS[kind] and HEX_RE.match(h) else None
    if kind == "email":
        e = raw.lower()
        return ("email", e) if EMAIL_RE.match(e) else None
    return None


def detect_type(raw: str) -> str | None:
    v = raw.strip()
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", v):
        return "url"
    if "@" in v:
        return "email"
    if re.fullmatch(r"[0-9a-fA-F]{32}", v):
        return "md5"
    if re.fullmatch(r"[0-9a-fA-F]{40}", v):
        return "sha1"
    if re.fullmatch(r"[0-9a-fA-F]{64}", v):
        return "sha256"
    try:
        ipaddress.ip_address(v.split("]")[0].lstrip("["))
        return "ip"
    except ValueError:
        pass
    return "domain" if "." in v else None
