"""Dépendances FastAPI : utilisateur courant et contrôle d'accès par rôle (RBAC)."""
from __future__ import annotations

import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from app.audit import log_action
from app.db import fetch_one
from app.security import decode_token

bearer_scheme = HTTPBearer(auto_error=False)

ADMIN = "admin"
CTI = "cti_analyst"
SOC = "soc_analyst"
CISO = "ciso"


class CurrentUser(BaseModel):
    id: int
    email: str
    full_name: str
    role: str


def _unauthorized(detail: str = "Authentification requise.") -> HTTPException:
    return HTTPException(status_code=401, detail=detail, headers={"WWW-Authenticate": "Bearer"})


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> CurrentUser:
    if credentials is None:
        raise _unauthorized()
    try:
        payload = decode_token(credentials.credentials)
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, ValueError, KeyError):
        raise _unauthorized("Session invalide ou expirée.") from None

    row = await fetch_one(
        """
        SELECT u.id, u.email, u.full_name, r.name AS role
        FROM users u JOIN roles r ON r.id = u.role_id
        WHERE u.id = %s AND u.is_active
        """,
        (user_id,),
    )
    if row is None:
        raise _unauthorized("Compte introuvable ou désactivé.")
    return CurrentUser(**row)


def require_roles(*allowed: str):
    """Autorise uniquement les rôles listés (le rôle est relu en base, pas dans le jeton)."""

    async def checker(request: Request, user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if user.role not in allowed:
            await log_action(
                request, user.id, "access_denied", details={"path": request.url.path, "method": request.method}
            )
            raise HTTPException(status_code=403, detail="Accès refusé pour votre rôle.")
        return user

    return checker


# ---------- Groupes de rôles ----------
EVERYONE = (ADMIN, CTI, SOC, CISO)
CTI_WRITE = (ADMIN, CTI)
SOC_WRITE = (ADMIN, SOC)
ANALYSTS = (ADMIN, CTI, SOC)

_limiters: dict = {}


def rate_limit(name: str, limit: int, window_seconds: int):
    """Limite le nombre d'appels par utilisateur (protège les quotas d'API externes et les ressources)."""
    from app.ratelimit import FailureLimiter

    limiter = _limiters.setdefault(name, FailureLimiter(limit, window_seconds))

    async def dependency(user: CurrentUser = Depends(get_current_user)) -> None:
        key = f"{name}:{user.id}"
        if limiter.is_blocked(key):
            raise HTTPException(status_code=429, detail="Trop de requêtes. Réessayez dans un instant.")
        limiter.record_failure(key)

    return dependency
