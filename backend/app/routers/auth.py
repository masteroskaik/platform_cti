from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.audit import client_ip, log_action
from app.db import execute, fetch_one
from app.deps import CurrentUser, get_current_user
from app.ratelimit import FailureLimiter
from app.security import create_access_token, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])

# 5 échecs en 5 minutes pour un même couple (IP, e-mail) => blocage temporaire
login_limiter = FailureLimiter(max_failures=5, window_seconds=300)
# 20 échecs en 5 minutes depuis une même adresse IP, tous e-mails confondus (contre l'essai de nombreux comptes)
ip_limiter = FailureLimiter(max_failures=20, window_seconds=300)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=200)


@router.post("/login")
async def login(payload: LoginRequest, request: Request) -> dict:
    email = payload.email.strip().lower()
    key = f"{client_ip(request)}:{email}"

    ip = client_ip(request) or "inconnue"
    if login_limiter.is_blocked(key) or ip_limiter.is_blocked(ip):
        await log_action(request, None, "login_blocked", details={"email": email})
        raise HTTPException(status_code=429, detail="Trop de tentatives. Réessayez dans quelques minutes.")

    row = await fetch_one(
        """
        SELECT u.id, u.email, u.full_name, u.password_hash, u.is_active, r.name AS role
        FROM users u JOIN roles r ON r.id = u.role_id
        WHERE lower(u.email) = %s
        """,
        (email,),
    )
    valid = verify_password(row["password_hash"] if row else None, payload.password)

    if not row or not row["is_active"] or not valid:
        login_limiter.record_failure(key)
        ip_limiter.record_failure(ip)
        await log_action(request, row["id"] if row else None, "login_failed", details={"email": email})
        # Même message dans tous les cas : on ne révèle pas si le compte existe.
        raise HTTPException(status_code=401, detail="E-mail ou mot de passe incorrect.")

    login_limiter.reset(key)
    await execute("UPDATE users SET last_login_at = now() WHERE id = %s", (row["id"],))
    await log_action(request, row["id"], "login_success")

    token, expires_in = create_access_token(row["id"], row["role"])
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "user": {"id": row["id"], "email": row["email"], "full_name": row["full_name"], "role": row["role"]},
    }


@router.get("/me")
async def me(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
    return user
