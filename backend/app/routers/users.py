from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from app.audit import log_action
from app.db import fetch_all, fetch_one
from app.deps import ADMIN, CurrentUser, require_roles
from app.security import hash_password

router = APIRouter(prefix="/users", tags=["users"])

ROLE_NAMES = {"admin", "cti_analyst", "soc_analyst", "ciso"}
USER_COLUMNS = """
    u.id, u.email, u.full_name, r.name AS role, r.label AS role_label,
    u.is_active, u.created_at, u.last_login_at
"""


def _check_password(value: str) -> str:
    if len(value) < 10:
        raise ValueError("Le mot de passe doit contenir au moins 10 caractères.")
    return value


class UserCreate(BaseModel):
    email: str = Field(min_length=5, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(max_length=200)
    role: str

    _pw = field_validator("password")(_check_password)

    @field_validator("role")
    @classmethod
    def _role(cls, v: str) -> str:
        if v not in ROLE_NAMES:
            raise ValueError("Rôle inconnu.")
        return v


class UserUpdate(BaseModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=120)
    role: str | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, max_length=200)

    @field_validator("password")
    @classmethod
    def _pw(cls, v: str | None) -> str | None:
        return None if v is None else _check_password(v)

    @field_validator("role")
    @classmethod
    def _role(cls, v: str | None) -> str | None:
        if v is not None and v not in ROLE_NAMES:
            raise ValueError("Rôle inconnu.")
        return v


@router.get("")
async def list_users(_: CurrentUser = Depends(require_roles(ADMIN))) -> list[dict]:
    return await fetch_all(
        f"SELECT {USER_COLUMNS} FROM users u JOIN roles r ON r.id = u.role_id ORDER BY u.id"
    )


@router.post("", status_code=201)
async def create_user(
    payload: UserCreate, request: Request, admin: CurrentUser = Depends(require_roles(ADMIN))
) -> dict:
    email = payload.email.strip().lower()
    if await fetch_one("SELECT 1 AS x FROM users WHERE lower(email) = %s", (email,)):
        raise HTTPException(status_code=409, detail="Cet e-mail est déjà utilisé.")
    created = await fetch_one(
        """
        INSERT INTO users (email, full_name, password_hash, role_id)
        VALUES (%s, %s, %s, (SELECT id FROM roles WHERE name = %s))
        RETURNING id
        """,
        (email, payload.full_name.strip(), hash_password(payload.password), payload.role),
    )
    await log_action(request, admin.id, "user_created", "user", created["id"], {"email": email, "role": payload.role})
    return await fetch_one(
        f"SELECT {USER_COLUMNS} FROM users u JOIN roles r ON r.id = u.role_id WHERE u.id = %s", (created["id"],)
    )


@router.patch("/{user_id}")
async def update_user(
    user_id: int, payload: UserUpdate, request: Request, admin: CurrentUser = Depends(require_roles(ADMIN))
) -> dict:
    if not await fetch_one("SELECT 1 AS x FROM users WHERE id = %s", (user_id,)):
        raise HTTPException(status_code=404, detail="Utilisateur introuvable.")

    # Protection contre l'auto-verrouillage : un admin ne peut pas se désactiver ni se rétrograder.
    if user_id == admin.id and (payload.is_active is False or (payload.role and payload.role != ADMIN)):
        raise HTTPException(status_code=400, detail="Vous ne pouvez pas désactiver ou rétrograder votre propre compte.")

    sets, params, changed = [], [], []
    if payload.full_name is not None:
        sets.append("full_name = %s"); params.append(payload.full_name.strip()); changed.append("full_name")
    if payload.role is not None:
        sets.append("role_id = (SELECT id FROM roles WHERE name = %s)"); params.append(payload.role); changed.append("role")
    if payload.is_active is not None:
        sets.append("is_active = %s"); params.append(payload.is_active); changed.append("is_active")
    if payload.password is not None:
        sets.append("password_hash = %s"); params.append(hash_password(payload.password)); changed.append("password")
    if not sets:
        raise HTTPException(status_code=400, detail="Aucune modification fournie.")

    params.append(user_id)
    await fetch_one(f"UPDATE users SET {', '.join(sets)} WHERE id = %s RETURNING id", params)
    await log_action(request, admin.id, "user_updated", "user", user_id, {"fields": changed})
    return await fetch_one(
        f"SELECT {USER_COLUMNS} FROM users u JOIN roles r ON r.id = u.role_id WHERE u.id = %s", (user_id,)
    )
