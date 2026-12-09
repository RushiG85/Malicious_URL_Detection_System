# backend/app/api/routers/auth.py
"""Authentication & User Preferences routes (/api/auth, /api/preferences)."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from backend.app.database.db import (
    create_user,
    get_user_by_email,
    get_user_preferences,
    update_user_preferences,
)
from backend.app.services.auth_service import (
    create_access_token,
    get_required_user,
    hash_password,
    verify_password,
)

auth_router = APIRouter(prefix="/auth", tags=["Authentication"])
prefs_router = APIRouter(prefix="/preferences", tags=["Preferences"])


class UserRegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    email: str = Field(..., min_length=5, max_length=160)
    password: str = Field(..., min_length=6, max_length=128)


class UserLoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=160)
    password: str = Field(..., min_length=1, max_length=128)


class PreferencesUpdateRequest(BaseModel):
    language: str | None = None
    auto_scan: bool | None = None
    block_malicious: bool | None = None
    link_hover_preview: bool | None = None
    save_history: bool | None = None


@auth_router.post("/register", status_code=status.HTTP_201_CREATED)
def register(payload: UserRegisterRequest) -> Dict[str, Any]:
    try:
        user = create_user(
            name=payload.name,
            email=payload.email,
            password_hash=hash_password(payload.password),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    token = create_access_token(user["id"], user["email"])
    return {"access_token": token, "token_type": "bearer", "user": user}


@auth_router.post("/login")
def login(payload: UserLoginRequest) -> Dict[str, Any]:
    user = get_user_by_email(payload.email)
    if not user or not verify_password(payload.password, user.get("password_hash", "")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )
    token = create_access_token(user["id"], user["email"])
    safe_user = {k: user[k] for k in ("id", "name", "email", "created_at") if k in user}
    return {"access_token": token, "token_type": "bearer", "user": safe_user}


@auth_router.get("/me")
def get_me(current_user: Dict[str, Any] = Depends(get_required_user)) -> Dict[str, Any]:
    return current_user


@prefs_router.get("")
def get_preferences(current_user: Dict[str, Any] = Depends(get_required_user)) -> Dict[str, Any]:
    return get_user_preferences(current_user["id"])


@prefs_router.put("")
def put_preferences(
    payload: PreferencesUpdateRequest,
    current_user: Dict[str, Any] = Depends(get_required_user),
) -> Dict[str, Any]:
    updates = {k: v for k, v in payload.model_dump().items() if v is not None}
    return update_user_preferences(current_user["id"], updates)
