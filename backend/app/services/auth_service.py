# backend/app/services/auth_service.py
"""
Authentication & token helpers.

Password hashing:
  - Primary:  Argon2id via argon2-cffi (OWASP recommended, GPU-resistant)
  - Fallback: PBKDF2-HMAC-SHA256 (stdlib, used if argon2-cffi not installed)

Tokens:
  - HMAC-SHA256 signed JSON payload (stdlib, zero extra deps)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any, Dict, Optional

from fastapi import Header, HTTPException, status

from backend.app.config import settings
from backend.app.database.db import get_user_by_id

_SECRET_KEY = settings.jwt_secret_key
_TOKEN_TTL_SECONDS = settings.access_token_expire_minutes * 60

# ---------------------------------------------------------------------------
# Password hashing — Argon2id preferred, PBKDF2 fallback
# ---------------------------------------------------------------------------

try:
    from argon2 import PasswordHasher as _ArgonHasher  # type: ignore
    from argon2.exceptions import VerifyMismatchError as _VerifyMismatchError  # type: ignore

    _argon_hasher = _ArgonHasher()
    _ARGON2_AVAILABLE = True
except ImportError:
    _ARGON2_AVAILABLE = False


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id (or PBKDF2 fallback)."""
    if _ARGON2_AVAILABLE:
        return _argon_hasher.hash(password)
    # PBKDF2-HMAC-SHA256 fallback (120 000 iterations)
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"pbkdf2${salt}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored hash."""
    if _ARGON2_AVAILABLE and not stored_hash.startswith("pbkdf2$"):
        try:
            return _argon_hasher.verify(stored_hash, password)
        except Exception:
            return False
    # PBKDF2 path (legacy hashes or argon2 not installed)
    try:
        _, salt, hex_digest = stored_hash.split("$", 2)
    except ValueError:
        # Handle old format without pbkdf2$ prefix
        try:
            salt, hex_digest = stored_hash.split("$", 1)
        except ValueError:
            return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return hmac.compare_digest(candidate.hex(), hex_digest)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(val: str) -> bytes:
    padding = "=" * (-len(val) % 4)
    return base64.urlsafe_b64decode(val + padding)


def create_access_token(user_id: int, email: str) -> str:
    payload = {
        "sub": int(user_id),
        "email": str(email),
        "exp": int(time.time()) + _TOKEN_TTL_SECONDS,
    }
    body = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64url_encode(
        hmac.new(_SECRET_KEY.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).digest()
    )
    return f"{body}.{sig}"


def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
    try:
        body, sig = token.split(".", 1)
        expected_sig = _b64url_encode(
            hmac.new(_SECRET_KEY.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(sig, expected_sig):
            return None
        payload = json.loads(_b64url_decode(body).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def get_required_user(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer token.",
        )
    token = authorization.split(" ", 1)[1].strip()
    payload = decode_access_token(token)
    if not payload or "sub" not in payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token.",
        )
    user = get_user_by_id(int(payload["sub"]))
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found.",
        )
    return user
