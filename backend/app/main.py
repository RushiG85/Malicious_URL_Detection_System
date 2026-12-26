# backend/app/main.py
"""
FastAPI application entry point.

Responsibilities:
- Application factory and lifespan (DB init)
- CORS middleware
- Security headers middleware
- Rate-limiter registration
- Router mounting
- Static dashboard mounting
- Root and health endpoints
"""

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from slowapi.errors import RateLimitExceeded
from slowapi import _rate_limit_exceeded_handler

from backend.app.api.routes import router
from backend.app.config import settings
from backend.app.core.limiter import limiter
from backend.app.database.db import create_tables

# Load .env file if present (no error if missing)
load_dotenv()


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parents[2]
DASHBOARD_DIR = BASE_DIR / "dashboard"


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)


# ---------------------------------------------------------------------------
# Lifespan — runs DB setup exactly once at server startup
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    from backend.app.services.openphish import maintain_feeds
    create_tables()
    feeds = asyncio.create_task(maintain_feeds())
    try:
        yield
    finally:
        feeds.cancel()
        await asyncio.gather(feeds, return_exceptions=True)


# ---------------------------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------------------------

# Production hardening: disable Swagger / ReDoc when APP_ENV=production
_APP_ENV = os.getenv("APP_ENV", settings.app_env).strip().lower()
_IS_PRODUCTION = _APP_ENV == "production"

app = FastAPI(
    title="Malicious URL Detection API",
    description="Hybrid ML + rule-based malicious and phishing URL detection system",
    version="1.0.0",
    docs_url=None if _IS_PRODUCTION else "/docs",
    redoc_url=None if _IS_PRODUCTION else "/redoc",
    openapi_url=None if _IS_PRODUCTION else "/openapi.json",
    lifespan=lifespan,
)

# Rate limiter — single instance shared with routes.py via core/limiter.py
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


# ---------------------------------------------------------------------------
# CORS
# ---------------------------------------------------------------------------

# Read allowed origins from environment. When unset, allow local loopback
# origins on any port (plus "null" for file://) so the dashboard and local
# dev servers connect seamlessly without exposing arbitrary remote origins.
# chrome-extension:// origins are always allowed so the browser extension
# can reach the backend regardless of its CRX extension ID.
_raw_origins = settings.allowed_origins_raw
if _raw_origins:
    _allowed_origins = [o.strip() for o in _raw_origins.split(",") if o.strip()]
    # Still allow chrome-extension:// and loopback even when origins are set via env
    _allow_origin_regex = r"^(chrome-extension://[a-z]{32}|https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?)$"
else:
    _allowed_origins = [
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "null",
    ]
    # Allow any chrome-extension:// ID, any loopback address+port, and file://
    _allow_origin_regex = (
        r"^(chrome-extension://[a-z]{32}"
        r"|https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?"
        r")$"
    )

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_origin_regex=_allow_origin_regex,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS", "DELETE"],
    allow_headers=["Content-Type", "Cache-Control", "Pragma", "Authorization"],
)


# ---------------------------------------------------------------------------
# Security headers middleware
# ---------------------------------------------------------------------------

@app.middleware("http")
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    # Force the browser to always revalidate dashboard HTML/JS/CSS so edits
    # are visible immediately without a manual hard-refresh.
    path = request.url.path
    if path.startswith("/dashboard") and path.split("?")[0].endswith(
        (".html", ".js", ".css", "/", "")
    ):
        response.headers["Cache-Control"] = "no-cache, must-revalidate"

    return response


# ---------------------------------------------------------------------------
# API routes
# ---------------------------------------------------------------------------

# Version-prefixed API — /api/v1/
# Legacy /api/ prefix also mounted for backwards compatibility with the
# dashboard and extension that may still use the old paths during transition.
app.include_router(router, prefix="/api/v1", tags=["URL Analysis v1"])
app.include_router(router, prefix="/api", tags=["URL Analysis (legacy)"])


# ---------------------------------------------------------------------------
# Static dashboard
# ---------------------------------------------------------------------------

app.mount(
    "/dashboard",
    StaticFiles(directory=DASHBOARD_DIR, html=True),
    name="dashboard",
)


# ---------------------------------------------------------------------------
# Root
# ---------------------------------------------------------------------------

@app.get("/")
def root():
    payload = {
        "message": "Malicious URL Detection API is running",
        "version": "1.0.0",
        "environment": _APP_ENV,
        "dashboard": "/dashboard/",
    }
    if not _IS_PRODUCTION:
        payload["docs"] = "/docs"
    return payload


# ---------------------------------------------------------------------------
# Health check — exposes model metadata for ops/monitoring
# ---------------------------------------------------------------------------

@app.get("/health")
def health_check():
    from backend.app.services.predictor import (
        FEATURE_COUNT,
        FEATURE_NAMES,
        MODEL_PATH,
        MODEL_SHA256,
        MALICIOUS_THRESHOLD,
        MODEL_PACKAGE,
    )
    model_version = MODEL_PACKAGE.get("model_version", "unavailable")
    return {
        "status": "healthy" if FEATURE_COUNT else "degraded",
        "environment": _APP_ENV,
        "threat_intel": {
            "google_safe_browsing_configured": settings.gsb_configured,
            "urlhaus_enabled": settings.enable_urlhaus,
        },
        "model": {
            "version": model_version,
            "type": MODEL_PACKAGE.get("model_type", "RandomForestClassifier"),
            "path": os.path.basename(MODEL_PATH),
            "feature_count": FEATURE_COUNT,
            "features": FEATURE_NAMES,
            "malicious_threshold": MALICIOUS_THRESHOLD,
            "sha256": MODEL_SHA256,
        },
    }
