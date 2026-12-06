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

import os
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from slowapi.errors import RateLimitExceeded
from slowapi import _rate_limit_exceeded_handler

from backend.app.api.routes import router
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
    create_tables()
    yield


# ---------------------------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Malicious URL Detection API",
    description="Hybrid ML + rule-based malicious and phishing URL detection system",
    version="1.0.0",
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
_raw_origins = os.getenv("ALLOWED_ORIGINS")
if _raw_origins is not None:
    _allowed_origins = [o.strip() for o in _raw_origins.split(",") if o.strip()]
    _allow_origin_regex = None
else:
    _allowed_origins = [
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "null",
    ]
    _allow_origin_regex = r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$"

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_origin_regex=_allow_origin_regex,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS", "DELETE"],
    allow_headers=["Content-Type", "Cache-Control", "Pragma"],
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
    return response


# ---------------------------------------------------------------------------
# API routes
# ---------------------------------------------------------------------------

app.include_router(router, prefix="/api", tags=["URL Analysis"])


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
    return {
        "message": "Malicious URL Detection API is running",
        "version": "1.0.0",
        "dashboard": "/dashboard/",
    }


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
    model_version = MODEL_PACKAGE.get("version", "V7.4")
    return {
        "status": "healthy",
        "model": {
            "version": model_version,
            "type": "RandomForestClassifier",
            "path": os.path.basename(MODEL_PATH),
            "feature_count": FEATURE_COUNT,
            "features": FEATURE_NAMES,
            "malicious_threshold": MALICIOUS_THRESHOLD,
            "sha256": MODEL_SHA256,
        },
    }
