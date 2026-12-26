# backend/app/config.py
"""
Centralised application configuration.

All environment variable reads live here.  Every other module imports from
this file instead of calling os.getenv() inline, so configuration is:
  - easy to find and audit in one place
  - overridable via a .env file (python-dotenv is loaded in main.py)
  - easy to mock in tests

Usage:
    from backend.app.config import settings

    if settings.enable_live_threat_feeds:
        ...
"""

from __future__ import annotations

import os
import math
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------------------
# Base directory (project root — 3 levels above this file)
# ---------------------------------------------------------------------------

_BASE_DIR = Path(__file__).resolve().parents[3]


# ---------------------------------------------------------------------------
# Settings dataclass
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Settings:
    # ---- Application environment ----------------------------------------
    app_env: str = field(default_factory=lambda: os.getenv("APP_ENV", "development").strip().lower())

    # ---- JWT authentication ----------------------------------------------
    jwt_secret_key: str = field(default_factory=lambda: os.getenv(
        "JWT_SECRET_KEY", "malicious-url-detector-dev-secret-change-me"
    ))
    access_token_expire_minutes: int = field(default_factory=lambda: int(
        os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "1440")
    ))

    # ---- CORS ------------------------------------------------------------
    allowed_origins_raw: str = field(default_factory=lambda: os.getenv("ALLOWED_ORIGINS", ""))

    # ---- Google Safe Browsing -------------------------------------------
    google_safe_browsing_api_key: str = field(default_factory=lambda: os.getenv(
        "GOOGLE_SAFE_BROWSING_API_KEY", ""
    ).strip())

    # ---- Threat feeds ---------------------------------------------------
    enable_live_threat_feeds: bool = field(default_factory=lambda: os.getenv(
        "ENABLE_LIVE_THREAT_FEEDS", "true"
    ).lower() not in ("false", "0", "no"))

    enable_urlhaus: bool = field(default_factory=lambda: os.getenv(
        "ENABLE_URLHAUS", "true"
    ).lower() not in ("false", "0", "no"))

    # ---- Domain intelligence --------------------------------------------
    enable_live_domain_intel: bool = field(default_factory=lambda: os.getenv(
        "ENABLE_LIVE_DOMAIN_INTEL", "true"
    ).lower() not in ("false", "0", "no"))

    # ---- Trusted domains file -------------------------------------------
    trusted_domains_file: Path = field(default_factory=lambda: Path(
        os.getenv("TRUSTED_DOMAINS_FILE", str(_BASE_DIR / "data" / "trusted_domains.txt"))
    ))

    # Relative weights for the five evidence sources. "domain" retains
    # the original environment name for URL and host structure rules.
    risk_weight_ml: float = field(default_factory=lambda: float(os.getenv("RISK_WEIGHT_ML", "0.50")))
    risk_weight_domain: float = field(default_factory=lambda: float(os.getenv("RISK_WEIGHT_DOMAIN", "0.20")))
    risk_weight_threat: float = field(default_factory=lambda: float(os.getenv("RISK_WEIGHT_THREAT", "0.15")))
    risk_weight_html: float = field(default_factory=lambda: float(os.getenv("RISK_WEIGHT_HTML", "0.10")))
    risk_weight_age: float = field(default_factory=lambda: float(os.getenv("RISK_WEIGHT_AGE", "0.05")))

    def __post_init__(self):
        weights = (self.risk_weight_ml, self.risk_weight_domain, self.risk_weight_threat,
                   self.risk_weight_html, self.risk_weight_age)
        if any(w < 0 for w in weights) or not 0 < sum(weights) < math.inf:
            raise ValueError("Risk weights must be finite, nonnegative and have a positive total")

    # ---- Rate limiting --------------------------------------------------
    rate_limit_per_minute: int = field(default_factory=lambda: int(
        os.getenv("RATE_LIMIT_PER_MINUTE", "60")
    ))

    # ---- Computed helpers -----------------------------------------------
    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def gsb_configured(self) -> bool:
        return bool(self.google_safe_browsing_api_key)


# Single shared instance imported everywhere
settings = Settings()
