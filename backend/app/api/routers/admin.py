# backend/app/api/routers/admin.py
"""Admin routes for runtime trusted-domain management."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from backend.app.services.predictor import (
    TRUSTED_REGISTERED_DOMAINS,
    _TRUSTED_DOMAINS_FILE,
    reload_trusted_domains,
)

router = APIRouter(prefix="/admin", tags=["Admin"])


class AddTrustedDomainRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=253, description="Registered domain to trust")


@router.get("/reload-domains")
def reload_trusted_domains_endpoint():
    """Reload the trusted domain list from trusted_domains.txt without restarting."""
    try:
        count = reload_trusted_domains()
        return {
            "message": "Trusted domains reloaded successfully.",
            "domain_count": count,
            "source_file": str(_TRUSTED_DOMAINS_FILE),
        }
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Unable to reload trusted domains: {exc}"
        )


@router.post("/trusted-domains")
def add_trusted_domain(payload: AddTrustedDomainRequest):
    """Add a single domain to the trusted list and persist it to trusted_domains.txt."""
    domain = payload.domain.strip().lower()
    if not domain or "." not in domain:
        raise HTTPException(status_code=400, detail="Invalid domain format.")

    try:
        TRUSTED_REGISTERED_DOMAINS.add(domain)
        with open(_TRUSTED_DOMAINS_FILE, "a", encoding="utf-8") as fh:
            fh.write(f"\n{domain}\n")

        return {
            "message": f"Domain '{domain}' added to trusted list.",
            "domain": domain,
            "total_trusted_domains": len(TRUSTED_REGISTERED_DOMAINS),
        }
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Unable to add trusted domain: {exc}"
        )
