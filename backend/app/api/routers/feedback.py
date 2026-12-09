# backend/app/api/routers/feedback.py
"""User false-positive / false-negative feedback route."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from backend.app.database.db import save_feedback

router = APIRouter(tags=["Feedback"])


class FeedbackRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="URL being reported")
    reported_as: str = Field(..., description="'safe' or 'malicious'")
    comment: str = Field(default="", max_length=500, description="Optional user comment")


@router.post("/feedback")
def submit_feedback(feedback: FeedbackRequest):
    """Accept a user report of a false positive or false negative."""
    reported_as = feedback.reported_as.strip().lower()
    if reported_as not in {"safe", "malicious"}:
        raise HTTPException(
            status_code=400,
            detail="reported_as must be 'safe' or 'malicious'.",
        )
    try:
        save_feedback(
            url=feedback.url.strip(),
            reported_as=reported_as,
            comment=feedback.comment.strip(),
        )
        return {"message": "Feedback recorded. Thank you for helping improve the detector."}
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Unable to save feedback: {exc}"
        )
