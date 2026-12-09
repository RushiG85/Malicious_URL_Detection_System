# backend/app/api/routers/history.py
"""Scan history, statistics, deletion, and PDF report routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Response

from backend.app.database.db import (
    clear_scan_history,
    delete_scan_by_id,
    get_scan_by_id,
    get_scan_history,
    get_scan_statistics,
)
from backend.app.services.pdf_report import generate_scan_pdf_report

router = APIRouter(tags=["History & Reports"])


@router.get("/history")
def scan_history(
    limit: int = Query(default=50, ge=1, le=500),
    search: str = Query(default="", max_length=200),
    status: str = Query(default="", max_length=32),
):
    """Return the most recent scan records, newest first, with optional filters."""
    try:
        history = get_scan_history(limit=limit, search=search, status=status)
        return {"count": len(history), "history": history}
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Unable to retrieve scan history: {exc}"
        )


@router.get("/statistics")
def scan_statistics():
    """Return total, verdict breakdown, average risk, trend, and top domains."""
    try:
        return get_scan_statistics()
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Unable to retrieve statistics: {exc}"
        )


@router.delete("/history")
def delete_scan_history():
    """Delete all rows from the scan history table."""
    try:
        clear_scan_history()
        return {"message": "Scan history cleared successfully"}
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Unable to clear scan history: {exc}"
        )


@router.delete("/history/{scan_id}")
def delete_single_scan(scan_id: int):
    """Delete a single scan history entry by ID."""
    try:
        deleted = delete_scan_by_id(scan_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Scan record not found.")
        return {"message": f"Scan {scan_id} deleted successfully.", "id": scan_id}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Unable to delete scan record: {exc}"
        )


@router.get("/history/{scan_id}/report")
def download_scan_pdf_report(scan_id: int):
    """Generate and download an A4 PDF security report for a saved scan."""
    try:
        record = get_scan_by_id(scan_id)
        if not record:
            raise HTTPException(status_code=404, detail="Scan record not found.")
        pdf_bytes = generate_scan_pdf_report(record)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="url-security-report-{scan_id}.pdf"'
            },
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Unable to generate PDF report: {exc}"
        )
