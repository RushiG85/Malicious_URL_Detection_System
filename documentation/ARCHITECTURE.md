# System Architecture — Malicious URL Detection

## Overview

The platform combines a **FastAPI hybrid detection backend**, a **Manifest V3 Chrome extension**, and a **self-hosted Web Analytics Dashboard** backed by SQLite and a 41-feature Random Forest model (`V7.4`).

```mermaid
flowchart LR
    Ext["Chrome Extension (MV3)<br/>Popup + Link-Hover + DNR + SPA Hooks"] -->|"POST /api/analyze"| API["FastAPI Backend (backend/app/main.py)"]
    Dash["Web Dashboard (/dashboard/)<br/>Charts, XAI, Benchmark, PDF"] -->|"Auto-discovered API Base URL"| API

    API --> Unshorten["URL Unshortener"]
    Unshorten --> Gather["Concurrent Pipeline (asyncio.gather)"]
    Gather --> ML["V7.4 Random Forest (41 features) + Rules + Trusted Safeguard"]
    Gather --> Threat["Threat Intel: Google Safe Browsing + URLhaus"]
    Gather --> Domain["Domain Intel: WHOIS / RDAP / DNS / TLS"]
    API --> Content["Optional HTML Page Inspector"]
    API --> XAI["On-Demand Explainable AI (explainer.py)"]
    API --> DB["SQLite (data/scan_history.db)<br/>Sanitized URLs, Feedback, Users"]
    API --> PDF["A4 PDF Generator (pdf_report.py)"]
```

## Modular API Layout (`backend/app/api/`)

- `routes.py`: Core `/api/analyze`, `/api/scan`, `/api/explain` pipeline + router aggregation.
- `routers/history.py`: `/api/history`, `/api/statistics`, `/api/history/{scan_id}`, `/api/history/{scan_id}/report` (PDF).
- `routers/feedback.py`: `/api/feedback` false-positive / false-negative reporting.
- `routers/admin.py`: `/api/admin/reload-domains`, `/api/admin/trusted-domains`.
- `routers/system.py`: `/api/system/metrics` (active model metrics + `evaluation_report.json` benchmark).
- `routers/auth.py`: `/api/auth/register`, `/api/auth/login`, `/api/auth/me`, `/api/preferences`.

## Connectivity & Privacy Safeguards

- **Zero-Config Dashboard Connectivity:** `dashboard/script.js` probes `window.location.origin/health` first and falls back to `http://127.0.0.1:8000` and `http://localhost:8000`, while `backend/app/main.py` allows local loopback origins (`localhost`, `127.0.0.1`, `[::1]`) and `file://` (`null`) by default.
- **Query String Sanitization:** `sanitize_url_for_storage()` strips query strings and fragments before persisting URLs to SQLite `scan_history`.
- **Production Hardening:** Setting `APP_ENV=production` disables `/docs`, `/redoc`, and `/openapi.json`.
