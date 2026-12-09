# backend/app/services/pdf_report.py
"""
On-Demand A4 PDF Security Report Generator.

Produces a clean, self-contained A4 PDF 1.4 security report using pure Python
with vector score bars, detection reasons, ML/threat/domain intelligence
summaries, and top feature attributions.
"""

from __future__ import annotations

import textwrap
from datetime import datetime, timezone
from typing import Any, Dict, List


def _escape_pdf_text(text: str) -> str:
    safe = str(text or "").encode("latin-1", "replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _status_rgb(status: str) -> tuple[float, float, float]:
    s = str(status or "").upper()
    if s == "MALICIOUS":
        return (0.86, 0.15, 0.15)
    if s == "SUSPICIOUS":
        return (0.85, 0.47, 0.02)
    return (0.09, 0.64, 0.29)


def generate_scan_pdf_report(record: Dict[str, Any]) -> bytes:
    """Build an A4 PDF 1.4 security report for a scan record."""
    page_w, page_h = 595, 842
    margin_x = 48
    bottom_y = 54
    pages_ops: List[List[str]] = [[]]
    y = 786

    def ensure_space(needed: int) -> None:
        nonlocal y
        if y - needed < bottom_y:
            pages_ops.append([])
            y = 786

    def draw_text(text: str, size: int = 10, bold: bool = False, rgb: tuple[float, float, float] = (0.09, 0.13, 0.20), x: int = margin_x) -> None:
        nonlocal y
        font = "/F2" if bold else "/F1"
        r, g, b = rgb
        pages_ops[-1].append(
            f"{r:.2f} {g:.2f} {b:.2f} rg BT {font} {size} Tf {x} {y} Td ({_escape_pdf_text(text)}) Tj ET"
        )

    def add_heading(title: str) -> None:
        nonlocal y
        ensure_space(32)
        y -= 6
        draw_text(title, size=13, bold=True, rgb=(0.12, 0.25, 0.56))
        y -= 6
        pages_ops[-1].append(
            f"0.85 0.88 0.94 RG 1 w {margin_x} {y} m {page_w - margin_x} {y} l S"
        )
        y -= 16

    def add_wrapped(text: str, size: int = 10, bold: bool = False, indent: int = 0, rgb: tuple[float, float, float] = (0.15, 0.20, 0.28)) -> None:
        nonlocal y
        width = max(45, int(88 - indent * 0.15))
        for line in textwrap.wrap(str(text or ""), width=width) or [""]:
            ensure_space(16)
            draw_text(line, size=size, bold=bold, rgb=rgb, x=margin_x + indent)
            y -= 14

    def add_bar(label: str, score_val: float, max_val: float, rgb: tuple[float, float, float]) -> None:
        nonlocal y
        ensure_space(26)
        draw_text(f"{label}: {score_val:.1f} / {max_val:.0f}", size=9, bold=True)
        y -= 12
        bar_x = margin_x
        bar_w = 340
        bar_h = 8
        ratio = max(0.0, min(1.0, float(score_val) / float(max_val or 1.0)))
        fill_w = max(2.0, bar_w * ratio) if ratio > 0 else 0.0
        pages_ops[-1].append(f"0.90 0.92 0.96 rg {bar_x} {y} {bar_w} {bar_h} re f")
        if fill_w > 0:
            r, g, b = rgb
            pages_ops[-1].append(f"{r:.2f} {g:.2f} {b:.2f} rg {bar_x} {y} {fill_w:.1f} {bar_h} re f")
        y -= 16

    # Header banner
    status = str(record.get("status") or "UNKNOWN").upper()
    risk_score = float(record.get("risk_score") or 0)
    safety_score = float(record.get("safety_score") if record.get("safety_score") is not None else max(0, 100 - risk_score))
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    draw_text("Malicious URL Detection - Security Analysis Report", size=16, bold=True, rgb=(0.09, 0.13, 0.20))
    y -= 18
    draw_text(f"Generated: {generated_at}   |   Model: V7.4 Hybrid Engine", size=9, rgb=(0.40, 0.45, 0.55))
    y -= 20

    # Summary section
    add_heading("1. Scan Overview")
    add_wrapped(f"Target URL: {record.get('url', '-')}", bold=True)
    add_wrapped(f"Final Verdict: {status}", bold=True, rgb=_status_rgb(status))
    add_wrapped(f"Risk Score: {risk_score:.0f}/100   |   Safety Score: {safety_score:.0f}/100")
    if record.get("scanned_at"):
        add_wrapped(f"Recorded At: {record.get('scanned_at')}")

    meta = record.get("metadata") if isinstance(record.get("metadata"), dict) else {}
    if meta.get("confidence_level"):
        add_wrapped(
            f"ML Phishing Probability: {float(meta.get('ml_phishing_probability', 0)):.2f}%   |   "
            f"Confidence: {meta.get('confidence_level')}"
        )

    # Risk breakdown visual bars
    add_heading("2. Risk Score Breakdown")
    add_bar("Overall Risk Score", risk_score, 100, _status_rgb(status))
    add_bar("Safety Score", safety_score, 100, (0.09, 0.64, 0.29))
    if meta.get("ml_phishing_probability") is not None:
        add_bar("ML Phishing Probability (%)", float(meta["ml_phishing_probability"]), 100, (0.22, 0.45, 0.85))
    if meta.get("security_evidence_score") is not None:
        add_bar("Deterministic Security Evidence", float(meta["security_evidence_score"]), 20, (0.85, 0.47, 0.02))

    # Detection reasons
    add_heading("3. Detection Reasons & Signals")
    reasons = record.get("reasons")
    if isinstance(reasons, str):
        reason_list = [r.strip() for r in reasons.split("|") if r.strip()]
    elif isinstance(reasons, list):
        reason_list = [str(r).strip() for r in reasons if str(r).strip()]
    else:
        reason_list = []

    if reason_list:
        for reason in reason_list:
            add_wrapped(f"- {reason}", indent=8)
    else:
        add_wrapped("- No suspicious URL indicators recorded.", indent=8)

    # Threat & Domain Intelligence (if captured in metadata)
    if meta:
        add_heading("4. Threat & Domain Intelligence")
        add_wrapped(f"Trusted Domain Safeguard: {'Yes' if meta.get('trusted_domain') else 'No'}")
        add_wrapped(f"Google Safe Browsing Flagged: {'Yes' if meta.get('gsb_flagged') else 'No'}")
        add_wrapped(f"URLhaus Flagged: {'Yes' if meta.get('urlhaus_flagged') else 'No'}")
        if meta.get("domain_age_days") is not None:
            add_wrapped(f"Domain Age: ~{meta.get('domain_age_days')} days")
        dom_intel = meta.get("domain_intelligence")
        if isinstance(dom_intel, dict):
            dns_ips = (dom_intel.get("dns") or {}).get("resolved_ips") or []
            if dns_ips:
                add_wrapped(f"Resolved DNS IPs: {', '.join(dns_ips[:4])}")
            tls_info = dom_intel.get("tls") or {}
            if tls_info.get("available"):
                add_wrapped(
                    f"TLS Issuer: {tls_info.get('issuer_organization', 'Unknown')} "
                    f"(Valid until {tls_info.get('not_after', 'Unknown')})"
                )

        explanation = meta.get("explanation")
        if isinstance(explanation, dict):
            add_heading("5. Explainable AI (Top Feature Attributions)")
            add_wrapped(f"Attribution Method: {explanation.get('method', 'Tree Attribution')}")
            for item in (explanation.get("top_risk_increasing") or [])[:5]:
                add_wrapped(
                    f"[+Risk] {item.get('feature')} = {item.get('value')} "
                    f"(impact: {item.get('impact'):+.4f}) - {item.get('description')}",
                    indent=8,
                )
            for item in (explanation.get("top_risk_decreasing") or [])[:4]:
                add_wrapped(
                    "[-Risk] "
                    f"{item.get('feature')} = {item.get('value')} "
                    f"(impact: {item.get('impact'):+.4f}) - {item.get('description')}",
                    indent=8,
                )

    # Build PDF objects
    objects: List[bytes] = []

    def add_obj(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    f1_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    f2_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
    pages_id = add_obj(b"")
    page_ids: List[int] = []

    for ops in pages_ops:
        stream_data = "\n".join(ops).encode("latin-1", "replace")
        content_id = add_obj(
            f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
            + stream_data
            + b"\nendstream"
        )
        page_id = add_obj(
            f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {page_w} {page_h}] "
            f"/Resources << /Font << /F1 {f1_id} 0 R /F2 {f2_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>".encode("ascii")
        )
        page_ids.append(page_id)

    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_id - 1] = f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_ids)} >>".encode("ascii")
    catalog_id = add_obj(f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode("ascii"))

    # Serialize PDF with xref table
    chunks: List[bytes] = [b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"]
    offsets: List[int] = [0]
    current_len = len(chunks[0])

    for idx, obj in enumerate(objects, start=1):
        offsets.append(current_len)
        entry = f"{idx} 0 obj\n".encode("ascii") + obj + b"\nendobj\n"
        chunks.append(entry)
        current_len += len(entry)

    xref_pos = current_len
    xref_lines = [f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii")]
    for off in offsets[1:]:
        xref_lines.append(f"{off:010d} 00000 n \n".encode("ascii"))

    trailer = (
        f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n"
    ).encode("ascii")

    return b"".join(chunks + xref_lines + [trailer])
