// ============================================================
// Malicious URL Detector - Pre-Click Link-Hover Preview
// ============================================================
// Renders a compact security verdict tooltip near a hovered link
// inside an isolated closed Shadow DOM (pointer-events: none).

(() => {
    const HOVER_DELAY_MS = 180;
    const HIDE_DELAY_MS = 90;
    const MAX_PAGE_CACHE = 150;

    const pageCache = new Map();
    let hoverTimer = null;
    let hideTimer = null;
    let activeUrl = null;
    let activeAnchor = null;
    let lastPointer = { x: 0, y: 0 };
    let hoverEnabled = true;

    let hostEl = null;
    let shadowRoot = null;
    let tooltipEl = null;

    function refreshSetting() {
        try {
            if (!chrome?.storage?.local) return;
            chrome.storage.local.get("detectorSettings", (stored) => {
                const cfg = stored && stored.detectorSettings;
                if (cfg && typeof cfg.linkHoverEnabled === "boolean") {
                    hoverEnabled = cfg.linkHoverEnabled;
                }
            });
        } catch {
            // ignore
        }
    }

    refreshSetting();
    try {
        chrome?.storage?.onChanged?.addListener((changes) => {
            if (changes.detectorSettings && changes.detectorSettings.newValue) {
                const cfg = changes.detectorSettings.newValue;
                if (typeof cfg.linkHoverEnabled === "boolean") {
                    hoverEnabled = cfg.linkHoverEnabled;
                    if (!hoverEnabled) hideTooltipNow();
                }
            }
        });
    } catch {
        // ignore
    }

    function ensureTooltip() {
        if (tooltipEl && document.documentElement.contains(hostEl)) {
            return tooltipEl;
        }
        hostEl = document.createElement("div");
        hostEl.id = "malicious-url-detector-hover-host";
        hostEl.style.cssText =
            "position:fixed;inset:0;pointer-events:none;z-index:2147483647;margin:0;padding:0;border:none;background:transparent;";
        shadowRoot = hostEl.attachShadow({ mode: "closed" });

        const style = document.createElement("style");
        style.textContent = `
            .tip {
                position: fixed;
                min-width: 220px;
                max-width: 320px;
                background: rgba(15, 23, 42, 0.96);
                color: #e2e8f0;
                border: 1px solid #334155;
                border-left: 4px solid #38bdf8;
                border-radius: 10px;
                padding: 9px 11px;
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
                font-size: 12px;
                line-height: 1.4;
                box-shadow: 0 12px 30px rgba(0, 0, 0, 0.45);
                pointer-events: none;
                opacity: 0;
                transform: translateY(4px);
                transition: opacity 0.14s ease, transform 0.14s ease;
            }
            .tip.visible { opacity: 1; transform: translateY(0); }
            .tip.safe { border-left-color: #22c55e; }
            .tip.suspicious { border-left-color: #f59e0b; }
            .tip.malicious { border-left-color: #ef4444; }
            .tip.inconclusive { border-left-color: #0ea5e9; }
            .row { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
            .badge { font-weight: 700; font-size: 11px; letter-spacing: 0.04em; text-transform: uppercase; }
            .safe .badge { color: #4ade80; }
            .suspicious .badge { color: #fbbf24; }
            .malicious .badge { color: #f87171; }
            .inconclusive .badge { color: #38bdf8; }
            .score { font-size: 11px; color: #94a3b8; }
            .url { font-size: 11px; color: #94a3b8; margin-top: 3px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
            .reason { font-size: 11.5px; color: #cbd5e1; margin-top: 4px; }
        `;

        tooltipEl = document.createElement("div");
        tooltipEl.className = "tip";
        shadowRoot.appendChild(style);
        shadowRoot.appendChild(tooltipEl);
        (document.body || document.documentElement).appendChild(hostEl);
        return tooltipEl;
    }

    function positionTooltip(x, y) {
        if (!tooltipEl) return;
        const pad = 14;
        const vw = window.innerWidth || 1024;
        const vh = window.innerHeight || 768;
        const rect = tooltipEl.getBoundingClientRect();
        const left = Math.min(vw - (rect.width || 260) - 10, x + pad);
        const top = y + pad + (rect.height || 70) > vh ? Math.max(10, y - (rect.height || 70) - pad) : y + pad;
        tooltipEl.style.left = `${Math.max(8, left)}px`;
        tooltipEl.style.top = `${Math.max(8, top)}px`;
    }

    function renderTooltip(url, payload) {
        const tip = ensureTooltip();
        tip.innerHTML = "";
        const status = String(payload.status || "CHECKING").toUpperCase();
        tip.className = "tip visible";
        if (status === "SAFE") tip.classList.add("safe");
        else if (status === "SUSPICIOUS") tip.classList.add("suspicious");
        else if (status === "MALICIOUS") tip.classList.add("malicious");
        else if (status === "INCONCLUSIVE") tip.classList.add("inconclusive");

        const row = document.createElement("div");
        row.className = "row";
        const badge = document.createElement("span");
        badge.className = "badge";
        badge.textContent = status === "CHECKING" ? "Checking link..." : status;
        const score = document.createElement("span");
        score.className = "score";
        score.textContent = payload.risk_score != null ? `Risk ${payload.risk_score}/100` : "";
        row.appendChild(badge);
        row.appendChild(score);

        const urlLine = document.createElement("div");
        urlLine.className = "url";
        urlLine.textContent = url;

        const reasonLine = document.createElement("div");
        reasonLine.className = "reason";
        const firstReason = Array.isArray(payload.reasons) && payload.reasons.length > 0
            ? payload.reasons[0]
            : payload.reason || "Analyzing URL patterns...";
        reasonLine.textContent = firstReason;

        tip.appendChild(row);
        tip.appendChild(urlLine);
        tip.appendChild(reasonLine);
        positionTooltip(lastPointer.x, lastPointer.y);
    }

    function hideTooltipNow() {
        clearTimeout(hoverTimer);
        clearTimeout(hideTimer);
        activeUrl = null;
        activeAnchor = null;
        if (tooltipEl) {
            tooltipEl.classList.remove("visible");
        }
    }

    function extractHttpLink(target) {
        if (!target || typeof target.closest !== "function") return null;
        const anchor = target.closest("a[href]");
        if (!anchor) return null;
        try {
            const resolved = new URL(anchor.getAttribute("href"), window.location.href);
            if (resolved.protocol !== "http:" && resolved.protocol !== "https:") return null;
            if (resolved.hostname === "127.0.0.1" || resolved.hostname === "localhost") return null;
            return { anchor, url: resolved.href };
        } catch {
            return null;
        }
    }

    document.addEventListener("mousemove", (ev) => {
        lastPointer = { x: ev.clientX, y: ev.clientY };
        if (tooltipEl && tooltipEl.classList.contains("visible")) {
            positionTooltip(ev.clientX, ev.clientY);
        }
    }, { passive: true });

    document.addEventListener("mouseover", (ev) => {
        if (!hoverEnabled) return;
        const hit = extractHttpLink(ev.target);
        if (!hit) return;

        clearTimeout(hideTimer);
        if (activeAnchor === hit.anchor && activeUrl === hit.url) return;

        activeAnchor = hit.anchor;
        activeUrl = hit.url;
        clearTimeout(hoverTimer);

        hoverTimer = setTimeout(() => {
            if (activeUrl !== hit.url) return;

            if (pageCache.has(hit.url)) {
                renderTooltip(hit.url, pageCache.get(hit.url));
                return;
            }

            renderTooltip(hit.url, { status: "CHECKING", reason: "Evaluating link safety..." });

            try {
                chrome.runtime.sendMessage(
                    { action: "checkLinkHover", url: hit.url },
                    (resp) => {
                        if (chrome.runtime.lastError || !resp || !resp.success) {
                            if (activeUrl === hit.url) {
                                renderTooltip(hit.url, {
                                    status: "UNKNOWN",
                                    reason: "Local detection API offline.",
                                });
                            }
                            return;
                        }
                        if (pageCache.size >= MAX_PAGE_CACHE) {
                            const firstKey = pageCache.keys().next().value;
                            pageCache.delete(firstKey);
                        }
                        pageCache.set(hit.url, resp.result);
                        if (activeUrl === hit.url) {
                            renderTooltip(hit.url, resp.result);
                        }
                    }
                );
            } catch {
                hideTooltipNow();
            }
        }, HOVER_DELAY_MS);
    }, { passive: true });

    document.addEventListener("mouseout", (ev) => {
        if (!activeAnchor) return;
        const related = ev.relatedTarget;
        if (related && activeAnchor.contains(related)) return;
        clearTimeout(hoverTimer);
        hideTimer = setTimeout(hideTooltipNow, HIDE_DELAY_MS);
    }, { passive: true });

    window.addEventListener("scroll", hideTooltipNow, { passive: true });
})();
