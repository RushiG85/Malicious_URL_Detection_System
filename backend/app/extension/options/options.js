const DEFAULT_SETTINGS = {
    backendUrl: "http://127.0.0.1:8000",
    autoScanEnabled: true,
    blockMalicious: true,
    linkHoverEnabled: true,
    fetchContentEnabled: true,   // Deep HTML inspection ON by default
    saveHistoryEnabled: true
};

const autoScanEl = document.getElementById("autoScanEnabled");
const blockMaliciousEl = document.getElementById("blockMalicious");
const linkHoverEl = document.getElementById("linkHoverEnabled");
const fetchContentEl = document.getElementById("fetchContentEnabled");
const saveHistoryEl = document.getElementById("saveHistoryEnabled");
const backendUrlEl = document.getElementById("backendUrl");
const saveBtn = document.getElementById("saveBtn");
const openDashboardBtn = document.getElementById("openDashboardBtn");
const refreshStatsBtn = document.getElementById("refreshStatsBtn");
const saveStatusEl = document.getElementById("saveStatus");
const backBtn = document.getElementById("backBtn");

function loadSettings() {
    chrome.storage.local.get("detectorSettings", (stored) => {
        const cfg = { ...DEFAULT_SETTINGS, ...(stored?.detectorSettings || {}) };
        autoScanEl.checked = Boolean(cfg.autoScanEnabled);
        blockMaliciousEl.checked = Boolean(cfg.blockMalicious);
        linkHoverEl.checked = Boolean(cfg.linkHoverEnabled);
        fetchContentEl.checked = Boolean(cfg.fetchContentEnabled);
        if (saveHistoryEl) saveHistoryEl.checked = cfg.saveHistoryEnabled !== false;
        backendUrlEl.value = cfg.backendUrl || DEFAULT_SETTINGS.backendUrl;
        loadActivitySummary(cfg.backendUrl || DEFAULT_SETTINGS.backendUrl);
    });
}

function saveSettings() {
    const rawUrl = (backendUrlEl.value || DEFAULT_SETTINGS.backendUrl).trim().replace(/\/+$/, "");
    const nextSettings = {
        backendUrl: rawUrl || DEFAULT_SETTINGS.backendUrl,
        autoScanEnabled: autoScanEl.checked,
        blockMalicious: blockMaliciousEl.checked,
        linkHoverEnabled: linkHoverEl.checked,
        fetchContentEnabled: fetchContentEl.checked,
        saveHistoryEnabled: saveHistoryEl ? saveHistoryEl.checked : true
    };

    chrome.storage.local.set({ detectorSettings: nextSettings }, () => {
        saveStatusEl.textContent = "Settings saved successfully.";
        saveStatusEl.classList.remove("hidden");
        setTimeout(() => saveStatusEl.classList.add("hidden"), 2500);
        loadActivitySummary(nextSettings.backendUrl);
    });
}

async function loadActivitySummary(configuredUrl) {
    const candidates = [
        (configuredUrl || DEFAULT_SETTINGS.backendUrl).replace(/\/+$/, ""),
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://127.0.0.1:8001",
        "http://localhost:8001"
    ].filter((v, i, a) => v && a.indexOf(v) === i);

    for (const base of candidates) {
        try {
            const resp = await fetch(`${base}/api/statistics`, { method: "GET", cache: "no-store" });
            if (!resp.ok) continue;
            const stats = await resp.json();
            document.getElementById("opt-total").textContent = stats.total_scans ?? 0;
            document.getElementById("opt-safe").textContent = stats.safe_scans ?? 0;
            document.getElementById("opt-suspicious").textContent = stats.suspicious_scans ?? 0;
            document.getElementById("opt-malicious").textContent = stats.malicious_scans ?? 0;
            return;
        } catch {
            // try next candidate
        }
    }
}

if (backBtn) {
    backBtn.addEventListener("click", () => {
        // Try to programmatically open the popup (Chrome 99+),
        // then close this options tab so the user is back in the extension.
        try {
            if (chrome.action?.openPopup) {
                chrome.action.openPopup().catch(() => {});
            }
        } catch { /* ignore if not supported */ }
        window.close();
    });
}

saveBtn.addEventListener("click", saveSettings);
if (refreshStatsBtn) {
    refreshStatsBtn.addEventListener("click", () => loadActivitySummary(backendUrlEl.value));
}

openDashboardBtn.addEventListener("click", () => {
    const base = (backendUrlEl.value || DEFAULT_SETTINGS.backendUrl).trim().replace(/\/+$/, "");
    chrome.tabs.create({ url: `${base}/dashboard/` });
});

document.addEventListener("DOMContentLoaded", loadSettings);
