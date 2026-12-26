// =========================================================
// Malicious URL Detector - Popup JavaScript
// V1.0 Compatible
// =========================================================

// DOM ELEMENTS
const currentURL = document.getElementById("current-url");
const analyzeButton = document.getElementById("analyze-btn");
const loading = document.getElementById("loading");
const result = document.getElementById("result");
const errorBox = document.getElementById("error");
const errorMessage = document.getElementById("error-message");
const connectionStatus = document.getElementById("connection-status");
const statusContainer = document.getElementById("status-container");
const statusIcon = document.getElementById("status-icon");
const statusText = document.getElementById("status");
const statusDescription = document.getElementById("status-description");
const serverStatusEl = document.getElementById("server-status");
const serverStatusTextEl = document.getElementById("server-status-text");

// RISK SCORE ELEMENTS
const riskScore = document.getElementById("risk-score");
const riskProgressBar = document.getElementById("risk-progress-bar");
const riskMarker = document.getElementById("risk-marker");
const riskRangeDescription = document.getElementById("risk-range-description");

// DETECTION REASONS
const reasonsList = document.getElementById("reasons");
const reasonCount = document.getElementById("reason-count");

// RAW ML display removed from default view; on-demand full analysis supported below.
let latestPopupResult = null;
let resolvedPopupBaseUrl = null; // resolved lazily via resolveBaseUrl message

// CURRENT TAB
let activeURL = "";
let activeTabId = null;

// ── SERVER STATUS ──────────────────────────────────────────
// Probe the backend health endpoint on popup open and show a
// green ✓ Online / red ✗ Offline pill in the header.
function setServerStatus(state) {
    if (!serverStatusEl || !serverStatusTextEl) return;
    serverStatusEl.classList.remove(
        "server-status--checking",
        "server-status--online",
        "server-status--offline"
    );
    if (state === "online") {
        serverStatusEl.classList.add("server-status--online");
        serverStatusTextEl.textContent = "✓ Online";
    } else if (state === "degraded") {
        serverStatusEl.classList.add("server-status--offline");
        serverStatusTextEl.textContent = "API online / model unavailable";
    } else if (state === "offline") {
        serverStatusEl.classList.add("server-status--offline");
        serverStatusTextEl.textContent = "✗ Offline";
    } else {
        serverStatusEl.classList.add("server-status--checking");
        serverStatusTextEl.textContent = "...";
    }
}

async function probeServerStatus() {
    setServerStatus("checking");
    const candidates = [
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://127.0.0.1:8001",
        "http://localhost:8001"
    ];
    // Also try user-configured URL first
    try {
        const stored = await chrome.storage.local.get("detectorSettings");
        const configured = stored?.detectorSettings?.backendUrl;
        if (configured) candidates.unshift(configured.replace(/\/+$/, ""));
    } catch { /* ignore */ }

    for (const base of [...new Set(candidates)]) {
        try {
            const resp = await fetch(`${base}/health`, {
                method: "GET",
                cache: "no-store",
                signal: AbortSignal.timeout(2000)
            });
            if (resp.ok) {
                const health = await resp.json();
                setServerStatus(health.status === "healthy" && health.model?.version &&
                    health.model.version !== "unavailable" ? "online" : "degraded");
                return;
            }
        } catch { /* next */ }
    }
    setServerStatus("offline");
}

function normalizeURL(url) {
    if (!url) {
        return "";
    }

    return String(url).trim();
}

// NORMALIZE REASON
function isSupportedURL(url) {
    if (!url) {
        return false;
    }

    const value = String(url).trim().toLowerCase();

    if (
        value.startsWith("chrome://") ||
        value.startsWith("chrome-extension://") ||
        value.startsWith("edge://") ||
        value.startsWith("about:") ||
        value.startsWith("file://") ||
        value.startsWith("view-source:") ||
        value.startsWith("devtools://")
    ) {
        return false;
    }

    return (
        value.startsWith("http://") ||
        value.startsWith("https://")
    );
}

// GET CURRENT TAB
async function getCurrentTab() {
    const tabs = await chrome.tabs.query({
        active: true,
        currentWindow: true
    });

    if (!tabs || tabs.length === 0) {
        throw new Error("Unable to find the current browser tab.");
    }

    return tabs[0];
}

// GET CURRENT TAB URL
async function getCurrentTabURL() {
    try {
        const tab = await getCurrentTab();

        if (!tab.url) {
            throw new Error("Unable to access the current URL.");
        }

        activeTabId = tab.id;
        activeURL = normalizeURL(tab.url);

        // Populate the editable div with the tab URL
        if (currentURL) {
            currentURL.textContent = activeURL;
        }

        if (!isSupportedURL(activeURL)) {
            if (connectionStatus) {
                connectionStatus.textContent = "● Unsupported page";
                connectionStatus.style.color = "#667085";
            }

            return false;
        }

        if (connectionStatus) {
            connectionStatus.textContent = "● Checking scan";
            connectionStatus.style.color = "#2563eb";
        }

        return true;
    } catch (error) {
        console.error("[POPUP] Current tab error:", error);

        activeURL = "";
        activeTabId = null;

        if (currentURL) {
            currentURL.textContent = "";
        }

        if (connectionStatus) {
            connectionStatus.textContent = "● Error";
            connectionStatus.style.color = "#dc2626";
        }

        showError(error.message || "Unable to read current URL.");
        return false;
    }
}

// Read the URL to analyze — prefers the editable div content over activeURL
// so the user can type a custom URL without leaving the popup.
function getAnalysisURL() {
    if (currentURL) {
        const typed = currentURL.textContent.trim();
        if (typed && typed !== "Loading..." && typed.length > 3) {
            return normalizeURL(typed);
        }
    }
    return activeURL;
}

// GET EXACT TAB SCAN
async function getStoredScan() {
    if (activeTabId === null || activeTabId === undefined) {
        return null;
    }

    try {
        const response = await chrome.runtime.sendMessage({
            action: "getTabScan",
            tabId: activeTabId
        });

        if (!response || response.success !== true) {
            return null;
        }

        const scan = response.scan;

        if (!scan || !scan.result) {
            return null;
        }

        const storedURL = normalizeURL(scan.url);
        const current = normalizeURL(activeURL);

        // Never display another URL's result.
        if (storedURL !== current) {
            console.log("[POPUP] Scan URL mismatch:", {
                storedURL,
                current
            });

            return null;
        }

        return scan.result;
    } catch (error) {
        console.error("[POPUP] getTabScan failed:", error);
        return null;
    }
}

// REQUEST BACKGROUND ANALYSIS
// Keeps connectivity with the existing background.js.
async function requestBackgroundAnalysis() {
    if (
        !activeURL ||
        activeTabId === null ||
        activeTabId === undefined
    ) {
        throw new Error("No URL is available for analysis.");
    }

    const response = await chrome.runtime.sendMessage({
        action: "analyzeURL",
        url: activeURL,
        tabId: activeTabId
    });

    if (!response || response.success !== true) {
        throw new Error(
            response?.error || "Unable to analyze URL."
        );
    }

    return response.result;
}

// LOAD EXISTING AUTOMATIC RESULT
async function loadExistingResult() {
    try {
        // First use the automatic result from background.js.
        const storedResult = await getStoredScan();

        if (storedResult) {
            console.log("[POPUP] Using exact tab result:", storedResult);
            displayResult(storedResult);



            return;
        }

        // If the background scan is not ready, wait briefly.
        if (loading) {
            loading.classList.remove("hidden");
        }

        if (connectionStatus) {
            connectionStatus.textContent = "● Analyzing";
            connectionStatus.style.color = "#2563eb";
        }

        let freshResult = null;

        for (let attempt = 0; attempt < 10; attempt++) {
            await sleep(300);
            freshResult = await getStoredScan();

            if (freshResult) {
                break;
            }
        }

        // Use the automatic background result if available.
        if (freshResult) {
            displayResult(freshResult);



            return;
        }

        // Fall back to the existing background analyzer.
        const fallbackResult = await requestBackgroundAnalysis();

        if (fallbackResult) {
            displayResult(fallbackResult);


        }
    } catch (error) {
        console.error("[POPUP] Automatic analysis failed:", error);

        showError(error.message || "Unable to analyze URL.");

        if (connectionStatus) {
            connectionStatus.textContent = "● API Error";
            connectionStatus.style.color = "#dc2626";
        }
    } finally {
        if (loading) {
            loading.classList.add("hidden");
        }
    }
}

// SLEEP
function sleep(milliseconds) {
    return new Promise(resolve => setTimeout(resolve, milliseconds));
}

// CLAMP VALUE
function updateRiskScoreBar(value) {
    if (riskScore) riskScore.textContent = value ?? "--";
    if (riskProgressBar) riskProgressBar.style.width = (value ?? 0) + "%";
    if (riskMarker) {
        riskMarker.style.display = value === null ? "none" : "block";
        riskMarker.style.left = (value ?? 0) + "%";
    }
    if (riskRangeDescription) riskRangeDescription.textContent =
        value === null ? "Final risk score unavailable" : "Final risk score from the scan, out of 100.";
}

function displayResult(data) {
    if (!data) {
        showError("No analysis result was returned.");
        return;
    }

    if (result) {
        result.classList.remove("hidden");
    }

    if (errorBox) {
        errorBox.classList.add("hidden");
    }

    // FINAL RISK SCORE
    const status = scanDisplay.verdict(data);
    const missingModel = scanDisplay.unavailable(data);
    if (missingModel) probeServerStatus();
    updateRiskScoreBar(scanDisplay.score(data.risk_score));

    if (statusText) {
        statusText.textContent = status;
        statusText.title = missingModel ? "Model unavailable" : "Model " + (data.model_version || "unknown");
    }

    if (statusContainer) {
        statusContainer.classList.remove(
            "safe",
            "suspicious",
            "malicious",
            "inconclusive"
        );
    }

    // SAFE
    if (status === "SAFE") {
        if (statusContainer) {
            statusContainer.classList.add("safe");
        }

        if (statusIcon) {
            statusIcon.textContent = "🛡️";
        }

        if (statusDescription) {
            statusDescription.textContent =
                "The scan found no strong warning signs. Check the address before signing in.";
        }
    }

    // SUSPICIOUS
    else if (status === "SUSPICIOUS") {
        if (statusContainer) {
            statusContainer.classList.add("suspicious");
        }

        if (statusIcon) {
            statusIcon.textContent = "⚠️";
        }

        if (statusDescription) {
            statusDescription.textContent =
                "This URL contains suspicious characteristics.";
        }
    }

    // MALICIOUS
    else if (status === "MALICIOUS") {
        if (statusContainer) {
            statusContainer.classList.add("malicious");
        }

        if (statusIcon) {
            statusIcon.textContent = "🚨";
        }

        if (statusDescription) {
            statusDescription.textContent =
                "This URL may be malicious or phishing.";
        }
    }

    // INCONCLUSIVE
    else if (status === "INCONCLUSIVE") {
        if (statusContainer) {
            statusContainer.classList.add("inconclusive");
        }

        if (statusIcon) {
            statusIcon.textContent = "🔎";
        }

        if (statusDescription) {
            statusDescription.textContent =
                "Safety is uncertain. Verify the sender before signing in or downloading files.";
        }
    }

    // UNKNOWN
    else {
        if (statusIcon) {
            statusIcon.textContent = "❓";
        }

        if (statusDescription) {
            statusDescription.textContent =
                "Unable to determine URL status.";
        }
    }

    // DETECTION REASONS
    if (missingModel && statusDescription) {
        statusDescription.textContent = "Model unavailable. Verify the site before sharing information.";
    }
    if (connectionStatus) {
        const uncertain = missingModel || status === "INCONCLUSIVE";
        connectionStatus.textContent = uncertain ? "Verification needed" : "Analysis complete";
        connectionStatus.style.color = uncertain ? "#b45309" : "#16a34a";
    }
    if (reasonsList) reasonsList.replaceChildren();
    const reasons = scanDisplay.reasons(data);

    // RENDER REASONS
    if (reasonsList) {
        reasons.forEach(reason => {
            const li = document.createElement("li");
            li.textContent = String(reason);
            reasonsList.appendChild(li);
        });
    }

    // REASON COUNT
    if (reasonCount) {
        reasonCount.textContent = reasons.length;
    }

    // DEBUG LOGGING
    latestPopupResult = data;
    const pdfBtn = document.getElementById("popup-pdf-btn");
    if (pdfBtn) {
        if (data.scan_id) {
            pdfBtn.classList.remove("hidden");
        } else {
            pdfBtn.classList.add("hidden");
        }
    }
    const fullPanel = document.getElementById("popup-full-analysis-panel");
    if (fullPanel) {
        fullPanel.classList.add("hidden");
        fullPanel.innerHTML = "";
    }

}

// Raw ML analysis display has been removed from the popup.

// SHOW ERROR
function showError(message) {
    if (errorBox) {
        errorBox.classList.remove("hidden");
    }

    if (errorMessage) {
        errorMessage.textContent =
            message || "Unable to analyze URL.";
    }

    if (result) {
        result.classList.add("hidden");
    }
}

// ANALYZE BUTTON
// Existing background analyzer connectivity is preserved.
if (analyzeButton) {
    analyzeButton.addEventListener(
        "click",
        analyzeCurrentURL
    );
}

// ANALYZE CURRENT URL
async function analyzeCurrentURL() {
    // Read from the editable div — allows manual custom URL entry
    const urlToAnalyze = getAnalysisURL();

    if (!urlToAnalyze) {
        showError("No URL is available for analysis.");
        return;
    }

    if (!isSupportedURL(urlToAnalyze)) {
        showError("This browser page cannot be analyzed. Enter an http/https URL.");
        return;
    }

    // If the user typed a different URL, update activeURL so the scan tracks correctly
    if (urlToAnalyze !== activeURL) {
        activeURL = urlToAnalyze;
    }

    if (result) {
        result.classList.add("hidden");
    }

    if (errorBox) {
        errorBox.classList.add("hidden");
    }

    if (loading) {
        loading.classList.remove("hidden");
    }

    if (analyzeButton) {
        analyzeButton.disabled = true;
        analyzeButton.innerHTML =
            "<span>⏳</span><span>Analyzing...</span>";
    }

    if (connectionStatus) {
        connectionStatus.textContent = "● Analyzing";
        connectionStatus.style.color = "#2563eb";
    }

    try {
        const response = await chrome.runtime.sendMessage({
            action: "analyzeURL",
            url: urlToAnalyze,
            tabId: activeTabId
        });

        if (!response || response.success !== true) {
            throw new Error(
                response?.error || "Unable to analyze URL."
            );
        }

        displayResult(response.result);


    } catch (error) {
        console.error("[POPUP] Analysis failed:", error);

        showError(error.message || "Unable to analyze URL.");

        if (connectionStatus) {
            connectionStatus.textContent = "● API Error";
            connectionStatus.style.color = "#dc2626";
        }
    } finally {
        if (loading) {
            loading.classList.add("hidden");
        }

        if (analyzeButton) {
            analyzeButton.disabled = false;
            analyzeButton.innerHTML =
                "<span>🔍</span><span>Analyze URL</span>";
        }
    }
}

// INITIALIZE POPUP
document.addEventListener("DOMContentLoaded", async () => {
    console.log("[POPUP] Initializing V1.0 URL SHIELD");

    // Probe server status immediately (non-blocking)
    probeServerStatus();

    const supported = await getCurrentTabURL();
    if (supported) {
        await loadExistingResult();
    }

    // Enter key on the editable URL div triggers analysis
    if (currentURL) {
        currentURL.addEventListener("keydown", (e) => {
            if (e.key === "Enter") {
                e.preventDefault();
                analyzeCurrentURL();
            }
        });
        // Paste plain text only (strip HTML)
        currentURL.addEventListener("paste", (e) => {
            e.preventDefault();
            const text = e.clipboardData.getData("text/plain").trim();
            document.execCommand("insertText", false, text);
        });
    }

    const openSettingsBtn = document.getElementById("open-settings-btn");
    const openDashboardBtn = document.getElementById("open-dashboard-btn");

    // Helper: resolve backend base URL — works offline (falls back to storage then default)
    async function getResolvedBase() {
        if (resolvedPopupBaseUrl) return resolvedPopupBaseUrl;
        // Try background service worker resolution first
        try {
            const resp = await Promise.race([
                chrome.runtime.sendMessage({ action: "resolveBaseUrl" }),
                new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), 1500))
            ]);
            if (resp?.success && resp.baseUrl) {
                resolvedPopupBaseUrl = resp.baseUrl.replace(/\/+$/, "");
                return resolvedPopupBaseUrl;
            }
        } catch {
            // service worker timed out or offline — fall through
        }
        // Read user-configured URL from storage
        try {
            const stored = await chrome.storage.local.get("detectorSettings");
            if (stored?.detectorSettings?.backendUrl) {
                resolvedPopupBaseUrl = stored.detectorSettings.backendUrl.replace(/\/+$/, "");
                return resolvedPopupBaseUrl;
            }
        } catch {
            // ignore
        }
        resolvedPopupBaseUrl = "http://127.0.0.1:8000";
        return resolvedPopupBaseUrl;
    }

    // Open Settings — works fully offline (no API call)
    if (openSettingsBtn) {
        openSettingsBtn.addEventListener("click", () => {
            if (chrome.runtime.openOptionsPage) {
                chrome.runtime.openOptionsPage();
            }
        });
    }

    // Open Dashboard — works offline: reads stored URL (or default) without waiting for server
    if (openDashboardBtn) {
        openDashboardBtn.addEventListener("click", async () => {
            // Read base URL from storage first (instant, no network), fall back to default
            let base = "http://127.0.0.1:8000";
            try {
                const stored = await chrome.storage.local.get("detectorSettings");
                if (stored?.detectorSettings?.backendUrl) {
                    base = stored.detectorSettings.backendUrl.replace(/\/+$/, "");
                }
            } catch { /* use default */ }
            chrome.tabs.create({ url: `${base}/dashboard/` });
        });
    }
});