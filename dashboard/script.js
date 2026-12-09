// ============================================================
// MALICIOUS URL DETECTOR
// DASHBOARD JAVASCRIPT - V7.4
// ============================================================

function getCandidateApiBaseUrls() {
    const candidates = [];

    if (
        window.location &&
        (window.location.protocol === "http:" || window.location.protocol === "https:") &&
        window.location.origin &&
        window.location.origin !== "null"
    ) {
        candidates.push(window.location.origin);
    }

    for (const fallback of [
        "http://127.0.0.1:8000",
        "http://localhost:8000"
    ]) {
        if (!candidates.includes(fallback)) {
            candidates.push(fallback);
        }
    }

    return candidates;
}

let API_BASE_URL = getCandidateApiBaseUrls()[0];
let apiBaseResolved = false;
let isApiConnected = false;


// ============================================================
// API STATUS ELEMENTS
// ============================================================

const apiStatusDot = document.getElementById("api-status-dot");
const apiStatusText = document.getElementById("api-status-text");
const apiStatusDescription = document.getElementById(
    "api-status-description"
);


// ============================================================
// MAIN ELEMENTS
// ============================================================

const dashboardSection = document.getElementById("dashboard-section");
const historySection = document.getElementById("history-section");

const dashboardNav = document.getElementById("dashboard-nav");
const historyNav = document.getElementById("history-nav");

const urlInput = document.getElementById("url-input");
const analyzeButton = document.getElementById("analyze-button");

const resultCard = document.getElementById("result-card");
const resultURL = document.getElementById("result-url");
const resultStatus = document.getElementById("result-status");

const reasonsList = document.getElementById("reasons-list");

const precautionsSection = document.getElementById(
    "precautions-section"
);

const precautionsList = document.getElementById(
    "precautions-list"
);

const scannerError = document.getElementById("scanner-error");

const clearResultButton = document.getElementById(
    "clear-result"
);

const historyBody = document.getElementById("history-body");

const clearHistoryButton = document.getElementById(
    "clear-history"
);


// ============================================================
// THEME ELEMENTS
// ============================================================

const themeToggle = document.getElementById("theme-toggle");
const themeLabel = document.getElementById("theme-label");

const themeToggleThumb = document.querySelector(
    ".theme-toggle-thumb"
);

const themeToggleIcon = document.querySelector(
    ".theme-toggle-icon"
);


// ============================================================
// RISK ELEMENTS
// ============================================================

const riskCircle = document.getElementById("risk-circle");

const visualRiskScore = document.getElementById(
    "visual-risk-score"
);

const riskLevel = document.getElementById("risk-level");

const riskProgressBar = document.getElementById(
    "risk-progress-bar"
);

const riskDescription = document.getElementById(
    "risk-description"
);


// ============================================================
// STATISTICS ELEMENTS
// ============================================================

const totalScans = document.getElementById("total-scans");
const safeScans = document.getElementById("safe-scans");
const suspiciousScans = document.getElementById(
    "suspicious-scans"
);
const maliciousScans = document.getElementById(
    "malicious-scans"
);

// ============================================================
// DOMAIN INTEL, BENCHMARK & SUMMARY BOX ELEMENTS
// ============================================================

const intelBadges = document.getElementById("intel-badges");
const resultInfoPanel = document.getElementById("result-info-panel");
const domainIntelSection = document.getElementById("domain-intel-section");
const domainIntelGrid = document.getElementById("domain-intel-grid");
const activeModelBadge = document.getElementById("active-model-badge");
const benchmarkBody = document.getElementById("benchmark-body");
const summaryInfoBoxes = document.getElementById("summary-info-boxes");
const boxDomainAgeValue = document.getElementById("box-domain-age-value");
const boxScanTimeValue = document.getElementById("box-scan-time-value");
// box-html-value removed from HTML
const boxHtmlValue = null;

// Elements removed from HTML — kept as null so legacy guard clauses (if x) don't throw ReferenceErrors.
const downloadPdfButton = null;
const xaiSection = null;
const xaiBars = null;
const xaiSubtitle = null;
const xaiLimitation = null;
const feedbackSection = null;
const feedbackStatus = null;

let latestAnalysisResult = null;


// ============================================================
// SAFE DOM HELPER
// ============================================================

function safeText(value, fallback = "") {
    if (value === null || value === undefined) {
        return fallback;
    }

    return String(value);
}


// ============================================================
// API CONNECTION STATUS
// ============================================================

async function probeAPIHealth(baseUrl) {

    const response = await fetch(
        `${baseUrl}/health`,
        {
            method: "GET",
            cache: "no-store"
        }
    );

    if (!response.ok) {
        throw new Error(`API unavailable (${response.status})`);
    }

    const data = await response.json();

    if (!data || data.status !== "healthy") {
        throw new Error("Invalid health response");
    }

    return data;
}


async function checkAPIStatus(options = {}) {

    const { refreshStatsOnReconnect = true } = options;

    const candidates = [
        API_BASE_URL,
        ...getCandidateApiBaseUrls()
    ].filter(
        (url, index, arr) => url && arr.indexOf(url) === index
    );

    let lastError = null;

    for (const baseUrl of candidates) {

        try {

            await probeAPIHealth(baseUrl);

            const wasDisconnected = !isApiConnected;

            API_BASE_URL = baseUrl;
            apiBaseResolved = true;
            isApiConnected = true;

            if (apiStatusDot) {
                apiStatusDot.classList.remove("disconnected");
                apiStatusDot.classList.add("connected");
            }

            if (apiStatusText) {
                apiStatusText.textContent = "API Connected";
            }

            if (apiStatusDescription) {
                apiStatusDescription.textContent =
                    "Local security engine";
            }

            if (wasDisconnected && refreshStatsOnReconnect) {
                loadStatistics();
            }

            return true;

        } catch (error) {
            lastError = error;
        }
    }

    console.error(
        "API status check failed:",
        lastError
    );

    apiBaseResolved = false;
    isApiConnected = false;

    if (apiStatusDot) {
        apiStatusDot.classList.remove("connected");
        apiStatusDot.classList.add("disconnected");
    }

    if (apiStatusText) {
        apiStatusText.textContent =
            "API Disconnected";
    }

    if (apiStatusDescription) {
        apiStatusDescription.textContent =
            "Backend server offline";
    }

    return false;
}


// ============================================================
// THEME
// ============================================================

function applyTheme(theme) {

    const isDark = theme === "dark";

    if (isDark) {

        document.body.classList.add(
            "dark-mode"
        );

    } else {

        document.body.classList.remove(
            "dark-mode"
        );
    }

    if (themeLabel) {

        themeLabel.textContent =
            isDark
                ? "🌙 Dark Mode"
                : "☀️ Light Mode";
    }

    if (themeToggle) {

        themeToggle.setAttribute(
            "aria-pressed",
            String(isDark)
        );

        themeToggle.setAttribute(
            "aria-label",
            isDark
                ? "Switch to light mode"
                : "Switch to dark mode"
        );
    }

    if (themeToggleThumb) {

        themeToggleThumb.textContent =
            isDark
                ? "🌙"
                : "☀️";
    }

    if (themeToggleIcon) {

        themeToggleIcon.textContent =
            isDark
                ? "☀️"
                : "🌙";
    }
}


function saveTheme(theme) {

    localStorage.setItem(
        "malicious-url-theme",
        theme
    );
}


function getSystemTheme() {

    if (
        window.matchMedia &&
        window.matchMedia(
            "(prefers-color-scheme: dark)"
        ).matches
    ) {
        return "dark";
    }

    return "light";
}


function loadSavedTheme() {

    const savedTheme =
        localStorage.getItem(
            "malicious-url-theme"
        );

    if (
        savedTheme === "dark" ||
        savedTheme === "light"
    ) {

        applyTheme(savedTheme);
        return;
    }

    applyTheme(
        getSystemTheme()
    );
}


function toggleTheme() {

    const isDark =
        document.body.classList.contains(
            "dark-mode"
        );

    const newTheme =
        isDark
            ? "light"
            : "dark";

    applyTheme(newTheme);
    saveTheme(newTheme);
}


if (themeToggle) {

    themeToggle.addEventListener(
        "click",
        toggleTheme
    );
}


if (window.matchMedia) {

    const systemThemeQuery =
        window.matchMedia(
            "(prefers-color-scheme: dark)"
        );

    if (
        typeof systemThemeQuery.addEventListener ===
        "function"
    ) {

        systemThemeQuery.addEventListener(
            "change",
            (event) => {

                const savedTheme =
                    localStorage.getItem(
                        "malicious-url-theme"
                    );

                if (
                    savedTheme !== "dark" &&
                    savedTheme !== "light"
                ) {

                    applyTheme(
                        event.matches
                            ? "dark"
                            : "light"
                    );
                }
            }
        );
    }
}

loadSavedTheme();


// ============================================================
// NAVIGATION
// ============================================================

function showDashboard() {

    if (dashboardSection) {

        dashboardSection.classList.remove(
            "hidden"
        );
    }

    if (historySection) {

        historySection.classList.add(
            "hidden"
        );
    }

    if (dashboardNav) {

        dashboardNav.classList.add(
            "active"
        );
    }

    if (historyNav) {

        historyNav.classList.remove(
            "active"
        );
    }
}


function showHistory() {

    if (dashboardSection) {

        dashboardSection.classList.add(
            "hidden"
        );
    }

    if (historySection) {

        historySection.classList.remove(
            "hidden"
        );
    }

    if (dashboardNav) {

        dashboardNav.classList.remove(
            "active"
        );
    }

    if (historyNav) {

        historyNav.classList.add(
            "active"
        );
    }

    loadHistory();
}


if (dashboardNav) {

    dashboardNav.addEventListener(
        "click",
        showDashboard
    );
}


if (historyNav) {

    historyNav.addEventListener(
        "click",
        showHistory
    );
}


// ============================================================
// ANALYZE URL
// ============================================================

async function analyzeURL() {

    if (!urlInput || !analyzeButton) {
        return;
    }

    const url =
        urlInput.value.trim();

    if (!url) {

        showError(
            "Please enter a URL."
        );

        urlInput.focus();

        return;
    }

    hideError();

    analyzeButton.disabled = true;

    analyzeButton.textContent =
        "Analyzing...";

    try {

        if (!apiBaseResolved) {
            await checkAPIStatus({ refreshStatsOnReconnect: false });
        }

        const response =
            await fetch(
                `${API_BASE_URL}/api/analyze`,
                {
                    method: "POST",

                    headers: {
                        "Content-Type":
                            "application/json"
                    },

                    body: JSON.stringify({
                        url: url,
                        fetch_content: true,
                        include_explanation: false,
                        include_domain_intel: true
                    })
                }
            );

        if (!response.ok) {

            let errorMessage =
                `API returned status ${response.status}`;

            try {

                const errorData =
                    await response.json();

                if (errorData.detail) {

                    errorMessage =
                        safeText(
                            errorData.detail
                        );
                }

            } catch (jsonError) {

                console.warn(
                    "Could not parse API error:",
                    jsonError
                );
            }

            throw new Error(
                errorMessage
            );
        }

        const data =
            await response.json();

        console.log(
            "V7.4 API analysis result:",
            data
        );

        displayResult(data);

        /*
         * Clear input after successful analysis.
         */
        urlInput.value = "";

        /*
         * Refresh dashboard statistics.
         */
        await loadStatistics();

        /*
         * Refresh API connection status.
         */
        await checkAPIStatus();

    } catch (error) {

        console.error(
            "URL analysis failed:",
            error
        );

        showError(
            error.message &&
            error.message !== "Failed to fetch"
                ? error.message
                : "Unable to connect to the detection API. Make sure FastAPI is running."
        );

        await checkAPIStatus();

    } finally {

        analyzeButton.disabled = false;

        analyzeButton.textContent =
            "🔍 Analyze URL";
    }
}


// ============================================================
// DISPLAY RESULT
// ============================================================

function displayResult(data) {

    if (!resultCard) {
        return;
    }

    resultCard.classList.remove(
        "hidden"
    );

    const status =
        safeText(
            data.status,
            "UNKNOWN"
        ).toUpperCase();

    const currentRisk =
        Math.max(
            0,
            Math.min(
                100,
                Number(
                    data.risk_score ?? 0
                ) || 0
            )
        );

    if (resultURL) {

        resultURL.textContent =
            safeText(
                data.url,
                "-"
            );
    }

    if (resultStatus) {

        resultStatus.textContent =
            status;

        resultStatus.classList.remove(
            "safe",
            "suspicious",
            "malicious",
            "inconclusive"
        );

        if (status === "SAFE") {

            resultStatus.classList.add(
                "safe"
            );

        } else if (
            status === "SUSPICIOUS"
        ) {

            resultStatus.classList.add(
                "suspicious"
            );

        } else if (
            status === "MALICIOUS"
        ) {

            resultStatus.classList.add(
                "malicious"
            );
        } else if (
            status === "INCONCLUSIVE"
        ) {

            resultStatus.classList.add(
                "inconclusive"
            );
        }
    }

    updateRiskVisualization(
        currentRisk,
        status
    );

    updateDetectionReasons(
        data,
        status
    );

    updatePrecautions(
        status
    );

    latestAnalysisResult = data;
    updateIntelBadges(data);
    updateResultInfoPanel(data);

    /*
     * Scroll to the result.
     */
    setTimeout(
        () => {

            resultCard.scrollIntoView({
                behavior: "smooth",
                block: "start"
            });

        },
        100
    );
}


// ============================================================
// DETECTION REASONS
// ============================================================

function updateDetectionReasons(
    data,
    status
) {

    if (!reasonsList) {
        return;
    }

    reasonsList.innerHTML = "";

    let reasons = [];

    /*
     * Read reasons directly from the V7.4 backend.
     */
    if (
        Array.isArray(data.reasons)
    ) {

        reasons =
            data.reasons
                .map(
                    (reason) =>
                        safeText(
                            reason
                        ).trim()
                )
                .filter(
                    (reason) =>
                        reason.length > 0
                );
    }

    /*
     * Some backend versions may return a single
     * string instead of an array.
     */
    else if (
        typeof data.reasons ===
        "string"
    ) {

        reasons =
            data.reasons
                .split("|")
                .map(
                    (reason) =>
                        reason.trim()
                )
                .filter(
                    (reason) =>
                        reason.length > 0
                );
    }


    // ========================================================
    // REMOVE DUPLICATE REASONS
    // ========================================================

    const uniqueReasons = [];

    const seenReasons =
        new Set();

    reasons.forEach(
        (reason) => {

            const displayReason =
                String(
                    reason
                ).trim();

            const normalizedReason =
                displayReason
                    .toLowerCase()
                    .replace(
                        /[.!?]+$/g,
                        ""
                    )
                    .replace(
                        /\s+/g,
                        " "
                    )
                    .trim();

            if (
                normalizedReason &&
                !seenReasons.has(
                    normalizedReason
                )
            ) {

                seenReasons.add(
                    normalizedReason
                );

                uniqueReasons.push(
                    displayReason
                );
            }
        }
    );

    reasons =
        uniqueReasons;


    // ========================================================
    // SAFE URL FALLBACK
    // ========================================================

    /*
     * If the backend returns no reason for a SAFE URL,
     * generate accurate generic explanations.
     *
     * IMPORTANT:
     * No hard-coded "chatgpt.com".
     */

    if (
        status === "SAFE" &&
        reasons.length === 0
    ) {

        const registeredDomain =
            data.registered_domain ||
            data.trusted_registered_domain ||
            extractHostname(
                data.url
            );

        reasons = [
            "No major malicious URL indicators were detected.",
            "The URL structure appears consistent with a legitimate website.",
            "No suspicious security-related keywords were detected.",
            "No IP-based hostname or suspicious custom port was detected."
        ];

        if (data.trusted_domain && data.trusted_registered_domain) {
            reasons.push(
                `Trusted-domain safeguard recognized ${data.trusted_registered_domain} as a known legitimate domain.`
            );
        }
    }


    // ========================================================
    // DISPLAY REASONS
    // ========================================================

    if (
        reasons.length > 0
    ) {

        reasons.forEach(
            (reason) => {

                const li =
                    document.createElement(
                        "li"
                    );

                li.textContent =
                    reason;

                reasonsList.appendChild(
                    li
                );
            }
        );

    } else {

        const li =
            document.createElement(
                "li"
            );

        li.textContent =
            "No major suspicious URL characteristics detected.";

        reasonsList.appendChild(
            li
        );
    }
}


// ============================================================
// EXTRACT HOSTNAME
// ============================================================

function extractHostname(url) {

    if (!url) {
        return "the domain";
    }

    try {

        let normalizedURL =
            String(
                url
            ).trim();

        /*
         * URL() requires a scheme for many inputs.
         */
        if (
            !/^https?:\/\//i.test(
                normalizedURL
            )
        ) {

            normalizedURL =
                "https://" +
                normalizedURL;
        }

        const parsed =
            new URL(
                normalizedURL
            );

        return (
            parsed.hostname ||
            "the domain"
        );

    } catch (error) {

        return "the domain";
    }
}


// ============================================================
// PRECAUTIONARY MEASURES
// ============================================================

function updatePrecautions(
    status
) {

    if (
        !precautionsSection ||
        !precautionsList
    ) {
        return;
    }

    precautionsList.innerHTML =
        "";


    // ========================================================
    // SAFE
    // ========================================================

    if (
        status === "SAFE"
    ) {

        precautionsSection.classList.add(
            "hidden"
        );

        return;
    }


    // ========================================================
    // SHOW FOR SUSPICIOUS / MALICIOUS
    // ========================================================

    precautionsSection.classList.remove(
        "hidden"
    );

    let precautions = [];


    // ========================================================
    // SUSPICIOUS
    // ========================================================

    if (
        status === "SUSPICIOUS"
    ) {

        precautions = [

            "Do not enter passwords, OTPs, banking details, or other sensitive information.",

            "Verify the website address carefully before continuing.",

            "Avoid downloading files or installing software from this website.",

            "Do not click suspicious links, pop-ups, or unexpected advertisements.",

            "If possible, leave the website and access the service through its official website or trusted bookmark."
        ];
    }


    // ========================================================
    // MALICIOUS
    // ========================================================

    else if (
        status === "MALICIOUS"
    ) {

        precautions = [

            "Do not continue to the website unless absolutely necessary.",

            "Do not enter passwords, OTPs, card details, banking information, or personal information.",

            "Do not download or execute files from this website.",

            "Close the browser tab and avoid interacting with suspicious links or pop-ups.",

            "If you entered sensitive information, change the affected password immediately and contact the relevant service provider.",

            "Access the required service only through its official website or trusted application."
        ];
    }


    // ========================================================
    // DISPLAY PRECAUTIONS
    // ========================================================

    precautions.forEach(
        (precaution) => {

            const li =
                document.createElement(
                    "li"
                );

            li.textContent =
                precaution;

            precautionsList.appendChild(
                li
            );
        }
    );
}


// ============================================================
// CLEAR RESULT
// ============================================================

function clearResult() {

    if (resultCard) {

        resultCard.classList.add(
            "hidden"
        );
    }

    if (resultURL) {

        resultURL.textContent =
            "-";
    }

    if (resultStatus) {

        resultStatus.textContent =
            "SAFE";

        resultStatus.classList.remove(
            "safe",
            "suspicious",
            "malicious"
        );
    }

    if (visualRiskScore) {

        visualRiskScore.textContent =
            "0";
    }

    if (riskLevel) {

        riskLevel.textContent =
            "SAFE";

        riskLevel.classList.remove(
            "risk-safe",
            "risk-suspicious",
            "risk-malicious"
        );

        riskLevel.classList.add(
            "risk-safe"
        );
    }

    if (riskDescription) {

        riskDescription.textContent =
            "No major security concerns detected.";
    }

    if (riskProgressBar) {

        riskProgressBar.style.width =
            "0%";

        riskProgressBar.style.background =
            "#22c55e";
    }

    if (riskCircle) {

        riskCircle.style.background =
            `conic-gradient(
                #22c55e 0deg,
                #22c55e 0deg,
                #e5e7eb 0deg,
                #e5e7eb 360deg
            )`;
    }

    if (reasonsList) {

        reasonsList.innerHTML = `
            <li>
                No analysis performed yet.
            </li>
        `;
    }

    if (precautionsSection) {

        precautionsSection.classList.add(
            "hidden"
        );
    }

    if (precautionsList) {

        precautionsList.innerHTML =
            "";
    }

    latestAnalysisResult = null;
    if (intelBadges) {
        intelBadges.innerHTML = "";
        intelBadges.classList.add("hidden");
    }
    if (resultInfoPanel) {
        resultInfoPanel.classList.add("hidden");
        if (domainIntelGrid) domainIntelGrid.innerHTML = "";
    }

    hideError();

    if (urlInput) {

        urlInput.focus();
    }
}


if (clearResultButton) {

    clearResultButton.addEventListener(
        "click",
        clearResult
    );
}


// ============================================================
// RISK VISUALIZATION
// ============================================================

function updateRiskVisualization(
    risk,
    status
) {

    const safeRisk =
        Math.max(
            0,
            Math.min(
                100,
                Number(
                    risk
                ) || 0
            )
        );

    if (visualRiskScore) {

        visualRiskScore.textContent =
            Math.round(
                safeRisk
            );
    }

    const degrees =
        safeRisk * 3.6;

    let circleColor =
        "#22c55e";

    let progressColor =
        "#22c55e";


    if (
        status === "SUSPICIOUS"
    ) {

        circleColor =
            "#f59e0b";

        progressColor =
            "#f59e0b";

    } else if (
        status === "MALICIOUS"
    ) {

        circleColor =
            "#ef4444";

        progressColor =
            "#ef4444";
    } else if (
        status === "INCONCLUSIVE"
    ) {

        circleColor =
            "#0ea5e9";

        progressColor =
            "#0ea5e9";
    }


    if (riskCircle) {

        riskCircle.style.background =
            `conic-gradient(
                ${circleColor} 0deg,
                ${circleColor} ${degrees}deg,
                #e5e7eb ${degrees}deg,
                #e5e7eb 360deg
            )`;
    }


    if (riskProgressBar) {

        riskProgressBar.style.width =
            `${safeRisk}%`;

        riskProgressBar.style.background =
            progressColor;
    }


    if (riskLevel) {

        riskLevel.textContent =
            status || "UNKNOWN";

        riskLevel.classList.remove(
            "risk-safe",
            "risk-suspicious",
            "risk-malicious",
            "risk-inconclusive"
        );

        if (
            status === "SAFE"
        ) {

            riskLevel.classList.add(
                "risk-safe"
            );

        } else if (
            status === "SUSPICIOUS"
        ) {

            riskLevel.classList.add(
                "risk-suspicious"
            );

        } else if (
            status === "MALICIOUS"
        ) {

            riskLevel.classList.add(
                "risk-malicious"
            );
        } else if (
            status === "INCONCLUSIVE"
        ) {

            riskLevel.classList.add(
                "risk-inconclusive"
            );
        }
    }


    if (riskDescription) {

        if (
            status === "SAFE"
        ) {

            riskDescription.textContent =
                "This URL shows no major suspicious characteristics.";

        } else if (
            status === "SUSPICIOUS"
        ) {

            riskDescription.textContent =
                "This URL contains characteristics that require caution.";

        } else if (
            status === "MALICIOUS"
        ) {

            riskDescription.textContent =
                "This URL contains multiple characteristics associated with potentially malicious activity.";

        } else {

            riskDescription.textContent =
                "Security analysis completed.";
        }
    }
}


// ============================================================
// LOAD STATISTICS
// ============================================================

async function loadStatistics() {

    try {

        if (!apiBaseResolved) {
            await checkAPIStatus({ refreshStatsOnReconnect: false });
        }

        const response =
            await fetch(
                `${API_BASE_URL}/api/statistics`,
                {
                    method: "GET",
                    cache: "no-store"
                }
            );

        if (!response.ok) {

            throw new Error(
                "Unable to load statistics."
            );
        }

        const data =
            await response.json();

        if (totalScans) {

            totalScans.textContent =
                data.total_scans ?? 0;
        }

        if (safeScans) {

            safeScans.textContent =
                data.safe_scans ?? 0;
        }

        if (suspiciousScans) {

            suspiciousScans.textContent =
                data.suspicious_scans ?? 0;
        }

        if (maliciousScans) {

            maliciousScans.textContent =
                data.malicious_scans ?? 0;
        }

        renderAnalyticsCharts(data);

    } catch (error) {

        console.error(
            "Unable to load statistics:",
            error
        );
    }
}


// ============================================================
// STATUS CLASS
// ============================================================

function getStatusClass(
    status
) {

    const normalizedStatus =
        safeText(
            status
        ).toUpperCase();

    if (
        normalizedStatus === "SAFE"
    ) {
        return "safe";
    }

    if (
        normalizedStatus === "SUSPICIOUS"
    ) {
        return "suspicious";
    }

    if (
        normalizedStatus === "MALICIOUS"
    ) {
        return "malicious";
    }

    if (
        normalizedStatus === "INCONCLUSIVE"
    ) {
        return "inconclusive";
    }

    return "unknown";
}


// ============================================================
// CREATE HISTORY STATUS BADGE
// ============================================================

function createStatusBadge(
    status
) {

    const badge =
        document.createElement(
            "span"
        );

    const statusClass =
        getStatusClass(
            status
        );

    badge.className =
        `history-status ${statusClass}`;

    badge.textContent =
        safeText(
            status,
            "UNKNOWN"
        );

    return badge;
}


// ============================================================
// CREATE HISTORY SCORE CELL
// ============================================================

function createScoreCell(
    score,
    type,
    status
) {

    const cell =
        document.createElement(
            "td"
        );

    cell.className =
        "score-cell";

    const valueWrapper =
        document.createElement(
            "div"
        );

    valueWrapper.className =
        "score-value";

    const value =
        document.createElement(
            "span"
        );

    const numericScore =
        Math.max(
            0,
            Math.min(
                100,
                Number(
                    score
                ) || 0
            )
        );

    value.textContent =
        `${numericScore}/100`;

    valueWrapper.appendChild(
        value
    );


    const progress =
        document.createElement(
            "div"
        );

    progress.className =
        "mini-progress";


    const fill =
        document.createElement(
            "div"
        );

    fill.className =
        "mini-progress-fill";

    fill.style.width =
        `${numericScore}%`;


    if (
        type === "risk"
    ) {

        const statusClass =
            getStatusClass(
                status
            );

        fill.classList.add(
            `risk-fill-${statusClass}`
        );

    } else {

        fill.classList.add(
            "safety-fill"
        );
    }


    progress.appendChild(
        fill
    );

    cell.appendChild(
        valueWrapper
    );

    cell.appendChild(
        progress
    );

    return cell;
}


// ============================================================
// LOAD HISTORY
// ============================================================

async function loadHistory() {

    if (!historyBody) {
        return;
    }

    try {

        historyBody.innerHTML = `
            <tr>
                <td colspan="4">
                    <div class="empty-history">
                        <div class="empty-history-icon">◷</div>
                        <strong>Loading scan history...</strong>
                        <span>Please wait.</span>
                    </div>
                </td>
            </tr>
        `;

        if (!apiBaseResolved) {
            await checkAPIStatus({ refreshStatsOnReconnect: false });
        }

        const response =
            await fetch(
                `${API_BASE_URL}/api/history?limit=500`,
                {
                    method: "GET",
                    cache: "no-store"
                }
            );


        if (!response.ok) {

            throw new Error(
                "Unable to load scan history."
            );
        }


        const data =
            await response.json();

        const history =
            Array.isArray(
                data.history
            )
                ? data.history
                : [];


        historyBody.innerHTML =
            "";


        if (
            history.length === 0
        ) {

            historyBody.innerHTML = `
                <tr>
                    <td colspan="4">
                        <div class="empty-history">
                            <div class="empty-history-icon">◷</div>
                            <strong>No scan history</strong>
                            <span>Analyzed URLs will appear here.</span>
                        </div>
                    </td>
                </tr>
            `;
            return;
        }

        history.forEach((scan) => {
            const row = document.createElement("tr");

            // URL
            const urlCell = document.createElement("td");
            const urlElement = document.createElement("span");
            urlElement.className = "history-url";
            urlElement.textContent = safeText(scan.url, "-");
            urlElement.title = safeText(scan.url, "");
            urlCell.appendChild(urlElement);

            // RISK
            const riskCell = createScoreCell(scan.risk_score, "risk", scan.status);

            // STATUS
            const statusCell = document.createElement("td");
            statusCell.appendChild(createStatusBadge(scan.status));

            // TIME
            const timeCell = document.createElement("td");
            timeCell.className = "history-time";
            timeCell.textContent = formatDate(scan.scanned_at);

            row.appendChild(urlCell);
            row.appendChild(riskCell);
            row.appendChild(statusCell);
            row.appendChild(timeCell);
            historyBody.appendChild(row);
        });

    } catch (error) {
        console.error("Unable to load history:", error);
        historyBody.innerHTML = `
            <tr>
                <td colspan="4">
                    <div class="empty-history">
                        <div class="empty-history-icon">⚠</div>
                        <strong>Unable to load history</strong>
                        <span>Make sure the FastAPI server is running.</span>
                    </div>
                </td>
            </tr>
        `;
    }
}


// ============================================================
// CLEAR HISTORY
// ============================================================

if (clearHistoryButton) {

    clearHistoryButton.addEventListener(
        "click",
        async () => {

            const confirmed =
                confirm(
                    "Are you sure you want to clear all scan history?"
                );

            if (!confirmed) {
                return;
            }

            try {

                if (!apiBaseResolved) {
                    await checkAPIStatus({ refreshStatsOnReconnect: false });
                }

                const response =
                    await fetch(
                        `${API_BASE_URL}/api/history`,
                        {
                            method: "DELETE"
                        }
                    );


                if (!response.ok) {

                    throw new Error(
                        "Unable to clear history."
                    );
                }


                await loadHistory();

                await loadStatistics();

            } catch (error) {

                console.error(
                    "Unable to clear history:",
                    error
                );

                alert(
                    "Unable to clear scan history."
                );
            }
        }
    );
}


// ============================================================
// ERROR HANDLING
// ============================================================

function showError(
    message
) {

    if (!scannerError) {
        return;
    }

    scannerError.textContent =
        safeText(
            message,
            "Unable to analyze URL."
        );

    scannerError.classList.remove(
        "hidden"
    );
}


function hideError() {

    if (!scannerError) {
        return;
    }

    scannerError.classList.add(
        "hidden"
    );
}


// ============================================================
// DATE FORMATTER
// ============================================================

function formatDate(
    dateString
) {

    if (!dateString) {
        return "-";
    }

    let date;

    /*
     * SQLite backend returns:
     * YYYY-MM-DD HH:MM:SS
     *
     * Treat it as UTC because the backend stores
     * the scan timestamp without timezone information.
     */

    try {

        date =
            new Date(
                String(
                    dateString
                ).replace(
                    " ",
                    "T"
                ) + "Z"
            );

    } catch (error) {

        return dateString;
    }


    if (
        Number.isNaN(
            date.getTime()
        )
    ) {

        return dateString;
    }


    return date.toLocaleString();
}


// ============================================================
// UPGRADED INTEL BADGES, XAI, DOMAIN INTEL, CHARTS & ACTIONS
// ============================================================

function createIntelBadge(text, variant = "") {
    const badge = document.createElement("span");
    badge.className = variant ? `intel-badge ${variant}` : "intel-badge";
    badge.textContent = text;
    return badge;
}

function updateIntelBadges(data) {
    if (!intelBadges) {
        return;
    }
    intelBadges.innerHTML = "";

    // Only show actionable threat-flag badges — no confidence/score/age/time clutter
    if (data.gsb_flagged) {
        intelBadges.appendChild(createIntelBadge("⚠ Safe Browsing Flagged", "alert"));
    }
    if (data.urlhaus_flagged) {
        intelBadges.appendChild(createIntelBadge("⚠ URLhaus Match", "alert"));
    }
    if (data.was_shortened) {
        intelBadges.appendChild(createIntelBadge("🔗 Short URL Resolved"));
    }
    if (data.content_inspection_active) {
        intelBadges.appendChild(createIntelBadge("🔍 HTML Content Inspected", "good"));
    }

    if (intelBadges.children.length > 0) {
        intelBadges.classList.remove("hidden");
    } else {
        intelBadges.classList.add("hidden");
    }
}

function updateExplainabilitySection(data) {
    if (!xaiSection || !xaiBars) {
        return;
    }
    const exp = data.explanation;
    if (!exp) {
        xaiSection.classList.add("hidden");
        return;
    }

    const items = [
        ...(exp.top_risk_increasing || []).slice(0, 4),
        ...(exp.top_risk_decreasing || []).slice(0, 3)
    ];
    xaiBars.innerHTML = "";

    if (items.length === 0) {
        xaiSection.classList.add("hidden");
        return;
    }

    if (xaiSubtitle) {
        xaiSubtitle.textContent = `Attribution method: ${safeText(exp.method, "Tree Attribution")}`;
    }

    const maxAbs = Math.max(
        0.01,
        ...items.map((item) => Math.abs(Number(item.impact) || 0))
    );

    items.forEach((item) => {
        const row = document.createElement("div");
        row.className = "xai-row";

        const label = document.createElement("div");
        const strong = document.createElement("strong");
        strong.textContent = `${safeText(item.feature)} (${safeText(item.value)})`;
        const desc = document.createElement("div");
        desc.style.fontSize = "11px";
        desc.style.color = "#64748b";
        desc.textContent = safeText(item.description);
        label.appendChild(strong);
        label.appendChild(desc);

        const track = document.createElement("div");
        track.className = "xai-track";
        const fill = document.createElement("div");
        const impactVal = Number(item.impact) || 0;
        fill.className = `xai-fill ${impactVal >= 0 ? "risk-up" : "risk-down"}`;
        fill.style.width = `${Math.max(8, Math.round((Math.abs(impactVal) / maxAbs) * 100))}%`;
        track.appendChild(fill);

        const scoreEl = document.createElement("span");
        scoreEl.style.fontWeight = "600";
        scoreEl.textContent = `${impactVal >= 0 ? "+" : ""}${impactVal.toFixed(4)}`;

        row.appendChild(label);
        row.appendChild(track);
        row.appendChild(scoreEl);
        xaiBars.appendChild(row);
    });

    if (xaiLimitation && Array.isArray(exp.limitations) && exp.limitations.length > 0) {
        xaiLimitation.textContent = `Note: ${exp.limitations[0]}`;
    }

    xaiSection.classList.remove("hidden");
}

function createDomainIntelBox(title, lines) {
    const box = document.createElement("div");
    box.className = "domain-intel-box";
    const heading = document.createElement("strong");
    heading.textContent = title;
    box.appendChild(heading);

    lines.forEach((line) => {
        const p = document.createElement("div");
        p.textContent = line;
        box.appendChild(p);
    });

    return box;
}

function updateDomainIntelSection(data) {
    if (!domainIntelGrid) {
        return;
    }
    const intel = data.domain_intelligence;
    if (!intel) {
        return; // panel visibility controlled by updateResultInfoPanel
    }

    domainIntelGrid.innerHTML = "";

    const dns = intel.dns || {};
    const dnsLines = dns.available
        ? [`Resolved IPs: ${(dns.resolved_ips || []).join(", ") || "None"}`]
        : [`Status: ${safeText(dns.error, "Unavailable")}`];
    domainIntelGrid.appendChild(createDomainIntelBox("DNS Resolution", dnsLines));

    const tls = intel.tls || {};
    const tlsLines = tls.available
        ? [
              `Issuer: ${safeText(tls.issuer_organization, "Unknown")}`,
              `Common Name: ${safeText(tls.subject_common_name, "-")}`,
              `Expires: ${safeText(tls.not_after, "-")}`
          ]
        : [`Status: ${safeText(tls.note || tls.error, "Unavailable")}`];
    domainIntelGrid.appendChild(createDomainIntelBox("TLS Certificate", tlsLines));

    const rdap = intel.rdap || {};
    const rdapLines = rdap.available
        ? [
              `Domain: ${safeText(rdap.ldh_name, intel.domain)}`,
              `Registered: ${safeText(rdap.registration_date, "-")}`,
              `Age: ${rdap.domain_age_days != null ? `~${rdap.domain_age_days} days` : "Unknown"}`
          ]
        : [`Status: ${safeText(rdap.note || rdap.error, "Unavailable")}`];
    domainIntelGrid.appendChild(createDomainIntelBox("RDAP Registration", rdapLines));
}

// ============================================================
// SUMMARY INFO BOXES — Domain Age | Scan Time
// ============================================================

function updateSummaryInfoBoxes(data) {
    if (boxDomainAgeValue) {
        const days = data.domain_age_days ?? data.domain_intelligence?.rdap?.domain_age_days;
        if (days != null && days >= 0) {
            const years = Math.floor(days / 365);
            const months = Math.floor((days % 365) / 30);
            if (years > 0) {
                boxDomainAgeValue.textContent = `${years}y ${months}m (${days} days)`;
            } else if (months > 0) {
                boxDomainAgeValue.textContent = `${months} month${months > 1 ? "s" : ""} (${days} days)`;
            } else {
                boxDomainAgeValue.textContent = `${days} day${days !== 1 ? "s" : ""} — Very new`;
            }
        } else {
            boxDomainAgeValue.textContent = "Unavailable";
        }
    }

    if (boxScanTimeValue) {
        const ms = data.elapsed_ms ?? data.analysis_time_ms;
        boxScanTimeValue.textContent = ms != null ? `${ms} ms` : "< 1 s";
    }
}

// Show the result-info-panel after populating both boxes and domain intel
function updateResultInfoPanel(data) {
    updateSummaryInfoBoxes(data);
    updateDomainIntelSection(data);
    if (resultInfoPanel) {
        resultInfoPanel.classList.remove("hidden");
    }
}

// kept as stub so any stray caller doesn't throw
function renderAnalyticsCharts(data) {
    if (chartAvgRisk) {
        const avg = Number(data.avg_risk_score || 0).toFixed(1);
        chartAvgRisk.textContent = `Avg Risk: ${avg}/100`;
    }

    if (verdictChart) {
        const safe = Number(data.safe_scans || 0);
        const suspicious = Number(data.suspicious_scans || 0);
        const malicious = Number(data.malicious_scans || 0);
        const inconclusive = Number(data.inconclusive_scans || 0);
        const total = safe + suspicious + malicious + inconclusive;

        if (total === 0) {
            verdictChart.innerHTML = `<span class="chart-empty">No scans recorded yet.</span>`;
        } else {
            const safePct = (safe / total) * 100;
            const suspPct = (suspicious / total) * 100;
            const incPct = (inconclusive / total) * 100;
            const malPct = Math.max(0, 100 - safePct - suspPct - incPct);
            const radius = 42;
            const circumference = 2 * Math.PI * radius;
            const safeLen = (safe / total) * circumference;
            const suspLen = (suspicious / total) * circumference;
            const malLen = (malicious / total) * circumference;
            const incLen = (inconclusive / total) * circumference;

            verdictChart.innerHTML = `
                <svg width="110" height="110" viewBox="0 0 110 110" aria-label="Verdict distribution">
                    <circle cx="55" cy="55" r="${radius}" fill="none" stroke="#e2e8f0" stroke-width="14"></circle>
                    <circle cx="55" cy="55" r="${radius}" fill="none" stroke="#22c55e" stroke-width="14"
                        stroke-dasharray="${safeLen} ${circumference}" transform="rotate(-90 55 55)"></circle>
                    <circle cx="55" cy="55" r="${radius}" fill="none" stroke="#f59e0b" stroke-width="14"
                        stroke-dasharray="${suspLen} ${circumference}" stroke-dashoffset="${-safeLen}" transform="rotate(-90 55 55)"></circle>
                    <circle cx="55" cy="55" r="${radius}" fill="none" stroke="#ef4444" stroke-width="14"
                        stroke-dasharray="${malLen} ${circumference}" stroke-dashoffset="${-(safeLen + suspLen)}" transform="rotate(-90 55 55)"></circle>
                    <circle cx="55" cy="55" r="${radius}" fill="none" stroke="#0ea5e9" stroke-width="14"
                        stroke-dasharray="${incLen} ${circumference}" stroke-dashoffset="${-(safeLen + suspLen + malLen)}" transform="rotate(-90 55 55)"></circle>
                    <text x="55" y="59" text-anchor="middle" font-size="15" font-weight="700" fill="currentColor">${total}</text>
                </svg>
                <div class="verdict-legend">
                    <div class="legend-item"><span class="legend-swatch" style="background:#22c55e"></span>Safe: <strong>${safe}</strong> (${safePct.toFixed(0)}%)</div>
                    <div class="legend-item"><span class="legend-swatch" style="background:#f59e0b"></span>Suspicious: <strong>${suspicious}</strong> (${suspPct.toFixed(0)}%)</div>
                    <div class="legend-item"><span class="legend-swatch" style="background:#ef4444"></span>Malicious: <strong>${malicious}</strong> (${malPct.toFixed(0)}%)</div>
                    ${inconclusive > 0 ? `<div class="legend-item"><span class="legend-swatch" style="background:#0ea5e9"></span>Inconclusive: <strong>${inconclusive}</strong> (${incPct.toFixed(0)}%)</div>` : ""}
                </div>
            `;
        }
    }

    if (trendChart) {
        const trend = Array.isArray(data.daily_trend) ? data.daily_trend : [];
        if (trend.length === 0) {
            trendChart.innerHTML = `<span class="chart-empty">No daily trend data yet.</span>`;
        } else {
            const w = 280;
            const h = 100;
            const pad = 16;
            const maxVal = Math.max(1, ...trend.map((t) => Number(t.total) || 0));
            const stepX = trend.length > 1 ? (w - pad * 2) / (trend.length - 1) : 0;
            const pts = trend.map((t, idx) => {
                const x = trend.length === 1 ? w / 2 : pad + idx * stepX;
                const y = h - pad - ((Number(t.total) || 0) / maxVal) * (h - pad * 2);
                return { x, y, label: safeText(t.scan_date), count: Number(t.total) || 0 };
            });
            const polyline = pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
            const dots = pts
                .map((p) => `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="4" fill="#2563eb"><title>${p.label}: ${p.count} scans</title></circle>`)
                .join("");
            const labels = pts
                .map((p) => `<text x="${p.x.toFixed(1)}" y="${h - 2}" text-anchor="middle" font-size="9" fill="#64748b">${p.label.slice(5)}</text>`)
                .join("");
            trendChart.innerHTML = `
                <svg width="100%" height="110" viewBox="0 0 ${w} ${h}" aria-label="7-day scan trend">
                    ${pts.length > 1 ? `<polyline fill="none" stroke="#3b82f6" stroke-width="2.5" points="${polyline}" />` : ""}
                    ${dots}
                    ${labels}
                </svg>
            `;
        }
    }

    if (topDomainsChart) {
        const domains = Array.isArray(data.top_domains) ? data.top_domains : [];
        topDomainsChart.innerHTML = "";
        if (domains.length === 0) {
            const empty = document.createElement("span");
            empty.className = "chart-empty";
            empty.textContent = "No domain activity yet.";
            topDomainsChart.appendChild(empty);
        } else {
            const maxCount = Math.max(1, ...domains.map((d) => Number(d.count) || 0));
            domains.slice(0, 5).forEach((d) => {
                const row = document.createElement("div");
                row.className = "domain-bar-row";

                const meta = document.createElement("div");
                meta.className = "domain-bar-meta";
                const hostSpan = document.createElement("span");
                hostSpan.textContent = safeText(d.domain);
                const countSpan = document.createElement("strong");
                countSpan.textContent = `${d.count} scan(s)${d.flagged_count ? ` • ${d.flagged_count} flagged` : ""}`;
                meta.appendChild(hostSpan);
                meta.appendChild(countSpan);

                const track = document.createElement("div");
                track.className = "domain-bar-track";
                const fill = document.createElement("div");
                fill.className = `domain-bar-fill${d.flagged_count > 0 ? " flagged" : ""}`;
                fill.style.width = `${Math.max(8, Math.round(((Number(d.count) || 0) / maxCount) * 100))}%`;
                track.appendChild(fill);

                row.appendChild(meta);
                row.appendChild(track);
                topDomainsChart.appendChild(row);
            });
        }
    }
}

async function loadModelBenchmark() {
    if (!benchmarkBody) {
        return;
    }
    try {
        if (!apiBaseResolved) {
            await checkAPIStatus({ refreshStatsOnReconnect: false });
        }
        const response = await fetch(`${API_BASE_URL}/api/system/metrics`, {
            method: "GET",
            cache: "no-store"
        });
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
        }
        const data = await response.json();
        if (activeModelBadge) {
            activeModelBadge.textContent = `Active: ${safeText(data.model_type, "RandomForest")} ${safeText(data.model_version, "V7.4")} (${data.feature_count || 41} features)`;
        }
        const models = data.benchmark && data.benchmark.models ? data.benchmark.models : null;
        if (!models) {
            benchmarkBody.innerHTML = `<span class="chart-empty">No benchmark report found. Run benchmark_models.py to populate.</span>`;
            return;
        }
        const rowsHtml = Object.entries(models)
            .map(([name, m]) => {
                const isBest = data.benchmark.selected_model === name;
                return `
                    <tr>
                        <td><strong>${safeText(name)}</strong>${isBest ? ' <span class="intel-badge good">Top Benchmark</span>' : ""}</td>
                        <td>${((Number(m.accuracy) || 0) * 100).toFixed(2)}%</td>
                        <td>${((Number(m.precision) || 0) * 100).toFixed(2)}%</td>
                        <td>${((Number(m.recall) || 0) * 100).toFixed(2)}%</td>
                        <td>${((Number(m.f1_score) || 0) * 100).toFixed(2)}%</td>
                        <td>${Number(m.roc_auc || 0).toFixed(4)}</td>
                        <td>${((Number(m.false_positive_rate) || 0) * 100).toFixed(2)}%</td>
                    </tr>
                `;
            })
            .join("");
        benchmarkBody.innerHTML = `
            <table class="benchmark-table">
                <thead>
                    <tr>
                        <th>Model</th>
                        <th>Accuracy</th>
                        <th>Precision</th>
                        <th>Recall</th>
                        <th>F1 Score</th>
                        <th>ROC-AUC</th>
                        <th>False Positive Rate</th>
                    </tr>
                </thead>
                <tbody>${rowsHtml}</tbody>
            </table>
        `;
    } catch (error) {
        benchmarkBody.innerHTML = `<span class="chart-empty">Model benchmark unavailable while API is offline.</span>`;
    }
}


// ============================================================
// ENTER KEY SUPPORT
// ============================================================

if (urlInput) {

    urlInput.addEventListener(
        "keydown",
        (event) => {

            if (
                event.key === "Enter"
            ) {

                event.preventDefault();

                analyzeURL();
            }
        }
    );
}


// ============================================================
// ANALYZE BUTTON
// ============================================================

if (analyzeButton) {

    analyzeButton.addEventListener(
        "click",
        analyzeURL
    );
}


// ============================================================
// INITIAL LOAD
// ============================================================

document.addEventListener(
    "DOMContentLoaded",
    async () => {

        showDashboard();

        await checkAPIStatus({ refreshStatsOnReconnect: false });

        await loadStatistics();

        await loadModelBenchmark();

        /*
         * Check backend connection every 5 seconds.
         */
        setInterval(
            checkAPIStatus,
            5000
        );
    }
);


// ============================================================
// END OF DASHBOARD V7.4 JAVASCRIPT
// ============================================================