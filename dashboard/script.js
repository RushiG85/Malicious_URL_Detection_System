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
                        url: url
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
            "malicious"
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
            "risk-malicious"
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
                        <div class="empty-history-icon">
                            ◷
                        </div>
                        <strong>
                            Loading scan history...
                        </strong>
                        <span>
                            Please wait.
                        </span>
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
                            <div class="empty-history-icon">
                                ◷
                            </div>
                            <strong>
                                No scan history
                            </strong>
                            <span>
                                Analyzed URLs will appear here.
                            </span>
                        </div>
                    </td>
                </tr>
            `;

            return;
        }


        history.forEach(
            (scan) => {

                const row =
                    document.createElement(
                        "tr"
                    );


                // =================================================
                // URL
                // =================================================

                const urlCell =
                    document.createElement(
                        "td"
                    );

                const urlElement =
                    document.createElement(
                        "span"
                    );

                urlElement.className =
                    "history-url";

                urlElement.textContent =
                    safeText(
                        scan.url,
                        "-"
                    );

                urlElement.title =
                    safeText(
                        scan.url,
                        ""
                    );

                urlCell.appendChild(
                    urlElement
                );


                // =================================================
                // RISK
                // =================================================

                const riskCell =
                    createScoreCell(
                        scan.risk_score,
                        "risk",
                        scan.status
                    );


                // =================================================
                // STATUS
                // =================================================

                const statusCell =
                    document.createElement(
                        "td"
                    );

                statusCell.appendChild(
                    createStatusBadge(
                        scan.status
                    )
                );


                // =================================================
                // TIME
                // =================================================

                const timeCell =
                    document.createElement(
                        "td"
                    );

                timeCell.className =
                    "history-time";

                timeCell.textContent =
                    formatDate(
                        scan.scanned_at
                    );


                // =================================================
                // ADD ROW
                // =================================================

                row.appendChild(
                    urlCell
                );

                row.appendChild(
                    riskCell
                );

                row.appendChild(
                    statusCell
                );

                row.appendChild(
                    timeCell
                );

                historyBody.appendChild(
                    row
                );
            }
        );

    } catch (error) {

        console.error(
            "Unable to load history:",
            error
        );

        historyBody.innerHTML = `
            <tr>
                <td colspan="4">
                    <div class="empty-history">
                        <div class="empty-history-icon">
                            ⚠
                        </div>
                        <strong>
                            Unable to load history
                        </strong>
                        <span>
                            Make sure the FastAPI server is running.
                        </span>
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