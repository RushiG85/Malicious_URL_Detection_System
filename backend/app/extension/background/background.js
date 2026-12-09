// ============================================================
// Malicious URL Detector - Background Service Worker
// ============================================================


// ============================================================
// CONFIGURATION
// ============================================================

const DEFAULT_DETECTOR_SETTINGS = {
    backendUrl: "http://127.0.0.1:8000",
    autoScanEnabled: true,
    blockMalicious: true,
    linkHoverEnabled: true,
    fetchContentEnabled: false,
    saveHistoryEnabled: true,
    language: "en"
};

const API_FALLBACK_BASES = [
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://127.0.0.1:8001",
    "http://localhost:8001"
];

const hoverCache = new Map();
const HOVER_CACHE_TTL_MS = 120000;

async function getDetectorSettings() {
    try {
        const stored = await chrome.storage.local.get("detectorSettings");
        return {
            ...DEFAULT_DETECTOR_SETTINGS,
            ...(stored && stored.detectorSettings ? stored.detectorSettings : {})
        };
    } catch {
        return { ...DEFAULT_DETECTOR_SETTINGS };
    }
}

async function fetchApiWithFallback(path, options) {
    const settings = await getDetectorSettings();
    const primary = (settings.backendUrl || DEFAULT_DETECTOR_SETTINGS.backendUrl).replace(/\/+$/, "");
    const bases = [primary, ...API_FALLBACK_BASES].filter(
        (v, i, a) => v && a.indexOf(v) === i
    );

    let lastError = null;
    for (const base of bases) {
        try {
            const response = await fetch(`${base}${path}`, options);
            if (!response.ok) {
                throw new Error(`Backend returned HTTP ${response.status}`);
            }
            return await response.json();
        } catch (err) {
            lastError = err;
        }
    }
    throw lastError || new Error("Unable to reach local detection API.");
}

async function resolveWorkingBaseUrl() {
    const settings = await getDetectorSettings();
    const primary = (settings.backendUrl || DEFAULT_DETECTOR_SETTINGS.backendUrl).replace(/\/+$/, "");
    const bases = [primary, ...API_FALLBACK_BASES].filter(
        (v, i, a) => v && a.indexOf(v) === i
    );
    for (const base of bases) {
        try {
            const resp = await fetch(`${base}/health`, { method: "GET", cache: "no-store" });
            if (resp.ok) return base;
        } catch {
            // continue fallback
        }
    }
    return primary;
}

async function syncDnrRuleset(blockMalicious) {
    try {
        if (!chrome.declarativeNetRequest?.updateEnabledRulesets) return;
        await chrome.declarativeNetRequest.updateEnabledRulesets(
            blockMalicious
                ? { enableRulesetIds: ["static_phishing_rules"] }
                : { disableRulesetIds: ["static_phishing_rules"] }
        );
    } catch (err) {
        warn("Could not sync DNR static ruleset:", err);
    }
}

// API_BASE_URL / API_URL are intentionally removed — all backend calls must
// go through fetchApiWithFallback() which probes 127.0.0.1:8000 →
// localhost:8000 → 127.0.0.1:8001 → localhost:8001 and reads the user-
// configured backendUrl from chrome.storage.local.
const WARNING_PAGE = "pages/warning.html";

const SCAN_DELAY = 350;


// ============================================================
// IN-MEMORY STORAGE
// ============================================================

// Latest scan for each tab (fast cache; session storage is the durable store)
const tabScans = new Map();

// Timers used to prevent duplicate scans
const pendingTimers = new Map();

// URLs explicitly allowed once (in-memory fast cache; session storage is durable)
// Keyed by tabId, value: { url, result, timestamp }
const allowedUrls = new Map();


// ============================================================
// ALLOWED-URL SESSION HELPERS
// (persist allowedUrls across service-worker restarts)
// ============================================================

async function saveAllowedUrl(tabId, entry) {
    allowedUrls.set(tabId, entry);
    try {
        await chrome.storage.session.set({ [`allowedUrl_${tabId}`]: entry });
    } catch (err) {
        warn("Could not persist allowedUrl to session storage:", err);
    }
}

async function getAndConsumeAllowedUrl(tabId) {
    // Check in-memory first (normal path)
    let entry = allowedUrls.get(tabId);

    // Fall back to session storage after a service-worker restart
    if (!entry) {
        try {
            const key = `allowedUrl_${tabId}`;
            const stored = await chrome.storage.session.get(key);
            if (stored && stored[key]) {
                entry = stored[key];
                allowedUrls.set(tabId, entry);
            }
        } catch (err) {
            warn("Could not read allowedUrl from session storage:", err);
        }
    }

    if (!entry) return null;

    // Consume — remove from both stores so it is only honoured once
    allowedUrls.delete(tabId);
    try {
        await chrome.storage.session.remove(`allowedUrl_${tabId}`);
    } catch (err) {
        warn("Could not remove allowedUrl from session storage:", err);
    }

    return entry;
}


// ============================================================
// LOGGING
// ============================================================

function log(...args) {
    console.log("[BACKGROUND]", ...args);
}

function warn(...args) {
    console.warn("[BACKGROUND]", ...args);
}

function error(...args) {
    console.error("[BACKGROUND]", ...args);
}


// ============================================================
// URL HELPERS
// ============================================================

function normalizeURL(url) {

    if (!url || typeof url !== "string") {
        return "";
    }

    return url.trim();
}


// ============================================================
// UNSUPPORTED / INTERNAL URLS
// ============================================================

function isUnsupportedURL(url) {

    url = normalizeURL(url);

    if (!url) {
        return true;
    }

    const lowerURL = url.toLowerCase();

    const unsupportedPrefixes = [

        // Chrome
        "chrome://",

        // Extension pages
        "chrome-extension://",

        // Edge
        "edge://",

        // Opera
        "opera://",

        // Brave
        "brave://",

        // Browser internal
        "about:",

        // Local files
        "file:",

        // View source
        "view-source:",

        // Developer tools
        "devtools:"
    ];


    // --------------------------------------------------------
    // Browser / internal schemes
    // --------------------------------------------------------

    if (
        unsupportedPrefixes.some(
            prefix => lowerURL.startsWith(prefix)
        )
    ) {

        return true;
    }


    // --------------------------------------------------------
    // Local development server
    //
    // IMPORTANT:
    // Never analyze our own FastAPI server.
    //
    // This prevents the extension from intercepting:
    //
    // http://127.0.0.1:8000/
    // http://127.0.0.1:8000/docs
    // http://127.0.0.1:8000/health
    // http://127.0.0.1:8000/openapi.json
    //
    // --------------------------------------------------------

    try {

        const parsed = new URL(url);

        const hostname =
            parsed.hostname.toLowerCase();

        const port =
            parsed.port;


        // 127.0.0.1:8000
        if (
            hostname === "127.0.0.1" &&
            (port === "8000" || port === "")
        ) {

            return true;
        }


        // localhost:8000
        if (
            hostname === "localhost" &&
            (port === "8000" || port === "")
        ) {

            return true;
        }

    } catch {

        // If URL cannot be parsed,
        // let backend validation handle it.
    }


    return false;
}


// ============================================================
// CHECK WHETHER URL IS OUR WARNING PAGE
// ============================================================

function isWarningPage(url) {

    url = normalizeURL(url);

    if (!url) {
        return false;
    }

    const warningURL =
        chrome.runtime.getURL(WARNING_PAGE);


    return (
        url === warningURL ||
        url.startsWith(warningURL + "?")
    );
}


// ============================================================
// SAVE TAB SCAN
// ============================================================

async function saveTabScan(
    tabId,
    url,
    result
) {

    if (
        tabId === undefined ||
        tabId === null
    ) {

        return;
    }


    if (
        !url ||
        !result
    ) {

        return;
    }


    const scan = {

        url: url,

        result: result,

        timestamp: Date.now()
    };


    // --------------------------------------------------------
    // Memory
    // --------------------------------------------------------

    tabScans.set(
        tabId,
        scan
    );


    // --------------------------------------------------------
    // Session storage
    // --------------------------------------------------------

    try {

        await chrome.storage.session.set({

            [`tabScan_${tabId}`]:
                scan
        });

    } catch (err) {

        warn(
            "Could not save scan to session storage:",
            err
        );
    }


    log(
        "Saved scan:",
        {
            tabId,
            url,
            status: result.status,
            risk_score: result.risk_score
        }
    );
}


// ============================================================
// GET TAB SCAN
// ============================================================

async function getTabScan(tabId) {

    if (
        tabId === undefined ||
        tabId === null
    ) {

        return null;
    }


    // --------------------------------------------------------
    // First check memory
    // --------------------------------------------------------

    if (
        tabScans.has(tabId)
    ) {

        return tabScans.get(tabId);
    }


    // --------------------------------------------------------
    // Then check session storage
    // --------------------------------------------------------

    try {

        const key =
            `tabScan_${tabId}`;


        const stored =
            await chrome.storage.session.get(
                key
            );


        if (
            stored &&
            stored[key]
        ) {

            tabScans.set(
                tabId,
                stored[key]
            );


            return stored[key];
        }

    } catch (err) {

        warn(
            "Could not read scan from session storage:",
            err
        );
    }


    return null;
}


// ============================================================
// CLEAR TAB SCAN
// ============================================================

async function clearTabScan(tabId) {

    if (
        tabId === undefined ||
        tabId === null
    ) {

        return;
    }


    // Memory
    tabScans.delete(
        tabId
    );


    // Session storage
    try {

        await chrome.storage.session.remove(
            `tabScan_${tabId}`
        );

    } catch (err) {

        warn(
            "Could not clear session scan:",
            err
        );
    }
}


// ============================================================
// BACKEND ANALYSIS
// ============================================================

async function analyzeURL(
    url,
    tabId = null
) {

    url = normalizeURL(url);


    if (!url) {

        throw new Error(
            "URL is empty."
        );
    }


    // --------------------------------------------------------
    // Ignore unsupported URLs
    // --------------------------------------------------------

    if (
        isUnsupportedURL(url)
    ) {

        log(
            "Ignored unsupported/local URL:",
            url
        );

        return null;
    }


    // --------------------------------------------------------
    // Never analyze warning page
    // --------------------------------------------------------

    if (
        isWarningPage(url)
    ) {

        log(
            "Ignored extension warning page."
        );

        return null;
    }


    log(
        "Analyzing URL:",
        url
    );


    // --------------------------------------------------------
    // Send request to FastAPI (with local host/port fallback)
    // --------------------------------------------------------

    const settings = await getDetectorSettings();
    const result = await fetchApiWithFallback(
        "/api/analyze",
        {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                url: url,
                fetch_content: Boolean(settings.fetchContentEnabled),
                save_to_history: settings.saveHistoryEnabled !== false
            })
        }
    );


    log(
        "Backend result:",
        result
    );


    // --------------------------------------------------------
    // Save exact result for tab
    // --------------------------------------------------------

    if (
        tabId !== null &&
        tabId !== undefined
    ) {

        await saveTabScan(
            tabId,
            url,
            result
        );
    }


    return result;
}


// ============================================================
// CHECK URL
// ============================================================

async function checkURL(
    tabId,
    url
) {

    url = normalizeURL(url);


    if (!url) {
        return null;
    }


    // --------------------------------------------------------
    // Ignore unsupported/local URLs
    // --------------------------------------------------------

    if (
        isUnsupportedURL(url)
    ) {

        log(
            "Unsupported/local URL:",
            url
        );

        return null;
    }


    // --------------------------------------------------------
    // Never scan our warning page
    // --------------------------------------------------------

    if (
        isWarningPage(url)
    ) {

        log(
            "Warning page detected. No scan."
        );

        return null;
    }


    // --------------------------------------------------------
    // Check one-time allowed URL (survives service-worker restarts)
    // --------------------------------------------------------

    const allowed =
        await getAndConsumeAllowedUrl(tabId);


    if (
        allowed &&
        allowed.url === url
    ) {

        log(
            "URL allowed once:",
            url
        );


        return (
            allowed.result ||
            null
        );
    }


    // --------------------------------------------------------
    // Analyze
    // --------------------------------------------------------

    try {

        const result =
            await analyzeURL(
                url,
                tabId
            );


        if (!result) {
            return null;
        }


        const status =
            String(
                result.status || ""
            ).toUpperCase();


        const riskScore =
            Number(
                result.risk_score ?? 0
            );


        log(
            "Final decision:",
            status,
            "Risk:",
            riskScore
        );


        // ====================================================
        // MALICIOUS
        // BLOCK
        // ====================================================

        if (
            status === "MALICIOUS"
        ) {
            const settings = await getDetectorSettings();
            await saveTabScan(
                tabId,
                url,
                result
            );

            if (!settings.blockMalicious) {
                log("MALICIOUS URL detected (warn-first mode: badge only, not blocking).");
                return result;
            }

            log(
                "MALICIOUS URL detected. Redirecting to warning page."
            );


            const warningURL =
                chrome.runtime.getURL(
                    WARNING_PAGE
                ) +
                `?tabId=${encodeURIComponent(tabId)}` +
                `&url=${encodeURIComponent(url)}`;


            // ------------------------------------------------
            // Get current tab
            // ------------------------------------------------

            try {

                const currentTab =
                    await chrome.tabs.get(
                        tabId
                    );


                // ------------------------------------------------
                // Prevent redirect loop
                // ------------------------------------------------

                if (
                    currentTab &&
                    currentTab.url &&
                    !isWarningPage(
                        currentTab.url
                    )
                ) {

                    await chrome.tabs.update(
                        tabId,
                        {
                            url: warningURL
                        }
                    );
                }

            } catch (tabError) {

                error(
                    "Could not redirect to warning page:",
                    tabError
                );
            }


            return result;
        }


        // ====================================================
        // SUSPICIOUS
        // DO NOT BLOCK
        // ====================================================

        if (
            status === "SUSPICIOUS"
        ) {

            log(
                "Suspicious URL detected. Allowing navigation."
            );


            return result;
        }


        // ====================================================
        // SAFE
        // ====================================================

        log(
            "Safe URL."
        );


        return result;

    } catch (err) {

        error(
            "URL analysis failed:",
            err
        );


        return null;
    }
}


// ============================================================
// DELAYED SCAN
// ============================================================

function scheduleScan(
    tabId,
    url
) {

    // --------------------------------------------------------
    // Cancel previous timer
    // --------------------------------------------------------

    if (
        pendingTimers.has(
            tabId
        )
    ) {

        clearTimeout(
            pendingTimers.get(
                tabId
            )
        );


        pendingTimers.delete(
            tabId
        );
    }


    // --------------------------------------------------------
    // Create new timer
    // --------------------------------------------------------

    const timer =
        setTimeout(
            async () => {

                pendingTimers.delete(
                    tabId
                );


                try {

                    await checkURL(
                        tabId,
                        url
                    );

                } catch (err) {

                    error(
                        "Scheduled scan failed:",
                        err
                    );
                }

            },
            SCAN_DELAY
        );


    pendingTimers.set(
        tabId,
        timer
    );
}


// ============================================================
// RUNTIME MESSAGE HANDLER
// ============================================================

chrome.runtime.onMessage.addListener(
    (
        message,
        sender,
        sendResponse
    ) => {

        if (
            !message ||
            !message.action
        ) {

            return;
        }


        // ====================================================
        // PRE-CLICK LINK HOVER PREVIEW
        // ====================================================

        if (message.action === "checkLinkHover") {
            const hoverUrl = normalizeURL(message.url);
            if (!hoverUrl || isUnsupportedURL(hoverUrl)) {
                sendResponse({ success: false, error: "Unsupported URL." });
                return false;
            }

            const cached = hoverCache.get(hoverUrl);
            if (cached && Date.now() - cached.ts < HOVER_CACHE_TTL_MS) {
                sendResponse({ success: true, result: cached.result });
                return false;
            }

            fetchApiWithFallback("/api/analyze", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    url: hoverUrl,
                    fetch_content: false,
                    save_to_history: false
                })
            })
                .then((result) => {
                    hoverCache.set(hoverUrl, { ts: Date.now(), result });
                    sendResponse({ success: true, result });
                })
                .catch((err) => {
                    sendResponse({ success: false, error: err.message });
                });

            return true;
        }


        // ====================================================
        // FULL ON-DEMAND ANALYSIS (XAI + DOMAIN INTEL)
        // ====================================================

        if (message.action === "getFullAnalysis") {
            const targetUrl = normalizeURL(message.url);
            if (!targetUrl || isUnsupportedURL(targetUrl)) {
                sendResponse({ success: false, error: "Unsupported URL." });
                return false;
            }
            Promise.all([
                fetchApiWithFallback("/api/analyze", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        url: targetUrl,
                        include_explanation: true,
                        include_domain_intel: true,
                        save_to_history: false
                    })
                }),
                resolveWorkingBaseUrl()
            ])
                .then(([result, baseUrl]) => sendResponse({ success: true, result, baseUrl }))
                .catch((err) => sendResponse({ success: false, error: err.message }));
            return true;
        }


        // ====================================================
        // RESOLVE WORKING BACKEND URL
        // ====================================================

        if (message.action === "resolveBaseUrl") {
            resolveWorkingBaseUrl()
                .then((baseUrl) => sendResponse({ success: true, baseUrl }))
                .catch((err) => sendResponse({ success: false, error: err.message }));
            return true;
        }


        // ====================================================
        // SUBMIT FEEDBACK
        // ====================================================

        if (message.action === "submitFeedback") {
            fetchApiWithFallback("/api/feedback", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    url: message.url,
                    reported_as: message.reported_as,
                    comment: message.comment || "Extension popup feedback"
                })
            })
                .then((result) => sendResponse({ success: true, result }))
                .catch((err) => sendResponse({ success: false, error: err.message }));
            return true;
        }


        // ====================================================
        // GET TAB SCAN
        // ====================================================
        //
        // Used by:
        // popup.js
        // warning.js
        //
        // ====================================================

        if (
            message.action ===
            "getTabScan"
        ) {

            const tabId =
                message.tabId ??
                sender.tab?.id;


            getTabScan(
                tabId
            )
                .then(
                    scan => {

                        sendResponse({

                            success: true,

                            scan: scan
                        });
                    }
                )
                .catch(
                    err => {

                        error(
                            "getTabScan failed:",
                            err
                        );


                        sendResponse({

                            success: false,

                            error:
                                err.message
                        });
                    }
                );


            return true;
        }


        // ====================================================
        // ANALYZE URL
        // ====================================================
        //
        // Used by popup.js
        //
        // ====================================================

        if (
            message.action ===
            "analyzeURL"
        ) {

            const url =
                message.url;


            const tabId =
                message.tabId ??
                sender.tab?.id;


            analyzeURL(
                url,
                tabId
            )
                .then(
                    result => {

                        sendResponse({

                            success: true,

                            result: result
                        });
                    }
                )
                .catch(
                    err => {

                        error(
                            "analyzeURL failed:",
                            err
                        );


                        sendResponse({

                            success: false,

                            error:
                                err.message
                        });
                    }
                );


            return true;
        }


        // ====================================================
        // ALLOW CURRENT WARNING URL ONCE
        // ====================================================

        if (
            message.action ===
            "allowCurrentWarningURLOnce"
        ) {

            const tabId =
                message.tabId ??
                sender.tab?.id;


            const url =
                message.url;


            const result =
                message.result ||
                null;


            if (
                tabId === undefined ||
                tabId === null ||
                !url
            ) {

                sendResponse({

                    success: false,

                    error:
                        "Missing tabId or URL."
                });


                return false;
            }


            // ------------------------------------------------
            // Store one-time permission then navigate to original URL
            // ------------------------------------------------

            saveAllowedUrl(tabId, { url, result, timestamp: Date.now() })
                .then(() => {
                    log("Allowed URL once:", url);
                    return chrome.tabs.update(tabId, { url });
                })
                .then(() => sendResponse({ success: true, url }))
                .catch(err => {
                    error("Could not continue:", err);
                    sendResponse({ success: false, error: err.message });
                });

            return true;
        }


        // ====================================================
        // GO BACK FROM WARNING PAGE
        // ====================================================

        if (
            message.action ===
            "goBackFromWarning"
        ) {

            const tabId =
                message.tabId ??
                sender.tab?.id;


            if (
                tabId === undefined ||
                tabId === null
            ) {

                sendResponse({

                    success: false,

                    error:
                        "Missing tabId."
                });


                return false;
            }


            // ------------------------------------------------
            // Try browser history first
            // ------------------------------------------------

            chrome.tabs.goBack(
                tabId
            )
                .then(
                    () => {

                        sendResponse({

                            success: true
                        });
                    }
                )
                .catch(
                    err => {

                        warn(
                            "Could not go back:",
                            err
                        );


                        // ------------------------------------------------
                        // Fallback to new tab
                        // ------------------------------------------------

                        chrome.tabs.update(
                            tabId,
                            {
                                url:
                                    "chrome://newtab/"
                            }
                        )
                            .then(
                                () => {

                                    sendResponse({

                                        success: true
                                    });
                                }
                            )
                            .catch(
                                updateErr => {

                                    sendResponse({

                                        success: false,

                                        error:
                                            updateErr.message
                                    });
                                }
                            );
                    }
                );


            return true;
        }


        // ====================================================
        // CLOSE WARNING PAGE
        // ====================================================

        if (
            message.action ===
            "closeWarningPage"
        ) {

            const tabId =
                message.tabId ??
                sender.tab?.id;


            if (
                tabId === undefined ||
                tabId === null
            ) {

                sendResponse({

                    success: false,

                    error:
                        "Missing tabId."
                });


                return false;
            }


            chrome.tabs.remove(
                tabId
            )
                .then(
                    () => {

                        sendResponse({

                            success: true
                        });
                    }
                )
                .catch(
                    err => {

                        error(
                            "Could not close warning page:",
                            err
                        );


                        sendResponse({

                            success: false,

                            error:
                                err.message
                        });
                    }
                );


            return true;
        }


        // ====================================================
        // UNKNOWN ACTION
        // ====================================================

        warn(
            "Unknown background action:",
            message.action
        );


        sendResponse({

            success: false,

            error:
                "Unknown background action."
        });


        return false;
    }
);


// ============================================================
// TAB UPDATED
// ============================================================

chrome.tabs.onUpdated.addListener(
    (
        tabId,
        changeInfo,
        tab
    ) => {

        // ----------------------------------------------------
        // Only process actual URL changes
        // ----------------------------------------------------

        if (
            !changeInfo.url
        ) {

            return;
        }


        const url =
            normalizeURL(
                changeInfo.url
            );


        // ----------------------------------------------------
        // Warning page
        // ----------------------------------------------------

        if (
            isWarningPage(url)
        ) {

            log(
                "Warning page opened. No scan."
            );


            return;
        }


        // ----------------------------------------------------
        // Unsupported/local URLs
        // ----------------------------------------------------

        if (
            isUnsupportedURL(url)
        ) {

            log(
                "Ignored unsupported/local URL:",
                url
            );


            clearTabScan(
                tabId
            );


            return;
        }


        // ----------------------------------------------------
        // URL changed
        // Old result is no longer valid
        // ----------------------------------------------------

        clearTabScan(
            tabId
        );


        log(
            "URL changed:",
            tabId,
            url
        );


        getDetectorSettings().then((settings) => {
            if (settings.autoScanEnabled !== false) {
                scheduleScan(
                    tabId,
                    url
                );
            }
        });
    }
);


// ============================================================
// TAB CREATED
// ============================================================

chrome.tabs.onCreated.addListener(
    tab => {

        if (
            !tab.id
        ) {

            return;
        }


        log(
            "Tab created:",
            tab.id
        );
    }
);


// ============================================================
// TAB CLOSED
// ============================================================

chrome.tabs.onRemoved.addListener(
    async tabId => {

        log(
            "Tab closed:",
            tabId
        );


        // ----------------------------------------------------
        // Cancel pending timer
        // ----------------------------------------------------

        if (
            pendingTimers.has(
                tabId
            )
        ) {

            clearTimeout(
                pendingTimers.get(
                    tabId
                )
            );


            pendingTimers.delete(
                tabId
            );
        }


        // ----------------------------------------------------
        // Clear memory
        // ----------------------------------------------------

        tabScans.delete(
            tabId
        );


        allowedUrls.delete(
            tabId
        );


        // ----------------------------------------------------
        // Clear session storage
        // ----------------------------------------------------

        try {

            await chrome.storage.session.remove([
                `tabScan_${tabId}`,
                `allowedUrl_${tabId}`
            ]);

        } catch (err) {

            warn(
                "Could not remove closed tab data from session storage:",
                err
            );
        }
    }
);


// ============================================================
// EXTENSION INSTALLED / UPDATED
// ============================================================

chrome.runtime.onInstalled.addListener(
    async details => {

        log(
            "Extension installed/updated:",
            details.reason
        );


        // ----------------------------------------------------
        // Clear runtime state
        // ----------------------------------------------------

        tabScans.clear();

        allowedUrls.clear();


        // ----------------------------------------------------
        // Clear session storage
        // ----------------------------------------------------

        try {

            await chrome.storage.session.clear();


            log(
                "Session scan storage cleared."
            );

        } catch (err) {

            warn(
                "Could not clear session storage:",
                err
            );
        }

        const settings = await getDetectorSettings();
        await syncDnrRuleset(Boolean(settings.blockMalicious));

        try {
            chrome.alarms?.create("hoverCacheCleanup", { periodInMinutes: 10 });
        } catch {
            // ignore
        }
    }
);

try {
    chrome.storage?.onChanged?.addListener((changes) => {
        if (changes.detectorSettings && changes.detectorSettings.newValue) {
            syncDnrRuleset(Boolean(changes.detectorSettings.newValue.blockMalicious));
        }
    });
} catch {
    // ignore
}

try {
    chrome.alarms?.onAlarm?.addListener((alarm) => {
        if (alarm.name === "hoverCacheCleanup") {
            const now = Date.now();
            for (const [key, entry] of hoverCache.entries()) {
                if (now - entry.ts > HOVER_CACHE_TTL_MS) {
                    hoverCache.delete(key);
                }
            }
        }
    });
} catch {
    // ignore
}

function handleNavigationTrigger(details) {
    if (!details || details.frameId !== 0 || !details.url) return;
    const url = normalizeURL(details.url);
    if (!url || isWarningPage(url) || isUnsupportedURL(url)) return;
    getDetectorSettings().then((settings) => {
        if (settings.autoScanEnabled !== false) {
            scheduleScan(details.tabId, url);
        }
    });
}

try {
    chrome.webNavigation?.onCommitted?.addListener(handleNavigationTrigger);
    chrome.webNavigation?.onHistoryStateUpdated?.addListener(handleNavigationTrigger);
} catch {
    // ignore
}


// ============================================================
// SERVICE WORKER START
// ============================================================

log(
    "Malicious URL Detector background service worker started."
);