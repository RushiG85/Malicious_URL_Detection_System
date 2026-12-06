// ============================================================
// Malicious URL Detector - Background Service Worker
// ============================================================


// ============================================================
// CONFIGURATION
// ============================================================

const API_BASE_URL = "http://127.0.0.1:8000";
const API_URL = `${API_BASE_URL}/api/analyze`;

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
    // Send request to FastAPI
    // --------------------------------------------------------

    const response =
        await fetch(
            API_URL,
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


    // --------------------------------------------------------
    // HTTP error
    // --------------------------------------------------------

    if (
        !response.ok
    ) {

        throw new Error(
            `Backend returned HTTP ${response.status}`
        );
    }


    // --------------------------------------------------------
    // JSON result
    // --------------------------------------------------------

    const result =
        await response.json();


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

            log(
                "MALICIOUS URL detected. Redirecting to warning page."
            );


            // Save exact result before redirect
            await saveTabScan(
                tabId,
                url,
                result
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
            // Store one-time permission (persisted to session storage)
            // ------------------------------------------------

            await saveAllowedUrl(
                tabId,
                {
                    url: url,

                    result: result,

                    timestamp: Date.now()
                }
            );


            log(
                "Allowed URL once:",
                url
            );


            // ------------------------------------------------
            // Navigate to original URL
            // ------------------------------------------------

            chrome.tabs.update(
                tabId,
                {
                    url: url
                }
            )
                .then(
                    () => {

                        sendResponse({

                            success: true,

                            url: url
                        });
                    }
                )
                .catch(
                    err => {

                        error(
                            "Could not continue:",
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


        scheduleScan(
            tabId,
            url
        );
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
    }
);


// ============================================================
// SERVICE WORKER START
// ============================================================

log(
    "Malicious URL Detector background service worker started."
);