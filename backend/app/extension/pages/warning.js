// ============================================================
// Malicious URL Detector - Warning Page
// ============================================================

(function () {
    "use strict";


    // ============================================================
    // DOM ELEMENTS
    // ============================================================

    const blockedUrlElement =
        document.getElementById("blocked-url");

    const riskScoreElement =
        document.getElementById("risk-score");

    const safetyScoreElement =
        document.getElementById("safety-score");

    const reasonsListElement =
        document.getElementById("reasons-list");

    const mlPredictionElement =
        document.getElementById("ml-prediction");

    const mlProbabilityElement =
        document.getElementById(
            "ml-phishing-probability"
        );

    const mlProgressElement =
        document.getElementById("ml-progress");

    const goBackButton =
        document.getElementById("go-back");

    const continueButton =
        document.getElementById(
            "continue-anyway"
        );

    const acknowledgeCheckbox =
        document.getElementById(
            "acknowledge-checkbox"
        );

    const errorElement =
        document.getElementById("error-message");


    // ============================================================
    // CURRENT ORIGINAL URL
    // ============================================================

    let originalURL = null;


    // ============================================================
    // HELPER FUNCTIONS
    // ============================================================

    function clamp(value, min, max) {
        return Math.min(
            Math.max(value, min),
            max
        );
    }


    function formatNumber(value, decimals = 2) {

        const number = Number(value);

        if (!Number.isFinite(number)) {
            return "--";
        }

        return number.toFixed(decimals);
    }


    function normalizeStatus(value) {

        const status =
            String(value || "")
                .trim()
                .toUpperCase();


        if (
            status === "MALICIOUS" ||
            status === "PHISHING"
        ) {
            return "MALICIOUS";
        }


        if (
            status === "SUSPICIOUS"
        ) {
            return "SUSPICIOUS";
        }


        if (
            status === "SAFE" ||
            status === "LEGITIMATE"
        ) {
            return "SAFE";
        }


        return "UNKNOWN";
    }


    function getProbability(data) {

        let probability =
            data.ml_phishing_probability ??
            data.ml_phishing_probability_percent ??
            data.ml_probability ??
            data.phishing_probability ??
            0;


        probability = Number(probability);


        if (!Number.isFinite(probability)) {
            return 0;
        }


        // If backend returns 0-1,
        // convert it to percentage.
        if (
            probability >= 0 &&
            probability <= 1
        ) {
            probability *= 100;
        }


        return clamp(
            probability,
            0,
            100
        );
    }


    function showError(message) {

        if (!errorElement) {
            return;
        }


        errorElement.textContent =
            message ||
            "Unable to load scan information.";


        errorElement.style.display =
            "block";
    }


    function hideError() {

        if (!errorElement) {
            return;
        }


        errorElement.textContent = "";

        errorElement.style.display =
            "none";
    }


    // ============================================================
    // GET CURRENT TAB
    // ============================================================

    async function getCurrentTab() {

        return new Promise((resolve) => {

            chrome.tabs.query(
                {
                    active: true,
                    currentWindow: true
                },
                (tabs) => {

                    if (
                        chrome.runtime.lastError
                    ) {

                        console.error(
                            "[WARNING] tabs.query error:",
                            chrome.runtime.lastError
                        );

                        resolve(null);

                        return;
                    }


                    if (
                        tabs &&
                        tabs.length > 0
                    ) {

                        resolve(tabs[0]);

                    } else {

                        resolve(null);
                    }
                }
            );
        });
    }


    // ============================================================
    // GET STORED SCAN
    // ============================================================

    async function getStoredScan(tabId) {

        return new Promise((resolve) => {

            chrome.runtime.sendMessage(
                {
                    action: "getTabScan",
                    tabId: tabId
                },
                (response) => {

                    if (
                        chrome.runtime.lastError
                    ) {

                        console.error(
                            "[WARNING] getTabScan error:",
                            chrome.runtime.lastError
                        );

                        resolve(null);

                        return;
                    }


                    if (
                        !response ||
                        response.success !== true
                    ) {

                        console.error(
                            "[WARNING] Invalid getTabScan response:",
                            response
                        );

                        resolve(null);

                        return;
                    }


                    resolve(
                        response.scan || null
                    );
                }
            );
        });
    }


    // ============================================================
    // GET ORIGINAL URL FROM QUERY STRING
    // ============================================================

    function getURLFromQueryString() {

        const params =
            new URLSearchParams(
                window.location.search
            );


        const encodedURL =
            params.get("url");


        if (!encodedURL) {
            return null;
        }


        try {

            return decodeURIComponent(
                encodedURL
            );

        } catch (error) {

            console.error(
                "[WARNING] URL decode error:",
                error
            );

            return encodedURL;
        }
    }


    // ============================================================
    // DISPLAY URL
    // ============================================================

    function displayURL(url) {

        if (!blockedUrlElement) {
            return;
        }


        blockedUrlElement.textContent =
            url || "Unknown URL";
    }


    // ============================================================
    // DISPLAY SCORES
    // ============================================================

    function displayScores(data) {

        let riskScore =
            Number(
                data.risk_score ??
                data.ml_risk_score ??
                0
            );


        let safetyScore =
            Number(
                data.safety_score ??
                (100 - riskScore)
            );


        if (!Number.isFinite(riskScore)) {
            riskScore = 0;
        }


        if (!Number.isFinite(safetyScore)) {
            safetyScore =
                100 - riskScore;
        }


        riskScore =
            clamp(
                riskScore,
                0,
                100
            );


        safetyScore =
            clamp(
                safetyScore,
                0,
                100
            );


        if (riskScoreElement) {

            riskScoreElement.textContent =
                formatNumber(
                    riskScore,
                    0
                );
        }


        if (safetyScoreElement) {

            safetyScoreElement.textContent =
                formatNumber(
                    safetyScore,
                    0
                );
        }
    }


    // ============================================================
    // DISPLAY ML RESULT
    // ============================================================

    function displayMLResult(data) {

        const mlStatus =
            normalizeStatus(
                data.ml_prediction ||
                data.prediction ||
                data.status
            );


        const probability =
            getProbability(data);


        // --------------------------------------------------------
        // ML PREDICTION
        // --------------------------------------------------------

        if (mlPredictionElement) {

            if (
                mlStatus === "MALICIOUS"
            ) {

                mlPredictionElement.textContent =
                    "PHISHING";

                mlPredictionElement.style.color =
                    "#b91c1c";

            } else if (
                mlStatus === "SUSPICIOUS"
            ) {

                mlPredictionElement.textContent =
                    "SUSPICIOUS";

                mlPredictionElement.style.color =
                    "#c2410c";

            } else if (
                mlStatus === "SAFE"
            ) {

                mlPredictionElement.textContent =
                    "LEGITIMATE";

                mlPredictionElement.style.color =
                    "#15803d";

            } else {

                mlPredictionElement.textContent =
                    "UNKNOWN";

                mlPredictionElement.style.color =
                    "#555555";
            }
        }


        // --------------------------------------------------------
        // PHISHING PROBABILITY
        // --------------------------------------------------------

        if (mlProbabilityElement) {

            mlProbabilityElement.textContent =
                `${formatNumber(
                    probability,
                    2
                )}%`;


            if (probability >= 85) {

                mlProbabilityElement.style.color =
                    "#b91c1c";

            } else if (
                probability >= 50
            ) {

                mlProbabilityElement.style.color =
                    "#c2410c";

            } else {

                mlProbabilityElement.style.color =
                    "#15803d";
            }
        }


        // --------------------------------------------------------
        // PROGRESS BAR
        // --------------------------------------------------------

        if (mlProgressElement) {

            mlProgressElement.style.width =
                `${probability}%`;


            if (probability >= 85) {

                mlProgressElement.style.background =
                    "#dc2626";

            } else if (
                probability >= 50
            ) {

                mlProgressElement.style.background =
                    "#f97316";

            } else {

                mlProgressElement.style.background =
                    "#16a34a";
            }
        }
    }


    // ============================================================
    // DISPLAY DETECTION REASONS
    // ============================================================

    function displayReasons(data) {

        if (!reasonsListElement) {
            return;
        }


        reasonsListElement.innerHTML = "";


        let reasons =
            data.reasons;


        if (!Array.isArray(reasons)) {

            if (
                typeof reasons === "string" &&
                reasons.trim()
            ) {

                reasons = [
                    reasons.trim()
                ];

            } else {

                reasons = [];
            }
        }


        if (reasons.length === 0) {

            const item =
                document.createElement("li");


            item.textContent =
                "No specific detection reasons were returned by the analyzer.";


            reasonsListElement.appendChild(
                item
            );


            return;
        }


        reasons.forEach((reason) => {

            const item =
                document.createElement("li");


            item.textContent =
                String(reason);


            reasonsListElement.appendChild(
                item
            );
        });
    }


    // ============================================================
    // DISPLAY COMPLETE RESULT
    // ============================================================

    function displayResult(data, fallbackURL = null) {

        hideError();


        if (!data) {

            if (fallbackURL) {

                originalURL =
                    fallbackURL;

                displayURL(
                    fallbackURL
                );
            }


            showError(
                "No scan information was found for this website."
            );


            return;
        }


        // --------------------------------------------------------
        // IMPORTANT
        //
        // At this point "data" must be the actual backend result.
        // Not the outer tabScan object.
        // --------------------------------------------------------

        const url =
            data.url ||
            fallbackURL ||
            originalURL ||
            "Unknown URL";


        originalURL = url;


        displayURL(url);

        displayScores(data);

        displayMLResult(data);

        displayReasons(data);
    }


    // ============================================================
    // CONTINUE ANYWAY
    // ============================================================

    async function continueAnyway() {

        if (!originalURL) {

            originalURL =
                getURLFromQueryString();
        }


        if (!originalURL) {

            showError(
                "Original website URL could not be determined."
            );

            return;
        }


        const tab =
            await getCurrentTab();


        if (!tab || !tab.id) {

            showError(
                "Unable to identify the current browser tab."
            );

            return;
        }


        console.log(
            "[WARNING] Continue Anyway:",
            originalURL
        );


        chrome.runtime.sendMessage(
            {
                action:
                    "allowCurrentWarningURLOnce",

                tabId:
                    tab.id,

                url:
                    originalURL
            },
            (response) => {

                if (
                    chrome.runtime.lastError
                ) {

                    showError(
                        chrome.runtime.lastError.message
                    );

                    return;
                }


                if (
                    response &&
                    response.success
                ) {

                    return;
                }


                showError(
                    response?.error ||
                    "Unable to continue to the website."
                );
            }
        );
    }


    // ============================================================
    // GO BACK
    // ============================================================

    async function goBack() {

        try {

            const tab =
                await getCurrentTab();


            if (!tab || !tab.id) {

                window.history.back();

                return;
            }


            chrome.runtime.sendMessage(
                {
                    action:
                        "goBackFromWarning",

                    tabId:
                        tab.id
                },
                (response) => {

                    if (
                        chrome.runtime.lastError
                    ) {

                        window.history.back();

                        return;
                    }


                    if (
                        !response ||
                        response.success !== true
                    ) {

                        window.history.back();
                    }
                }
            );

        } catch (error) {

            console.error(
                "[WARNING] Go Back error:",
                error
            );

            window.history.back();
        }
    }


    // ============================================================
    // INITIALIZE WARNING PAGE
    // ============================================================

    async function initialize() {

        try {

            hideError();


            // ----------------------------------------------------
            // Get original URL from query string
            // ----------------------------------------------------

            const queryURL =
                getURLFromQueryString();


            if (queryURL) {

                originalURL =
                    queryURL;

                displayURL(
                    queryURL
                );
            }


            // ----------------------------------------------------
            // Get current tab
            // ----------------------------------------------------

            const tab =
                await getCurrentTab();


            if (!tab || !tab.id) {

                showError(
                    "Unable to access the current browser tab."
                );

                return;
            }


            // ----------------------------------------------------
            // Get exact scan from background
            // ----------------------------------------------------

            const storedScan =
                await getStoredScan(
                    tab.id
                );


            console.log(
                "[WARNING] Stored scan:",
                storedScan
            );


            if (
                storedScan &&
                storedScan.result
            ) {

                // =================================================
                // IMPORTANT FIX
                //
                // Background returns:
                //
                // {
                //     url: "...",
                //     result: {...},
                //     timestamp: ...
                // }
                //
                // We must display storedScan.result.
                // =================================================

                displayResult(
                    storedScan.result,
                    storedScan.url ||
                    queryURL
                );


                return;
            }


            // ----------------------------------------------------
            // Fallback
            // ----------------------------------------------------

            if (queryURL) {

                displayURL(
                    queryURL
                );

                showError(
                    "The scan result could not be loaded from the background service."
                );

            } else {

                showError(
                    "No scan result or original URL was found."
                );
            }

        } catch (error) {

            console.error(
                "[WARNING] Initialization error:",
                error
            );


            showError(
                "An error occurred while loading the security warning."
            );
        }
    }


    // ============================================================
    // EVENT HANDLERS
    // ============================================================

    if (goBackButton) {

        goBackButton.addEventListener(
            "click",
            goBack
        );
    }


    if (continueButton) {

        continueButton.addEventListener(
            "click",
            continueAnyway
        );
    }


    if (acknowledgeCheckbox && continueButton) {

        acknowledgeCheckbox.addEventListener(
            "change",
            () => {
                continueButton.disabled =
                    !acknowledgeCheckbox.checked;
            }
        );
    }


    // ============================================================
    // START
    // ============================================================

    if (
        document.readyState ===
        "loading"
    ) {

        document.addEventListener(
            "DOMContentLoaded",
            initialize
        );

    } else {

        initialize();
    }

})();