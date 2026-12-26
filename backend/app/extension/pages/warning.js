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
        // URLSearchParams already decodes the outer query parameter.
        return new URLSearchParams(location.search).get("url");
    }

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

    function displayResult(data, target) {
        const status = scanDisplay.verdict(data);
        const reasons = scanDisplay.reasons(data);
        const risk = scanDisplay.score(data.risk_score);
        const safety = scanDisplay.score(data.safety_score);
        const probability = scanDisplay.unavailable(data) ? null : scanDisplay.score(data.ml_phishing_probability);
        const malicious = status === "MALICIOUS";
        const suspicious = status === "SUSPICIOUS";
        const color = malicious ? "#b91c1c" : suspicious ? "#b45309" : "#475569";
        const badge = document.querySelector(".badge");
        badge.textContent = status;
        badge.title = scanDisplay.unavailable(data) ? "Model unavailable" : "Model " + (data.model_version || "unknown");
        badge.style.background = color;
        badge.style.color = "white";
        const title = document.querySelector("h1");
        title.style.color = color;
        title.textContent = malicious ? "Malicious page blocked" : suspicious ? "Suspicious link" :
            status === "SAFE" ? "Scan reported safe" : "Safety could not be verified";
        document.querySelector(".subtitle").textContent = malicious
            ? "The scan flagged this address as malicious. Go back to avoid exposing your information."
            : suspicious ? "The scan found warning signs. Verify the destination before you continue."
            : status === "SAFE" ? "The saved scan does not explain this warning. Check the address again."
            : "The scan is incomplete or uncertain. This page may still be unsafe.";
        const advice = [];
        const evidence = reasons.join(" ");
        if (/program|download|executable|malware/i.test(evidence) || data.urlhaus_flagged)
            advice.push("Do not open files from this page. Delete any unexpected downloads.");
        if (/phishing|password|login|sign.in|credential/i.test(evidence) || data.openphish_flagged)
            advice.push("Open the official app or type its address yourself. Do not enter passwords or verification codes here.");
        if (/redirect|different destination|shorten/i.test(evidence))
            advice.push("Ask the sender for a direct link and check its domain.");
        if (!advice.length) advice.push("Go back and confirm the address with a trusted source before sharing personal information.");
        document.getElementById("warning-advice").textContent = advice.join(" ");
        originalURL = target || data.url || null;
        displayURL(originalURL);
        riskScoreElement.textContent = risk ?? "--";
        safetyScoreElement.textContent = safety ?? "--";
        const prediction = String(data.ml_prediction || "").toUpperCase();
        mlPredictionElement.textContent = !scanDisplay.unavailable(data) &&
            ["MALICIOUS", "SAFE", "LEGITIMATE", "PHISHING", "SUSPICIOUS", "INCONCLUSIVE"].includes(prediction)
            ? prediction : "Unavailable";
        mlProbabilityElement.textContent = probability === null ? "Unavailable" : probability + "%";
        mlProgressElement.style.width = (probability ?? 0) + "%";
        mlProgressElement.style.background = "#64748b";
        reasonsListElement.replaceChildren();
        for (const reason of reasons) {
            const item = document.createElement("li");
            item.textContent = reason;
            reasonsListElement.appendChild(item);
        }
        if (risk === null || scanDisplay.unavailable(data)) {
            showError("Some scan details are unavailable. Go back and scan the address again.");
        } else hideError();
    }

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


            displayResult({}, queryURL);
            const tab = await getCurrentTab();
            if (!tab?.id) return;
            const storedScan = await getStoredScan(tab.id);
            const target = storedScan?.url || storedScan?.result?.url;
            if (!storedScan?.result || !target || (queryURL && queryURL !== target)) {
                showError("No matching scan was found for this address. Go back and scan it again.");
                return;
            }
            displayResult(storedScan.result, target);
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