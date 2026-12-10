// ============================================================
// URL SHIELD — Localization Dictionary (English, Hindi, Hinglish)
// ============================================================

(function (globalScope) {
    const TRANSLATIONS = {
        en: {
            analyzeBtn: "Analyze URL",
            fullAnalysisBtn: "🔎 View Full Analysis (XAI & Domain Intel)",
            hideAnalysisBtn: "Hide Full Analysis",
            pdfBtn: "📄 PDF Report",
            settingsBtn: "⚙ Settings",
            dashboardBtn: "📊 Dashboard",
            markSafeBtn: "✓ Mark Safe",
            reportMaliciousBtn: "⚠ Report Malicious",
            optionsHeading: "Extension Settings",
            optionsSub: "Configure real-time URL scanning, warn-first vs blocking mode, and local API preferences."
        },
        hi: {
            analyzeBtn: "URL जांचें",
            fullAnalysisBtn: "🔎 पूरा विश्लेषण देखें (XAI और डोमेन इंटेल)",
            hideAnalysisBtn: "विश्लेषण छुपाएं",
            pdfBtn: "📄 PDF रिपोर्ट",
            settingsBtn: "⚙ सेटिंग्स",
            dashboardBtn: "📊 डैशबोर्ड",
            markSafeBtn: "✓ सुरक्षित चिह्नित करें",
            reportMaliciousBtn: "⚠ खतरनाक रिपोर्ट करें",
            optionsHeading: "एक्सटेंशन सेटिंग्स",
            optionsSub: "रियल-टाइम URL स्कैनिंग, चेतावनी मोड और लोकल API प्राथमिकताएं सेट करें।"
        },
        hinglish: {
            analyzeBtn: "URL Check Karein",
            fullAnalysisBtn: "🔎 Full Analysis Dekhein (XAI & Domain Intel)",
            hideAnalysisBtn: "Analysis Chhupayein",
            pdfBtn: "📄 PDF Report",
            settingsBtn: "⚙ Settings",
            dashboardBtn: "📊 Dashboard",
            markSafeBtn: "✓ Safe Mark Karein",
            reportMaliciousBtn: "⚠ Malicious Report Karein",
            optionsHeading: "Extension Settings",
            optionsSub: "Real-time URL scanning, warn-first mode aur local API settings configure karein."
        }
    };

    function getTranslation(lang, key) {
        const pack = TRANSLATIONS[lang] || TRANSLATIONS.en;
        return pack[key] || TRANSLATIONS.en[key] || key;
    }

    globalScope.URL_DETECTOR_I18N = { TRANSLATIONS, getTranslation };
})(typeof self !== "undefined" ? self : window);
