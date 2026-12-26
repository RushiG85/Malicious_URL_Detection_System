// Shared by the popup, link preview and warning page. Never infer a verdict from a score.
const scanDisplay = (() => {
    function score(value) {
        return Number.isFinite(value) && value >= 0 && value <= 100 ? value : null;
    }

    function unavailable(data) {
        return data.model_version === "unavailable" || data.model_type === "unavailable"
            || /model (?:is )?unavailable/i.test(String(data.reasons || ""));
    }

    function verdict(data) {
        const status = String(data.status || "").trim().toUpperCase();
        return ["SAFE", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE"].includes(status)
            ? status : "INCONCLUSIVE";
    }

    function reasons(data) {
        const lines = new Set();
        const status = verdict(data);
        if (unavailable(data)) lines.add("The detection model was unavailable. Retry before trusting this link.");
        else if (status === "INCONCLUSIVE") lines.add("The scan could not confirm whether this link is safe.");
        if (data.openphish_flagged) lines.add("OpenPhish lists this exact address as a phishing link.");
        if (data.gsb_flagged) lines.add("Google Safe Browsing flagged this address.");
        if (data.urlhaus_flagged) lines.add("URLhaus lists this address as a threat.");
        const raw = Array.isArray(data.reasons) ? data.reasons : String(data.reasons || data.reason || "").split("|");
        for (const value of raw) {
            if (typeof value !== "string") continue;
            const r = value.trim();
            if (!r || /^(Model unavailable|ML confidence is|Model prediction falls|Automated signals are|Security evidence score|The URL contains strong malicious indicators|The URL requires caution)/i.test(r)) continue;
            if (data.openphish_flagged && /OpenPhish/i.test(r)) continue;
            if (data.gsb_flagged && /Google Safe Browsing/i.test(r)) continue;
            if (data.urlhaus_flagged && /^Threat feed match/i.test(r)) continue;
            if (/^(Machine learning model|ML model prediction)/i.test(r)) {
                if (!unavailable(data)) lines.add("The address resembles phishing links seen during training.");
            } else if (/^No (major|strong) malicious/i.test(r)) {
                if (status === "SAFE") lines.add("The checks found no strong warning signs.");
            } else if (/open-redirect/i.test(r)) lines.add("This link may send you to a different destination.");
            else if (/trusted-domain safeguard/i.test(r)) lines.add("The website domain is on the trusted list.");
            else if (/executable file/i.test(r)) lines.add("This address points to a program that can run on your device.");
            else if (/hidden iframe/i.test(r)) lines.add("This page loads another page out of sight.");
            else if (/obfuscated JavaScript/i.test(r)) lines.add("The page contains code that is difficult to inspect.");
            else if (/password input field/i.test(r)) lines.add("This page asks for a password.");
            else if (/C2 staging pattern/i.test(r)) lines.add("A script is served through an unusual network port.");
            else if (/injection-pattern/i.test(r)) lines.add("The link contains text that may change how a page behaves.");
            else lines.add(r);
        }
        if (!lines.size) lines.add(status === "SAFE" ? "The scan found no strong warning signs." : "The scan returned no specific reason for this verdict.");
        return [...lines];
    }

    return { score, unavailable, verdict, reasons };
})();
