// Top-level pages only. Never read field values or send page markup.
(() => {
    let observer, timer, enabled = false, lastUrl, lastState;
    function signals() {
        let sensitive = false, unsafe = false;
        const inspected = new Set();
        for (const field of document.querySelectorAll('input[type="password"],input[autocomplete~="one-time-code"],input[autocomplete~="cc-number"],input[autocomplete~="cc-csc"],input[autocomplete~="current-password"],input[autocomplete~="new-password"]')) {
            sensitive = true;
            const form = field.form;
            if (!form || inspected.has(form)) continue;
            inspected.add(form);
            const actions = [form.action, ...Array.from(form.elements).filter(el => el.hasAttribute("formaction")).map(el => el.formAction)];
            for (const action of actions) {
                try {
                    const target = new URL(action, document.baseURI);
                    if (target.protocol === "http:" || target.origin !== location.origin) unsafe = true;
                } catch { unsafe = true; }
            }
            if (unsafe) break;
        }
        let state = "completed";
        if (document.readyState !== "complete" || !document.body) state = "loading";
        else if (document.contentType !== "text/html" || location.protocol !== "https:") state = "unsupported";
        else if (/access denied|just a moment|verify you are human|captcha/i.test(document.title)) state = "challenge";
        else if (!document.body.childElementCount || !document.body.querySelector("main,article,section,h1,p,[role=main],div > div")) state = "empty";
        else if (document.querySelector('object,embed,meta[http-equiv="refresh" i]')) state = "embedded";
        else {
            for (const frame of document.querySelectorAll("iframe,frame")) {
                // Never treat unreadable or active embedded content as a clean inspection.
                const doc = frame.contentDocument;
                if (!doc || doc.readyState !== "complete" || frame.hasAttribute("srcdoc") ||
                    doc.querySelector("input,form,iframe,frame,object,embed") ||
                    (frame.src && (!URL.canParse(frame.src, document.baseURI) || new URL(frame.src, document.baseURI).origin !== location.origin))) {
                    state = "embedded";
                    break;
                }
            }
        }
        return {sensitive, unsafe, state, checked: state === "completed" && !sensitive};
    }
    function inspect() {
        timer = undefined;
        if (!enabled) return;
        if (lastUrl !== location.href) { lastUrl = location.href; lastState = undefined; }
        const result = signals();
        const state = result.unsafe ? "unsafe" : result.sensitive ? "sensitive" :
            result.state;
        if (state === lastState || lastState === "unsafe" ||
            (lastState === "sensitive" && state !== "unsafe")) return;
        const initial = lastState === undefined;
        lastState = state;
        if (initial && !result.checked && !result.sensitive) return;
        chrome.runtime.sendMessage({action: "renderedFormChanged"}).catch(() => {});
    }
    function configure(cfg = {}) {
        enabled = cfg.fetchContentEnabled !== false;
        observer?.disconnect();
        observer = undefined;
        clearTimeout(timer);
        timer = undefined;
        lastState = undefined;
        if (!enabled || cfg.autoScanEnabled === false) return;
        observer = new MutationObserver(() => {
            if (!timer) timer = setTimeout(inspect, 400);
        });
        observer.observe(document, {childList: true, subtree: true, attributes: true,
            attributeFilter: ["action", "formaction", "form", "type", "autocomplete", "id", "href", "http-equiv", "src", "srcdoc"]});
        inspect();
    }
    document.addEventListener("load", event => {
        if (enabled && observer && event.target?.tagName === "IFRAME" && !timer)
            timer = setTimeout(inspect, 400);
    }, true);
    window.addEventListener("load", () => {
        if (enabled && observer) inspect();
    }, {once: true});
    const ready = chrome.storage.local.get("detectorSettings").then(data => configure(data.detectorSettings));
    chrome.runtime.onMessage.addListener((message, sender, reply) => {
        if (message.action !== "readFormSignals") return false;
        ready.then(() => {
            if (!enabled || message.url !== location.href) {
                reply({state: "unavailable"});
                return;
            }
            const result = signals();
            if (lastUrl === location.href && ["unsafe", "sensitive"].includes(lastState)) {
                result.sensitive = true;
                result.unsafe ||= lastState === "unsafe";
                result.checked = false;
            }
            reply(result);
        }).catch(() => reply({state: "unavailable"}));
        return true;
    });
    chrome.storage.onChanged.addListener((changes, area) => {
        if (area === "local" && changes.detectorSettings) configure(changes.detectorSettings.newValue);
    });

})();
