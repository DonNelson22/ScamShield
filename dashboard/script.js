
const API_URL = "http://127.0.0.1:8081";

// URL scanner elements
const form = document.getElementById("scanForm");
const input = document.getElementById("urlInput");
const button = document.getElementById("scanButton");
const message = document.getElementById("message");
const result = document.getElementById("result");

// URL history elements
const historyList = document.getElementById("historyList");
const totalScans = document.getElementById("totalScans");
const suspiciousScans = document.getElementById("suspiciousScans");

// Message scanner elements
const messageForm = document.getElementById("messageForm");
const messageInput = document.getElementById("messageInput");
const messageButton = document.getElementById("messageButton");
const messageStatus = document.getElementById("messageStatus");
const messageResult = document.getElementById("messageResult");

// Message history elements
const messageHistoryList = document.getElementById("messageHistoryList");
const totalMessageScans = document.getElementById("totalMessageScans");
const suspiciousMessageScans = document.getElementById("suspiciousMessageScans");

function loadHistory(key) {
    try {
        const history = JSON.parse(localStorage.getItem(key) || "[]");
        return Array.isArray(history) ? history : [];
    } catch {
        return [];
    }
}

let scanHistory = loadHistory("scamshield_history");
let messageHistory = loadHistory("scamshield_message_history");

function saveHistory(key, history) {
    try {
        localStorage.setItem(key, JSON.stringify(history));
    } catch {
        console.warn("Unable to save scan history.");
    }
}

// ---------------- URL HISTORY ----------------

function updateHistory() {
    totalScans.textContent = scanHistory.length;

    suspiciousScans.textContent =
        scanHistory.filter(item => item.risk === "Suspicious").length;

    historyList.replaceChildren();

    if (scanHistory.length === 0) {
        historyList.textContent = "No URL scans yet.";
        return;
    }

    scanHistory.forEach(item => {
        const entry = document.createElement("div");
        entry.className = "history-entry";

        const url = document.createElement("p");
        url.textContent = item.url;

        const details = document.createElement("small");
        details.textContent = `${item.risk} · ${item.time}`;

        entry.append(url, details);
        historyList.appendChild(entry);
    });
}

function saveURLScan(data) {
    scanHistory.unshift({
        url: data.url,
        risk: data.risk,
        time: new Date().toLocaleString()
    });

    scanHistory = scanHistory.slice(0, 20);
    saveHistory("scamshield_history", scanHistory);
    updateHistory();
}

function clearHistory() {
    scanHistory = [];
    localStorage.removeItem("scamshield_history");
    updateHistory();
}

document.getElementById("clearHistory")
    .addEventListener("click", clearHistory);

// ---------------- URL SCANNER ----------------

form.addEventListener("submit", async event => {
    event.preventDefault();

    const url = input.value.trim();
    if (!url) return;

    button.disabled = true;
    button.textContent = "Analyzing...";
    message.textContent = "Analyzing URL...";
    result.classList.add("hidden");

    try {
        const response = await fetch(`${API_URL}/analyze`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Analysis failed");
        }

        result.replaceChildren();

        const heading = document.createElement("h3");
        heading.textContent = `Assessment: ${data.risk}`;
        result.appendChild(heading);

        const details = [
            ["URL", data.url],
            ["Domain", data.domain],
            ["ML Prediction", data.ml_prediction],
            ["Phishing Probability",
                `${(data.phishing_probability * 100).toFixed(2)}%`],
            ["Risk Points", data.risk_points]
        ];

        details.forEach(([label, value]) => {
            const p = document.createElement("p");
            p.textContent = `${label}: ${value ?? "N/A"}`;
            result.appendChild(p);
        });

        const notice = document.createElement("p");
        notice.textContent = data.notice || "Experimental assessment only.";
        result.appendChild(notice);

        result.classList.remove("hidden");
        message.textContent = "Analysis completed.";

        saveURLScan(data);

    } catch (error) {
        message.textContent = `Error: ${error.message}`;
    } finally {
        button.disabled = false;
        button.textContent = "Analyze URL";
    }
});

// ---------------- MESSAGE HISTORY ----------------

function updateMessageHistory() {
    totalMessageScans.textContent = messageHistory.length;

    suspiciousMessageScans.textContent =
        messageHistory.filter(item =>
            item.risk === "High Suspicion" ||
            item.risk === "Needs Caution"
        ).length;

    messageHistoryList.replaceChildren();

    if (messageHistory.length === 0) {
        messageHistoryList.textContent = "No message scans yet.";
        return;
    }

    messageHistory.forEach(item => {
        const entry = document.createElement("div");
        entry.className = "history-entry";

        const text = document.createElement("p");
        text.textContent = item.message;

        const details = document.createElement("small");
        details.textContent = `${item.risk} · ${item.time}`;

        entry.append(text, details);
        messageHistoryList.appendChild(entry);
    });
}

function saveMessageScan(text, data) {
    messageHistory.unshift({
        message: text.slice(0, 250),
        risk: data.final_risk,
        time: new Date().toLocaleString()
    });

    messageHistory = messageHistory.slice(0, 20);

    saveHistory("scamshield_message_history", messageHistory);
    updateMessageHistory();
}

function clearMessageHistory() {
    messageHistory = [];
    localStorage.removeItem("scamshield_message_history");
    updateMessageHistory();
}

// ---------------- MESSAGE SCANNER ----------------

messageForm.addEventListener("submit", async event => {
    event.preventDefault();

    const text = messageInput.value.trim();
    if (!text) return;

    messageButton.disabled = true;
    messageButton.textContent = "Analyzing...";
    messageStatus.textContent = "Checking message...";
    messageResult.classList.add("hidden");

    try {
        const response = await fetch(`${API_URL}/analyze-message`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ message: text })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Analysis failed");
        }

        messageResult.replaceChildren();

        const heading = document.createElement("h3");
        heading.textContent = `Final Assessment: ${data.final_risk}`;
        messageResult.appendChild(heading);

        const details = [
            ["Rule-Based Risk", data.rule_based_risk],
            ["Rule-Based Points", data.rule_based_points],
            ["ML Prediction", data.ml_prediction],
            ["ML Confidence",
                `${(data.ml_confidence * 100).toFixed(2)}%`]
        ];

        details.forEach(([label, value]) => {
            const p = document.createElement("p");
            p.textContent = `${label}: ${value ?? "N/A"}`;
            messageResult.appendChild(p);
        });

        const indicatorHeading = document.createElement("h4");
        indicatorHeading.textContent = "Detected Indicators";
        messageResult.appendChild(indicatorHeading);

        const list = document.createElement("ul");

        (data.detected_indicators || []).forEach(indicator => {
            const item = document.createElement("li");
            item.textContent = indicator;
            list.appendChild(item);
        });

        messageResult.appendChild(list);

        const urlHeading = document.createElement("h4");
        urlHeading.textContent = "Extracted URL Analysis";
        messageResult.appendChild(urlHeading);

        const urlAnalysis = data.url_analysis || [];

        if (urlAnalysis.length === 0) {
            const p = document.createElement("p");
            p.textContent = "No URLs found in this message.";
            messageResult.appendChild(p);
        } else {
            urlAnalysis.forEach(item => {
                const details = document.createElement("div");

                const p = document.createElement("p");
                p.textContent = `URL: ${item.url}`;

                const risk = document.createElement("p");
                risk.textContent = `URL Risk: ${item.risk}`;

                details.append(p, risk);
                messageResult.appendChild(details);
            });
        }

        const notice = document.createElement("p");
        notice.textContent = data.notice ||
            "Experimental assessment. No result guarantees safety.";

        messageResult.appendChild(notice);

        messageResult.classList.remove("hidden");
        messageStatus.textContent = "Analysis completed.";

        saveMessageScan(text, data);

    } catch (error) {
        messageStatus.textContent = `Error: ${error.message}`;
    } finally {
        messageButton.disabled = false;
        messageButton.textContent = "Analyze Message";
    }
});

// ---------------- INITIALIZE ----------------

document.getElementById("clearMessageHistory")
    .addEventListener("click", clearMessageHistory);

updateHistory();
updateMessageHistory();
