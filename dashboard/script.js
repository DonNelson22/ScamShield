const form = document.getElementById("scanForm");
const input = document.getElementById("urlInput");
const button = document.getElementById("scanButton");
const message = document.getElementById("message");
const result = document.getElementById("result");

const historyList = document.getElementById("historyList");
const totalScans = document.getElementById("totalScans");
const suspiciousScans = document.getElementById("suspiciousScans");

let scanHistory = [];

try {
    scanHistory = JSON.parse(
        localStorage.getItem("scamshield_history") || "[]"
    );

    if (!Array.isArray(scanHistory)) scanHistory = [];
} catch {
    scanHistory = [];
}

function updateHistory() {
    totalScans.textContent = scanHistory.length;

    suspiciousScans.textContent =
        scanHistory.filter(item => item.risk === "Suspicious").length;

    historyList.replaceChildren();

    if (scanHistory.length === 0) {
        historyList.textContent = "No scans yet.";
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

function saveScan(data) {
    scanHistory.unshift({
        url: data.url,
        risk: data.risk,
        time: new Date().toLocaleString()
    });

    scanHistory = scanHistory.slice(0, 20);

    localStorage.setItem(
        "scamshield_history",
        JSON.stringify(scanHistory)
    );

    updateHistory();
}

form.addEventListener("submit", async event => {
    event.preventDefault();

    const url = input.value.trim();

    if (!url) return;

    button.disabled = true;
    button.textContent = "Analyzing...";
    message.textContent = "Analyzing URL...";
    result.classList.add("hidden");

    try {
        const response = await fetch(
            "http://127.0.0.1:8081/analyze",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({ url })
            }
        );

        const data = await response.json();

        if (!response.ok || data.error) {
            throw new Error(data.detail || data.error || "Analysis failed");
        }

        result.replaceChildren();

        const heading = document.createElement("h3");
        heading.textContent = `Assessment: ${data.risk}`;
        result.appendChild(heading);

        const details = [
            ["URL", data.url],
            ["Domain", data.domain],
            ["ML Prediction", data.ml_prediction],
            [
                "Phishing Probability",
                `${(data.phishing_probability * 100).toFixed(2)}%`
            ],
            ["Risk Points", data.risk_points]
        ];

        details.forEach(([label, value]) => {
            const paragraph = document.createElement("p");
            paragraph.textContent = `${label}: ${value}`;
            result.appendChild(paragraph);
        });

        const notice = document.createElement("p");
        notice.textContent = data.notice ||
            "Experimental assessment only.";

        result.appendChild(notice);
        result.classList.remove("hidden");

        message.textContent = "Analysis completed.";

        saveScan(data);

    } catch (error) {
        message.textContent =
            `Error: ${error.message}. Check backend connection.`;
    } finally {
        button.disabled = false;
        button.textContent = "Analyze URL";
    }
});

function clearHistory() {
    scanHistory = [];

    localStorage.removeItem("scamshield_history");

    updateHistory();
}

document.getElementById("clearHistory")
    .addEventListener("click", clearHistory);

updateHistory();

const messageForm = document.getElementById("messageForm");
const messageInput = document.getElementById("messageInput");
const messageButton = document.getElementById("messageButton");
const messageStatus = document.getElementById("messageStatus");
const messageResult = document.getElementById("messageResult");

messageForm.addEventListener("submit", async (event) => {
    event.preventDefault();

    const message = messageInput.value.trim();

    if (!message) return;

    messageButton.disabled = true;
    messageButton.textContent = "Analyzing...";
    messageStatus.textContent = "Checking message...";
    messageResult.classList.add("hidden");

    try {
        const response = await fetch(
            "http://127.0.0.1:8081/analyze-message",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({ message })
            }
        );

        const data = await response.json();

        if (!response.ok || data.error) {
            throw new Error(data.detail || data.error || "Analysis failed");
        }

        messageResult.replaceChildren();

        const heading = document.createElement("h3");

messageResult.replaceChildren();

const heading = document.createElement("h3");
heading.textContent = "Final Assessment: " + data.final_risk;
messageResult.appendChild(heading);

const details = [
    ["Rule-Based Risk", data.rule_based_risk],
    ["Rule-Based Points", data.rule_based_points],
    ["ML Prediction", data.ml_prediction],
    ["ML Confidence", (data.ml_confidence * 100).toFixed(2) + "%"]
];

// Display extracted URLs
const urlHeading = document.createElement("h4");
urlHeading.textContent = "Extracted URL Analysis";
messageResult.appendChild(urlHeading);

if (data.url_analysis.length === 0) {
    const noUrl = document.createElement("p");
    noUrl.textContent = "No URLs found in this message.";
    messageResult.appendChild(noUrl);
} else {
    data.url_analysis.forEach(item => {
        const urlDetails = document.createElement("div");

        const url = document.createElement("p");
        url.textContent = "URL: " + item.url;
        urlDetails.appendChild(url);

        const risk = document.createElement("p");
        risk.textContent = "URL Risk: " + item.risk;
        urlDetails.appendChild(risk);

        if (item.ml_prediction) {
            const prediction = document.createElement("p");
            prediction.textContent =
                "URL ML Prediction: " + item.ml_prediction;
            urlDetails.appendChild(prediction);
        }

        if (typeof item.phishing_probability === "number") {
            const probability = document.createElement("p");
            probability.textContent =
                "Phishing Probability: " +
                (item.phishing_probability * 100).toFixed(2) + "%";
            urlDetails.appendChild(probability);
        }

        messageResult.appendChild(urlDetails);
    });
}


details.forEach(([label, value]) => {
    const paragraph = document.createElement("p");
    paragraph.textContent = `${label}: ${value}`;
    messageResult.appendChild(paragraph);
});

const indicatorHeading = document.createElement("h4");
indicatorHeading.textContent = "Detected Indicators";
messageResult.appendChild(indicatorHeading);

const list = document.createElement("ul");

data.detected_indicators.forEach(indicator => {
    const item = document.createElement("li");
    item.textContent = indicator;
    list.appendChild(item);
});

messageResult.appendChild(list);

const notice = document.createElement("p");
notice.textContent = data.notice;
messageResult.appendChild(notice);

messageResult.classList.remove("hidden");
messageStatus.textContent = "Analysis completed.";
        messageResult.appendChild(heading);

        const points = document.createElement("p");
        points.textContent = "Risk Points: " + data.risk_points;
        messageResult.appendChild(points);

        const indicatorHeading = document.createElement("h4");
        indicatorHeading.textContent = "Detected Indicators";
        messageResult.appendChild(indicatorHeading);

        const list = document.createElement("ul");

        data.detected_indicators.forEach(indicator => {
            const item = document.createElement("li");
            item.textContent = indicator;
            list.appendChild(item);
        });

        messageResult.appendChild(list);

        const notice = document.createElement("p");
        notice.textContent = data.notice;
        messageResult.appendChild(notice);

        messageResult.classList.remove("hidden");
        messageStatus.textContent = "Analysis completed.";

    } catch (error) {
        messageStatus.textContent = "Error: " + error.message;
    } finally {
        messageButton.disabled = false;
        messageButton.textContent = "Analyze Message";
    }
});
