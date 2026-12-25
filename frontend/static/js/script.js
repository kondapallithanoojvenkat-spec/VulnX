"use strict";

const scanForm = document.getElementById("scanForm");
const scanButton = document.getElementById("scanButton");
const scanMessage = document.getElementById("scanMessage");


function collectFindings(data) {

    const findings = [];

    const modules = [
        data.header_analysis,
        data.cookie_analysis,
        data.information_disclosure
    ];

    for (const module of modules) {

        if (module && Array.isArray(module.findings)) {
            findings.push(...module.findings);
        }

    }

    const ssl = data.ssl_analysis;

    if (ssl && ssl.severity) {

        findings.push({
            issue: ssl.status || "SSL/TLS Configuration",
            severity: ssl.severity,
            recommendation:
                ssl.recommendation ||
                "Review the SSL/TLS configuration."
        });

    }

    return findings;

}


function setText(id, value) {

    const element = document.getElementById(id);

    if (element) {
        element.textContent = value;
    }

}


function displayResults(data) {

    const risk = data.risk_assessment;

    if (!risk) {
        throw new Error("Risk assessment data is missing.");
    }

    setText("riskScore", risk.risk_score ?? "--");
    setText("riskLevel", risk.risk_level ?? "Unknown");
    setText("totalFindings", risk.total_findings ?? 0);

    const counts = risk.severity_counts || {};

    setText("criticalCount", counts.Critical ?? 0);
    setText("highCount", counts.High ?? 0);
    setText("mediumCount", counts.Medium ?? 0);
    setText("lowCount", counts.Low ?? 0);
    setText("infoCount", counts.Informational ?? 0);

    displayFindings(collectFindings(data));

    displayRecommendations(
        Array.isArray(risk.recommendations)
            ? risk.recommendations
            : []
    );

}


function displayFindings(findings) {

    const table = document.getElementById("findingsTable");

    if (!table) {
        return;
    }

    table.replaceChildren();

    if (findings.length === 0) {

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 3;
        cell.textContent = "No findings detected.";

        row.appendChild(cell);
        table.appendChild(row);

        return;

    }

    for (const finding of findings) {

        const row = document.createElement("tr");

        const issue = document.createElement("td");
        issue.textContent = finding.issue || "Unknown issue";

        const severity = document.createElement("td");
        severity.textContent = finding.severity || "Unknown";

        const recommendation = document.createElement("td");

        recommendation.textContent =
            finding.recommendation ||
            "No recommendation available";

        row.append(issue, severity, recommendation);

        table.appendChild(row);

    }

}


function displayRecommendations(recommendations) {

    const list = document.getElementById("recommendationsList");

    if (!list) {
        return;
    }

    list.replaceChildren();

    if (recommendations.length === 0) {

        const item = document.createElement("li");

        item.textContent = "No recommendations available.";

        list.appendChild(item);

        return;

    }

    for (const recommendation of recommendations) {

        const item = document.createElement("li");

        item.textContent =
            typeof recommendation === "string"
                ? recommendation
                : String(recommendation);

        list.appendChild(item);

    }

}


// Original local scanning functionality
if (scanForm && scanButton && scanMessage) {

    scanForm.addEventListener("submit", async function (event) {

        event.preventDefault();

        const targetInput = document.getElementById("targetUrl");

        if (!targetInput) {
            return;
        }

        const target = targetInput.value.trim();

        if (!target) {
            scanMessage.textContent = "Enter a target URL.";
            return;
        }

        scanButton.disabled = true;
        scanButton.textContent = "Scanning...";
        scanMessage.textContent = "Assessment in progress.";

        try {

            const response = await fetch("/api/scan", {

                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({ target })

            });

            const data = await response.json();

            if (!response.ok) {

                throw new Error(
                    data.error || "Unable to complete scan."
                );

            }

            displayResults(data);

            scanMessage.textContent = "Assessment completed.";

        } catch (error) {

            scanMessage.textContent =
                error.message || "An unexpected error occurred.";

        } finally {

            scanButton.disabled = false;
            scanButton.textContent = "Start Scan";

        }

    });

}