/**
 * Security Copilot frontend.
 *
 * Talks to the FastAPI backend's `/reports` endpoint (same origin) to
 * analyze a scan file and render a prioritized remediation report. Also
 * supports re-requesting the report as Markdown/HTML/JSON for download.
 */

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"];
const SEVERITY_LABELS = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
  unknown: "Unknown",
};

const form = document.getElementById("analyze-form");
const fileInput = document.getElementById("file");
const scannerSelect = document.getElementById("scanner");
const statusEl = document.getElementById("status");
const analyzeBtn = document.getElementById("analyze-btn");

const resultsEl = document.getElementById("results");
const reportMetaEl = document.getElementById("report-meta");
const severitySummaryEl = document.getElementById("severity-summary");
const prioritySummaryEl = document.getElementById("priority-summary");
const findingsEl = document.getElementById("findings");

let lastFile = null;
let lastScanner = null;

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!fileInput.files.length) {
    setStatus("Choose a file, or click one of the sample buttons below.", true);
    return;
  }
  await analyze(fileInput.files[0], scannerSelect.value);
});

document.querySelectorAll("[data-sample]").forEach((button) => {
  button.addEventListener("click", async () => {
    const sampleName = button.dataset.sample;
    const scanner = button.dataset.scanner;
    setStatus(`Loading sample "${sampleName}"...`);
    try {
      const response = await fetch(`/samples/${sampleName}`);
      if (!response.ok) {
        throw new Error(`Could not load sample "${sampleName}" (HTTP ${response.status}).`);
      }
      const blob = await response.blob();
      const file = new File([blob], sampleName, { type: blob.type });
      scannerSelect.value = scanner;
      await analyze(file, scanner);
    } catch (err) {
      setStatus(err.message, true);
    }
  });
});

document.querySelectorAll("[data-format]").forEach((button) => {
  button.addEventListener("click", () => downloadReport(button.dataset.format));
});

async function analyze(file, scanner) {
  lastFile = file;
  lastScanner = scanner;

  analyzeBtn.disabled = true;
  resultsEl.hidden = true;
  setStatus("Analyzing... AI enrichment can take a few seconds per finding.");

  try {
    const response = await requestReport(file, scanner, "json");
    const summary = await response.json();
    renderReport(summary);
    setStatus(`Done. ${summary.metadata.total_findings} finding(s) enriched.`);
  } catch (err) {
    setStatus(err.message, true);
  } finally {
    analyzeBtn.disabled = false;
  }
}

async function downloadReport(format) {
  if (!lastFile || !lastScanner) {
    setStatus("Analyze a scan first.", true);
    return;
  }

  setStatus(`Generating ${format} report...`);
  try {
    const response = await requestReport(lastFile, lastScanner, format);
    const blob = await response.blob();
    const extension = format === "markdown" ? "md" : format;
    triggerDownload(blob, `security-copilot-report.${extension}`);
    setStatus("");
  } catch (err) {
    setStatus(err.message, true);
  }
}

async function requestReport(file, scanner, format) {
  const formData = new FormData();
  formData.append("file", file, file.name);

  const params = new URLSearchParams({ scanner, format });
  const response = await fetch(`/reports?${params.toString()}`, {
    method: "POST",
    body: formData,
  });

  if (!response.ok) {
    const detail = await safeErrorDetail(response);
    throw new Error(detail || `Request failed (HTTP ${response.status}).`);
  }
  return response;
}

async function safeErrorDetail(response) {
  try {
    const data = await response.json();
    return data.detail;
  } catch {
    return null;
  }
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

function setStatus(message, isError = false) {
  statusEl.textContent = message;
  statusEl.classList.toggle("error", Boolean(isError));
}

function renderReport(summary) {
  resultsEl.hidden = false;
  renderMeta(summary.metadata);
  renderSummaryBadges(severitySummaryEl, SEVERITY_ORDER, SEVERITY_LABELS, summary.summary.by_severity, "severity");
  renderPriorityBadges(summary.summary.by_business_priority);
  renderFindings(summary.findings);
}

function renderMeta(metadata) {
  reportMetaEl.innerHTML = "";
  const rows = [
    ["Generated", metadata.generated_at],
    ["Source file(s)", metadata.source_files.join(", ") || "n/a"],
    ["Scanner(s)", metadata.scanners.join(", ") || "n/a"],
    ["Total findings", String(metadata.total_findings)],
  ];
  for (const [label, value] of rows) {
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.textContent = value;
    reportMetaEl.append(dt, dd);
  }
}

function renderSummaryBadges(container, order, labels, counts, classPrefix) {
  container.innerHTML = "";
  for (const key of order) {
    const count = counts[key] ?? 0;
    if (!count) continue;
    container.appendChild(makeBadge(`${labels[key]}: ${count}`, `${classPrefix}-${key}`));
  }
}

function renderPriorityBadges(counts) {
  prioritySummaryEl.innerHTML = "";
  for (const [priority, count] of Object.entries(counts)) {
    if (!count) continue;
    prioritySummaryEl.appendChild(makeBadge(`${priority}: ${count}`, `priority-${priorityClass(priority)}`));
  }
}

function priorityClass(priority) {
  const match = priority.match(/^P(\d)/);
  return match ? `p${match[1]}` : "p3";
}

function makeBadge(text, className) {
  const span = document.createElement("span");
  span.className = `badge ${className}`;
  span.textContent = text;
  return span;
}

function renderFindings(findings) {
  findingsEl.innerHTML = "";

  if (!findings.length) {
    const empty = document.createElement("p");
    empty.textContent = "No findings to report.";
    findingsEl.appendChild(empty);
    return;
  }

  const grouped = {};
  for (const finding of findings) {
    const key = finding.severity;
    if (!grouped[key]) grouped[key] = [];
    grouped[key].push(finding);
  }

  for (const severity of SEVERITY_ORDER) {
    const items = grouped[severity];
    if (!items || !items.length) continue;

    const section = document.createElement("section");
    section.className = "severity-group";

    const heading = document.createElement("h3");
    heading.className = `severity-heading severity-${severity}`;
    heading.textContent = `${SEVERITY_LABELS[severity]} (${items.length})`;
    section.appendChild(heading);

    for (const finding of items) {
      section.appendChild(renderFinding(finding));
    }
    findingsEl.appendChild(section);
  }
}

function renderFinding(finding) {
  const details = document.createElement("details");
  details.className = `finding severity-border-${finding.severity}`;

  const summaryEl = document.createElement("summary");

  const title = document.createElement("span");
  title.className = "finding-title";
  title.textContent = finding.title;

  const priorityBadge = makeBadge(finding.business_priority, `priority-${priorityClass(finding.business_priority)}`);

  summaryEl.append(title, priorityBadge);
  details.appendChild(summaryEl);

  const body = document.createElement("div");
  body.className = "finding-body";

  const facts = document.createElement("dl");
  facts.className = "facts";
  appendFact(facts, "Asset", finding.asset);
  appendFact(facts, "CVE IDs", finding.cve_ids && finding.cve_ids.length ? finding.cve_ids.join(", ") : null);
  appendFact(facts, "CVSS score", finding.cvss_score ?? null);
  appendFact(
    facts,
    "Package",
    finding.package
      ? `${finding.package} (installed: ${finding.installed_version ?? "n/a"}, fixed: ${finding.fixed_version ?? "n/a"})`
      : null
  );
  appendFact(facts, "Source scanner", finding.source_scanner);
  appendFact(facts, "Enrichment source", finding.enrichment_source);
  body.appendChild(facts);

  const explanation = document.createElement("p");
  explanation.innerHTML = `<strong>Risk explanation:</strong> `;
  explanation.appendChild(document.createTextNode(finding.risk_explanation || "n/a"));
  body.appendChild(explanation);

  if (finding.priority_rationale) {
    const rationale = document.createElement("p");
    rationale.className = "rationale";
    rationale.innerHTML = `<strong>Priority rationale:</strong> `;
    rationale.appendChild(document.createTextNode(finding.priority_rationale));
    body.appendChild(rationale);
  }

  if (finding.remediation_steps && finding.remediation_steps.length) {
    const remHeading = document.createElement("p");
    remHeading.innerHTML = "<strong>Remediation steps</strong>";
    body.appendChild(remHeading);

    const ol = document.createElement("ol");
    for (const step of finding.remediation_steps) {
      const li = document.createElement("li");
      li.textContent = step;
      ol.appendChild(li);
    }
    body.appendChild(ol);
  }

  if (finding.references && finding.references.length) {
    const refHeading = document.createElement("p");
    refHeading.innerHTML = "<strong>References</strong>";
    body.appendChild(refHeading);

    const ul = document.createElement("ul");
    for (const ref of finding.references) {
      const li = document.createElement("li");
      const a = document.createElement("a");
      a.href = ref;
      a.textContent = ref;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      li.appendChild(a);
      ul.appendChild(li);
    }
    body.appendChild(ul);
  }

  details.appendChild(body);
  return details;
}

function appendFact(dl, label, value) {
  if (value === null || value === undefined || value === "") return;
  const dt = document.createElement("dt");
  dt.textContent = label;
  const dd = document.createElement("dd");
  dd.textContent = String(value);
  dl.append(dt, dd);
}
