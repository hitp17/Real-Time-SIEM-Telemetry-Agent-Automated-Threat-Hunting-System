// =========================================================
// REAL-TIME SOC ALERT POPUP LOGIC & AUDIO NOTIFICATION
// =========================================================
const seenAlertIds = new Set();
let currentAlertData = null;
const pendingControlRequests = new Set();

// 14-Stage Tactic to DOM ID Mapping
const TACTIC_MAP = {
    "Reconnaissance": "stage-reconnaissance",
    "Resource Development": "stage-resource-development",
    "Initial Access": "stage-initial-access",
    "Execution": "stage-execution",
    "Persistence": "stage-persistence",
    "Privilege Escalation": "stage-privilege-escalation",
    "Defense Evasion": "stage-defense-evasion",
    "Credential Access": "stage-credential-access",
    "Discovery": "stage-discovery",
    "Lateral Movement": "stage-lateral-movement",
    "Collection": "stage-collection",
    "Command and Control": "stage-command-and-control",
    "Exfiltration": "stage-exfiltration",
    "Impact": "stage-impact"
};

// =========================================================
// TAB & VIEW NAVIGATION MANAGER (SPLUNK / WAZUH STYLE)
// =========================================================
// =========================================================
// TAB & VIEW NAVIGATION MANAGER (EXPOSED TO WINDOW)
// =========================================================
window.switchView = function(viewId) {
    console.log("[NAV] Switching to view:", viewId);

    // 1. Hide all tab view sections
    const tabs = document.querySelectorAll(".tab-content");
    tabs.forEach(tab => {
        tab.classList.add("hidden");
    });

    // 2. Remove active styling on sidebar items
    const navItems = document.querySelectorAll(".nav-item");
    navItems.forEach(item => {
        item.classList.remove("active");
    });

    // 3. Show selected tab view
    const targetTab = document.getElementById(viewId);
    if (targetTab) {
        targetTab.classList.remove("hidden");
    } else {
        console.warn("[NAV] Target view section not found:", viewId);
    }

    // 4. Highlight active sidebar button
    const targetNav = document.getElementById(`nav-${viewId}`);
    if (targetNav) {
        targetNav.classList.add("active");
    }
};


// =========================================================
// DASHBOARD PANEL NAVIGATION
// =========================================================

// Navigate from a dashboard KPI panel to the relevant view.
window.navigateToPanel = function(viewId, options = {}) {
    window.switchView(viewId);

    // Only load logs when navigating to the Log Explorer.
    if (viewId !== "explorer-view") {
        return;
    }

    // Clear existing filters before loading new results.
    if (typeof clearLogFilters === "function") {
        clearLogFilters();
    }

    // Show only suspicious events when requested.
    if (options.suspicious === true) {
        if (typeof showSuspiciousLogs === "function") {
            showSuspiciousLogs();
        }
        return;
    }

    // Reset pagination and load the logs.
    logPage = 0;

    if (typeof loadLogExplorer === "function") {
        loadLogExplorer();
    }
};


// Open the Log Explorer filtered by a MITRE technique.
window.openMitreStage = function(techniqueId) {
    window.switchView("explorer-view");

    // Clear previous filters.
    if (typeof clearLogFilters === "function") {
        clearLogFilters();
    }

    // Apply the selected MITRE technique.
    const mitreFilter = document.getElementById("filterMitre");

    if (mitreFilter) {
        mitreFilter.value = techniqueId;
    }

    // Start from the first page.
    logPage = 0;

    // Load matching events.
    if (typeof loadLogExplorer === "function") {
        loadLogExplorer();
    }
};

window.toggleSidebar = function() {
    const sidebar = document.getElementById("sidebarNav");
    if (sidebar) {
        sidebar.classList.toggle("hidden");
    }
};

function playAlertTone() {
    try {
        const audioCtx = new (window.AudioContext || window.webkitAudioContext)();
        const osc = audioCtx.createOscillator();
        const gain = audioCtx.createGain();
        osc.type = "sawtooth";
        osc.frequency.setValueAtTime(650, audioCtx.currentTime);
        osc.frequency.exponentialRampToValueAtTime(320, audioCtx.currentTime + 0.35);
        gain.gain.setValueAtTime(0.25, audioCtx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.01, audioCtx.currentTime + 0.35);
        osc.connect(gain);
        gain.connect(audioCtx.destination);
        osc.start();
        osc.stop(audioCtx.currentTime + 0.35);
    } catch (e) {}
}

function triggerSocAlertModal(event) {
    currentAlertData = event;
    playAlertTone();

    document.getElementById("alertHost").innerText = event.computer || event.host || "Unknown Host";
    document.getElementById("alertAgentId").innerText = event.agent_id || "N/A";
    document.getElementById("alertEventId").innerText = `${event.event_id || "N/A"} (${event.channel || "Security"})`;
    document.getElementById("alertTimestamp").innerText = formatToIST(event.event_timestamp || event.timestamp);
    
    document.getElementById("alertMitreTactic").innerText = event.mitre_tactic || "Initial Access / Execution";
    document.getElementById("alertMitreTechnique").innerText = event.mitre_technique_id 
        ? `${event.mitre_technique_id} - ${event.mitre_technique_name || ""}` 
        : "T1110 - Brute Force";

    document.getElementById("alertAnalysisReason").innerText = event.analysis_reason || "Suspicious anomaly detected by SOC ML detection model.";
    document.getElementById("alertRawMessage").innerText = event.raw_message || "No raw telemetry provided.";

    const sevBadge = document.getElementById("alertSeverityBadge");
    const severity = (event.severity || "CRITICAL").toUpperCase();
    sevBadge.innerText = severity;
    if (severity === "HIGH") {
        sevBadge.className = "px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-amber-600 text-white uppercase tracking-wider";
    } else {
        sevBadge.className = "px-2.5 py-0.5 rounded text-[11px] font-mono font-bold bg-rose-600 text-white uppercase tracking-wider";
    }

    const modal = document.getElementById("socAlertModal");
    const card = document.getElementById("socAlertModalCard");
    modal.classList.remove("hidden");
    setTimeout(() => {
        card.classList.remove("scale-95");
        card.classList.add("scale-100");
    }, 10);
}

function dismissAlertModal() {
    const modal = document.getElementById("socAlertModal");
    const card = document.getElementById("socAlertModalCard");
    card.classList.remove("scale-100");
    card.classList.add("scale-95");
    setTimeout(() => {
        modal.classList.add("hidden");
    }, 200);

    // Refresh history so the dismissed alert is visibly tracked in the ledger
    fetchAndRenderAlertHistory();
}

function copyAlertDetails() {
    if (!currentAlertData) return;
    const text = `[SOC ALERT]\nHost: ${currentAlertData.computer || currentAlertData.host}\nEvent ID: ${currentAlertData.event_id}\nSeverity: ${currentAlertData.severity}\nReason: ${currentAlertData.analysis_reason}\nMITRE: ${currentAlertData.mitre_technique_id || "N/A"}\nTimestamp: ${currentAlertData.event_timestamp || currentAlertData.timestamp}`;
    navigator.clipboard.writeText(text);
    alert("Alert details copied to clipboard!");
}

// =========================================================
// ENROLLMENT & APPROVAL CONTROLLERS
// =========================================================
function openEnrollModal() {
    document.getElementById("enrollModal").classList.remove("hidden");
    document.getElementById("enrollResult").classList.add("hidden");
}

function closeEnrollModal() {
    document.getElementById("enrollModal").classList.add("hidden");
}

async function submitEnrollToken() {
    const hostnameInput = document.getElementById("enrollHostname");
    const osInput = document.getElementById("enrollOs");
    const hostname = hostnameInput ? hostnameInput.value.trim() : "";
    const os_info = osInput ? osInput.value : "Windows";

    if (!hostname) {
        alert("Please enter a target Hostname");
        return;
    }

    try {
        const res = await fetch("/api/v1/agents/generate-token", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ hostname, os_info })
        });

        if (!res.ok) {
            const errData = await res.text();
            throw new Error(`Server returned ${res.status}: ${errData}`);
        }

        const data = await res.json();
        const resultBox = document.getElementById("enrollResult");
        const tokenDisplay = document.getElementById("tokenDisplay");
        if (resultBox && tokenDisplay) {
            resultBox.classList.remove("hidden");
            tokenDisplay.innerText = data.enrollment_token;
        }

        fetchAndRenderNodeManager();
    } catch (err) {
        alert("Failed to generate token: " + err.message);
    }
}

// =========================================================
// NODE FLEET MANAGER (INDEPENDENT CONNECTION VS COLLECTION)
// =========================================================
async function fetchAndRenderNodeManager() {
    try {
        const res = await fetch("/api/v1/agents/");
        if (!res.ok) return;
        const agents = await res.json();

        let acceptedCount = 0;
        let pendingCount = 0;
        let rejectedCount = 0;

        const tbody = document.getElementById("nodeManagerTableBody");
        if (!tbody) return;

        if (!agents || agents.length === 0) {
            tbody.innerHTML = `<tr><td colspan="9" class="py-4 text-center text-slate-500 font-mono">No agent nodes enrolled yet.</td></tr>`;
            document.getElementById("badgeAcceptedCount").innerText = "0";
            document.getElementById("badgePendingCount").innerText = "0";
            document.getElementById("badgeRejectedCount").innerText = "0";
            return;
        }

        tbody.innerHTML = agents.map(ag => {
            const status = (ag.approval_status || "PENDING").toUpperCase();
            if (status === "APPROVED") acceptedCount++;
            else if (status === "REJECTED") rejectedCount++;
            else pendingCount++;

            // 1. Approval Badge
            let statusBadge = `<span class="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-900/60 border border-amber-600/50 text-amber-300">PENDING</span>`;
            if (status === "APPROVED") {
                statusBadge = `<span class="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-900/60 border border-emerald-600/50 text-emerald-300">ACCEPTED</span>`;
            } else if (status === "REJECTED") {
                statusBadge = `<span class="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-900/60 border border-rose-600/50 text-rose-300">REJECTED</span>`;
            }

            // 2. Separate Connection Badge (Health/Transport)
            let connectionBadge = `
                <span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 border border-slate-700 text-slate-400">
                    <span class="w-1.5 h-1.5 rounded-full bg-slate-500"></span>
                    Disconnected
                </span>
            `;
            if (ag.is_connected) {
                connectionBadge = `
                    <span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-950/80 border border-emerald-500/50 text-emerald-300">
                        <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
                        Connected
                    </span>
                `;
            }

            // 3. Dynamic Log Collection Badge (Rules 1 & 2 Applied)
            let collectionBadge = `<span class="text-slate-600 text-[10px] font-bold">Idle</span>`;
            
            if (status === "APPROVED") {
                if (!ag.is_connected) {
                    // Rule 1: If Disconnected, Log Collection MUST show Stopped
                    collectionBadge = `
                        <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-slate-900 border border-slate-700 text-slate-400">
                            <span class="w-1.5 h-1.5 rounded-full bg-slate-500"></span> Stopped
                        </span>
                    `;
                } else if (ag.is_actively_logging) {
                    // Rule 2: Connected AND actively receiving logs
                    collectionBadge = `
                        <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-blue-950/80 border border-blue-500/60 text-blue-300 shadow-sm shadow-blue-500/20">
                            <i class="fa-solid fa-arrows-rotate fa-spin text-[9px] text-blue-400"></i> Running
                        </span>
                    `;
                } else {
                    // Connected BUT idle/no logs generated OR paused by admin
                    collectionBadge = `
                        <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-amber-950/70 border border-amber-600/50 text-amber-300">
                            <i class="fa-solid fa-circle-pause text-[9px] text-amber-400"></i> Stopped
                        </span>
                    `;
                }
            }

            // 4. Stream Control Buttons (Start / Stop)
            const isBusy = pendingControlRequests.has(ag.agent_id);
            const isIngesting = ag.is_ingesting !== false;
            let streamControlBtn = `<span class="text-slate-600 text-[10px]">—</span>`;

            if (status === "APPROVED") {
                if (isBusy) {
                    streamControlBtn = `
                        <button disabled class="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-slate-800 border border-slate-700 text-slate-400 font-bold text-[10px] cursor-not-allowed opacity-60">
                            <i class="fa-solid fa-circle-notch fa-spin text-cyan-400"></i> Updating...
                        </button>
                    `;
                } else if (!ag.is_connected) {
                    // If node is disconnected, buttons remain disabled
                    streamControlBtn = `
                        <div class="inline-flex items-center gap-1">
                            <button disabled class="px-2 py-1 rounded bg-slate-800 text-slate-600 border border-slate-700/50 text-[10px] font-bold cursor-not-allowed opacity-40">
                                Start
                            </button>
                            <button disabled class="px-2 py-1 rounded bg-slate-800 text-slate-600 border border-slate-700/50 text-[10px] font-bold cursor-not-allowed opacity-40">
                                Stop
                            </button>
                        </div>
                    `;
                } else if (isIngesting) {
                    // Ingest allowed -> Stop button enabled, Start button disabled
                    streamControlBtn = `
                        <div class="inline-flex items-center gap-1">
                            <button disabled class="px-2 py-1 rounded bg-slate-800 text-slate-600 border border-slate-700/50 text-[10px] font-bold cursor-not-allowed opacity-40">
                                Start
                            </button>
                            <button type="button" onclick="event.stopPropagation(); window.toggleIngestion('${ag.agent_id}', false)" class="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-950/80 hover:bg-rose-900 border border-rose-600/70 text-rose-300 font-bold text-[10px] cursor-pointer transition shadow hover:shadow-rose-900/50" title="Stop security log collection">
                                <i class="fa-solid fa-stop text-rose-400 text-[9px]"></i> Stop
                            </button>
                        </div>
                    `;
                } else {
                    // Ingest stopped -> Start button enabled, Stop button disabled
                    streamControlBtn = `
                        <div class="inline-flex items-center gap-1">
                            <button type="button" onclick="event.stopPropagation(); window.toggleIngestion('${ag.agent_id}', true)" class="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-950/80 hover:bg-emerald-900 border border-emerald-600/70 text-emerald-300 font-bold text-[10px] cursor-pointer transition shadow hover:shadow-emerald-900/50" title="Resume security log collection">
                                <i class="fa-solid fa-play text-emerald-400 text-[9px]"></i> Start
                            </button>
                            <button disabled class="px-2 py-1 rounded bg-slate-800 text-slate-600 border border-slate-700/50 text-[10px] font-bold cursor-not-allowed opacity-40">
                                Stop
                            </button>
                        </div>
                    `;
                }
            }

            // Expiration Badge
            let timeColor = "text-cyan-400";
            if (ag.is_expired) timeColor = "text-rose-400 font-bold";
            const timeRemainingBadge = `<span class="${timeColor}">${ag.time_remaining || "24h 0m left"}</span>`;

            // Admin Actions
            let actionButtons = `
                <button onclick="approveNode('${ag.agent_id}')" class="px-2.5 py-1 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-[11px] font-bold transition">Accept</button>
                <button onclick="rejectNode('${ag.agent_id}')" class="px-2.5 py-1 bg-rose-600 hover:bg-rose-500 text-white rounded text-[11px] font-bold transition">Reject</button>
            `;
            if (status === "APPROVED") {
                actionButtons = `<button onclick="rejectNode('${ag.agent_id}')" class="px-2 py-0.5 bg-slate-800 hover:bg-rose-900 text-slate-300 hover:text-white rounded text-[10px] transition">Revoke</button>`;
            } else if (status === "REJECTED") {
                actionButtons = `<button onclick="approveNode('${ag.agent_id}')" class="px-2 py-0.5 bg-slate-800 hover:bg-emerald-900 text-slate-300 hover:text-white rounded text-[10px] transition">Re-Approve</button>`;
            }

            return `
                <tr class="hover:bg-slate-800/40 transition">
                    <td class="py-2.5 px-3 text-slate-300">${ag.agent_id}</td>
                    <td class="py-2.5 px-3 text-white font-bold">${ag.hostname}</td>
                    <td class="py-2.5 px-3 text-slate-400">${ag.ip_address || "127.0.0.1"}</td>
                    <td class="py-2.5 px-3">${timeRemainingBadge}</td>
                    <td class="py-2.5 px-3">${connectionBadge}</td>
                    <td class="py-2.5 px-3">${collectionBadge}</td>
                    <td class="py-2.5 px-3">${streamControlBtn}</td>
                    <td class="py-2.5 px-3">${statusBadge}</td>
                    <td class="py-2.5 px-3 text-right space-x-1.5">${actionButtons}</td>
                </tr>
            `;
        }).join("");

        document.getElementById("badgeAcceptedCount").innerText = acceptedCount;
        document.getElementById("badgePendingCount").innerText = pendingCount;
        document.getElementById("badgeRejectedCount").innerText = rejectedCount;

    } catch (e) {
        console.warn("[NODE MANAGER] Error fetching agents:", e);
    }
}

window.toggleIngestion = async function(agentId, enable) {
    if (pendingControlRequests.has(agentId)) return;

    pendingControlRequests.add(agentId);
    fetchAndRenderNodeManager();

    const endpoint = enable 
        ? `/api/v1/agents/${agentId}/start-ingestion` 
        : `/api/v1/agents/${agentId}/stop-ingestion`;

    try {
        const res = await fetch(endpoint, { method: "POST" });
        if (!res.ok) {
            const err = await res.text();
            alert("Failed to update log collection: " + err);
        }
    } catch (err) {
        console.error("Error toggling log collection:", err);
    } finally {
        pendingControlRequests.delete(agentId);
        await fetchAndRenderNodeManager();
    }
};

// =========================================================
// ALERT HISTORY & RESOLUTION MANAGEMENT
// =========================================================
const resolvedAlertIds = new Set(JSON.parse(localStorage.getItem("resolved_alerts") || "[]"));

async function fetchAndRenderAlertHistory() {
    const tbody = document.getElementById("alertHistoryTableBody");
    if (!tbody) return;

    try {
        const res = await fetch("/api/v1/alerts/?limit=100", { cache: "no-store" });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const rawAlerts = await res.json();
        const alerts = Array.isArray(rawAlerts) ? rawAlerts : (rawAlerts.alerts || []);

        let pendingCount = 0;
        let completedCount = 0;

        if (!alerts || alerts.length === 0) {
            tbody.innerHTML = `<tr><td colspan="10" class="py-8 text-center text-slate-500 font-mono">No security alerts recorded in history.</td></tr>`;
            document.getElementById("badgeAlertPendingCount").innerText = "0";
            document.getElementById("badgeAlertCompletedCount").innerText = "0";
            return;
        }

        tbody.innerHTML = alerts.map(alt => {
            const alertId = alt.id;
            const isResolved = resolvedAlertIds.has(String(alertId)) || alt.status === "Completed";
            
            if (isResolved) completedCount++;
            else pendingCount++;

            const host = alt.host || alt.computer || "Unknown Host";
            const agentId = alt.agent_id || "N/A";
            const eventId = `${alt.event_id || 4625} (${alt.channel || 'Security'})`;
            const ts = formatToIST(alt.timestamp || alt.event_timestamp);
            const severity = (alt.severity || "CRITICAL").toUpperCase();
            const tactic = alt.mitre_tactic || "Credential Access";
            const tech = alt.mitre_technique_id 
                ? `${alt.mitre_technique_id} - ${alt.mitre_technique_name || ''}` 
                : "T1110 - Brute Force";
            const reason = alt.analysis_reason || "Account failed to log on or locked out due to password guessing/brute force.";

            // Severity Badge
            let sevColor = "bg-rose-950/70 border-rose-600/60 text-rose-300";
            if (severity === "HIGH") sevColor = "bg-amber-950/70 border-amber-600/60 text-amber-300";
            else if (severity === "MEDIUM") sevColor = "bg-yellow-950/70 border-yellow-600/60 text-yellow-300";

            // Status Badge
            const statusBadge = isResolved
                ? `<span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-950/80 border border-emerald-500/50 text-emerald-300"><span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>Completed</span>`
                : `<span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-bold bg-amber-950/80 border border-amber-500/50 text-amber-300"><span class="w-1.5 h-1.5 rounded-full bg-amber-400 animate-pulse"></span>Pending</span>`;

            // Action Button
            const actionBtn = isResolved
                ? `<button onclick="toggleAlertResolution('${alertId}', false)" class="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-[10px] font-bold transition">Re-open</button>`
                : `<button onclick="toggleAlertResolution('${alertId}', true)" class="px-2.5 py-1 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-[10px] font-bold transition">Mark Resolved</button>`;

            return `
                <tr class="hover:bg-slate-800/40 transition">
                    <td class="py-2.5 px-3 text-slate-400 text-[11px] whitespace-nowrap">${ts}</td>
                    <td class="py-2.5 px-3 text-white font-bold">${host}</td>
                    <td class="py-2.5 px-3 text-cyan-300">${agentId}</td>
                    <td class="py-2.5 px-3 text-amber-300 font-bold">${eventId}</td>
                    <td class="py-2.5 px-3"><span class="px-2 py-0.5 rounded text-[10px] font-bold border ${sevColor}">${severity}</span></td>
                    <td class="py-2.5 px-3 text-purple-300 font-medium">${tactic}</td>
                    <td class="py-2.5 px-3 text-purple-400">${tech}</td>
                    <td class="py-2.5 px-3 text-slate-300 max-w-xs truncate" title="${reason.replace(/"/g, '&quot;')}">${reason}</td>
                    <td class="py-2.5 px-3">${statusBadge}</td>
                    <td class="py-2.5 px-3 text-right">${actionBtn}</td>
                </tr>
            `;
        }).join("");

        const pendEl = document.getElementById("badgeAlertPendingCount");
        const compEl = document.getElementById("badgeAlertCompletedCount");
        if (pendEl) pendEl.innerText = pendingCount;
        if (compEl) compEl.innerText = completedCount;

    } catch (e) {
        console.warn("[ALERT HISTORY] Error fetching alerts:", e);
    }
}

window.toggleAlertResolution = async function(alertId, resolve) {
    if (resolve) {
        resolvedAlertIds.add(String(alertId));
        try {
            await fetch(`/api/v1/alerts/${alertId}/resolve`, { method: "POST" });
        } catch (e) {}
    } else {
        resolvedAlertIds.delete(String(alertId));
        try {
            await fetch(`/api/v1/alerts/${alertId}/reopen`, { method: "POST" });
        } catch (e) {}
    }
    localStorage.setItem("resolved_alerts", JSON.stringify(Array.from(resolvedAlertIds)));
    fetchAndRenderAlertHistory();
};

async function approveNode(agentId) {
    await fetch(`/api/v1/agents/${agentId}/approve`, { method: "POST" });
    fetchAndRenderNodeManager();
    populateConnectedHosts();
}

async function rejectNode(agentId) {
    await fetch(`/api/v1/agents/${agentId}/reject`, { method: "POST" });
    fetchAndRenderNodeManager();
}

// =========================================================
// LOG EXPLORER: FILTERS & TABLE RENDERING
// =========================================================
let logPage = 0;
const logLimit = 50;

async function loadLogExplorer() {
    const tbody = document.getElementById("logExplorerBody");
    const params = new URLSearchParams();
    
    params.append("skip", (logPage || 0) * (logLimit || 50));
    params.append("limit", logLimit || 50);

    const search = document.getElementById("logSearch")?.value?.trim();
    const hostSelect = document.getElementById("filterHost");
    const hostVal = hostSelect ? hostSelect.value.trim() : "";
    const category = document.getElementById("filterCategory")?.value?.trim();
    const severity = document.getElementById("filterSeverity")?.value?.trim();
    const eventId = document.getElementById("filterEventId")?.value?.trim();
    const eventType = document.getElementById("filterEventType")?.value?.trim();
    const mitre = document.getElementById("filterMitre")?.value?.trim();
    const status = document.getElementById("filterSuspicious")?.value?.trim();
    const timeWindow = document.getElementById("filterTimeRange")?.value?.trim();

    if (search) params.append("search", search);
    if (hostVal && !hostVal.toLowerCase().includes("all") && !hostVal.toLowerCase().includes("connected")) {
        params.append("host", hostVal);
    }
    if (category && !category.toLowerCase().includes("all")) params.append("category", category);
    if (severity && !severity.toLowerCase().includes("all")) params.append("severity", severity);
    if (eventId) params.append("event_id", eventId);
    if (eventType && !eventType.toLowerCase().includes("all")) params.append("event_type", eventType);
    if (mitre) params.append("mitre_technique", mitre);
    if (status === "true") params.append("status", "suspicious");
    else if (status === "false") params.append("status", "benign");
    if (timeWindow && !timeWindow.toLowerCase().includes("all")) params.append("time_window", timeWindow);

    try {
        const res = await fetch(`/api/v1/events/?${params.toString()}`);
        if (!res.ok) throw new Error(`API returned HTTP status ${res.status}`);
        
        const data = await res.json();
        let events = [];
        let totalCount = 0;

        if (Array.isArray(data)) {
            events = data;
            totalCount = data.length;
        } else if (data && typeof data === "object") {
            events = data.events || data.data || data.items || [];
            totalCount = data.total ?? data.count ?? events.length;
        }

        renderLogExplorerTable(events);
        updateLogPagination(totalCount);

        const resultBadge = document.getElementById("logResultCount");
        if (resultBadge) resultBadge.innerText = `${totalCount} events returned`;
    } catch (err) {
        console.error("[DASHBOARD] Log Explorer retrieval error:", err);
        if (tbody) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="7" class="py-10 text-center text-xs text-rose-400 font-mono">
                        <i class="fa-solid fa-triangle-exclamation mr-1.5"></i>
                        Failed to query events: ${err.message}
                    </td>
                </tr>
            `;
        }
    }
}

function renderLogExplorerTable(events) {
    const tbody = document.getElementById("logExplorerBody");
    if (!tbody) return;

    if (!events || !Array.isArray(events) || events.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="7" class="py-10 text-center text-xs text-slate-500 font-mono">
                    No logs found matching your active filter criteria.
                </td>
            </tr>
        `;
        return;
    }

    let html = "";
    events.forEach(ev => {
        const ts = formatToIST(ev.event_timestamp || ev.timestamp);
        const eid = ev.event_id || "-";
        const eventType = ev.event_type || "windows_event";
        const category = ev.category || "Security";
        const host = ev.computer || ev.host || "Beast";
        const severity = (ev.severity || "info").toUpperCase();
        const mitreTech = ev.mitre_technique_id || ev.mitre_tactic || null;
        const reason = ev.analysis_reason || ev.raw_message || "-";

        if (ev.mitre_tactic) activateStage(ev.mitre_tactic, ev.mitre_technique_id);

        let sevColor = "text-slate-400 bg-slate-800/40 border-slate-700";
        if (severity === "CRITICAL") sevColor = "text-red-400 bg-red-950/40 border-red-500/40";
        else if (severity === "HIGH") sevColor = "text-orange-400 bg-orange-950/40 border-orange-500/40";
        else if (severity === "MEDIUM") sevColor = "text-amber-400 bg-amber-950/40 border-amber-500/40";

        let mitreBadge = `<span class="text-slate-500 font-mono">-</span>`;
        if (mitreTech) {
            mitreBadge = `<span class="rounded bg-purple-950/50 border border-purple-500/30 px-2 py-0.5 text-[10px] font-mono text-purple-300 font-bold">${mitreTech}</span>`;
        }

        const evId = ev.id || 0;
        html += `
            <tr class="border-b border-slate-800/60 hover:bg-slate-800/40 text-xs transition-colors cursor-pointer" onclick="openLogDetails(${evId})">
                <td class="px-5 py-3 font-mono text-[11px] text-slate-400">${ts}</td>
                <td class="px-5 py-3 font-mono text-white font-bold">
                    ${eid} <span class="font-normal text-slate-400 text-[10px]">(${eventType})</span>
                </td>
                <td class="px-5 py-3">
                    <span class="rounded bg-slate-800 border border-slate-700/80 px-2 py-0.5 text-[10px] text-cyan-300 font-mono">${category}</span>
                </td>
                <td class="px-5 py-3 text-slate-300 font-mono">${host}</td>
                <td class="px-5 py-3">
                    <span class="rounded border px-2 py-0.5 text-[10px] font-bold ${sevColor}">${severity}</span>
                </td>
                <td class="px-5 py-3">${mitreBadge}</td>
                <td class="px-5 py-3 text-slate-300 max-w-xs truncate" title="${reason.replace(/"/g, '&quot;')}">${reason}</td>
            </tr>
        `;
    });

    tbody.innerHTML = html;
}

function clearLogFilters() {
    const textInputs = ["logSearch", "filterEventId", "filterMitre"];
    textInputs.forEach(id => {
        const el = document.getElementById(id);
        if (el) el.value = "";
    });

    const dropdowns = [
        "filterHost",
        "filterCategory",
        "filterSeverity",
        "filterEventType",
        "filterSuspicious",
        "filterTimeRange"
    ];
    dropdowns.forEach(id => {
        const el = document.getElementById(id);
        if (el) el.selectedIndex = 0;
    });

    const tbody = document.getElementById("logExplorerBody");
    if (tbody) {
        tbody.innerHTML = `
            <tr>
                <td colspan="7" class="py-12 text-center text-xs text-slate-500 font-mono">
                    <i class="fa-solid fa-filter-circle-xmark mr-2 text-slate-600 text-sm"></i>
                    Filters cleared. Configure filters and click "Query Logs" to display events.
                </td>
            </tr>
        `;
    }

    const resultBadge = document.getElementById("logResultCount");
    if (resultBadge) resultBadge.innerText = "0 events returned";

    const pageInfo = document.getElementById("logPageInfo");
    if (pageInfo) pageInfo.innerText = "Page 1 of 1";

    const prevBtn = document.getElementById("previousLogsButton");
    const nextBtn = document.getElementById("nextLogsButton");
    if (prevBtn) prevBtn.disabled = true;
    if (nextBtn) nextBtn.disabled = true;

    logPage = 0;
}

function updateLogPagination(total) {
    const totalPages = Math.max(1, Math.ceil(total / logLimit));
    document.getElementById("logPageInfo").innerText = `Page ${logPage + 1} of ${totalPages}`;
    document.getElementById("previousLogsButton").disabled = logPage <= 0;
    document.getElementById("nextLogsButton").disabled = (logPage + 1) >= totalPages;
}

function previousLogPage() {
    if (logPage > 0) { logPage--; loadLogExplorer(); }
}

function nextLogPage() {
    logPage++; loadLogExplorer();
}

function showSuspiciousLogs() {
    const statusSelect = document.getElementById("filterSuspicious");

    if (statusSelect) {
        statusSelect.value = "true";
    }

    const categorySelect = document.getElementById("filterCategory");

    if (categorySelect) {
        categorySelect.value = "";
    }

    const searchInput = document.getElementById("logSearch");

    if (searchInput) {
        searchInput.value = "";
    }

    logPage = 0;
    loadLogExplorer();
}

// =========================================================
// WEBSOCKET & REAL-TIME TELEMETRY STREAM
// =========================================================
let ws = null;
let activeStagesSet = new Set();

function initWebSocket() {
    if (ws) {
        try { ws.close(); } catch(e) {}
    }

    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${protocol}//${window.location.host}/api/v1/ws/telemetry`;
    ws = new WebSocket(wsUrl);

    ws.onopen = () => updateConnectionStatus(true);
    ws.onmessage = (e) => {
        try {
            handleWebSocketEvent(JSON.parse(e.data));
        } catch(err) {
            console.error("[WS] Parse error:", err);
        }
    };
    ws.onerror = () => updateConnectionStatus(false);
    ws.onclose = () => {
        updateConnectionStatus(false);
        setTimeout(initWebSocket, 3000);
    };
}

function updateConnectionStatus(connected) {
    const status = document.getElementById("connectionStatus");
    const dot = document.getElementById("liveDot");

    if (connected) {
        status.innerText = "LIVE";
        status.className = "text-xs font-mono font-bold text-emerald-400 tracking-wider";
        dot.className = "h-2 w-2 rounded-full bg-emerald-500 animate-pulse";
    } else {
        status.innerText = "DISCONNECTED";
        status.className = "text-xs font-mono font-bold text-rose-500 tracking-wider";
        dot.className = "h-2 w-2 rounded-full bg-rose-500";
    }
}

function handleWebSocketEvent(data) {
    if (data.type === "SECURITY_EVENT" || data.type === "NEW_EVENT" || data.event_id) {
        const totalElem = document.getElementById("totalLogs");
        if (totalElem) {
            totalElem.innerText = (parseInt(totalElem.innerText.replace(/,/g, "")) || 0) + 1;
        }

        if (data.host || data.computer) {
            addHostOption(data.host || data.computer);
        }

        if (data.mitre_tactic) {
            activateStage(data.mitre_tactic, data.mitre_technique_id);
        }

        // Check if event triggers popup alert
        if ((data.is_suspicious === true || data.severity === "critical" || data.severity === "high" || data.event_id === 4625) 
            && !seenAlertIds.has(data.id || `${data.computer || data.host}-${data.timestamp}`)) {
            seenAlertIds.add(data.id || `${data.computer || data.host}-${data.timestamp}`);
            triggerSocAlertModal(data);
        }

        // Prepend to Live Stream table
        const liveTbody = document.getElementById("eventsTableBody");
        if (liveTbody) {
            if (liveTbody.children.length === 1 && liveTbody.children[0].innerText.includes("Monitoring")) {
                liveTbody.innerHTML = "";
            }

            const liveTimeIST = getLiveISTTime();
            const tr = document.createElement("tr");
            tr.className = "hover:bg-slate-800/40 transition border-b border-slate-800/50";
            tr.innerHTML = `
                <td class="px-5 py-2 font-mono text-cyan-400 text-xs">${liveTimeIST}</td>
                <td class="px-5 py-2 font-mono font-bold text-white">${data.event_id}</td>
                <td class="px-5 py-2 text-blue-400 font-medium">${data.event_type || 'telemetry'}</td>
                <td class="px-5 py-2 font-mono text-slate-300">${data.host || data.computer || 'Beast'}</td>
                <td class="px-5 py-2 font-bold uppercase text-[10px] ${data.severity === 'critical' ? 'text-red-400' : 'text-slate-300'}">${(data.severity || 'low').toUpperCase()}</td>
                <td class="px-5 py-2 font-mono text-purple-400">${data.mitre_technique_id || '—'}</td>
                <td class="px-5 py-2 text-slate-400 truncate max-w-md">${data.analysis_reason || '-'}</td>
            `;
            liveTbody.insertBefore(tr, liveTbody.firstChild);
            if (liveTbody.children.length > 40) liveTbody.removeChild(liveTbody.lastChild);
        }
    }
}

function activateStage(tacticName, techniqueId) {
    if (!tacticName || !TACTIC_MAP[tacticName]) return;
    const stageElementId = TACTIC_MAP[tacticName];
    const stageEl = document.getElementById(stageElementId);
    if (!stageEl) return;

    activeStagesSet.add(tacticName);

    stageEl.className = "rounded-lg border border-red-500/70 bg-red-950/40 p-2.5 transition-all shadow-[0_0_12px_rgba(239,68,68,0.25)]";
    const statusText = stageEl.querySelector(".stage-status");
    const techText = stageEl.querySelector(".stage-tech");
    const dot = stageEl.querySelector(".stage-dot");

    if (statusText) {
        statusText.innerText = "Active";
        statusText.className = "stage-status mt-1.5 text-xs font-bold text-red-400";
    }
    if (techText && techniqueId) {
        techText.innerText = techniqueId;
        techText.className = "stage-tech text-[10px] text-red-300 font-mono font-bold";
    }
    if (dot) {
        dot.className = "stage-dot h-2 w-2 rounded-full bg-red-500 shadow-[0_0_8px_rgba(239,68,68,1)] animate-ping";
    }

    const banner = document.getElementById("progressionStatusBanner");
    if (banner) {
        banner.innerText = `ADVERSARY INTRUSION ACTIVE (${activeStagesSet.size}/14 STAGES)`;
        banner.className = "rounded px-2.5 py-1 text-[11px] font-bold uppercase tracking-wider bg-red-500/20 text-red-400 border border-red-500/40 animate-pulse";
    }

    // Sidebar tracker
    const sideCount = document.getElementById("sidebarMitreCount");
    const sideBar = document.getElementById("sidebarMitreBar");
    if (sideCount && sideBar) {
        sideCount.innerText = `${activeStagesSet.size}/14 Active`;
        sideBar.style.width = `${(activeStagesSet.size / 14) * 100}%`;
    }
}

// =========================================================
// AI ASSISTANT, INCIDENT INVESTIGATION & SUMMARY
// =========================================================
async function loadDashboardSummary() {
    try {
        const res = await fetch("/api/v1/dashboard/summary?t=" + Date.now(), { cache: "no-store" });
        if (!res.ok) return;
        const data = await res.json();

        if (document.getElementById("totalLogs")) {
            document.getElementById("totalLogs").innerText = data.total_logs ?? 0;
        }
        if (document.getElementById("suspiciousEvents")) {
            document.getElementById("suspiciousEvents").innerText = data.suspicious_events ?? 0;
        }
        if (document.getElementById("totalAlerts")) {
            document.getElementById("totalAlerts").innerText = data.open_incidents ?? data.open_alerts ?? 0;
        }
        if (document.getElementById("riskScore")) {
            document.getElementById("riskScore").innerText = data.host_risk_index ?? data.risk_score ?? 0;
        }
        if (document.getElementById("hostThreat")) {
            const threat = (data.threat_level ?? "LOW").toUpperCase();
            const elem = document.getElementById("hostThreat");
            elem.innerText = threat;
            if (threat === "CRITICAL" || threat === "HIGH") {
                elem.className = "text-3xl font-extrabold text-red-500 mt-2 tracking-tight";
            } else if (threat === "MEDIUM") {
                elem.className = "text-3xl font-extrabold text-yellow-500 mt-2 tracking-tight";
            } else {
                elem.className = "text-3xl font-extrabold text-emerald-500 mt-2 tracking-tight";
            }
        }
    } catch (err) {
        console.warn("[DASHBOARD] Summary poll error:", err.message);
    }
}

async function askAIAnalyst() {
    const query = document.getElementById("aiQueryInput").value.trim();
    if (!query) return;

    const box = document.getElementById("aiResponseBox");
    const ans = document.getElementById("aiResponseAnswer");
    const list = document.getElementById("aiResponseList");

    box.classList.remove("hidden");
    ans.innerHTML = `<i class="fa-solid fa-spinner fa-spin mr-2"></i> Correlating telemetry across 14 MITRE stages...`;
    list.innerHTML = "";

    try {
        const res = await fetch("/api/v1/ai/chat", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ query: query })
        });
        const data = await res.json();

        ans.innerText = data.answer || "Diagnostic complete.";
        if (data.data && data.data.length > 0) {
            list.innerHTML = data.data.map(item => `
                <div class="p-2 bg-slate-950 rounded border border-slate-800 flex items-center justify-between">
                    <span class="text-cyan-400 font-bold">${item.time || '—'}</span>
                    <span class="text-slate-200">${item.type || item.event_id || ''}</span>
                    <span class="text-slate-400 truncate max-w-lg">${item.reason || item.description || ''}</span>
                </div>
            `).join("");
        }
    } catch (err) {
        ans.innerHTML = `<span class="text-red-400">Query Failed: ${err.message}</span>`;
    }
}

function clearAIAssistant() {
    const input = document.getElementById("aiQueryInput");
    if (input) { input.value = ""; input.focus(); }
    const box = document.getElementById("aiResponseBox");
    if (box) box.classList.add("hidden");
}

async function triggerAIInvestigation() {
    const modal = document.getElementById("aiModal");
    const loading = document.getElementById("aiLoading");
    const report = document.getElementById("aiReport");
    modal.classList.remove("hidden");
    loading.classList.remove("hidden");
    report.classList.add("hidden");

    try {
        const alertsRes = await fetch(`/api/v1/alerts/?limit=1`);
        const alertsData = await alertsRes.json();
        const alertList = alertsData.alerts || alertsData;
        if (!alertList || alertList.length === 0) throw new Error("No active alerts found to investigate.");

        const alertId = alertList[0].id;
        const res = await fetch(`/api/v1/alerts/${alertId}/investigate`, { method: "POST" });
        const result = await res.json();

        loading.classList.add("hidden");
        report.classList.remove("hidden");
        document.getElementById("reportAlertId").innerText = result.alert_id || alertId;
        document.getElementById("reportHost").innerText = result.host || "Beast";
        document.getElementById("reportConfidence").innerText = `${((result.confidence_score || 0.85) * 100).toFixed(0)}%`;
        document.getElementById("threatAssessment").innerText = result.threat_assessment || "Suspicious chain detected.";
        document.getElementById("rootCause").innerText = result.root_cause || "Potential privilege escalation or credential access.";
        document.getElementById("mitreTactic").innerText = result.mitre_mapping?.tactic || "Persistence";
        document.getElementById("mitreTechniqueId").innerText = result.mitre_mapping?.technique_id || "T1098";
        document.getElementById("mitreTechniqueName").innerText = result.mitre_mapping?.technique_name || "Account Manipulation";
    } catch (err) {
        loading.innerHTML = `<div class="text-red-400 text-sm font-semibold">${err.message}</div>`;
    }
}

function closeAIModal() {
    document.getElementById("aiModal").classList.add("hidden");
}

async function openLogDetails(id) {
    const modal = document.getElementById("logDetailsModal");
    const content = document.getElementById("logDetailsContent");
    modal.classList.remove("hidden");
    content.innerHTML = `<i class="fa-solid fa-spinner fa-spin mr-2"></i> Loading forensic telemetry for event #${id}...`;

    try {
        const res = await fetch(`/api/v1/events/${id}`);
        const event = await res.json();
        const msgData = event.message_data || {};
        
        content.innerHTML = `
            <div class="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
                <div class="bg-slate-900 p-3 rounded-lg border border-slate-800">
                    <span class="text-slate-400 font-bold uppercase text-[10px]">Event ID</span>
                    <div class="text-sm font-mono font-bold text-cyan-400 mt-0.5">${event.event_id}</div>
                </div>
                <div class="bg-slate-900 p-3 rounded-lg border border-slate-800">
                    <span class="text-slate-400 font-bold uppercase text-[10px]">Category</span>
                    <div class="text-sm font-semibold text-white mt-0.5">${event.category || 'Security'}</div>
                </div>
                <div class="bg-slate-900 p-3 rounded-lg border border-slate-800">
                    <span class="text-slate-400 font-bold uppercase text-[10px]">Severity</span>
                    <div class="text-sm font-bold uppercase text-red-400 mt-0.5">${event.severity}</div>
                </div>
                <div class="bg-slate-900 p-3 rounded-lg border border-slate-800">
                    <span class="text-slate-400 font-bold uppercase text-[10px]">Host</span>
                    <div class="text-sm font-mono font-bold text-white mt-0.5">${event.computer}</div>
                </div>
            </div>
            <div class="bg-slate-900/60 p-4 rounded-xl border border-slate-800 mb-4">
                <div class="text-slate-400 text-xs font-bold uppercase mb-1.5">Detection Verdict</div>
                <p class="text-slate-200 text-xs leading-relaxed font-sans">${event.analysis_reason || event.raw_message || 'Normal Activity'}</p>
            </div>
            <div class="bg-slate-950 p-4 rounded-xl border border-slate-800/80">
                <div class="text-slate-400 text-xs font-bold uppercase mb-1.5">Sanitized Telemetry Context</div>
                <pre class="text-[11px] font-mono text-slate-300 overflow-x-auto whitespace-pre-wrap">${JSON.stringify(msgData, null, 2)}</pre>
            </div>
        `;
    } catch(e) {
        content.innerHTML = `<span class="text-red-400">Failed to load details: ${e.message}</span>`;
    }
}

function closeLogDetails() {
    document.getElementById("logDetailsModal").classList.add("hidden");
}

// Helpers
function addHostOption(hostName) {
    if (!hostName || hostName === "-" || hostName.toLowerCase().includes("unknown")) return;
    const hostSelect = document.getElementById("filterHost");
    if (!hostSelect) return;

    for (let i = 0; i < hostSelect.options.length; i++) {
        if (hostSelect.options[i].value.toLowerCase() === hostName.toLowerCase()) return;
    }

    const opt = document.createElement("option");
    opt.value = hostName;
    opt.innerText = hostName;
    hostSelect.appendChild(opt);
}

async function populateConnectedHosts() {
    try {
        const hostSelect = document.getElementById("filterHost");
        if (!hostSelect) return;

        const res = await fetch("/api/v1/agents/");
        if (res.ok) {
            const agents = await res.json();
            const currentSelected = hostSelect.value;
            let optionsHtml = `<option value="">All Connected Hosts</option>`;
            
            const seenHosts = new Set();
            agents.forEach(ag => {
                const name = ag.hostname;
                if (name && !seenHosts.has(name.toLowerCase())) {
                    seenHosts.add(name.toLowerCase());
                    const isSelected = (currentSelected.toLowerCase() === name.toLowerCase()) ? "selected" : "";
                    optionsHtml += `<option value="${name}" ${isSelected}>${name} (${ag.agent_id})</option>`;
                }
            });

            hostSelect.innerHTML = optionsHtml;
        }
    } catch (err) {}
}

function formatToIST(dateInput) {
    if (!dateInput) return getLiveISTTime();
    try {
        let d = new Date(dateInput);
        if (isNaN(d.getTime())) return getLiveISTTime();
        return d.toLocaleString("en-IN", {
            timeZone: "Asia/Kolkata",
            day: "2-digit",
            month: "2-digit",
            year: "numeric",
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
            hour12: false
        }).replace(",", "");
    } catch (e) {
        return getLiveISTTime();
    }
}

function getLiveISTTime() {
    return new Date().toLocaleTimeString("en-IN", {
        timeZone: "Asia/Kolkata",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false
    });
}

// =========================================================
// RUNTIME INITIALIZATION
// =========================================================
document.addEventListener("DOMContentLoaded", () => {
    initWebSocket();
    loadDashboardSummary();
    fetchAndRenderNodeManager();
    populateConnectedHosts();
    fetchAndRenderAlertHistory();
    // Explicit Sidebar Nav Binding
    // Explicit Sidebar Nav Binding
    const viewButtons = [
        { id: "nav-overview-view", view: "overview-view" },
        { id: "nav-explorer-view", view: "explorer-view" },
        { id: "nav-agents-view", view: "agents-view" },
        { id: "nav-alerts-view", view: "alerts-view" },
        { id: "nav-alert-history-view", view: "alert-history-view" },
        { id: "nav-ai-copilot-view", view: "ai-copilot-view" }
    ];

    viewButtons.forEach(btnConfig => {
        const btn = document.getElementById(btnConfig.id);
        if (btn) {
            btn.addEventListener("click", (e) => {
                e.preventDefault();
                e.stopPropagation();
                window.switchView(btnConfig.view);
            });
        }
    });


    // =========================================================
    // CLICKABLE DASHBOARD KPI PANELS
    // =========================================================

    const clickablePanels = document.querySelectorAll(
        '[role="button"][onclick*="navigateToPanel"]'
    );

    clickablePanels.forEach(panel => {
        panel.addEventListener("keydown", event => {
            if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                panel.click();
            }
        });
    });


    // =========================================================
    // CLICKABLE MITRE ATT&CK STAGES
    // =========================================================

    document.querySelectorAll("[data-mitre-technique]").forEach(stage => {

        const openStage = () => {
            window.openMitreStage(stage.dataset.mitreTechnique);
        };

        // Mouse click.
        stage.addEventListener("click", openStage);

        // Keyboard support.
        stage.addEventListener("keydown", event => {
            if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                openStage();
            }
        });

    });


    // Background Polling
    setInterval(loadDashboardSummary, 5000);
    setInterval(fetchAndRenderNodeManager, 2000);
    setInterval(populateConnectedHosts, 10000);
    setInterval(fetchAndRenderAlertHistory, 6000);
    // Filter Listeners
    document.getElementById("searchLogsButton")?.addEventListener("click", () => {
        logPage = 0;
        loadLogExplorer();
    });

    document.getElementById("logSearch")?.addEventListener("keydown", (e) => {
        if (e.key === "Enter") { 
            logPage = 0; 
            loadLogExplorer(); 
        }
    });

    document.getElementById("aiQueryInput")?.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
            askAIAnalyst();
        }
    });
});