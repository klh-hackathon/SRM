/**
 * ACARE Security Operations Center — Fully Dynamic Application Logic
 * 
 * ALL data is fetched in real-time from:
 *   Sentinel-Shield  :5050   (DLP alerts, stats, apps, AI cognitive)
 *   MockAPI Proxy     :8000   (quarantine, health, AI scan)
 *   Red-Team Engine   :7070   (scans, adaptive, rules, SSE stream)
 *   Vulnerable Lab    :5000   (infrastructure metrics)
 *
 * Zero hardcoded values — everything is live.
 */

const API = {
    SENTINEL: "http://127.0.0.1:5050",
    MOCKAPI:  "http://127.0.0.1:8000",
    REDTEAM:  "http://127.0.0.1:7070",
    VULNLAB:  "http://127.0.0.1:5000",
    POLL_MS:  4000,
};

/* ═══════════════════════════════════════════════════════════════════════════
   LIVE STATE — Updated by API calls, drives all UI
   ═══════════════════════════════════════════════════════════════════════════ */

const live = {
    sentinel: { online: false, stats: null, alerts: [], apps: [] },
    mockapi:  { online: false, health: null, quarantine: [], quarantineStats: null },
    redteam:  { online: false, health: null, rules: [], scans: [] },
    vulnlab:  { online: false, metrics: null },
    
    // Accumulated time-series for charts (rolling window)
    alertTimeline: [],    // { timestamp, blocked, allowed, warned }
    severityAccum: { HIGH: 0, MEDIUM: 0, LOW: 0, NONE: 0 },
};

let charts = {};

/* ═══════════════════════════════════════════════════════════════════════════
   INITIALIZATION
   ═══════════════════════════════════════════════════════════════════════════ */

document.addEventListener("DOMContentLoaded", () => {
    initCharts();
    setupInteractions();

    // Initial data sweep
    refreshAll();
    
    // Recurring poll — keeps everything alive
    setInterval(refreshAll, API.POLL_MS);

    // Real-time SSE from Red-Team engine
    connectRedTeamStream();

    addLog("ACARE SOC Console initialized — awaiting backend heartbeats…", "info");
});

/* ═══════════════════════════════════════════════════════════════════════════
   MASTER REFRESH — Polls ALL backend services
   ═══════════════════════════════════════════════════════════════════════════ */

async function refreshAll() {
    await Promise.allSettled([
        refreshSentinel(),
        refreshMockAPI(),
        refreshRedTeam(),
        refreshVulnLab(),
    ]);
    renderServiceStatus();
    renderDashboardCards();
    renderDashboardCharts();
    renderEventsTable();
    
    // Update events total count in the SIEM tab
    const totalAlerts = live.sentinel.alerts.length;
    setText("events-total-count", `${totalAlerts} alerts`);
    
    // Show/hide notification dot based on blocked events
    const notifDot = document.getElementById("notif-dot");
    if (notifDot) {
        const blocked = live.sentinel.stats?.blocked || 0;
        notifDot.style.display = blocked > 0 ? "block" : "none";
    }
}

function renderServiceStatus() {
    const dots = {
        "svc-sentinel": live.sentinel.online,
        "svc-mockapi":  live.mockapi.online,
        "svc-redteam":  live.redteam.online,
        "svc-vulnlab":  live.vulnlab.online,
    };
    for (const [id, online] of Object.entries(dots)) {
        const el = document.getElementById(id);
        if (el) el.classList.toggle("online", online);
    }
}

/* ─── Sentinel-Shield (:5050) ─────────────────────────────────────────── */

async function refreshSentinel() {
    try {
        const [statsRes, alertsRes, appsRes, healthRes] = await Promise.allSettled([
            fetch(`${API.SENTINEL}/api/stats`),
            fetch(`${API.SENTINEL}/api/alerts`),
            fetch(`${API.SENTINEL}/api/apps`),
            fetch(`${API.SENTINEL}/health`),
        ]);

        live.sentinel.online = true;

        if (statsRes.status === "fulfilled" && statsRes.value.ok) {
            live.sentinel.stats = await statsRes.value.json();
            
            // Accumulate severity data
            const bySev = live.sentinel.stats.by_severity || {};
            live.severityAccum = {
                HIGH:   bySev["HIGH"]   || bySev["high"]   || 0,
                MEDIUM: bySev["MEDIUM"] || bySev["medium"] || 0,
                LOW:    bySev["LOW"]    || bySev["low"]    || 0,
                NONE:   bySev["NONE"]   || bySev["none"]   || 0,
            };
        }

        if (alertsRes.status === "fulfilled" && alertsRes.value.ok) {
            live.sentinel.alerts = await alertsRes.value.json();
        }

        if (appsRes.status === "fulfilled" && appsRes.value.ok) {
            const appsData = await appsRes.value.json();
            live.sentinel.apps = appsData.apps || [];
        }

        if (healthRes.status === "fulfilled" && healthRes.value.ok) {
            live.sentinel.health = await healthRes.value.json();
        }
    } catch {
        live.sentinel.online = false;
    }
}

/* ─── MockAPI Proxy (:8000) ───────────────────────────────────────────── */

async function refreshMockAPI() {
    try {
        const [healthRes, quarRes, quarStatsRes] = await Promise.allSettled([
            fetch(`${API.MOCKAPI}/health`),
            fetch(`${API.MOCKAPI}/admin/quarantine`),
            fetch(`${API.MOCKAPI}/admin/quarantine-stats`),
        ]);

        live.mockapi.online = true;

        if (healthRes.status === "fulfilled" && healthRes.value.ok) {
            live.mockapi.health = await healthRes.value.json();
        }
        if (quarRes.status === "fulfilled" && quarRes.value.ok) {
            const q = await quarRes.value.json();
            live.mockapi.quarantine = q.quarantined_requests || [];
        }
        if (quarStatsRes.status === "fulfilled" && quarStatsRes.value.ok) {
            live.mockapi.quarantineStats = await quarStatsRes.value.json();
        }
    } catch {
        live.mockapi.online = false;
    }
}

/* ─── Red-Team Engine (:7070) ─────────────────────────────────────────── */

async function refreshRedTeam() {
    try {
        const [healthRes, rulesRes] = await Promise.allSettled([
            fetch(`${API.REDTEAM}/health`),
            fetch(`${API.REDTEAM}/adaptive/rules`),
        ]);

        live.redteam.online = true;

        if (healthRes.status === "fulfilled" && healthRes.value.ok) {
            live.redteam.health = await healthRes.value.json();
        }
        if (rulesRes.status === "fulfilled" && rulesRes.value.ok) {
            live.redteam.rules = await rulesRes.value.json();
        }
    } catch {
        live.redteam.online = false;
    }
}

/* ─── Vulnerable Lab (:5000) ──────────────────────────────────────────── */

async function refreshVulnLab() {
    try {
        const res = await fetch(`${API.VULNLAB}/metrics`);
        if (res.ok) {
            live.vulnlab.metrics = await res.json();
            live.vulnlab.online = true;
        }
    } catch {
        live.vulnlab.online = false;
    }
}

/* ═══════════════════════════════════════════════════════════════════════════
   RENDER: DASHBOARD STAT CARDS (Fully from live data)
   ═══════════════════════════════════════════════════════════════════════════ */

function renderDashboardCards() {
    const s = live.sentinel.stats || {};
    const rt = live.redteam.health || {};
    const qs = live.mockapi.quarantineStats?.statistics || {};
    const apps = live.sentinel.apps || [];

    // Total assets = monitored apps running
    setText("stats-total-assets", apps.length || "—");

    // Assets connected = scannable apps
    const scannable = apps.filter(a => a.scannable).length;
    setText("stats-assets-connected", scannable || "—");

    // Total events = Sentinel total alerts + MockAPI quarantined + RedTeam vulns
    const totalEvents = (s.total || 0) + (qs.total || 0);
    setText("stats-total-events", totalEvents.toLocaleString() || "—");

    // Total alerts = from Sentinel stats
    setText("stats-total-alerts", s.total || "—");

    // Incidents = blocked events (critical)
    setText("stats-incidents", s.blocked || "—");

    // Automations = RedTeam available attack modules count
    const attackCount = rt.available_attacks ? rt.available_attacks.length : "—";
    setText("stats-automations", attackCount);
}

/* ═══════════════════════════════════════════════════════════════════════════
   RENDER: CHARTS (All from live data)
   ═══════════════════════════════════════════════════════════════════════════ */

function renderDashboardCharts() {
    updateHistogramFromAlerts();
    updateDonutFromSeverity();
    updateOSBarFromApps();
    updateEventsPreviewList();
    updateSeverityBar();
}

function updateHistogramFromAlerts() {
    if (!charts.histogram) return;
    
    const alerts = live.sentinel.alerts || [];
    
    // Group alerts by date (last 30 days)
    const dateBuckets = {};
    const now = new Date();
    for (let i = 29; i >= 0; i--) {
        const d = new Date(now);
        d.setDate(d.getDate() - i);
        const key = d.toISOString().slice(0, 10);
        dateBuckets[key] = { blocked: 0, allowed: 0, warned: 0, total: 0 };
    }

    alerts.forEach(a => {
        const ts = a.timestamp || a.created_at || "";
        const dayKey = ts.slice(0, 10);
        if (dateBuckets[dayKey]) {
            dateBuckets[dayKey].total++;
            if (a.action === "BLOCK") dateBuckets[dayKey].blocked++;
            else if (a.action === "ALLOW") dateBuckets[dayKey].allowed++;
            else dateBuckets[dayKey].warned++;
        }
    });

    const keys = Object.keys(dateBuckets);
    const labels = keys.map(k => k.slice(5)); // MM-DD
    
    charts.histogram.data.labels = labels;
    charts.histogram.data.datasets[0].data = keys.map(k => dateBuckets[k].blocked);
    charts.histogram.data.datasets[1].data = keys.map(k => dateBuckets[k].warned);
    charts.histogram.data.datasets[2].data = keys.map(k => dateBuckets[k].allowed);
    charts.histogram.data.datasets[3].data = keys.map(k => dateBuckets[k].total);
    charts.histogram.update("none");
}

function updateDonutFromSeverity() {
    if (!charts.donut) return;
    
    const sev = live.severityAccum;
    const total = sev.HIGH + sev.MEDIUM + sev.LOW + sev.NONE;
    
    charts.donut.data.datasets[0].data = [sev.HIGH, sev.MEDIUM, sev.LOW, sev.NONE];
    charts.donut.update("none");

    // Update center value and legend
    const center = document.querySelector(".donut-center-value");
    if (center) center.textContent = total || "0";

    const legendVals = document.querySelectorAll(".legend-val");
    if (legendVals[0]) legendVals[0].textContent = sev.HIGH;
    if (legendVals[1]) legendVals[1].textContent = sev.MEDIUM;
    if (legendVals[2]) legendVals[2].textContent = sev.LOW;
    if (legendVals[3]) legendVals[3].textContent = sev.NONE;
}

function updateOSBarFromApps() {
    if (!charts.os) return;
    
    const apps = live.sentinel.apps || [];
    
    // Group apps by category
    const categories = {};
    apps.forEach(a => {
        const cat = a.category || "Other";
        if (!categories[cat]) categories[cat] = { scannable: 0, passive: 0 };
        if (a.scannable) categories[cat].scannable++;
        else categories[cat].passive++;
    });

    const catNames = Object.keys(categories);
    if (catNames.length > 0) {
        charts.os.data.labels = catNames;
        charts.os.data.datasets[0].data = catNames.map(c => categories[c].scannable);
        charts.os.data.datasets[1].data = catNames.map(c => categories[c].passive);
        charts.os.update("none");
    }
}

function updateEventsPreviewList() {
    const container = document.querySelector(".events-mini-list");
    if (!container) return;

    const alerts = live.sentinel.alerts.slice(0, 6);
    
    if (alerts.length === 0) {
        container.innerHTML = `<div class="event-item"><span class="event-desc" style="color:#64748b;">No events — backends may be offline</span></div>`;
        return;
    }

    container.innerHTML = alerts.map(a => {
        const ts = a.timestamp || "";
        const action = a.action || "—";
        const src = a.source_app || "Unknown";
        const sev = (a.highest_severity || "info").toUpperCase();
        return `<div class="event-item">
            <span class="event-id">${esc(src)} → ${esc(a.destination || "")}</span>
            <span class="event-desc">[${esc(sev)}] ${esc(action)} — ${esc(ts.slice(0, 19))}</span>
        </div>`;
    }).join("");
}

function updateSeverityBar() {
    if (!charts.severity) return;
    
    const s = live.sentinel.stats || {};
    const qs = live.mockapi.quarantineStats?.statistics || {};
    const rt = live.redteam.health || {};
    
    // Real data from each service
    const barData = [
        s.blocked || 0,                              // Blocked events
        s.warned || 0,                              // Warned events
        s.allowed || 0,                             // Allowed events
        qs.total || 0,                              // Quarantined
        rt.available_attacks?.length || 0,          // Attack modules
        live.redteam.rules.length || 0,             // Evolved rules
        live.sentinel.apps.length || 0,             // Monitored apps
    ];

    charts.severity.data.datasets[0].data = barData;
    charts.severity.update("none");
}

/* ═══════════════════════════════════════════════════════════════════════════
   RENDER: EVENTS TABLE (SIEM) — Fully from Sentinel /api/alerts
   ═══════════════════════════════════════════════════════════════════════════ */

function renderEventsTable() {
    const tbody = document.getElementById("events-table-body");
    if (!tbody) return;

    const alerts = live.sentinel.alerts || [];
    
    if (alerts.length === 0) {
        tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;color:#64748b;padding:40px;">
            <i class="fas fa-satellite-dish" style="font-size:24px;margin-bottom:8px;display:block;"></i>
            ${live.sentinel.online ? "No alerts recorded yet" : "Sentinel Shield offline — start backend.bat"}
        </td></tr>`;
        return;
    }

    // Apply search filter
    const searchEl = document.getElementById("events-main-search");
    const query = searchEl ? searchEl.value.toLowerCase() : "";
    
    let filtered = alerts;
    if (query) {
        filtered = alerts.filter(a => {
            const text = JSON.stringify(a).toLowerCase();
            return text.includes(query);
        });
    }

    // Paginate (20 per page)
    const perPage = 20;
    const page = currentPage || 1;
    const start = (page - 1) * perPage;
    const pageAlerts = filtered.slice(start, start + perPage);

    tbody.innerHTML = pageAlerts.map((a, i) => {
        const ts = a.timestamp || "";
        const dateStr = ts.slice(0, 10).replace(/-/g, ".") || "—";
        const timeStr = ts.slice(11, 19) || "—";
        const action = a.action || "—";
        const sev = (a.highest_severity || "info").toUpperCase();
        const detections = a.detections ? a.detections.length : 0;
        const source = a.source_app || "—";
        const dest = a.destination || "—";
        
        // Tag color based on severity
        const tagColor = sev === "HIGH" ? "red" : sev === "MEDIUM" ? "purple" : "blue";
        const tagText = action === "BLOCK" ? "Blocked" : action === "WARN" ? "Warned" : "Allowed";

        return `<tr class="${action === 'BLOCK' ? 'active-row' : ''}">
            <td><input type="checkbox"></td>
            <td>${esc(dateStr)}</td>
            <td>${esc(timeStr)}</td>
            <td>${detections}</td>
            <td>${esc(source)} <i class="fas fa-info-circle info-tip" title="${esc(dest)}"></i></td>
            <td><span class="tag"><span class="tag-dot ${tagColor}"></span> ${esc(tagText)} — ${esc(sev)}</span></td>
            <td><i class="fas fa-shield-virus action-icon" title="${esc(action)}"></i></td>
            <td><i class="fas fa-ellipsis-v options-trigger"></i></td>
        </tr>`;
    }).join("");

    renderPagination(filtered.length, perPage, page);
}

let currentPage = 1;

function renderPagination(totalItems, perPage, activePage) {
    const totalPages = Math.ceil(totalItems / perPage);
    const container = document.querySelector(".pagination");
    if (!container || totalPages <= 1) return;

    let html = "";
    const maxVisible = 5;
    const startPage = Math.max(1, activePage - 2);
    const endPage = Math.min(totalPages, startPage + maxVisible - 1);

    for (let p = startPage; p <= endPage; p++) {
        html += `<button class="page-btn ${p === activePage ? 'active' : ''}" onclick="goToPage(${p})">${p}</button>`;
    }
    if (endPage < totalPages) {
        html += `<span class="page-dots">...</span>`;
        html += `<button class="page-btn" onclick="goToPage(${totalPages})">${totalPages}</button>`;
    }
    html += `<button class="page-btn nav" onclick="goToPage(${Math.min(activePage + 1, totalPages)})"><i class="fas fa-chevron-right"></i></button>`;

    container.innerHTML = html;
}

function goToPage(page) {
    currentPage = page;
    renderEventsTable();
}

/* ═══════════════════════════════════════════════════════════════════════════
   CHARTS INITIALIZATION (Empty — filled by live data)
   ═══════════════════════════════════════════════════════════════════════════ */

function initCharts() {
    Chart.defaults.color = "#94a3b8";
    Chart.defaults.font.family = "'Inter', sans-serif";

    const ctxH = document.getElementById("histogramChart");
    const ctxD = document.getElementById("vulnDonutChart");
    const ctxO = document.getElementById("osBarChart");
    const ctxS = document.getElementById("severityBarChart");

    if (ctxH) {
        charts.histogram = new Chart(ctxH, {
            type: "line",
            data: {
                labels: [],
                datasets: [
                    { label: "Blocked", data: [], borderColor: "#f43f5e", backgroundColor: "rgba(244,63,94,0.1)", tension: 0.4, borderWidth: 2, pointRadius: 0, fill: true },
                    { label: "Warned", data: [], borderColor: "#7c3aed", backgroundColor: "transparent", tension: 0.4, borderWidth: 2, pointRadius: 0 },
                    { label: "Allowed", data: [], borderColor: "#10b981", backgroundColor: "transparent", tension: 0.4, borderWidth: 2, pointRadius: 0 },
                    { label: "Total", data: [], borderColor: "#0ea5e9", backgroundColor: "transparent", tension: 0.4, borderWidth: 1, pointRadius: 0, borderDash: [4, 4] },
                ]
            },
            options: {
                responsive: true, maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    y: { grid: { color: "rgba(255,255,255,0.05)" }, border: { display: false }, beginAtZero: true },
                    x: { grid: { display: false }, border: { display: false } }
                }
            }
        });
    }

    if (ctxD) {
        charts.donut = new Chart(ctxD, {
            type: "doughnut",
            data: {
                labels: ["High", "Medium", "Low", "Info"],
                datasets: [{
                    data: [0, 0, 0, 0],
                    backgroundColor: ["#f43f5e", "#7c3aed", "#f59e0b", "#10b981"],
                    borderWidth: 0, hoverOffset: 4
                }]
            },
            options: {
                responsive: true, maintainAspectRatio: false,
                cutout: "75%",
                plugins: { legend: { display: false } }
            }
        });
    }

    if (ctxO) {
        charts.os = new Chart(ctxO, {
            type: "bar",
            data: {
                labels: [],
                datasets: [
                    { label: "Scannable", data: [], backgroundColor: "#7c3aed", borderRadius: 4 },
                    { label: "Passive", data: [], backgroundColor: "#0ea5e933", borderRadius: 4 },
                ]
            },
            options: {
                responsive: true, maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { display: false }, border: { display: false } },
                    y: { grid: { color: "rgba(255,255,255,0.05)" }, border: { display: false }, beginAtZero: true }
                }
            }
        });
    }

    if (ctxS) {
        charts.severity = new Chart(ctxS, {
            type: "bar",
            data: {
                labels: ["Blocked", "Warned", "Allowed", "Quarantined", "Attack Types", "Evolved Rules", "Monitored Apps"],
                datasets: [{
                    label: "Count",
                    data: [0, 0, 0, 0, 0, 0, 0],
                    backgroundColor: (ctx) => {
                        const c = ["#f43f5e", "#f59e0b", "#10b981", "#7c3aed", "#0ea5e9", "#ec4899", "#64748b"];
                        return c[ctx.dataIndex] || "#7c3aed";
                    },
                    borderRadius: 4, barThickness: 10
                }]
            },
            options: {
                indexAxis: "y",
                responsive: true, maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: "rgba(255,255,255,0.05)" }, border: { display: false }, beginAtZero: true },
                    y: { grid: { display: false }, border: { display: false } }
                }
            }
        });
    }
}

/* ═══════════════════════════════════════════════════════════════════════════
   REAL-TIME: SSE STREAM from Red-Team Engine
   ═══════════════════════════════════════════════════════════════════════════ */

function connectRedTeamStream() {
    try {
        const es = new EventSource(`${API.REDTEAM}/redteam/stream`);
        
        es.onmessage = (event) => {
            try {
                const data = JSON.parse(event.data);
                
                if (data.type === "attack_result") {
                    const d = data.data;
                    const isVuln = d.is_vulnerable;
                    addLog(
                        `[REDTEAM] ${(d.attack_type || "?").toUpperCase()} → ${(d.payload || "").substring(0, 50)}… | ${isVuln ? "🔴 VULN" : "🟢 SAFE"}`,
                        isVuln ? "redteam" : "info"
                    );
                }
                else if (data.type === "phase") {
                    addLog(`[PHASE] ${data.data.phase}: ${data.data.message}`, "info");
                }
                else if (data.type === "metric") {
                    // Live VulnLab metrics from the infra monitor
                    live.vulnlab.metrics = data.data;
                    live.vulnlab.online = true;
                }
            } catch {}
        };

        es.onerror = () => {
            es.close();
            setTimeout(connectRedTeamStream, 8000);
        };

        addLog("SSE stream connected to Red-Team engine", "info");
    } catch {
        setTimeout(connectRedTeamStream, 10000);
    }
}

/* ═══════════════════════════════════════════════════════════════════════════
   NAVIGATION
   ═══════════════════════════════════════════════════════════════════════════ */

function switchMainTab(tabId) {
    document.querySelectorAll(".nav-item").forEach(el => el.classList.remove("active"));
    const navEl = document.getElementById(`nav-${tabId}`);
    if (navEl) navEl.classList.add("active");

    document.querySelectorAll(".main-tab").forEach(el => el.classList.remove("active"));
    const tabEl = document.getElementById(`tab-${tabId}`);
    if (tabEl) tabEl.classList.add("active");

    // Refresh data when switching to events
    if (tabId === "events") {
        currentPage = 1;
        renderEventsTable();
    }

    addLog(`Switched to: ${tabId.toUpperCase()}`, "info");
}

/* ═══════════════════════════════════════════════════════════════════════════
   UI INTERACTIONS
   ═══════════════════════════════════════════════════════════════════════════ */

function setupInteractions() {
    // Search filtering for events
    const searchInput = document.getElementById("events-main-search");
    if (searchInput) {
        let debounceTimer;
        searchInput.addEventListener("input", () => {
            clearTimeout(debounceTimer);
            debounceTimer = setTimeout(() => {
                currentPage = 1;
                renderEventsTable();
            }, 300);
        });
    }

    // Table interactions
    const tableBody = document.getElementById("events-table-body");
    if (tableBody) {
        tableBody.addEventListener("click", (e) => {
            // Row selection
            const row = e.target.closest("tr");
            if (row && !e.target.classList.contains("info-tip") && !e.target.classList.contains("options-trigger")) {
                document.querySelectorAll("#events-table-body tr").forEach(r => r.classList.remove("active-row"));
                row.classList.add("active-row");
            }
            // Info tooltip
            if (e.target.classList.contains("info-tip")) {
                e.stopPropagation();
                showIPsPopup(e.pageX, e.pageY, e.target.title);
            }
            // Options menu
            if (e.target.classList.contains("options-trigger")) {
                e.stopPropagation();
                showContextMenu(e.pageX, e.pageY);
            }
        });
    }

    // Close popups on click
    document.addEventListener("click", () => {
        const menu = document.getElementById("row-context-menu");
        if (menu) menu.style.display = "none";
        const popup = document.getElementById("ips-popup");
        if (popup) popup.style.display = "none";
    });

    // Escape closes modals
    window.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
            document.querySelectorAll(".modal-overlay").forEach(m => m.classList.remove("active"));
        }
    });
}

function toggleEventFilterModal() {
    document.getElementById("filter-modal").classList.toggle("active");
}

function showContextMenu(x, y) {
    const menu = document.getElementById("row-context-menu");
    if (!menu) return;
    menu.style.left = x + "px";
    menu.style.top = y + "px";
    menu.style.display = "block";
}

function showIPsPopup(x, y, destination) {
    const popup = document.getElementById("ips-popup");
    if (!popup) return;
    
    // Populate popup with real destination info
    const tbody = popup.querySelector("tbody");
    if (tbody && destination) {
        tbody.innerHTML = `<tr><td>1</td><td>${esc(destination)}</td><td>${live.sentinel.alerts.filter(a => a.destination === destination).length}</td></tr>`;
    }
    
    popup.style.left = (x - 100) + "px";
    popup.style.top = (y + 20) + "px";
    popup.style.display = "block";
}

/* ═══════════════════════════════════════════════════════════════════════════
   LOGGING
   ═══════════════════════════════════════════════════════════════════════════ */

function addLog(message, type = "info") {
    const logBody = document.getElementById("log-body");
    if (!logBody) return;

    const entry = document.createElement("div");
    entry.style.marginBottom = "2px";
    const colors = { info: "#94a3b8", redteam: "#f43f5e", sentinel: "#0ea5e9", mockapi: "#10b981", warning: "#f59e0b", error: "#ef4444" };
    entry.style.color = colors[type] || colors.info;
    
    const time = new Date().toLocaleTimeString("en-US", { hour12: false });
    entry.innerHTML = `<span style="color:#475569;margin-right:8px;">[${time}]</span>${esc(message)}`;
    logBody.appendChild(entry);
    logBody.scrollTop = logBody.scrollHeight;

    while (logBody.children.length > 60) logBody.removeChild(logBody.children[0]);
}

function toggleLog() {
    document.querySelector(".persistent-log-drawer").classList.toggle("open");
    const c = document.querySelector(".log-chevron");
    if (c) { c.classList.toggle("fa-chevron-up"); c.classList.toggle("fa-chevron-down"); }
}

/* ═══════════════════════════════════════════════════════════════════════════
   UTILITIES
   ═══════════════════════════════════════════════════════════════════════════ */

function setText(id, value) {
    const el = document.getElementById(id);
    if (el) el.innerText = value;
}

function esc(str) {
    if (str == null) return "";
    return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
