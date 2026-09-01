// Global Chart & Map Instances
let trendChart = null;
let protocolChart = null;
let websocket = null;
let leafletMap = null;
let activeMapMarkers = {};
let soundAlertsEnabled = true;

// Initialize Dashboard on Page Load
document.addEventListener("DOMContentLoaded", () => {
    initCharts();
    initMap();
    fetchStats();
    fetchServices();
    fetchAttackEvents();
    connectWebSocket();
});

// Sound & Desktop Notification Settings
function toggleAudioAlerts() {
    soundAlertsEnabled = !soundAlertsEnabled;
    const icon = document.getElementById("icon-sound");
    const text = document.getElementById("text-sound");
    if (soundAlertsEnabled) {
        if (icon) icon.className = "fa-solid fa-volume-high";
        if (text) text.innerText = "Sound: ON";
    } else {
        if (icon) icon.className = "fa-solid fa-volume-xmark text-rose-400";
        if (text) text.innerText = "Sound: OFF";
    }
}

// Web Audio API Synthesizer (Synthesizes realistic dual-tone cyber radar alarm)
function playCyberAlarmSound() {
    if (!soundAlertsEnabled) return;
    try {
        const AudioCtx = window.AudioContext || window.webkitAudioContext;
        if (!AudioCtx) return;
        const ctx = new AudioCtx();

        const osc = ctx.createOscillator();
        const gain = ctx.createGain();

        osc.type = "sawtooth";
        osc.frequency.setValueAtTime(880, ctx.currentTime); // A5 note
        osc.frequency.exponentialRampToValueAtTime(440, ctx.currentTime + 0.25); // A4 note

        gain.gain.setValueAtTime(0.15, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.25);

        osc.connect(gain);
        gain.connect(ctx.destination);

        osc.start(ctx.currentTime);
        osc.stop(ctx.currentTime + 0.25);
    } catch (e) {
        console.warn("Audio playback not permitted yet:", e);
    }
}

// Request Browser Desktop Notifications
function requestDesktopNotifications() {
    if (!("Notification" in window)) {
        alert("This browser does not support desktop notifications.");
        return;
    }
    if (Notification.permission === "granted") {
        alert("Desktop notifications are already enabled!");
    } else {
        Notification.requestPermission().then(permission => {
            if (permission === "granted") {
                new Notification("CanaryGuard SOC Alert System", {
                    body: "Desktop notification alerts enabled successfully!",
                    icon: "https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/svgs/solid/shield-cat.svg"
                });
            }
        });
    }
}

// Trigger Desktop Notification Banner
function triggerDesktopNotification(evt) {
    if (!("Notification" in window) || Notification.permission !== "granted") return;

    new Notification(`⚠️ CanaryGuard Alert: ${evt.service_name} Attack Intercepted`, {
        body: `Attacker IP: ${evt.src_ip} (${evt.country || 'Unknown'})\nRisk Level: ${evt.risk_level}\nTarget Port: ${evt.dst_port}`,
        tag: `attack_${evt.id}`
    });
}

// Initialize Leaflet Dark GeoIP Threat Map
function initMap() {
    const mapEl = document.getElementById("threat-map");
    if (!mapEl) return;

    // Center map on global view
    leafletMap = L.map("threat-map", {
        center: [20, 0],
        zoom: 2,
        minZoom: 2,
        maxZoom: 8,
        zoomControl: true,
        attributionControl: false
    });

    // Dark Mode Tile Layer
    L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
        maxZoom: 18,
        subdomains: ["a", "b", "c"]
    }).addTo(leafletMap);
}

// Update Map Markers from Server Stats
function updateMapMarkers(markersData) {
    if (!leafletMap || !markersData) return;

    markersData.forEach(m => {
        if (m.lat && m.lng && m.lat !== 0 && m.lng !== 0) {
            addThreatMarker(m.lat, m.lng, m.ip, m.country, m.city, m.risk_level, m.count);
        }
    });
}

// Add/Update Single Pulsing Threat Marker on Map
function addThreatMarker(lat, lng, ip, country, city, riskLevel, count = 1) {
    if (!leafletMap) return;

    const markerKey = `${ip}_${lat}_${lng}`;

    if (activeMapMarkers[markerKey]) {
        // Marker exists, update popup content
        const marker = activeMapMarkers[markerKey];
        marker.setPopupContent(`
            <div class="text-xs font-sans space-y-1">
                <div class="font-bold text-rose-400 code-font flex items-center gap-1">
                    <i class="fa-solid fa-user-ninja text-xs"></i> ${ip}
                </div>
                <div class="text-gray-300">${city}, ${country}</div>
                <div class="text-[11px] text-amber-400 font-semibold">${count} Attacks Intercepted</div>
            </div>
        `);
    } else {
        // Create custom pulsing HTML marker
        const pulseIcon = L.divIcon({
            className: "custom-threat-icon",
            html: `<div class="threat-marker-pulse"></div>`,
            iconSize: [16, 16],
            iconAnchor: [8, 8]
        });

        const marker = L.marker([lat, lng], { icon: pulseIcon }).addTo(leafletMap);
        marker.bindPopup(`
            <div class="text-xs font-sans space-y-1">
                <div class="font-bold text-rose-400 code-font flex items-center gap-1">
                    <i class="fa-solid fa-user-ninja text-xs"></i> ${ip}
                </div>
                <div class="text-gray-300">${city}, ${country}</div>
                <div class="text-[11px] text-amber-400 font-semibold">${count} Attacks Intercepted</div>
            </div>
        `);

        activeMapMarkers[markerKey] = marker;
    }
}

// Setup WebSocket Connection
function connectWebSocket() {
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${protocol}//${window.location.host}/ws/attacks`;
    
    websocket = new WebSocket(wsUrl);

    websocket.onopen = () => {
        const wsStatusEl = document.getElementById("ws-status");
        if (wsStatusEl) {
            wsStatusEl.innerText = "WebSocket: Connected";
            wsStatusEl.parentElement.className = "flex items-center gap-2 px-3 py-1.5 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-400";
        }
    };

    websocket.onmessage = (event) => {
        try {
            const data = JSON.parse(event.data);
            if (data.type === "NEW_ATTACK") {
                handleNewAttackEvent(data.event);
            }
        } catch (e) {
            console.error("Error parsing WebSocket message:", e);
        }
    };

    websocket.onclose = () => {
        const wsStatusEl = document.getElementById("ws-status");
        if (wsStatusEl) {
            wsStatusEl.innerText = "WebSocket: Reconnecting...";
            wsStatusEl.parentElement.className = "flex items-center gap-2 px-3 py-1.5 rounded-full bg-rose-500/10 border border-rose-500/30 text-xs text-rose-400";
        }
        // Try reconnecting after 3 seconds
        setTimeout(connectWebSocket, 3000);
    };
}

// Handle Real-Time Incoming Attack Event
function handleNewAttackEvent(evt) {
    // 1. Prepend new row to table
    const tbody = document.getElementById("attack-events-tbody");
    if (tbody) {
        const tr = document.createElement("tr");
        tr.className = "hover:bg-gray-800/40 transition-colors animate-new-attack";
        tr.innerHTML = renderEventRowHTML(evt);
        tbody.insertBefore(tr, tbody.firstChild);

        // Limit table rows to 50
        if (tbody.children.length > 50) {
            tbody.removeChild(tbody.lastChild);
        }
    }

    // 2. Add marker to GeoIP Threat Map if lat/lng present
    if (evt.latitude && evt.longitude && evt.latitude !== 0 && evt.longitude !== 0) {
        addThreatMarker(evt.latitude, evt.longitude, evt.src_ip, evt.country, evt.city, evt.risk_level);
    }

    // 3. Play Cyber Radar Alarm Sound
    playCyberAlarmSound();

    // 4. Trigger Desktop Notification Banner
    triggerDesktopNotification(evt);

    // 5. Refresh stats and charts
    fetchStats();
}

// Render Table Row HTML
function renderEventRowHTML(evt) {
    const riskBadgeClass = getRiskBadgeClass(evt.risk_level);
    const timeFormatted = evt.created_at || new Date().toLocaleTimeString();

    return `
        <td class="py-3 px-4 text-gray-400 whitespace-nowrap">${timeFormatted}</td>
        <td class="py-3 px-4">
            <span class="px-2 py-0.5 rounded bg-gray-800 text-cyan-400 border border-gray-700 font-semibold">${evt.service_name} (${evt.dst_port})</span>
        </td>
        <td class="py-3 px-4 font-semibold text-white">${evt.src_ip}:${evt.src_port || 'N/A'}</td>
        <td class="py-3 px-4 text-gray-300">
            <span class="inline-flex items-center gap-1">
                <i class="fa-solid fa-location-dot text-cyan-500/70 text-xs"></i>
                ${evt.city}, ${evt.country}
            </span>
        </td>
        <td class="py-3 px-4">
            <span class="px-2.5 py-1 rounded-full text-xs font-bold ${riskBadgeClass}">
                ${evt.risk_level}
            </span>
        </td>
        <td class="py-3 px-4 text-gray-300 text-xs max-w-md truncate" title="${escapeHtml(evt.raw_log)}">
            ${escapeHtml(evt.raw_log)}
        </td>
    `;
}

function getRiskBadgeClass(level) {
    switch (level ? level.toUpperCase() : '') {
        case 'CRITICAL': return 'badge-critical';
        case 'HIGH': return 'badge-high';
        case 'MEDIUM': return 'badge-medium';
        default: return 'badge-low';
    }
}

// Fetch System Dashboard Statistics & Update Charts
async function fetchStats() {
    try {
        const res = await fetch("/api/stats");
        if (!res.ok) return;
        const stats = await res.json();

        // Update Numbers
        document.getElementById("metric-total-attacks").innerText = stats.total_attacks.toLocaleString();
        document.getElementById("metric-active-nodes").innerText = stats.active_nodes;
        document.getElementById("metric-critical-threats").innerText = stats.critical_threats.toLocaleString();
        document.getElementById("metric-unique-attackers").innerText = stats.unique_attackers.toLocaleString();

        // Update Charts
        updateTrendChart(stats.recent_trend);
        updateProtocolChart(stats.protocol_distribution);

        // Update Map Markers
        if (stats.map_markers) {
            updateMapMarkers(stats.map_markers);
        }

        // Update Top Attackers
        renderTopAttackers(stats.top_attackers);

    } catch (err) {
        console.error("Failed to fetch system stats:", err);
    }
}

// Initialize Chart.js Instances
function initCharts() {
    // 1. Attack Velocity Trend Chart
    const ctxTrend = document.getElementById("chart-trend").getContext("2d");
    trendChart = new Chart(ctxTrend, {
        type: "line",
        data: {
            labels: [],
            datasets: [{
                label: "Attacks Intercepted",
                data: [],
                borderColor: "#06b6d4",
                backgroundColor: "rgba(6, 182, 212, 0.1)",
                borderWidth: 2,
                fill: true,
                tension: 0.4,
                pointRadius: 4,
                pointHoverRadius: 6,
                pointBackgroundColor: "#06b6d4"
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false }
            },
            scales: {
                x: {
                    grid: { color: "rgba(255, 255, 255, 0.05)" },
                    ticks: { color: "#9ca3af", font: { size: 10 } }
                },
                y: {
                    grid: { color: "rgba(255, 255, 255, 0.05)" },
                    ticks: { color: "#9ca3af", font: { size: 10 }, stepSize: 1 },
                    beginAtZero: true
                }
            }
        }
    });

    // 2. Protocol Distribution Chart
    const ctxProto = document.getElementById("chart-protocol").getContext("2d");
    protocolChart = new Chart(ctxProto, {
        type: "doughnut",
        data: {
            labels: [],
            datasets: [{
                data: [],
                backgroundColor: [
                    "#06b6d4", "#10b981", "#f59e0b", "#f43f5e", "#8b5cf6", "#ec4899"
                ],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: "right",
                    labels: { color: "#9ca3af", font: { size: 11 } }
                }
            },
            cutout: "70%"
        }
    });
}

function updateTrendChart(trendData) {
    if (!trendChart || !trendData) return;
    trendChart.data.labels = trendData.map(d => d.time);
    trendChart.data.datasets[0].data = trendData.map(d => d.count);
    trendChart.update();
}

function updateProtocolChart(protoData) {
    if (!protocolChart || !protoData) return;
    protocolChart.data.labels = protoData.map(d => d.service);
    protocolChart.data.datasets[0].data = protoData.map(d => d.count);
    protocolChart.update();
}

// Render Top Attacker List
function renderTopAttackers(attackers) {
    const listEl = document.getElementById("top-attackers-list");
    if (!listEl) return;

    if (!attackers || attackers.length === 0) {
        listEl.innerHTML = `<div class="text-xs text-gray-500 text-center py-4">No attack data recorded yet.</div>`;
        return;
    }

    listEl.innerHTML = attackers.map(a => `
        <div class="flex items-center justify-between p-2.5 rounded-lg bg-gray-900/60 border border-gray-800/80">
            <div class="flex items-center space-x-3">
                <div class="w-8 h-8 rounded-full bg-cyan-500/10 text-cyan-400 flex items-center justify-center font-bold text-xs">
                    <i class="fa-solid fa-user-secret"></i>
                </div>
                <div>
                    <p class="text-xs font-semibold text-white code-font">${a.ip}</p>
                    <p class="text-[10px] text-gray-400">${a.country}</p>
                </div>
            </div>
            <span class="text-xs font-bold px-2 py-0.5 rounded bg-gray-800 text-amber-400 border border-gray-700">
                ${a.count} attacks
            </span>
        </div>
    `).join('');
}

// Fetch Services & Render Toggle Cards
async function fetchServices() {
    try {
        const res = await fetch("/api/services");
        if (!res.ok) return;
        const services = await res.json();

        const grid = document.getElementById("services-grid");
        if (!grid) return;

        grid.innerHTML = services.map(s => `
            <div class="p-4 rounded-xl bg-gray-900/70 border border-gray-800 flex flex-col justify-between">
                <div class="flex items-center justify-between mb-2">
                    <div class="flex items-center space-x-2">
                        <span class="font-bold text-sm text-white">${s.service_name}</span>
                        <span class="text-xs text-gray-400 code-font">:${s.port}</span>
                    </div>
                    <label class="relative inline-flex items-center cursor-pointer">
                        <input type="checkbox" onchange="toggleService('${s.service_name}', this.checked)" ${s.enabled ? 'checked' : ''} class="sr-only peer">
                        <div class="w-9 h-5 bg-gray-700 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-cyan-500"></div>
                    </label>
                </div>
                <p class="text-xs text-gray-400 mt-1">${s.description}</p>
            </div>
        `).join('');

    } catch (err) {
        console.error("Failed to fetch services:", err);
    }
}

// Toggle Service Enable/Disable
async function toggleService(serviceName, enabled) {
    try {
        await fetch("/api/services/toggle", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ service_name: serviceName, enabled: enabled })
        });
    } catch (err) {
        console.error("Failed to toggle service:", err);
    }
}

// Fetch Attack Events Table
async function fetchAttackEvents() {
    const service = document.getElementById("filter-service")?.value || "ALL";
    const risk = document.getElementById("filter-risk")?.value || "ALL";
    const search = document.getElementById("search-input")?.value || "";

    const params = new URLSearchParams({ limit: 50, service, risk, search });

    try {
        const res = await fetch(`/api/events?${params.toString()}`);
        if (!res.ok) return;
        const events = await res.json();

        const tbody = document.getElementById("attack-events-tbody");
        if (!tbody) return;

        if (events.length === 0) {
            tbody.innerHTML = `<tr><td colspan="6" class="text-center py-6 text-gray-500">No attack events found. Click "Simulate Attacks" to generate test events.</td></tr>`;
            return;
        }

        tbody.innerHTML = events.map(e => `
            <tr class="hover:bg-gray-800/40 transition-colors">
                ${renderEventRowHTML(e)}
            </tr>
        `).join('');

    } catch (err) {
        console.error("Failed to fetch attack events:", err);
    }
}

function handleSearchKey(evt) {
    if (evt.key === "Enter") {
        fetchAttackEvents();
    }
}

// Trigger Attack Simulator
async function triggerSimulation() {
    const btn = document.getElementById("btn-simulate");
    if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<i class="fa-solid fa-spinner animate-spin"></i> Simulating...`;
    }

    try {
        await fetch("/api/simulate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ count: 5, attack_type: "random" })
        });
    } catch (err) {
        console.error("Simulation failed:", err);
    } finally {
        if (btn) {
            btn.disabled = false;
            btn.innerHTML = `<i class="fa-solid fa-bolt"></i> Simulate Attacks`;
        }
    }
}

// Export Logs as CSV
function exportLogsCSV() {
    window.location.href = "/api/export";
}

function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");
}
