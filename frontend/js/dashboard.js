/**
 * NetFlow Analyzer - Dashboard JavaScript
 * Real-time network traffic visualization and control
 */

// Socket.IO connection
let socket = null;
let isConnected = false;
let captureActive = false;
let captureStartTime = null;
let durationInterval = null;

// Chart instances
let protocolChart = null;
let timelineChart = null;

// Data stores
let packets = [];
let protocolData = {};
let timelineData = [];

// Protocol colors for charts
const protocolColors = {
    'TCP': '#00ff88',
    'UDP': '#00d4ff',
    'ICMP': '#ffa502',
    'HTTP': '#a855f7',
    'HTTPS': '#ec4899',
    'DNS': '#22d3ee',
    'ARP': '#fbbf24',
    'UNKNOWN': '#6b7280'
};

// Initialize dashboard
document.addEventListener('DOMContentLoaded', () => {
    initializeSocket();
    initializeCharts();
    setupEventListeners();
    startPeriodicSync();
});

/**
 * Initialize Socket.IO connection
 */
function initializeSocket() {
    socket = io({
        transports: ['websocket', 'polling'],
        reconnection: true,
        reconnectionAttempts: 10,
        reconnectionDelay: 1000
    });

    socket.on('connect', () => {
        console.log('Connected to server');
        isConnected = true;
        updateConnectionStatus(true);
        requestUpdate();
    });

    socket.on('disconnect', () => {
        console.log('Disconnected from server');
        isConnected = false;
        updateConnectionStatus(false);
    });

    socket.on('packet_update', (data) => {
        handlePacketUpdate(data);
    });

    socket.on('connected', (data) => {
        console.log('Server acknowledged connection');
    });

    socket.on('error', (error) => {
        console.error('Socket error:', error);
    });
}

/**
 * Handle incoming packet updates
 */
function handlePacketUpdate(data) {
    // Update packets
    if (data.packets && data.packets.length > 0) {
        packets = data.packets;
        updatePacketTable(packets);
    }

    // Update stats
    if (data.stats) {
        updateStats(data.stats);
        updateProtocolData(data.stats.protocols || {});
    }

    // Update alerts
    if (data.alerts) {
        updateAlerts(data.alerts);
    }
}

/**
 * Update packet table with new packets
 */
function updatePacketTable(packetList) {
    const tbody = document.getElementById('packetTableBody');
    const filter = document.getElementById('protocolFilter').value;

    // Filter packets
    let filteredPackets = packetList;
    if (filter) {
        filteredPackets = packetList.filter(p => p.protocol === filter);
    }

    // Show last 50 packets
    const displayPackets = filteredPackets.slice(-50).reverse();

    if (displayPackets.length === 0) {
        tbody.innerHTML = '<tr class="empty-row"><td colspan="6">No packets captured yet. Start capture to begin monitoring.</td></tr>';
        return;
    }

    const html = displayPackets.map(packet => {
        const time = packet.timestamp ? new Date(packet.timestamp).toLocaleTimeString() : '--:--:--';
        const protocolClass = packet.protocol.toLowerCase();
        
        return `
            <tr>
                <td>${time}</td>
                <td title="${packet.src_ip}:${packet.src_port}">${packet.src_ip}:${packet.src_port}</td>
                <td title="${packet.dst_ip}:${packet.dst_port}">${packet.dst_ip}:${packet.dst_port}</td>
                <td><span class="protocol-badge ${protocolClass}">${packet.protocol}</span></td>
                <td>${packet.length}</td>
                <td title="${packet.info}">${packet.info || '-'}</td>
            </tr>
        `;
    }).join('');

    tbody.innerHTML = html;
}

/**
 * Update statistics display
 */
function updateStats(stats) {
    document.getElementById('totalPackets').textContent = formatNumber(stats.total_packets || 0);
    document.getElementById('activeProtocols').textContent = Object.keys(stats.protocols || {}).length;
    document.getElementById('alertCount').textContent = '0'; // Will be updated from alerts
    document.getElementById('bandwidth').textContent = formatBytes(stats.bytes_captured || 0);

    // Update capture status
    const statusElement = document.getElementById('captureStatus');
    const statusDot = statusElement.querySelector('.status-dot');
    const statusText = statusElement.querySelector('.status-text');

    if (stats.capture_active) {
        statusElement.classList.add('capturing');
        statusElement.classList.remove('active');
        statusText.textContent = 'Capturing...';
    } else if (stats.total_packets > 0) {
        statusElement.classList.add('active');
        statusElement.classList.remove('capturing');
        statusText.textContent = 'Active';
    } else {
        statusElement.classList.remove('active', 'capturing');
        statusText.textContent = 'Idle';
    }
}

/**
 * Update protocol chart data
 */
function updateProtocolData(protocols) {
    protocolData = protocols;
    
    if (protocolChart) {
        const labels = Object.keys(protocols);
        const data = Object.values(protocols);
        const colors = labels.map(p => protocolColors[p] || protocolColors.UNKNOWN);

        protocolChart.data.labels = labels;
        protocolChart.data.datasets[0].data = data;
        protocolChart.data.datasets[0].backgroundColor = colors;
        protocolChart.update('none');
    }

    // Update timeline
    updateTimeline();
}

/**
 * Update traffic timeline chart
 */
function updateTimeline() {
    if (!timelineChart || packets.length === 0) return;

    // Group packets by second (last 30 seconds)
    const now = Date.now();
    const timeline = [];
    
    for (let i = 29; i >= 0; i--) {
        const second = Math.floor((now - i * 1000) / 1000) * 1000;
        const count = packets.filter(p => {
            if (!p.timestamp) return false;
            const pktTime = new Date(p.timestamp).getTime();
            return pktTime >= second && pktTime < second + 1000;
        }).length;
        timeline.push(count);
    }

    timelineChart.data.datasets[0].data = timeline;
    timelineChart.update('none');
}

/**
 * Update alerts display
 */
function updateAlerts(alerts) {
    const container = document.getElementById('alertsContainer');
    document.getElementById('alertCount').textContent = alerts.length;

    if (alerts.length === 0) {
        container.innerHTML = '<div class="no-alerts">No alerts detected</div>';
        return;
    }

    const html = alerts.slice(-10).reverse().map(alert => {
        const time = alert.timestamp ? new Date(alert.timestamp).toLocaleTimeString() : '--:--:--';
        
        return `
            <div class="alert-item ${alert.severity}">
                <svg class="alert-icon" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/>
                    <line x1="12" y1="9" x2="12" y2="13"/>
                    <line x1="12" y1="17" x2="12.01" y2="17"/>
                </svg>
                <div class="alert-content">
                    <div class="alert-type">${alert.type}</div>
                    <div class="alert-message">${alert.message}</div>
                </div>
                <div class="alert-time">${time}</div>
            </div>
        `;
    }).join('');

    container.innerHTML = html;
}

/**
 * Initialize Chart.js charts
 */
function initializeCharts() {
    // Protocol Distribution Chart
    const protocolCtx = document.getElementById('protocolChart').getContext('2d');
    protocolChart = new Chart(protocolCtx, {
        type: 'doughnut',
        data: {
            labels: [],
            datasets: [{
                data: [],
                backgroundColor: [],
                borderWidth: 0,
                hoverOffset: 10
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'right',
                    labels: {
                        color: '#9ca3af',
                        font: {
                            family: 'JetBrains Mono',
                            size: 10
                        },
                        padding: 10,
                        usePointStyle: true,
                        pointStyle: 'circle'
                    }
                }
            },
            cutout: '60%'
        }
    });

    // Traffic Timeline Chart
    const timelineCtx = document.getElementById('timelineChart').getContext('2d');
    timelineChart = new Chart(timelineCtx, {
        type: 'line',
        data: {
            labels: Array.from({length: 30}, (_, i) => `${30 - i}s`),
            datasets: [{
                label: 'Packets/sec',
                data: Array(30).fill(0),
                borderColor: '#00ff88',
                backgroundColor: 'rgba(0, 255, 136, 0.1)',
                fill: true,
                tension: 0.4,
                pointRadius: 0,
                borderWidth: 2
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: false
                }
            },
            scales: {
                x: {
                    display: false
                },
                y: {
                    display: true,
                    grid: {
                        color: 'rgba(45, 55, 72, 0.5)'
                    },
                    ticks: {
                        color: '#6b7280',
                        font: {
                            size: 10
                        },
                        maxTicksLimit: 4
                    },
                    beginAtZero: true
                }
            },
            interaction: {
                intersect: false,
                mode: 'index'
            }
        }
    });
}

/**
 * Setup event listeners
 */
function setupEventListeners() {
    // Start capture button
    document.getElementById('startBtn').addEventListener('click', startCapture);

    // Stop capture button
    document.getElementById('stopBtn').addEventListener('click', stopCapture);

    // Protocol filter
    document.getElementById('protocolFilter').addEventListener('change', () => {
        updatePacketTable(packets);
    });

    // Clear alerts button
    document.getElementById('clearAlerts').addEventListener('click', clearAlerts);
}

/**
 * Start packet capture
 */
async function startCapture() {
    try {
        const response = await fetch('/api/start_capture', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({})
        });

        const result = await response.json();

        if (result.status === 'started' || result.status === 'already_running') {
            captureActive = true;
            captureStartTime = new Date();
            updateCaptureButtons(true);
            startDurationTimer();
            console.log('Capture started');
        }
    } catch (error) {
        console.error('Error starting capture:', error);
        alert('Failed to start capture. Make sure you run the application as Administrator.');
    }
}

/**
 * Stop packet capture
 */
async function stopCapture() {
    try {
        const response = await fetch('/api/stop_capture', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            }
        });

        const result = await response.json();

        captureActive = false;
        updateCaptureButtons(false);
        stopDurationTimer();
        console.log('Capture stopped');
    } catch (error) {
        console.error('Error stopping capture:', error);
    }
}

/**
 * Clear alerts
 */
async function clearAlerts() {
    try {
        await fetch('/api/clear_alerts', {
            method: 'POST'
        });
        updateAlerts([]);
    } catch (error) {
        console.error('Error clearing alerts:', error);
    }
}

/**
 * Request update from server
 */
function requestUpdate() {
    if (socket && isConnected) {
        socket.emit('request_update');
    }
}

/**
 * Start periodic sync
 */
function startPeriodicSync() {
    // Request update every 2 seconds as backup
    setInterval(() => {
        if (isConnected && captureActive) {
            requestUpdate();
        }
    }, 2000);
}

/**
 * Update capture buttons state
 */
function updateCaptureButtons(active) {
    const startBtn = document.getElementById('startBtn');
    const stopBtn = document.getElementById('stopBtn');

    startBtn.disabled = active;
    stopBtn.disabled = !active;
}

/**
 * Update connection status display
 */
function updateConnectionStatus(connected) {
    const statusElement = document.getElementById('captureStatus');
    if (!connected) {
        statusElement.classList.remove('active', 'capturing');
        statusElement.querySelector('.status-text').textContent = 'Disconnected';
    }
}

/**
 * Start duration timer
 */
function startDurationTimer() {
    stopDurationTimer();
    durationInterval = setInterval(() => {
        if (captureStartTime) {
            const duration = new Date() - captureStartTime;
            const formatted = formatDuration(duration);
            document.getElementById('captureDuration').textContent = `Duration: ${formatted}`;
        }
    }, 1000);
}

/**
 * Stop duration timer
 */
function stopDurationTimer() {
    if (durationInterval) {
        clearInterval(durationInterval);
        durationInterval = null;
    }
}

/**
 * Format number with thousands separator
 */
function formatNumber(num) {
    return num.toLocaleString();
}

/**
 * Format bytes to human readable
 */
function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

/**
 * Format duration in milliseconds to HH:MM:SS
 */
function formatDuration(ms) {
    const seconds = Math.floor(ms / 1000);
    const hours = Math.floor(seconds / 3600);
    const minutes = Math.floor((seconds % 3600) / 60);
    const secs = seconds % 60;
    return [hours, minutes, secs]
        .map(v => v.toString().padStart(2, '0'))
        .join(':');
}

