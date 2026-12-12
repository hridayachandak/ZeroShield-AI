const path = require('path');
require('dotenv').config({ path: path.resolve(__dirname, '.env') });

const express = require('express');
const cors = require('cors');
const http = require('http');
const mongoose = require('mongoose');
const { Server } = require("socket.io");
const jwt = require('jsonwebtoken');
const { analyzeLog } = require('./ai-engine');
const authRoutes = require('./routes/auth');
const deviceRoutes = require('./routes/devices');
const agentRoutes = require('./routes/agent');
const threatIntelligenceRoutes = require('./routes/threatIntelligence');
const threatRoutes = require('./routes/threats');
const analysisRoutes = require('./routes/analysis');
const notificationRoutes = require('./routes/notifications');
const securityLogRoutes = require('./routes/securityLogs');
const { markStaleDevicesOffline } = require('./routes/devicePresence');
const { JWT_SECRET } = require('./middleware/userAuth');
const { startThreatIntelScheduler } = require('./services/threatIntelligence');
const { recordSecurityLogSafely } = require('./services/securityLogs');
const Log = require('./models/Log');

const app = express();
const PORT = process.env.PORT || 3000;
const DEFAULT_CORS_ORIGINS = [
    'http://localhost:5173',
    'http://127.0.0.1:5173',
    'http://localhost:5175',
    'http://127.0.0.1:5175'
];
const allowedOrigins = (() => {
    const configured = process.env.CORS_ORIGINS;
    if (!configured) return DEFAULT_CORS_ORIGINS;
    const origins = configured.split(',').map((origin) => origin.trim()).filter(Boolean);
    if (origins.length === 0) throw new Error('CORS_ORIGINS must contain at least one browser origin.');
    return [...new Set(origins.map((origin) => {
        let parsed;
        try {
            parsed = new URL(origin);
        } catch {
            throw new Error('CORS_ORIGINS contains an invalid URL origin.');
        }
        if (
            !['http:', 'https:'].includes(parsed.protocol) ||
            parsed.pathname !== '/' ||
            parsed.search ||
            parsed.hash ||
            parsed.username ||
            parsed.password
        ) {
            throw new Error('CORS_ORIGINS values must be exact HTTP(S) origins without paths or credentials.');
        }
        return parsed.origin;
    }))];
})();

function allowConfiguredOrigin(origin, callback) {
    return callback(null, !origin || allowedOrigins.includes(origin));
}

// Set up server and generic WebSockets
const server = http.createServer(app);
const io = new Server(server, {
    cors: { origin: allowedOrigins, methods: ['GET', 'POST'], allowedHeaders: ['Content-Type', 'Authorization'] }
});
app.set('io', io);

app.use(cors({
    origin: allowConfiguredOrigin,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json({ limit: '64kb' }));
app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed') {
        return res.status(400).json({ error: 'Request body must be valid JSON.' });
    }
    if (err.type === 'entity.too.large') {
        return res.status(413).json({ error: 'Request body is too large.' });
    }
    return next(err);
});

app.use((req, res, next) => {
    const requestPath = req.originalUrl.split('?')[0];
    const startedAt = Date.now();
    res.once('finish', () => {
        if (
            !req.userId ||
            req.method === 'OPTIONS' ||
            requestPath === '/api/health' ||
            requestPath.startsWith('/api/logs')
        ) return;
        const statusCode = res.statusCode;
        recordSecurityLogSafely({
            owner: req.userId,
            sourceType: 'api_request',
            sourceId: new mongoose.Types.ObjectId().toString(),
            category: 'api',
            severity: statusCode >= 500 ? 'high' : statusCode >= 400 ? 'medium' : 'informational',
            eventType: 'api.request',
            source: 'API Gateway',
            description: `${req.method} ${requestPath} returned HTTP ${statusCode}.`,
            occurredAt: new Date(),
            sourceIP: req.ip,
            detectionMethod: 'Express API request audit',
            responseStatus: 'not_applicable',
            sourceKind: 'LIVE',
            details: { method: req.method, path: requestPath, statusCode, durationMs: Date.now() - startedAt }
        }, io, 'API request');
    });
    next();
});

io.use((socket, next) => {
    const token = socket.handshake.auth && socket.handshake.auth.token;
    if (!token) return next();
    if (!JWT_SECRET) return next(new Error('Authentication is not configured on this server.'));
    try {
        const payload = jwt.verify(token, JWT_SECRET);
        if (!payload.id) return next(new Error('Invalid authentication token.'));
        socket.userId = String(payload.id);
        return next();
    } catch (error) {
        return next(new Error('Invalid or expired authentication token.'));
    }
});

// Boot MongoDB Connection
mongoose.connect(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/zeroshield')
  .then(() => {
      console.log('[DB] MongoDB elegantly connected for SaaS continuity.');
      startThreatIntelScheduler();
  })
  .catch(err => console.error('[DB] MongoDB connection failed. Authentication endpoints will return HTTP 503 until MongoDB is available.', err.message));

// Register User Authentication Routes
app.use('/api/auth', authRoutes);
app.use('/api/devices', deviceRoutes);
app.use('/api/agent', agentRoutes);
app.use('/api/threat-intelligence', threatIntelligenceRoutes);
app.use('/api/threats', threatRoutes);
app.use('/api/analysis', analysisRoutes);
app.use('/api/notifications', notificationRoutes);
app.use('/api/logs', securityLogRoutes);
app.use('/api/detections', (req, res, next) => {
    req.url = '/';
    threatRoutes(req, res, next);
});

io.on('connection', (socket) => {
    if (socket.userId) socket.join(`user:${socket.userId}`);
});

setInterval(() => {
    if (mongoose.connection.readyState !== 1) return;
    markStaleDevicesOffline(io).catch((error) => {
        console.error('[DEVICES] Offline status check failed:', error.message);
    });
}, 30 * 1000).unref();

// Fallback arrays for prototype performance
const cloudLogs = [];
const denyList = [];
const isolationLogs = [];

const systemServices = [
  { name:'Auth Gateway', status:'active', icon: 'Lock' },
  { name:'API Proxy', status:'active', icon: 'ArrowRightLeft' },
  { name:'Data Pipeline', status:'active', icon: 'Database' },
  { name:'ML Engine', status:'active', icon: 'Brain' },
  { name:'Container Orch', status:'active', icon: 'Boxes' },
  { name:'Log Aggregator', status:'active', icon: 'FileText' }
];

let liveApiWindow = 0;
let liveTrafficWindow = 0;

setInterval(() => { liveApiWindow = 0; liveTrafficWindow = 0; }, 1000);

function emitDashboardStats() {
    const totalEvents = cloudLogs.length;
    const latestLog = totalEvents > 0 ? cloudLogs[totalEvents - 1] : null;
    const currentRiskScore = (latestLog && latestLog.riskScore) ? latestLog.riskScore : 0;
    const totalThreatsDetected = Math.floor(totalEvents * 0.625);
    const totalThreatsPrevented = Math.floor(totalEvents * 0.25);
    const recentAutomatedIsolations = [...isolationLogs].reverse().slice(0, 50);

    const apiCallsPerSec = liveApiWindow > 0 ? liveApiWindow : Math.floor(Math.random() * 50) + 700;
    const networkMb = liveTrafficWindow > 0 ? (liveTrafficWindow / 1024).toFixed(1) : (Math.random() * 2 + 1).toFixed(1);
    const activeUsers = Math.floor(200 + Math.random() * 30);

    io.emit('stats_update', {
        currentRiskScore, totalEvents, totalThreatsDetected, totalThreatsPrevented,
        recentAutomatedIsolations, services: systemServices,
        liveMetrics: { apiCalls: apiCallsPerSec, networkTraffic: parseFloat(networkMb), activeUsers }
    });
}

io.on('connection', (socket) => {
    emitDashboardStats();

    // Catch the Socket.io signal triggered by the frontend Dashboard Simulator Button
    socket.on('launch_sim_burst', async () => {
        io.emit('live_alert', {
            type: 'warning', msg: 'Simulated Zero-day attack burst initiated via WebSocket.',
            src: 'UI/Admin', time: new Date().toLocaleTimeString('en-US',{hour12:false})
        });

        for (let i = 0; i < 50; i++) {
            await processIngestion({
                timestamp: new Date().toISOString(),
                sourceIP: "10.13.37." + (Math.floor(Math.random() * 255)), 
                apiCall: "iam:AttachRolePolicy", 
                dataVolume: Math.floor(Math.random() * 1000) + 5000 
            });
        }
    });
});

// Centralized processing function so both external APIs or internal simulators can use it
async function processIngestion(data) {
    const { timestamp, sourceIP, apiCall, dataVolume } = data;

    if (denyList.includes(sourceIP)) return { status: 403, error: "Traffic blocked. IP is on the ZeroShield DenyList." };

    liveApiWindow += 1;
    liveTrafficWindow += dataVolume || 0;

    const newLog = { id: cloudLogs.length + 1, timestamp, sourceIP, apiCall, dataVolume, ingestedAt: new Date().toISOString() };
    const analysisResult = analyzeLog(newLog, cloudLogs);
    
    // Inject Risk Score
    const finalLog = { ...newLog, riskScore: analysisResult.riskScore, isAnomaly: analysisResult.isAnomaly, reasons: analysisResult.reasons };
    cloudLogs.push(finalLog);
    
    // Async save to mongo if connected
    try { const dbLog = new Log(finalLog); await dbLog.save(); } catch(e) {}

    io.emit('new_log', finalLog);
    emitDashboardStats();

    if (analysisResult.isAnomaly) {
        if (analysisResult.riskScore > 60) {
            io.emit('live_alert', {
                type: 'critical',
                msg: `Anomaly Detected: Volatile Access Pattern.`,
                src: sourceIP, time: new Date().toLocaleTimeString('en-US',{hour12:false})
            });
        }

        if (analysisResult.riskScore > 80) {
            if (!denyList.includes(sourceIP)) {
                denyList.push(sourceIP);
                isolationLogs.push({ ip: sourceIP, timestamp: new Date().toISOString(), reason: `Threshold Limit Reached (${analysisResult.riskScore}/100)` });
                
                const activeIdx = systemServices.findIndex(s => s.status === 'active');
                if (activeIdx > -1) systemServices[activeIdx].status = 'isolated';
                
                io.emit('live_alert', {
                    type: 'critical', msg: 'Service node automatically ISOLATED and IP blacklisted.',
                    src: sourceIP, time: new Date().toLocaleTimeString('en-US',{hour12:false})
                });
            }
        }
    }

    return { status: 201, message: "Log processed", analysis: analysisResult };
}

app.post('/api/ingest', async (req, res) => {
    const { timestamp, sourceIP, apiCall, dataVolume } = req.body;
    if (!timestamp || !sourceIP || !apiCall || dataVolume === undefined) {
        return res.status(400).json({ error: "Missing fields" });
    }
    const result = await processIngestion({ timestamp, sourceIP, apiCall, dataVolume });
    return res.status(result.status).json(result);
});

app.post('/api/analyze', (req, res, next) => {
    req.url = '/analyze';
    threatRoutes(req, res, next);
});

app.get('/api/health', (req, res) => res.status(200).json({ status: 'ok' }));

app.get('/api/stats', (req, res) => {
    // Generate dummy historical charts
    const trafficData = [
        { time: '00:00', value: 250, anomalies: 10 },
        { time: '02:00', value: 650, anomalies: 15 },
        { time: '04:00', value: 350, anomalies: 22 },
        { time: '06:00', value: 230, anomalies: 12 },
        { time: '08:00', value: 480, anomalies: 15 },
        { time: '10:00', value: 430, anomalies: 8 },
        { time: '12:00', value: 630, anomalies: 90 },
        { time: '14:00', value: 450, anomalies: 70 },
        { time: '16:00', value: 380, anomalies: 15 },
        { time: '18:00', value: 280, anomalies: 22 },
        { time: '20:00', value: 450, anomalies: 10 },
        { time: '22:00', value: 480, anomalies: 25 },
        { time: '24:00', value: 270, anomalies: 12 }
    ];
    
    const apiActivityData = [
        { day: 'Mon', requests: 2900, errors: 120, blocked: 20 },
        { day: 'Tue', requests: 5038, errors: 139, blocked: 40 },
        { day: 'Wed', requests: 1800, errors: 50,  blocked: 15 },
        { day: 'Thu', requests: 3100, errors: 70,  blocked: 30 },
        { day: 'Fri', requests: 4900, errors: 80,  blocked: 40 },
        { day: 'Sat', requests: 6400, errors: 90,  blocked: 60 },
        { day: 'Sun', requests: 6200, errors: 110, blocked: 50 }
    ];
    
    const riskTrendData = Array.from({ length: 30 }).map((_, i) => ({
        day: i + 1,
        score: Math.floor(Math.random() * 40) + 20
    }));

    const totalEvents = cloudLogs.length;
    res.json({
        risk_score: cloudLogs.length > 0 ? cloudLogs[cloudLogs.length - 1].riskScore : 12,
        active_alerts: Math.floor(totalEvents * 0.625) || 3,
        monitored_endpoints: 1250,
        system_status: 'Online',
        traffic_data: trafficData,
        api_activity: apiActivityData,
        risk_trend: riskTrendData
    });
});


app.get('/api/simulation-results', (req, res) => {
    res.json({
        api: {
            title: "API Injection Attack",
            subtitle: "Simulated 500 malicious API requests with various injection payloads",
            score: 82,
            findings: [
                { title: "SQL Injection on /api/users", severity: "critical", mitigation: "Implement parameterized queries and input validation" },
                { title: "NoSQL Injection on /api/search", severity: "high", mitigation: "Sanitize query operators and enforce schema validation" },
                { title: "Missing rate limiting on /api/auth", severity: "medium", mitigation: "Add rate limiting middleware (100 req/min per IP)" }
            ]
        },
        ddos: {
            title: "DDoS Traffic Spike",
            subtitle: "Simulated volumetric DDoS attack on load balancer",
            score: 75,
            findings: [
                { title: "Load Balancer Saturation", severity: "critical", mitigation: "Enable automatic scaling and WAF rate limits" },
                { title: "High memory usage on API servers", severity: "high", mitigation: "Optimize endpoint response caching" }
            ]
        },
        lateral: {
            title: "Lateral Movement",
            subtitle: "Simulated internal network traversal after initial breach",
            score: 90,
            findings: [
                { title: "Unrestricted VPC Peering", severity: "critical", mitigation: "Implement strict micro-segmentation policies" },
                { title: "Plaintext credentials in memory", severity: "critical", mitigation: "Cycle all service accounts and utilize secrets manager" }
            ]
        }
    });
});

app.post('/api/simulate', async (req, res) => {
    // Return early to free request
    res.status(202).json({ message: "Zero-Day Attack burst initiated" });

    const NUM_MALICIOUS_REQUESTS = 100;
    io.emit('live_alert', {
        type: 'warning', msg: 'Simulated Zero-day attack sequence initiated by user.',
        src: 'UI/Admin', time: new Date().toLocaleTimeString('en-US',{hour12:false})
    });

    for (let i = 0; i < NUM_MALICIOUS_REQUESTS; i++) {
        await processIngestion({
            timestamp: new Date().toISOString(),
            sourceIP: "10.13.37.99", 
            apiCall: "iam:AttachRolePolicy", 
            dataVolume: Math.floor(Math.random() * 1000) + 5000 
        });
    }
});

server.listen(PORT, () => {
    console.log(`[SYS] ZeroShield Full-Stack Mode Running on port ${PORT}`);
});
