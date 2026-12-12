const crypto = require('crypto');
const express = require('express');
const mongoose = require('mongoose');
const Device = require('../models/Device');
const DeviceTelemetry = require('../models/DeviceTelemetry');
const DeviceSecurityEvent = require('../models/DeviceSecurityEvent');
const DeviceEnrollmentCode = require('../models/DeviceEnrollmentCode');
const requireDevice = require('../middleware/deviceAuth');
const { createRateLimiter } = require('../middleware/userAuth');
const SecurityEvent = require('../models/SecurityEvent');
const Threat = require('../models/Threat');
const { analyzeEvents } = require('../detection-engine/engine');
const { recordSecurityLogSafely } = require('../services/securityLogs');
const {
    validateDeviceInfo,
    validateTelemetry,
    toTelemetrySnapshot
} = require('../utils/deviceTelemetry');

const router = express.Router();
const agentLimiter = createRateLimiter({
    windowMs: 60 * 1000,
    max: 180,
    message: 'Too many agent requests. Retry shortly.'
});

router.use(agentLimiter);

function isDatabaseReady(res) {
    if (mongoose.connection.readyState === 1) return true;
    res.status(503).json({ error: 'Device service is temporarily unavailable.' });
    return false;
}

function getIo(req) {
    return req.app.get('io');
}

function ownerRoom(device) {
    return `user:${device.owner}`;
}

function validateEnrollmentBody(body) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) return 'Request body must be an object.';
    if (typeof body.code !== 'string' || !/^[A-F0-9]{48}$/.test(body.code)) {
        return 'A valid enrollment code is required.';
    }
    return validateDeviceInfo(body.deviceInfo) || validateTelemetry(body.telemetry);
}

function validateSecurityEvents(events) {
    const categories = ['defender', 'firewall', 'system-security', 'agent'];
    const statuses = ['changed', 'unavailable', 'unsupported', 'warning', 'info'];
    const severities = ['info', 'warning', 'critical'];
    if (!Array.isArray(events) || events.length < 1 || events.length > 20) {
        return 'Submit between 1 and 20 security events at a time.';
    }

    function validateEndpointEvents(events) {
        const categories = ['process', 'network', 'login', 'file', 'malware', 'behaviour', 'agent'];
        if (!Array.isArray(events) || events.length < 1 || events.length > 100) {
            return 'Submit between 1 and 100 endpoint events at a time.';
        }
        for (const event of events) {
            if (
                !event ||
                typeof event.eventId !== 'string' ||
                !/^[-A-Za-z0-9_.]{1,128}$/.test(event.eventId) ||
                !categories.includes(event.category) ||
                typeof event.eventType !== 'string' ||
                event.eventType.length < 1 ||
                event.eventType.length > 120 ||
                typeof event.source !== 'string' ||
                event.source.length < 1 ||
                event.source.length > 160 ||
                typeof event.occurredAt !== 'string' ||
                Number.isNaN(Date.parse(event.occurredAt)) ||
                (event.payload !== undefined && (!event.payload || typeof event.payload !== 'object' || Array.isArray(event.payload)))
            ) {
                return 'One or more endpoint events are invalid.';
            }
            if (event.sourceKind !== undefined && !['LIVE', 'DEMO'].includes(event.sourceKind)) {
                return 'Event sourceKind must be LIVE or DEMO.';
            }
        }
        return null;
    }

    async function recordAndAnalyze(req, events) {
        const device = req.device;
        const normalized = events.map((event) => ({
            eventId: event.eventId,
            device: device._id,
            owner: device.owner,
            category: event.category,
            eventType: event.eventType,
            severity: ['low', 'medium', 'high', 'critical'].includes(event.severity) ? event.severity : 'info',
            occurredAt: new Date(event.occurredAt),
            source: event.source,
            payload: event.payload || {},
            sourceKind: event.sourceKind === 'DEMO' ? 'DEMO' : 'LIVE'
        }));

        const stored = [];
        for (const event of normalized) {
            const existing = await SecurityEvent.findOne({ device: device._id, eventId: event.eventId }).select('_id').lean();
            if (existing) continue;
            try {
                const savedEvent = await SecurityEvent.create(event);
                stored.push(savedEvent);
                await recordSecurityLogSafely({
                    owner: savedEvent.owner,
                    sourceType: 'endpoint_event',
                    sourceId: String(savedEvent._id),
                    category: 'endpoint',
                    severity: savedEvent.severity === 'info' ? 'informational' : savedEvent.severity,
                    eventType: savedEvent.eventType,
                    source: savedEvent.source,
                    description: `${savedEvent.eventType} reported by ${savedEvent.source}.`,
                    occurredAt: savedEvent.occurredAt,
                    device: savedEvent.device,
                    sourceIP: savedEvent.payload?.sourceIP || savedEvent.payload?.remoteAddress || null,
                    detectionMethod: 'Endpoint telemetry',
                    responseStatus: 'not_applicable',
                    sourceKind: savedEvent.sourceKind,
                    details: savedEvent.payload || {}
                }, getIo(req), 'Endpoint event');
            } catch (error) {
                if (error.code !== 11000) throw error;
            }
        }
        if (stored.length === 0) return { accepted: 0, duplicates: normalized.length, threats: 0 };

        const devicesById = new Map([[String(device._id), device]]);
        const detections = await analyzeEvents(stored, devicesById);
        let threatsCreated = 0;
        for (const detection of detections) {
            const recent = await Threat.findOne({
                owner: device.owner,
                device: device._id,
                category: detection.category,
                detectedAt: { $gte: new Date(Date.now() - 30 * 60 * 1000) },
                status: { $nin: ['Resolved', 'False Positive'] }
            }).sort({ detectedAt: -1 });
            if (recent) {
                const ids = new Set([...(recent.relatedEventIds || []), ...detection.relatedEventIds]);
                recent.relatedEventIds = [...ids];
                recent.evidence = [...(recent.evidence || []), ...(detection.evidence || [])].slice(-100);
                recent.riskScore = Math.max(recent.riskScore, detection.riskScore);
                recent.severity = recent.riskScore >= 85 ? 'Critical' : recent.riskScore >= 65 ? 'High' : recent.riskScore >= 40 ? 'Medium' : 'Low';
                recent.updatedAt = new Date();
                await recent.save();
            } else {
                const threat = await Threat.create(detection);
                threatsCreated += 1;
                await recordSecurityLogSafely({
                    owner: threat.owner,
                    sourceType: 'threat',
                    sourceId: String(threat._id),
                    category: 'threat',
                    severity: String(threat.severity).toLowerCase(),
                    eventType: 'threat.detected',
                    source: 'Threat Detection',
                    description: threat.explanation || threat.title,
                    occurredAt: threat.detectedAt,
                    device: threat.device,
                    detectionMethod: (threat.matchedRules || []).join(', ') || 'Hybrid detection engine',
                    riskScore: threat.riskScore,
                    relatedIncidentId: String(threat._id),
                    sourceKind: threat.sourceKind,
                    details: {
                        title: threat.title,
                        category: threat.category,
                        evidenceQuality: threat.evidenceQuality,
                        evidence: threat.evidence
                    }
                }, getIo(req), 'Threat detection');
                getIo(req).to(ownerRoom(device)).emit('threat:detected', threat.toObject());
            }
        }
        getIo(req).to(ownerRoom(device)).emit('device:security-event', {
            deviceId: String(device._id),
            accepted: stored.length,
            duplicates: normalized.length - stored.length
        });
        return { accepted: stored.length, duplicates: normalized.length - stored.length, threats: threatsCreated };
    }
    for (const event of events) {
        if (
            !event ||
            !categories.includes(event.category) ||
            !statuses.includes(event.status) ||
            !severities.includes(event.severity || 'info') ||
            typeof event.eventType !== 'string' ||
            event.eventType.length > 80 ||
            typeof event.source !== 'string' ||
            event.source.length > 100 ||
            typeof event.message !== 'string' ||
            event.message.trim().length === 0 ||
            event.message.length > 1000 ||
            (event.eventId !== undefined && (
                typeof event.eventId !== 'string' ||
                !/^[-A-Za-z0-9_.]{1,128}$/.test(event.eventId)
            )) ||
            (event.occurredAt !== undefined && (
                typeof event.occurredAt !== 'string' ||
                Number.isNaN(Date.parse(event.occurredAt))
            )) ||
            (event.sourceKind !== undefined && !['LIVE', 'DEMO'].includes(event.sourceKind)) ||
            (event.details !== undefined && (
                !event.details ||
                typeof event.details !== 'object' ||
                Array.isArray(event.details)
            ))
        ) {
            return 'One or more security events are invalid.';
        }
    }
    return null;
}

async function saveTelemetry(device, telemetry) {
    const now = new Date();
    device.latestTelemetry = toTelemetrySnapshot(telemetry, now);
    device.networkStatus = telemetry.networkStatus;
    const becameOnline = device.status !== 'online';
    device.status = 'online';
    device.lastHeartbeat = now;
    await device.save();

    const io = device.$locals.io;
    const room = ownerRoom(device);
    if (becameOnline) {
        io.to(room).emit('device:online', {
            deviceId: String(device._id),
            status: 'online',
            lastHeartbeat: now
        });
    }
    io.to(room).emit('device:heartbeat', {
        deviceId: String(device._id),
        status: 'online',
        lastHeartbeat: now
    });

    const previousSample = device.$locals.previousSampleAt;
    const snapshot = toTelemetrySnapshot(telemetry, now);
    if (!previousSample || now.getTime() - previousSample.getTime() >= 5 * 60 * 1000) {
        await DeviceTelemetry.create({
            device: device._id,
            owner: device.owner,
            ...snapshot
        });
    }
    io.to(room).emit('device:telemetry', {
        deviceId: String(device._id),
        telemetry: snapshot
    });
}

router.post('/enroll', async (req, res) => {
    if (!isDatabaseReady(res)) return;
    const validationError = validateEnrollmentBody(req.body);
    if (validationError) return res.status(400).json({ error: validationError });

    try {
        const codeHash = crypto.createHash('sha256').update(req.body.code).digest('hex');
        const enrollment = await DeviceEnrollmentCode.findOneAndUpdate(
            { codeHash, expiresAt: { $gt: new Date() }, consumedAt: null },
            { $set: { consumedAt: new Date() } },
            { returnDocument: 'after' }
        );
        if (!enrollment) {
            return res.status(401).json({ error: 'The enrollment code is invalid, expired, or already used.' });
        }

        const credential = crypto.randomBytes(32).toString('base64url');
        const credentialHash = crypto.createHash('sha256').update(credential).digest('hex');
        const device = new Device({
            owner: enrollment.owner,
            hostName: req.body.deviceInfo.hostName.trim(),
            osName: req.body.deviceInfo.osName.trim(),
            osVersion: req.body.deviceInfo.osVersion.trim(),
            architecture: req.body.deviceInfo.architecture.trim(),
            agentVersion: req.body.deviceInfo.agentVersion.trim(),
            credentialHash,
            status: 'online',
            lastHeartbeat: new Date(),
            networkStatus: req.body.telemetry.networkStatus,
            latestTelemetry: toTelemetrySnapshot(req.body.telemetry)
        });
        await device.save();
        await DeviceTelemetry.create({
            device: device._id,
            owner: device.owner,
            ...toTelemetrySnapshot(req.body.telemetry)
        });

        const room = `user:${enrollment.owner}`;
        const io = getIo(req);
        io.to(room).emit('device:registered', {
            device: {
                _id: device._id,
                hostName: device.hostName,
                osName: device.osName,
                osVersion: device.osVersion,
                architecture: device.architecture,
                agentVersion: device.agentVersion,
                status: device.status,
                registeredAt: device.registeredAt
            }
        });
        io.to(room).emit('device:online', {
            deviceId: String(device._id),
            status: 'online',
            lastHeartbeat: device.lastHeartbeat
        });
        return res.status(201).json({
            deviceId: String(device._id),
            credential,
            device: {
                _id: device._id,
                hostName: device.hostName,
                osName: device.osName,
                status: device.status,
                registeredAt: device.registeredAt
            }
        });
    } catch (error) {
        console.error('[AGENT] Device enrollment failed:', error.message);
        return res.status(500).json({ error: 'Device enrollment could not be completed.' });
    }
});

router.use(requireDevice);

router.post('/heartbeat', async (req, res) => {
    if (!isDatabaseReady(res)) return;
    const validationError = validateTelemetry(req.body && req.body.telemetry);
    if (validationError) return res.status(400).json({ error: validationError });
    try {
        const device = req.device;
        const io = getIo(req);
        const previousSampleAt = device.latestTelemetry && device.latestTelemetry.recordedAt;
        device.$locals.io = io;
        device.$locals.previousSampleAt = previousSampleAt;
        await saveTelemetry(device, req.body.telemetry);
        return res.json({
            deviceId: String(device._id),
            status: device.status,
            lastHeartbeat: device.lastHeartbeat
        });
    } catch (error) {
        console.error('[AGENT] Heartbeat update failed:', error.message);
        return res.status(500).json({ error: 'The device heartbeat could not be recorded.' });
    }
});

router.post('/telemetry', async (req, res) => {
    if (!isDatabaseReady(res)) return;
    const validationError = validateTelemetry(req.body && req.body.telemetry);
    if (validationError) return res.status(400).json({ error: validationError });
    try {
        const device = req.device;
        const now = new Date();
        const snapshot = toTelemetrySnapshot(req.body.telemetry, now);
        await DeviceTelemetry.create({
            device: device._id,
            owner: device.owner,
            ...snapshot
        });
        device.latestTelemetry = snapshot;
        device.networkStatus = snapshot.networkStatus;
        await device.save();
        getIo(req).to(ownerRoom(device)).emit('device:telemetry', {
            deviceId: String(device._id),
            telemetry: snapshot
        });
        return res.status(202).json({ recordedAt: now });
    } catch (error) {
        console.error('[AGENT] Telemetry submission failed:', error.message);
        return res.status(500).json({ error: 'Device telemetry could not be saved.' });
    }
});

router.post('/security-events', async (req, res) => {
    if (!isDatabaseReady(res)) return;
    const validationError = validateSecurityEvents(req.body && req.body.events);
    if (validationError) return res.status(400).json({ error: validationError });
    try {
        const candidates = req.body.events.map((event) => ({
            device: req.device._id,
            owner: req.device.owner,
            eventId: event.eventId || new mongoose.Types.ObjectId().toString(),
            category: event.category,
            eventType: event.eventType,
            status: event.status,
            severity: event.severity || 'info',
            source: event.source,
            message: event.message.trim(),
            occurredAt: event.occurredAt ? new Date(event.occurredAt) : new Date(),
            sourceKind: event.sourceKind === 'DEMO' ? 'DEMO' : 'LIVE',
            details: event.details || {}
        }));
        const incomingIds = new Set();
        const uniqueCandidates = candidates.filter((event) => {
            if (incomingIds.has(event.eventId)) return false;
            incomingIds.add(event.eventId);
            return true;
        });
        const existingIds = await DeviceSecurityEvent.find({
            device: req.device._id,
            eventId: { $in: uniqueCandidates.map((event) => event.eventId) }
        }).distinct('eventId');
        const knownIds = new Set(existingIds);
        const newCandidates = uniqueCandidates.filter((event) => !knownIds.has(event.eventId));
        const events = newCandidates.length
            ? await DeviceSecurityEvent.insertMany(newCandidates, { ordered: false })
            : [];
        const room = ownerRoom(req.device);
        const io = getIo(req);
        for (const event of events) {
            const eventValue = {
                ...event.toObject(),
                device: {
                    _id: req.device._id,
                    hostName: req.device.hostName,
                    osName: req.device.osName
                }
            };
            io.to(room).emit('device:security-event', eventValue);
            await recordSecurityLogSafely({
                owner: event.owner,
                sourceType: 'device_event',
                sourceId: String(event._id),
                category: 'endpoint',
                severity: event.severity === 'info' ? 'informational' : event.severity === 'warning' ? 'medium' : 'critical',
                eventType: event.eventType,
                source: event.source,
                description: event.message,
                occurredAt: event.occurredAt,
                device: event.device,
                detectionMethod: event.category,
                responseStatus: 'not_applicable',
                sourceKind: event.sourceKind,
                details: { status: event.status, category: event.category, sourceDetails: event.details }
            }, io, 'Device security event');
        }
        return res.status(202).json({ accepted: events.length });
    } catch (error) {
        console.error('[AGENT] Security event submission failed:', error.message);
        return res.status(500).json({ error: 'Device security events could not be saved.' });
    }
});

router.post('/events', async (req, res) => {
    if (!isDatabaseReady(res)) return;
    const validationError = validateEndpointEvents(req.body && req.body.events);
    if (validationError) return res.status(400).json({ error: validationError });
    try {
        const result = await recordAndAnalyze(req, req.body.events);
        return res.status(202).json({ ...result, status: 'accepted' });
    } catch (error) {
        console.error('[AGENT] Endpoint event ingestion failed:', error.message);
        return res.status(500).json({ error: 'Endpoint events could not be saved.' });
    }
});

module.exports = router;
