const crypto = require('crypto');
const express = require('express');
const mongoose = require('mongoose');
const Device = require('../models/Device');
const DeviceTelemetry = require('../models/DeviceTelemetry');
const DeviceSecurityEvent = require('../models/DeviceSecurityEvent');
const DeviceEnrollmentCode = require('../models/DeviceEnrollmentCode');
const { requireUser, createRateLimiter } = require('../middleware/userAuth');

const router = express.Router();
const enrollmentLimiter = createRateLimiter({
    windowMs: 60 * 1000,
    max: 10,
    message: 'Too many enrollment codes requested. Wait a minute and try again.'
});

router.use(requireUser);

function isDatabaseReady(res) {
    if (mongoose.connection.readyState === 1) return true;
    res.status(503).json({ error: 'Device monitoring is temporarily unavailable.' });
    return false;
}

function deviceResponse(device) {
    const value = typeof device.toObject === 'function' ? device.toObject() : device;
    delete value.credentialHash;
    return value;
}

function isObjectId(value) {
    return mongoose.isValidObjectId(value);
}

router.post('/enrollment-codes', enrollmentLimiter, async (req, res) => {
    if (!isDatabaseReady(res)) return;
    try {
        const code = crypto.randomBytes(24).toString('hex').toUpperCase();
        const expiresAt = new Date(Date.now() + 10 * 60 * 1000);
        await DeviceEnrollmentCode.create({
            owner: req.userId,
            codeHash: crypto.createHash('sha256').update(code).digest('hex'),
            expiresAt
        });
        return res.status(201).json({ code, expiresAt });
    } catch (error) {
        console.error('[DEVICES] Enrollment code creation failed:', error.message);
        return res.status(500).json({ error: 'An enrollment code could not be created.' });
    }
});

router.get('/summary', async (req, res) => {
    if (!isDatabaseReady(res)) return;
    try {
        const [total, online, securityAlerts] = await Promise.all([
            Device.countDocuments({ owner: req.userId }),
            Device.countDocuments({ owner: req.userId, status: 'online' }),
            DeviceSecurityEvent.countDocuments({
                owner: req.userId,
                severity: { $in: ['warning', 'critical'] }
            })
        ]);
        return res.json({ total, online, offline: total - online, securityAlerts });
    } catch (error) {
        console.error('[DEVICES] Summary retrieval failed:', error.message);
        return res.status(500).json({ error: 'Device summary could not be loaded.' });
    }
});

router.get('/security-events', async (req, res) => {
    if (!isDatabaseReady(res)) return;
    try {
        const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 50, 1), 200);
        const events = await DeviceSecurityEvent.find({ owner: req.userId })
            .sort({ occurredAt: -1 })
            .limit(limit)
            .populate('device', 'hostName osName')
            .lean();
        return res.json(events);
    } catch (error) {
        console.error('[DEVICES] Security event retrieval failed:', error.message);
        return res.status(500).json({ error: 'Device security events could not be loaded.' });
    }
});

router.get('/', async (req, res) => {
    if (!isDatabaseReady(res)) return;
    try {
        const devices = await Device.find({ owner: req.userId }).sort({ registeredAt: -1 }).lean();
        return res.json(devices.map(deviceResponse));
    } catch (error) {
        console.error('[DEVICES] Device list retrieval failed:', error.message);
        return res.status(500).json({ error: 'Registered devices could not be loaded.' });
    }
});

router.get('/:deviceId/history', async (req, res) => {
    if (!isDatabaseReady(res)) return;
    if (!isObjectId(req.params.deviceId)) return res.status(404).json({ error: 'Device not found.' });
    try {
        const device = await Device.findOne({ _id: req.params.deviceId, owner: req.userId }).select('_id');
        if (!device) return res.status(404).json({ error: 'Device not found.' });
        const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 100, 1), 500);
        const history = await DeviceTelemetry.find({ device: device._id, owner: req.userId })
            .sort({ recordedAt: -1 })
            .limit(limit)
            .lean();
        return res.json(history);
    } catch (error) {
        console.error('[DEVICES] Telemetry history retrieval failed:', error.message);
        return res.status(500).json({ error: 'Device history could not be loaded.' });
    }
});

router.get('/:deviceId/security-events', async (req, res) => {
    if (!isDatabaseReady(res)) return;
    if (!isObjectId(req.params.deviceId)) return res.status(404).json({ error: 'Device not found.' });
    try {
        const device = await Device.findOne({ _id: req.params.deviceId, owner: req.userId }).select('_id');
        if (!device) return res.status(404).json({ error: 'Device not found.' });
        const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 50, 1), 200);
        const events = await DeviceSecurityEvent.find({ device: device._id, owner: req.userId })
            .sort({ occurredAt: -1 })
            .limit(limit)
            .lean();
        return res.json(events);
    } catch (error) {
        console.error('[DEVICES] Device security events retrieval failed:', error.message);
        return res.status(500).json({ error: 'Device security events could not be loaded.' });
    }
});

router.get('/:deviceId', async (req, res) => {
    if (!isDatabaseReady(res)) return;
    if (!isObjectId(req.params.deviceId)) return res.status(404).json({ error: 'Device not found.' });
    try {
        const device = await Device.findOne({ _id: req.params.deviceId, owner: req.userId }).lean();
        if (!device) return res.status(404).json({ error: 'Device not found.' });
        return res.json(deviceResponse(device));
    } catch (error) {
        console.error('[DEVICES] Device details retrieval failed:', error.message);
        return res.status(500).json({ error: 'Device details could not be loaded.' });
    }
});

router.delete('/:deviceId', async (req, res) => {
    if (!isDatabaseReady(res)) return;
    if (!isObjectId(req.params.deviceId)) return res.status(404).json({ error: 'Device not found.' });
    try {
        const device = await Device.findOneAndDelete({ _id: req.params.deviceId, owner: req.userId });
        if (!device) return res.status(404).json({ error: 'Device not found.' });
        await Promise.all([
            DeviceTelemetry.deleteMany({ device: device._id, owner: req.userId }),
            DeviceSecurityEvent.deleteMany({ device: device._id, owner: req.userId })
        ]);
        req.app.get('io').to(`user:${req.userId}`).emit('device:offline', {
            deviceId: String(device._id),
            status: 'offline',
            removed: true
        });
        return res.status(204).end();
    } catch (error) {
        console.error('[DEVICES] Device removal failed:', error.message);
        return res.status(500).json({ error: 'The device could not be removed.' });
    }
});

module.exports = router;
