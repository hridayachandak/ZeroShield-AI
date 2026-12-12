const express = require('express');
const mongoose = require('mongoose');
const AnalysisHistory = require('../models/AnalysisHistory');
const NotificationState = require('../models/NotificationState');
const Threat = require('../models/Threat');
const { requireUser } = require('../middleware/userAuth');

const router = express.Router();
router.use(requireUser);

function databaseReady(res) {
    if (mongoose.connection.readyState === 1) return true;
    res.status(503).json({ error: 'Notification storage is temporarily unavailable.' });
    return false;
}

router.get('/', async (req, res) => {
    if (!databaseReady(res)) return;
    try {
        const [threats, analyses] = await Promise.all([
            Threat.find({ owner: req.userId })
                .sort({ detectedAt: -1 })
                .limit(50)
                .populate('device', 'hostName')
                .lean(),
            AnalysisHistory.find({ owner: req.userId, status: 'completed' })
                .sort({ startedAt: -1 })
                .limit(50)
                .lean()
        ]);
        const sources = [
            ...threats.map((item) => ({ id: item._id, sourceType: 'threat' })),
            ...analyses.map((item) => ({ id: item._id, sourceType: 'analysis' }))
        ];
        const states = sources.length
            ? await NotificationState.find({
                owner: req.userId,
                $or: sources.map((source) => ({ sourceType: source.sourceType, sourceId: source.id }))
            }).lean()
            : [];
        const readSources = new Set(states.map((state) => `${state.sourceType}:${state.sourceId}`));
        const notifications = [
            ...threats.map((threat) => ({
                id: `threat:${threat._id}`,
                title: threat.title,
                message: threat.explanation,
                severity: threat.severity === 'Critical' ? 'critical' :
                    ['High', 'Medium'].includes(threat.severity) ? 'warning' : 'info',
                type: 'threat',
                timestamp: threat.detectedAt,
                read: readSources.has(`threat:${threat._id}`)
            })),
            ...analyses.map((analysis) => ({
                id: `analysis:${analysis._id}`,
                title: 'AI analysis completed',
                message: analysis.summary,
                severity: 'info',
                type: 'system',
                timestamp: analysis.completedAt || analysis.startedAt,
                read: readSources.has(`analysis:${analysis._id}`)
            }))
        ].sort((left, right) => new Date(right.timestamp) - new Date(left.timestamp));
        return res.json(notifications);
    } catch (error) {
        console.error('[NOTIFICATIONS] Retrieval failed:', error.message);
        return res.status(500).json({ error: 'Notifications could not be loaded.' });
    }
});

router.post('/read', async (req, res) => {
    const id = req.body && req.body.id;
    const match = typeof id === 'string' && id.match(/^(threat|analysis):([a-f\d]{24})$/i);
    if (!match) return res.status(400).json({ error: 'Notification id is invalid.' });
    if (!databaseReady(res)) return;

    try {
        const [, sourceType, sourceId] = match;
        const SourceModel = sourceType.toLowerCase() === 'threat' ? Threat : AnalysisHistory;
        const source = await SourceModel.exists({ _id: sourceId, owner: req.userId });
        if (!source) return res.status(404).json({ error: 'Notification not found.' });
        const state = await NotificationState.findOneAndUpdate(
            { owner: req.userId, sourceType: sourceType.toLowerCase(), sourceId },
            { $set: { readAt: new Date() } },
            { new: true, upsert: true, setDefaultsOnInsert: true }
        );
        return res.json({ id, read: true, readAt: state.readAt });
    } catch (error) {
        console.error('[NOTIFICATIONS] Read-state update failed:', error.message);
        return res.status(500).json({ error: 'Notification state could not be updated.' });
    }
});

module.exports = router;
