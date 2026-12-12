const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const express = require('express');
const http = require('http');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');

process.env.JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const { JWT_SECRET } = require('../middleware/userAuth');
const AnalysisHistory = require('../models/AnalysisHistory');
const analysisRoutes = require('../routes/analysis');
const {
    calculateRiskAssessment,
    correlateTimeline,
    deterministicAssistantAnswer,
    summarizeReport
} = require('../services/aiAnalysis');

function fixtureEvent({
    eventId,
    device = 'device-a',
    category = 'process',
    occurredAt = '2026-12-10T10:00:00Z',
    payload = {}
}) {
    return {
        eventId,
        device,
        category,
        eventType: `${category}-observed`,
        source: 'test-fixture',
        sourceKind: 'DEMO',
        severity: 'info',
        occurredAt: new Date(occurredAt),
        payload
    };
}

test('investigation risk assessment is documented, bounded, and does not infer compromise', () => {
    const assessment = calculateRiskAssessment({
        threat: { riskScore: 70, evidenceQuality: 'medium' },
        events: [{ category: 'process' }, { category: 'network' }],
        behavior: [{ anomalyDetected: true }]
    });
    assert.equal(assessment.score, 83);
    assert.equal(assessment.level, 'High');
    assert.match(assessment.methodology, /not a probability or confirmation/);
    assert.equal(assessment.factors.length, 5);
});

test('event correlation distinguishes metadata matches from time-only possibilities', () => {
    const events = [
        fixtureEvent({ eventId: 'proc-1', payload: { processId: 55 } }),
        fixtureEvent({ eventId: 'net-1', category: 'network', occurredAt: '2026-12-10T10:03:00Z', payload: { processId: 55 } }),
        fixtureEvent({ eventId: 'login-1', category: 'login', occurredAt: '2026-12-10T10:06:00Z' }),
        fixtureEvent({ eventId: 'other-device', device: 'device-b', occurredAt: '2026-12-10T10:06:00Z', payload: { processId: 55 } })
    ];
    const timeline = correlateTimeline(events);
    assert.equal(timeline.find((item) => item.eventId === 'net-1').relationship, 'confirmed');
    assert.equal(timeline.find((item) => item.eventId === 'login-1').relationship, 'possible');
    assert.equal(timeline.find((item) => item.eventId === 'other-device').relationship, 'unrelated');
});

test('assistant and report templates explicitly report missing evidence without fabricating findings', () => {
    const answer = deterministicAssistantAnswer({
        question: 'Explain this device risk',
        threats: [],
        events: []
    });
    assert.match(answer, /could not find matching authorized/);

    const report = summarizeReport({
        threats: [],
        events: [fixtureEvent({
            eventId: 'live-network-event',
            category: 'network',
            payload: { connectionCount: 3, destination: '192.0.2.10', bytesSent: 1200 }
        })],
        devices: [],
        riskAssessment: { level: 'Low', score: 0 },
        createdAt: new Date('2026-12-10T00:00:00Z')
    });
    assert.match(report.executiveSummary, /Reviewed 0 detected threat record\(s\) and 1 security event\(s\)/);
    assert.equal(report.supportingEvidence.length, 1);
    assert.equal(report.supportingEvidence[0].observedFields.destination, '192.0.2.10');
    assert.equal(report.historicalTrends.eventCount, 1);
});

test('analysis history schema accepts report and evidence references for MongoDB persistence', async () => {
    const history = new AnalysisHistory({
        owner: new mongoose.Types.ObjectId(),
        devices: [new mongoose.Types.ObjectId()],
        analysisType: 'security-report',
        status: 'completed',
        riskScore: 0,
        riskLevel: 'Low',
        summary: 'Stored report fixture',
        sourceEventIds: ['event-fixture'],
        report: {
            executiveSummary: 'Evidence-backed fixture report',
            supportingEvidence: []
        }
    });
    await history.validate();
    assert.equal(history.toObject().analysisType, 'security-report');
    assert.equal(history.toObject().report.executiveSummary, 'Evidence-backed fixture report');
});

test('analysis APIs require authentication and report unavailable storage explicitly', async (t) => {
    const app = express();
    app.use(express.json());
    app.use('/api/analysis', analysisRoutes);
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    }));

    const endpoint = `http://127.0.0.1:${server.address().port}/api/analysis/overview`;
    const unauthenticated = await fetch(endpoint);
    assert.equal(unauthenticated.status, 401);

    const token = jwt.sign({ id: '507f1f77bcf86cd799439011' }, JWT_SECRET, { expiresIn: '1m' });
    const authenticated = await fetch(endpoint, { headers: { Authorization: `Bearer ${token}` } });
    assert.equal(authenticated.status, 503);
    assert.match((await authenticated.json()).error, /storage/);
});
