const test = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('mongoose');
const { analyzeEvents } = require('../detection-engine/engine');
const { calculateRisk, evidenceQuality } = require('../detection-engine/scoring');

function event(category, payload, eventId) {
    return {
        eventId,
        device: new mongoose.Types.ObjectId(),
        owner: new mongoose.Types.ObjectId(),
        category,
        eventType: `${category}-test`,
        severity: 'warning',
        occurredAt: new Date(),
        sourceKind: 'DEMO',
        payload
    };
}

test('detectors produce evidence-backed findings for all six rule categories', async () => {
    const fixtures = [
        event('process', { processName: 'launcher.exe', processPathInTemp: true }, 'proc-fixture'),
        event('network', { destination: '203.0.113.10', connectionCount: 25 }, 'net-fixture'),
        event('login', { failureCount: 8, timeWindowMinutes: 5 }, 'login-fixture'),
        event('file', { changeCount: 12, protectedDirectory: true }, 'file-fixture'),
        event('malware', { hash: '0123456789abcdef', knownMaliciousHash: true }, 'mal-fixture'),
        event('behaviour', { anomalyDetected: true, evidenceStrength: 0.9 }, 'beh-fixture')
    ];
    const devices = new Map(fixtures.map((item) => [String(item.device), { hostName: 'Fixture-PC' }]));
    const findings = await analyzeEvents(fixtures, devices);
    assert.equal(findings.length, 6);
    assert.ok(findings.every((finding) => finding.evidence.length > 0));
    assert.ok(findings.every((finding) => finding.riskScore >= 0 && finding.riskScore <= 100));
    assert.ok(findings.every((finding) => finding.sourceKind === 'DEMO'));
});

test('normal behaviour does not create a threat and anomalies remain suspicious', async () => {
    const normal = event('behaviour', {
        cpuPercent: 12,
        memoryUsagePercent: 40,
        anomalyDetected: false
    }, 'normal-fixture');
    const findings = await analyzeEvents([normal], new Map());
    assert.equal(findings.length, 0);

    const anomaly = event('behaviour', {
        cpuPercent: 99,
        anomalyDetected: true,
        evidenceStrength: 0.9
    }, 'anomaly-fixture');
    const anomalyFinding = (await analyzeEvents([anomaly], new Map()))[0];
    assert.ok(anomalyFinding);
    assert.equal(anomalyFinding.threatClass, 'Potential threat');
    assert.notEqual(anomalyFinding.threatClass, 'Confirmed threat');
});

test('risk scoring is bounded and evidence quality reflects supporting data', () => {
    const risk = calculateRisk({
        matchedRules: [
            { severity: 'Critical' },
            { severity: 'High' }
        ],
        mlAnomaly: true,
        evidenceCount: 5,
        correlatedCount: 4,
        sourceKind: 'LIVE'
    });
    assert.equal(risk, 100);
    assert.equal(evidenceQuality(5, 2), 'high');
});
