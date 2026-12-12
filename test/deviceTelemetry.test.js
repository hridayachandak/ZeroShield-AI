const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');

process.env.JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const jwt = require('jsonwebtoken');
const { JWT_SECRET, requireUser } = require('../middleware/userAuth');
const {
    validateDeviceInfo,
    validateTelemetry,
    toTelemetrySnapshot
} = require('../utils/deviceTelemetry');

function validDeviceInfo() {
    return {
        hostName: 'workstation',
        osName: 'Windows 11',
        osVersion: '10.0.22631',
        architecture: 'x64',
        agentVersion: '1.0.0'
    };
}

function validTelemetry() {
    return {
        cpuPercent: 12.5,
        memoryTotalBytes: 16_000_000_000,
        memoryAvailableBytes: 8_000_000_000,
        memoryUsagePercent: 50,
        diskTotalBytes: 1_000_000_000_000,
        diskAvailableBytes: 600_000_000_000,
        diskUsagePercent: 40,
        uptimeSeconds: 1000,
        networkStatus: 'connected',
        networkInterfaces: [{
            name: 'Ethernet',
            addresses: [{ address: '192.168.1.2', family: 'IPv4', internal: false }]
        }]
    };
}

test('validates device enrollment metadata and telemetry', () => {
    assert.equal(validateDeviceInfo(validDeviceInfo()), null);
    assert.equal(validateTelemetry(validTelemetry()), null);
});

test('rejects invalid utilization, impossible capacity, and unbounded interfaces', () => {
    const telemetry = validTelemetry();
    telemetry.cpuPercent = 101;
    assert.match(validateTelemetry(telemetry), /between 0 and 100/);

    const impossibleMemory = validTelemetry();
    impossibleMemory.memoryAvailableBytes = impossibleMemory.memoryTotalBytes + 1;
    assert.match(validateTelemetry(impossibleMemory), /Available memory/);

    const excessiveInterfaces = validTelemetry();
    excessiveInterfaces.networkInterfaces = Array.from({ length: 33 }, (_, index) => ({
        name: `interface-${index}`,
        addresses: []
    }));
    assert.match(validateTelemetry(excessiveInterfaces), /bounded array/);
});

test('telemetry snapshot keeps only supported reporting fields and timestamp', () => {
    const recordedAt = new Date('2026-01-01T00:00:00Z');
    const snapshot = toTelemetrySnapshot({ ...validTelemetry(), unrelated: 'discarded' }, recordedAt);
    assert.equal(snapshot.recordedAt, recordedAt);
    assert.equal(snapshot.cpuPercent, 12.5);
    assert.equal(Object.hasOwn(snapshot, 'unrelated'), false);
});

test('user auth middleware verifies JWTs and populates an owner identity', () => {
    const userId = '507f1f77bcf86cd799439011';
    const token = jwt.sign({ id: userId }, JWT_SECRET, { expiresIn: '1m' });
    const req = { get: () => `Bearer ${token}` };
    const res = {
        statusCode: null,
        body: null,
        status(code) {
            this.statusCode = code;
            return this;
        },
        json(body) {
            this.body = body;
            return this;
        }
    };
    let nextCalled = false;

    requireUser(req, res, () => { nextCalled = true; });

    assert.equal(nextCalled, true);
    assert.equal(req.userId, userId);
    assert.equal(res.statusCode, null);
});

test('user auth middleware rejects invalid credentials', () => {
    const req = { get: () => 'Bearer invalid-token' };
    const res = {
        statusCode: null,
        status(code) {
            this.statusCode = code;
            return this;
        },
        json(body) {
            this.body = body;
            return this;
        }
    };

    requireUser(req, res, () => assert.fail('invalid token must not continue'));

    assert.equal(res.statusCode, 401);
});
