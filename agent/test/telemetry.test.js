const test = require('node:test');
const assert = require('node:assert/strict');
const {
    calculateCpuPercent,
    collectNetworkInterfaces
} = require('../lib/telemetry');
const { normalizeApiUrl } = require('../lib/api');

test('computes aggregate CPU utilization from sampled counter deltas', () => {
    assert.equal(
        calculateCpuPercent(
            { user: 50, idle: 50 },
            { user: 90, idle: 60 }
        ),
        80
    );
    assert.throws(() => calculateCpuPercent({ idle: 5 }, { idle: 5 }), /could not be sampled/);
});

test('agent network interface export excludes unrelated adapter data', () => {
    const original = require('node:os').networkInterfaces;
    require('node:os').networkInterfaces = () => ({
        Ethernet: [{
            address: '192.168.1.20',
            family: 4,
            internal: false,
            mac: '00:00:00:00:00:00'
        }]
    });
    try {
        assert.deepEqual(collectNetworkInterfaces(), [{
            name: 'Ethernet',
            addresses: [{ address: '192.168.1.20', family: 'IPv4', internal: false }]
        }]);
    } finally {
        require('node:os').networkInterfaces = original;
    }
});

test('API URL requires HTTPS except for loopback development servers', () => {
    assert.equal(normalizeApiUrl('http://127.0.0.1:3000/api'), 'http://127.0.0.1:3000/api');
    assert.throws(() => normalizeApiUrl('http://10.0.0.20:3000/api'), /requires HTTPS/);
    assert.throws(() => normalizeApiUrl('https://user:pass@example.com/api'), /must not be embedded/);
});
