const Device = require('../models/Device');
const { recordSecurityLogSafely } = require('../services/securityLogs');

async function markStaleDevicesOffline(io) {
    const cutoff = new Date(Date.now() - 90 * 1000);
    const staleDevices = await Device.find({
        status: 'online',
        lastHeartbeat: { $lt: cutoff }
    }).select('_id owner hostName lastHeartbeat');

    for (const device of staleDevices) {
        const updated = await Device.findOneAndUpdate(
            { _id: device._id, status: 'online', lastHeartbeat: { $lt: cutoff } },
            { $set: { status: 'offline' } },
            { returnDocument: 'after' }
        ).select('_id owner hostName lastHeartbeat');
        if (updated) {
            await recordSecurityLogSafely({
                owner: updated.owner,
                sourceType: 'system',
                sourceId: `${updated._id}:offline:${updated.lastHeartbeat.getTime()}`,
                category: 'system',
                severity: 'medium',
                eventType: 'device.monitoring.offline',
                source: 'System Monitoring',
                description: `Device ${updated.hostName || updated._id} stopped sending heartbeats and was marked offline.`,
                occurredAt: new Date(),
                device: updated._id,
                detectionMethod: 'Heartbeat timeout (90 seconds)',
                responseStatus: 'not_applicable',
                sourceKind: 'LIVE',
                details: { lastHeartbeat: updated.lastHeartbeat }
            }, io, 'Device status update');
            io.to(`user:${updated.owner}`).emit('device:offline', {
                deviceId: String(updated._id),
                status: 'offline',
                lastHeartbeat: updated.lastHeartbeat
            });
        }
    }
}

module.exports = { markStaleDevicesOffline };
