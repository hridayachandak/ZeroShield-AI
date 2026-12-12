const mongoose = require('mongoose');

const AddressSchema = new mongoose.Schema({
    address: { type: String, required: true },
    family: { type: String, enum: ['IPv4', 'IPv6'], required: true },
    internal: { type: Boolean, required: true }
}, { _id: false });

const NetworkInterfaceSchema = new mongoose.Schema({
    name: { type: String, required: true },
    addresses: { type: [AddressSchema], default: [] }
}, { _id: false });

const TelemetrySnapshotSchema = new mongoose.Schema({
    cpuPercent: { type: Number, min: 0, max: 100 },
    memoryTotalBytes: { type: Number, min: 0 },
    memoryAvailableBytes: { type: Number, min: 0 },
    memoryUsagePercent: { type: Number, min: 0, max: 100 },
    diskTotalBytes: { type: Number, min: 0 },
    diskAvailableBytes: { type: Number, min: 0 },
    diskUsagePercent: { type: Number, min: 0, max: 100 },
    uptimeSeconds: { type: Number, min: 0 },
    networkStatus: { type: String, enum: ['connected', 'disconnected', 'unknown'] },
    networkInterfaces: { type: [NetworkInterfaceSchema], default: [] },
    recordedAt: Date
}, { _id: false });

const DeviceSchema = new mongoose.Schema({
    owner: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    hostName: { type: String, required: true, maxlength: 255 },
    osName: { type: String, required: true, maxlength: 100 },
    osVersion: { type: String, required: true, maxlength: 100 },
    architecture: { type: String, required: true, maxlength: 32 },
    agentVersion: { type: String, required: true, maxlength: 32 },
    status: { type: String, enum: ['online', 'offline'], default: 'online', index: true },
    networkStatus: { type: String, enum: ['connected', 'disconnected', 'unknown'], default: 'unknown' },
    latestTelemetry: { type: TelemetrySnapshotSchema, default: null },
    lastHeartbeat: { type: Date, default: null, index: true },
    registeredAt: { type: Date, default: Date.now },
    credentialHash: { type: String, required: true, select: false, unique: true }
}, { timestamps: true });

DeviceSchema.index({ owner: 1, registeredAt: -1 });

module.exports = mongoose.model('Device', DeviceSchema);
