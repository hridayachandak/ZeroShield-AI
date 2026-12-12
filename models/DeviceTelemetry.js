const mongoose = require('mongoose');
const { Schema } = mongoose;

const DeviceTelemetrySchema = new Schema({
    device: { type: Schema.Types.ObjectId, ref: 'Device', required: true, index: true },
    owner: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    cpuPercent: { type: Number, min: 0, max: 100, required: true },
    memoryTotalBytes: { type: Number, min: 0, required: true },
    memoryAvailableBytes: { type: Number, min: 0, required: true },
    memoryUsagePercent: { type: Number, min: 0, max: 100, required: true },
    diskTotalBytes: { type: Number, min: 0, required: true },
    diskAvailableBytes: { type: Number, min: 0, required: true },
    diskUsagePercent: { type: Number, min: 0, max: 100, required: true },
    uptimeSeconds: { type: Number, min: 0, required: true },
    networkStatus: { type: String, enum: ['connected', 'disconnected', 'unknown'], required: true },
    networkInterfaces: { type: [Schema.Types.Mixed], default: [] },
    recordedAt: { type: Date, required: true, default: Date.now }
}, { timestamps: true });

DeviceTelemetrySchema.index({ device: 1, recordedAt: -1 });
DeviceTelemetrySchema.index({ recordedAt: 1 }, { expireAfterSeconds: 60 * 60 * 24 * 30 });

module.exports = mongoose.model('DeviceTelemetry', DeviceTelemetrySchema);
