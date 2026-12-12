const MAX_NETWORK_INTERFACES = 32;
const MAX_ADDRESSES_PER_INTERFACE = 16;

function isBoundedString(value, maxLength) {
    return typeof value === 'string' && value.trim().length > 0 && value.length <= maxLength;
}

function isPercentage(value) {
    return Number.isFinite(value) && value >= 0 && value <= 100;
}

function validateDeviceInfo(info) {
    if (!info || typeof info !== 'object' || Array.isArray(info)) return 'Device information is required.';
    if (!isBoundedString(info.hostName, 255)) return 'A valid device hostname is required.';
    if (!isBoundedString(info.osName, 100)) return 'A valid operating system name is required.';
    if (!isBoundedString(info.osVersion, 100)) return 'A valid operating system version is required.';
    if (!isBoundedString(info.architecture, 32)) return 'A valid device architecture is required.';
    if (!isBoundedString(info.agentVersion, 32)) return 'A valid agent version is required.';
    return null;
}

function validateTelemetry(telemetry) {
    if (!telemetry || typeof telemetry !== 'object' || Array.isArray(telemetry)) {
        return 'Telemetry is required.';
    }

    const percentages = [
        telemetry.cpuPercent,
        telemetry.memoryUsagePercent,
        telemetry.diskUsagePercent
    ];
    if (!percentages.every(isPercentage)) return 'CPU, memory, and disk usage must be between 0 and 100.';

    const byteValues = [
        telemetry.memoryTotalBytes,
        telemetry.memoryAvailableBytes,
        telemetry.diskTotalBytes,
        telemetry.diskAvailableBytes,
        telemetry.uptimeSeconds
    ];
    if (!byteValues.every((value) => Number.isSafeInteger(value) && value >= 0)) {
        return 'Memory, disk, and uptime values must be non-negative safe integers.';
    }
    if (telemetry.memoryAvailableBytes > telemetry.memoryTotalBytes) {
        return 'Available memory cannot exceed total memory.';
    }
    if (telemetry.diskAvailableBytes > telemetry.diskTotalBytes) {
        return 'Available disk space cannot exceed total disk space.';
    }
    if (!['connected', 'disconnected', 'unknown'].includes(telemetry.networkStatus)) {
        return 'Network status must be connected, disconnected, or unknown.';
    }
    if (!Array.isArray(telemetry.networkInterfaces) || telemetry.networkInterfaces.length > MAX_NETWORK_INTERFACES) {
        return 'Network interfaces must be a bounded array.';
    }

    for (const networkInterface of telemetry.networkInterfaces) {
        if (!networkInterface || !isBoundedString(networkInterface.name, 128)) {
            return 'Each network interface must have a valid name.';
        }
        if (!Array.isArray(networkInterface.addresses) || networkInterface.addresses.length > MAX_ADDRESSES_PER_INTERFACE) {
            return 'Each network interface must contain a bounded address array.';
        }
        for (const address of networkInterface.addresses) {
            if (
                !address ||
                !isBoundedString(address.address, 64) ||
                !['IPv4', 'IPv6'].includes(address.family) ||
                typeof address.internal !== 'boolean'
            ) {
                return 'Network interface addresses are invalid.';
            }
        }
    }
    return null;
}

function toTelemetrySnapshot(telemetry, recordedAt = new Date()) {
    return {
        cpuPercent: telemetry.cpuPercent,
        memoryTotalBytes: telemetry.memoryTotalBytes,
        memoryAvailableBytes: telemetry.memoryAvailableBytes,
        memoryUsagePercent: telemetry.memoryUsagePercent,
        diskTotalBytes: telemetry.diskTotalBytes,
        diskAvailableBytes: telemetry.diskAvailableBytes,
        diskUsagePercent: telemetry.diskUsagePercent,
        uptimeSeconds: telemetry.uptimeSeconds,
        networkStatus: telemetry.networkStatus,
        networkInterfaces: telemetry.networkInterfaces.map((networkInterface) => ({
            name: networkInterface.name,
            addresses: networkInterface.addresses.map((address) => ({
                address: address.address,
                family: address.family,
                internal: address.internal
            }))
        })),
        recordedAt
    };
}

module.exports = { validateDeviceInfo, validateTelemetry, toTelemetrySnapshot };
