const fs = require('fs');
const os = require('os');
const path = require('path');

function sumCpuTimes(cpus) {
    return cpus.reduce((totals, cpu) => {
        for (const [mode, value] of Object.entries(cpu.times)) {
            totals[mode] = (totals[mode] || 0) + value;
        }
        return totals;
    }, {});
}

function calculateCpuPercent(before, after) {
    const beforeTotal = Object.values(before).reduce((sum, value) => sum + value, 0);
    const afterTotal = Object.values(after).reduce((sum, value) => sum + value, 0);
    const totalDelta = afterTotal - beforeTotal;
    const idleDelta = (after.idle || 0) - (before.idle || 0);
    if (totalDelta <= 0) throw new Error('CPU usage could not be sampled.');
    return Math.max(0, Math.min(100, Number(((1 - idleDelta / totalDelta) * 100).toFixed(1))));
}

function delay(milliseconds) {
    return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

async function sampleCpuPercent() {
    const before = sumCpuTimes(os.cpus());
    await delay(250);
    const after = sumCpuTimes(os.cpus());
    return calculateCpuPercent(before, after);
}

function collectNetworkInterfaces() {
    const interfaces = os.networkInterfaces();
    return Object.entries(interfaces)
        .filter(([, addresses]) => Array.isArray(addresses) && addresses.length > 0)
        .map(([name, addresses]) => ({
            name,
            addresses: addresses.map((address) => ({
                address: address.address,
                family: address.family === 4 || address.family === 'IPv4' ? 'IPv4' : 'IPv6',
                internal: Boolean(address.internal)
            }))
        }));
}

function collectDiskSpace() {
    const systemDrive = process.env.SystemDrive;
    const drivePath = systemDrive ? `${systemDrive}\\` : path.parse(process.cwd()).root;
    const stats = fs.statfsSync(drivePath);
    const totalBytes = stats.blocks * stats.bsize;
    const availableBytes = stats.bavail * stats.bsize;
    if (!Number.isSafeInteger(totalBytes) || !Number.isSafeInteger(availableBytes) || totalBytes < availableBytes) {
        throw new Error('Windows returned invalid system drive capacity values.');
    }
    return { totalBytes, availableBytes };
}

async function checkConnectivity(apiUrl) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    try {
        const response = await fetch(new URL('health', `${apiUrl}/`), { signal: controller.signal });
        return response.ok ? 'connected' : 'disconnected';
    } catch (error) {
        return 'disconnected';
    } finally {
        clearTimeout(timeout);
    }
}

async function collectTelemetry(apiUrl) {
    const [cpuPercent, disk, networkStatus] = await Promise.all([
        sampleCpuPercent(),
        collectDiskSpace(),
        checkConnectivity(apiUrl)
    ]);
    const memoryTotalBytes = os.totalmem();
    const memoryAvailableBytes = os.freemem();
    const networkInterfaces = collectNetworkInterfaces();

    return {
        cpuPercent,
        memoryTotalBytes,
        memoryAvailableBytes,
        memoryUsagePercent: Number(((1 - memoryAvailableBytes / memoryTotalBytes) * 100).toFixed(1)),
        diskTotalBytes: disk.totalBytes,
        diskAvailableBytes: disk.availableBytes,
        diskUsagePercent: Number(((1 - disk.availableBytes / disk.totalBytes) * 100).toFixed(1)),
        uptimeSeconds: Math.floor(os.uptime()),
        networkStatus: networkInterfaces.some((networkInterface) =>
            networkInterface.addresses.some((address) => !address.internal)
        ) && networkStatus === 'connected' ? 'connected' : networkStatus,
        networkInterfaces
    };
}

function collectDeviceInfo() {
    return {
        hostName: os.hostname(),
        osName: 'Microsoft Windows',
        osVersion: os.release(),
        architecture: process.arch,
        agentVersion: require('../package.json').version
    };
}

module.exports = {
    calculateCpuPercent,
    collectNetworkInterfaces,
    collectTelemetry,
    collectDeviceInfo
};
