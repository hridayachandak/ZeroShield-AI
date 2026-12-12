#!/usr/bin/env node

const readline = require('readline/promises');
const { stdin, stdout } = require('process');
const { normalizeApiUrl, requestJson } = require('./lib/api');
const {
    saveCredential,
    loadCredential,
    saveConfig,
    loadConfig
} = require('./lib/credentialStore');
const { collectTelemetry, collectDeviceInfo } = require('./lib/telemetry');
const { SecurityMonitor } = require('./lib/securityMonitor');

const HEARTBEAT_INTERVAL_MS = 30 * 1000;
const SECURITY_CHECK_INTERVAL_MS = 5 * 60 * 1000;

function argumentValue(name) {
    const index = process.argv.indexOf(name);
    return index >= 0 ? process.argv[index + 1] : undefined;
}

function ensureWindows() {
    if (process.platform !== 'win32') {
        throw new Error('The ZeroShield endpoint agent is supported on Windows 10 and Windows 11 only.');
    }
    const [major, minor] = process.versions.node.split('.').map(Number);
    if (major < 18 || (major === 18 && minor < 15)) {
        throw new Error('The ZeroShield endpoint agent requires Node.js 18.15 or newer.');
    }
}

async function promptForEnrollmentCode() {
    const prompt = readline.createInterface({ input: stdin, output: stdout });
    try {
        return (await prompt.question('Enter the one-time ZeroShield enrollment code: ')).trim().toUpperCase();
    } finally {
        prompt.close();
    }
}

async function enroll() {
    ensureWindows();
    const apiUrl = normalizeApiUrl(argumentValue('--api-url') || process.env.ZERO_SHIELD_API_URL || 'http://127.0.0.1:3000/api');
    const code = await promptForEnrollmentCode();
    const deviceInfo = collectDeviceInfo();
    const telemetry = await collectTelemetry(apiUrl);
    const result = await requestJson(apiUrl, 'agent/enroll', {
        method: 'POST',
        body: { code, deviceInfo, telemetry }
    });

    saveCredential(result.credential);
    saveConfig({ apiUrl, deviceId: result.deviceId });
    console.log(`Enrolled ${result.device.hostName} (${result.deviceId}) with ZeroShield.`);
    console.log('The device credential is stored using Windows DPAPI for this Windows user.');
    console.log('Use .\\install.ps1 to install the visible logon task, or run "node .\\index.js run" in this window.');
}

async function reportConnectivityIssue(apiUrl, credential) {
    try {
        await requestJson(apiUrl, 'agent/security-events', {
            method: 'POST',
            credential,
            body: {
                events: [{
                    category: 'agent',
                    eventType: 'agent-connectivity-restored',
                    status: 'warning',
                    severity: 'warning',
                    source: 'ZeroShield Agent',
                    message: 'The agent restored its connection to the ZeroShield backend after an interruption.'
                }]
            }
        });
    } catch (error) {
        console.error(`Could not report the connectivity recovery event: ${error.message}`);
    }
}

async function runAgent() {
    ensureWindows();
    const config = loadConfig();
    const apiUrl = normalizeApiUrl(config.apiUrl);
    const credential = loadCredential();
    const checksEnabled = process.env.ZERO_SHIELD_SECURITY_CHECKS === '1';
    const securityMonitor = checksEnabled ? new SecurityMonitor() : null;
    let nextSecurityCheckAt = 0;
    let connectionWasInterrupted = false;

    console.log(`ZeroShield Agent running for device ${config.deviceId}. Press Ctrl+C to stop.`);
    if (checksEnabled) {
        console.log('Read-only Defender and Firewall status checks are enabled by ZERO_SHIELD_SECURITY_CHECKS=1.');
    } else {
        console.log('Optional Defender and Firewall status checks are disabled.');
    }

    while (true) {
        const cycleStartedAt = Date.now();
        let heartbeatSucceeded = false;
        try {
            const telemetry = await collectTelemetry(apiUrl);
            try {
                await requestJson(apiUrl, 'agent/heartbeat', {
                    method: 'POST',
                    credential,
                    body: { telemetry }
                });
                heartbeatSucceeded = true;
            } catch (error) {
                if (!Number.isInteger(error.status) || error.status >= 500) {
                    connectionWasInterrupted = true;
                }
                throw error;
            }
        } catch (error) {
            console.error(`Heartbeat failed; the agent will retry: ${error.message}`);
        }

        if (heartbeatSucceeded && connectionWasInterrupted) {
            await reportConnectivityIssue(apiUrl, credential);
            connectionWasInterrupted = false;
        }

        if (heartbeatSucceeded && securityMonitor && Date.now() >= nextSecurityCheckAt) {
            try {
                const events = await securityMonitor.check();
                if (events.length) {
                    await requestJson(apiUrl, 'agent/security-events', {
                        method: 'POST',
                        credential,
                        body: { events }
                    });
                }
                nextSecurityCheckAt = Date.now() + SECURITY_CHECK_INTERVAL_MS;
            } catch (error) {
                console.error(`Defender and Firewall status could not be reported: ${error.message}`);
                nextSecurityCheckAt = Date.now() + SECURITY_CHECK_INTERVAL_MS;
            }
        }
        const elapsed = Date.now() - cycleStartedAt;
        await new Promise((resolve) => setTimeout(resolve, Math.max(1000, HEARTBEAT_INTERVAL_MS - elapsed)));
    }
}

async function main() {
    const command = process.argv[2];
    if (command === 'enroll') return enroll();
    if (command === 'run') return runAgent();
    console.log('Usage: node index.js <enroll [--api-url URL] | run>');
    process.exitCode = 2;
}

main().catch((error) => {
    console.error(`ZeroShield Agent stopped: ${error.message}`);
    process.exitCode = 1;
});
