const { execFile } = require('child_process');
const { promisify } = require('util');

const execFileAsync = promisify(execFile);
const SECURITY_CHECK_SCRIPT = [
    '$result = @{ defender = $null; firewall = $null; defenderError = $null; firewallError = $null }',
    'try { $s = Get-MpComputerStatus -ErrorAction Stop; $result.defender = @{ antivirusEnabled = [bool]$s.AntivirusEnabled; realTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled } } catch { $result.defenderError = "Defender status is unavailable or unsupported." }',
    'try { $profiles = Get-NetFirewallProfile -ErrorAction Stop; $result.firewall = @{}; foreach ($p in $profiles) { $result.firewall[$p.Name] = [bool]$p.Enabled } } catch { $result.firewallError = "Firewall status is unavailable or unsupported." }',
    '$result | ConvertTo-Json -Compress -Depth 4'
].join('; ');

async function readSecurityStatus() {
    const { stdout } = await execFileAsync('powershell.exe', [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'RemoteSigned',
        '-Command',
        SECURITY_CHECK_SCRIPT
    ], { windowsHide: true, timeout: 10000, maxBuffer: 1024 * 1024 });
    return JSON.parse(stdout.trim());
}

function changeEvent(category, source, after) {
    const enabled = typeof after === 'boolean' ? after : Object.values(after).every(Boolean);
    return {
        category,
        eventType: `${category}-status-changed`,
        status: 'changed',
        severity: enabled ? 'info' : 'warning',
        source,
        message: `${source} protection status changed. Current protection is ${enabled ? 'enabled' : 'not fully enabled'}.`
    };
}

function unavailableEvent(category, source) {
    return {
        category,
        eventType: `${category}-check-unavailable`,
        status: 'unavailable',
        severity: 'info',
        source,
        message: `${source} status check is unavailable or unsupported. No protection state was inferred.`
    };
}

class SecurityMonitor {
    constructor() {
        this.previous = null;
        this.unavailableReported = new Set();
    }

    async check() {
        let current;
        try {
            current = await readSecurityStatus();
        } catch (error) {
            return ['defender', 'firewall'].filter((category) => !this.unavailableReported.has(category))
                .map((category) => {
                    this.unavailableReported.add(category);
                    return unavailableEvent(
                        category,
                        category === 'defender' ? 'Windows Defender' : 'Windows Firewall'
                    );
                });
        }

        const events = [];
        for (const check of [
            { category: 'defender', source: 'Windows Defender', value: current.defender, error: current.defenderError },
            { category: 'firewall', source: 'Windows Firewall', value: current.firewall, error: current.firewallError }
        ]) {
            if (check.error || check.value === null || check.value === undefined) {
                if (!this.unavailableReported.has(check.category)) {
                    events.push(unavailableEvent(check.category, check.source));
                    this.unavailableReported.add(check.category);
                }
                continue;
            }

            this.unavailableReported.delete(check.category);
            const previousValue = this.previous && this.previous[check.category];
            if (previousValue !== undefined && JSON.stringify(previousValue) !== JSON.stringify(check.value)) {
                events.push(changeEvent(check.category, check.source, check.value));
            }
        }
        this.previous = {
            defender: current.defender || undefined,
            firewall: current.firewall || undefined
        };
        return events;
    }
}

module.exports = { SecurityMonitor };
