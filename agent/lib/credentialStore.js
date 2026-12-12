const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const STATE_DIRECTORY = path.join(process.env.APPDATA || os.homedir(), 'ZeroShield');
const CREDENTIAL_FILE = path.join(STATE_DIRECTORY, 'device-credential.dpapi');
const CONFIG_FILE = path.join(STATE_DIRECTORY, 'agent-config.json');

function assertWindows() {
    if (process.platform !== 'win32') {
        throw new Error('The ZeroShield endpoint agent is supported on Windows 10 and Windows 11 only.');
    }
}

function powershell(script, input) {
    const result = spawnSync('powershell.exe', [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'RemoteSigned',
        '-Command',
        script
    ], {
        input,
        encoding: 'utf8',
        windowsHide: true,
        timeout: 10000,
        maxBuffer: 1024 * 1024
    });
    if (result.error) throw result.error;
    if (result.status !== 0) {
        throw new Error('Windows could not protect or read the agent credential with DPAPI.');
    }
    return result.stdout.trim();
}

function quotePowerShellPath(filePath) {
    return filePath.replace(/'/g, "''");
}

function saveCredential(credential) {
    assertWindows();
    fs.mkdirSync(STATE_DIRECTORY, { recursive: true });
    const file = quotePowerShellPath(CREDENTIAL_FILE);
    const script = [
        '$secret = [Console]::In.ReadToEnd().Trim()',
        '$secure = ConvertTo-SecureString $secret -AsPlainText -Force',
        `$secure | ConvertFrom-SecureString | Set-Content -NoNewline -LiteralPath '${file}'`
    ].join('; ');
    powershell(script, credential);
}

function loadCredential() {
    assertWindows();
    if (!fs.existsSync(CREDENTIAL_FILE)) {
        throw new Error('No enrolled ZeroShield device credential was found. Enroll this device first.');
    }
    const file = quotePowerShellPath(CREDENTIAL_FILE);
    const script = [
        `$secure = Get-Content -Raw -LiteralPath '${file}' | ConvertTo-SecureString`,
        '$pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)',
        'try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }',
        'finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }'
    ].join('; ');
    return powershell(script).trim();
}

function saveConfig(config) {
    assertWindows();
    fs.mkdirSync(STATE_DIRECTORY, { recursive: true });
    fs.writeFileSync(CONFIG_FILE, `${JSON.stringify(config, null, 2)}\n`, { encoding: 'utf8' });
}

function loadConfig() {
    assertWindows();
    if (!fs.existsSync(CONFIG_FILE)) {
        throw new Error('Agent configuration is missing. Enroll this device first.');
    }
    return JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8'));
}

module.exports = {
    STATE_DIRECTORY,
    CONFIG_FILE,
    CREDENTIAL_FILE,
    saveCredential,
    loadCredential,
    saveConfig,
    loadConfig
};
