# ZeroShield Windows Endpoint Agent

This read-only alert-only agent collects process, network, login, protected-file, Defender,
and resource behaviour telemetry from authorized Windows 10/11 devices.

## Install

```powershell
py -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
py -m pip install -r requirements.txt
Copy-Item config.example.json config.json
```

Configure `apiUrl`, collection interval, protected directories, and optional known-hash indicators in `config.json`.
Do not place passwords or API keys in configuration files.

## Enroll

Create an enrollment code in the ZeroShield dashboard, then run:

```powershell
py .\agent.py enroll --api-url https://your-server/api --enrollment-code CODE
```

The server-issued device credential is protected with Windows DPAPI and stored under `%LOCALAPPDATA%\ZeroShield`.

## Run

```powershell
py .\agent.py run --config .\config.json
```

Stop it with Ctrl+C or SIGTERM. The agent retries transient API failures, batches events, and deduplicates event IDs.
It never executes suspicious files, blocks connections, quarantines files, terminates processes, or modifies monitored devices.
