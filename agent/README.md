# ZeroShield Windows Agent

This agent supports Windows 10/11 and reports only host/OS details, aggregate CPU, memory and system-drive capacity, uptime, interface names/IP addresses, backend connectivity, and optional Windows Defender/Firewall status changes. It does not inspect user files or collect passwords, keystrokes, browsing data, or run remote commands. It has no hidden installation mode.

## Requirements and enrollment

- Install Node.js 18.15 or newer on the Windows device.
- In ZeroShield, sign in and create a one-time enrollment code from **Endpoint Monitoring**.
- In PowerShell, from this directory, run:

```powershell
node .\index.js enroll --api-url https://your-zeroshield-host/api
```

For local development on the same PC, `http://127.0.0.1:3000/api` is allowed. Other non-HTTPS URLs are rejected. The code is requested interactively instead of being placed in shell history or process arguments. It expires after ten minutes and can be used once.

The issued device credential is encrypted with Windows DPAPI for the current Windows user and stored under `%APPDATA%\ZeroShield`. The backend stores only a SHA-256 hash of that credential.

## Start, stop, and uninstall

To run visibly in the current terminal:

```powershell
node .\index.js run
```

Press `Ctrl+C` to stop. To run in the background only after explicit installation and enrollment, install a Scheduled Task for the current user:

```powershell
.\install.ps1
```

The task starts at that user's logon and is started immediately. Controls:

```powershell
.\stop.ps1
.\uninstall.ps1
```

Uninstall removes the task and this user's local agent credentials/configuration. Remove the corresponding device in ZeroShield to revoke its server-side credential and delete its telemetry/event history.

## Optional security status checks

Read-only Defender and Firewall status checks use `Get-MpComputerStatus` and `Get-NetFirewallProfile`. They are disabled by default. To enable them, set `ZERO_SHIELD_SECURITY_CHECKS=1` in the environment used to launch the agent/task, then restart it. Actual setting changes are reported as events; unavailable or unsupported checks are explicitly reported as **unavailable** and are never presented as a confirmed protection state.

Heartbeat telemetry is sampled every 30 seconds; the backend retains history for 30 days and emits owner-only Socket.IO updates. Set `ZERO_SHIELD_API_URL` to override the default API URL when not passing `--api-url`.
