import argparse
import base64
import json
import os
import platform
import signal
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import psutil
import requests

from collectors import (
    collect_processes,
    collect_network,
    collect_login,
    collect_files,
    collect_malware,
    collect_behavior,
)
from credential_store import protect, unprotect


AGENT_VERSION = "2.0.0"
STOP_REQUESTED = False


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def stop_handler(_signum, _frame):
    global STOP_REQUESTED
    STOP_REQUESTED = True


def load_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def state_directory():
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(base) / "ZeroShield"


def post_json(api_url, credential, endpoint, body, timeout):
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if credential:
        headers["Authorization"] = f"Bearer {credential}"
    for attempt in range(4):
        try:
            response = requests.post(
                f"{api_url.rstrip('/')}/{endpoint.lstrip('/')}",
                headers=headers,
                json=body,
                timeout=timeout,
                allow_redirects=False,
            )
            payload = response.json() if response.content else {}
            if not response.ok:
                raise RuntimeError(payload.get("error") or f"HTTP {response.status_code}")
            return payload
        except (requests.RequestException, RuntimeError) as error:
            if attempt == 3:
                raise
            time.sleep(2 ** attempt)


def telemetry_payload():
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage(str(Path.home().anchor or "C:\\"))
    return {
        "cpuPercent": psutil.cpu_percent(interval=1),
        "memoryTotalBytes": int(memory.total),
        "memoryAvailableBytes": int(memory.available),
        "memoryUsagePercent": float(memory.percent),
        "diskTotalBytes": int(disk.total),
        "diskAvailableBytes": int(disk.free),
        "diskUsagePercent": float(disk.percent),
        "uptimeSeconds": int(time.time() - psutil.boot_time()),
        "networkStatus": "connected" if psutil.net_if_stats() else "disconnected",
        "networkInterfaces": [
            {
                "name": name,
                "addresses": [
                    {
                        "address": address.address,
                        "family": "IPv6" if address.family.name == "AF_INET6" else "IPv4",
                        "internal": address.address.startswith(("127.", "::1")),
                    }
                    for address in addresses
                ],
            }
            for name, addresses in psutil.net_if_addrs().items()
            if addresses
        ][:32],
    }


def event(event_id, category, event_type, source, payload, severity="info", source_kind="LIVE"):
    return {
        "eventId": event_id,
        "category": category,
        "eventType": event_type,
        "severity": severity,
        "source": source,
        "occurredAt": utc_now(),
        "payload": payload,
        "sourceKind": source_kind,
    }


def collect_batch(config):
    processes = collect_processes()
    network = collect_network()
    login = collect_login(config.get("enableLoginEvents", True))
    files = collect_files(config.get("protectedDirectories", []), config.get("knownMaliciousHashes", []))
    malware = collect_malware(config.get("enableDefenderEvents", True), config.get("knownMaliciousHashes", []))
    behavior = collect_behavior()
    now_id = uuid.uuid4().hex
    batch = [
        event(f"proc-{now_id}", "process", "process-snapshot", "Windows Process Monitor",
              {"processCount": len(processes), "processes": processes[:100]}),
        event(f"net-{now_id}", "network", "network-snapshot", "Windows Network Monitor",
              {"connectionCount": network["connectionCount"], "bytesSent": network["bytesSent"],
               "bytesRecv": network["bytesRecv"], "connections": network["connections"]}),
        event(f"login-{now_id}", "login", "authentication-summary", "Windows Security Log",
              {"failureCount": login["failureCount"], "timeWindowMinutes": 10}),
        event(f"file-{now_id}", "file", "protected-directory-snapshot", "File Integrity Monitor",
              {"changeCount": files["changeCount"], "protectedDirectory": bool(files["protectedDirectory"]),
               "changes": files["changes"][:100]}),
        event(f"mal-{now_id}", "malware", "malware-indicator-snapshot", "Windows Defender",
              {"knownMaliciousHash": bool(files["changes"]),
               "indicators": malware["indicators"]}),
        event(f"beh-{now_id}", "behaviour", "behavior-snapshot", "Endpoint Resource Monitor",
              {**behavior, "diskUsagePercent": psutil.disk_usage(str(Path.home().anchor or "C:\\")).percent},
              severity="info"),
    ]
    return batch


def enroll(api_url, code, config):
    telemetry = telemetry_payload()
    payload = {
        "code": code,
        "deviceInfo": {
            "hostName": platform.node(),
            "osName": "Windows",
            "osVersion": platform.version(),
            "architecture": platform.machine() or "unknown",
            "agentVersion": AGENT_VERSION,
        },
        "telemetry": telemetry,
    }
    return post_json(api_url, None, "agent/enroll", payload, config["requestTimeoutSeconds"])


def main():
    if sys.platform != "win32":
        raise SystemExit("This endpoint agent supports Windows 10 and Windows 11 only.")
    signal.signal(signal.SIGINT, stop_handler)
    signal.signal(signal.SIGTERM, stop_handler)

    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["enroll", "run"])
    parser.add_argument("--api-url")
    parser.add_argument("--enrollment-code")
    parser.add_argument("--config", default=str(Path(__file__).with_name("config.json")))
    args = parser.parse_args()

    config = load_json(args.config, {})
    if not config:
        config = load_json(str(Path(__file__).with_name("config.example.json")), {})
    api_url = args.api_url or config.get("apiUrl")
    if not api_url:
        raise SystemExit("apiUrl is required.")
    api_url = api_url.rstrip("/")
    if not api_url.lower().startswith("https://") and not api_url.lower().startswith("http://127.0.0.1"):
        raise SystemExit("HTTPS is required except for loopback development.")
    config["requestTimeoutSeconds"] = int(config.get("requestTimeoutSeconds", 10))
    directory = state_directory()
    directory.mkdir(parents=True, exist_ok=True)

    if args.action == "enroll":
        code = args.enrollment_code or input("Enrollment code: ").strip().upper()
        result = enroll(api_url, code, config)
        (directory / "credential.bin").write_bytes(protect(result["credential"]))
        (directory / "config.json").write_text(json.dumps({
            "apiUrl": api_url,
            "deviceId": result["deviceId"],
        }, indent=2), encoding="utf-8")
        print(f"Enrolled device {result['deviceId']}.")
        return

    state = load_json(directory / "config.json", {})
    credential_blob = (directory / "credential.bin").read_bytes()
    credential = unprotect(credential_blob)
    print(f"ZeroShield endpoint agent started for device {state.get('deviceId')}.")
    interval = max(5, int(config.get("collectionIntervalSeconds", 30)))
    heartbeat_interval = max(5, int(config.get("heartbeatIntervalSeconds", 30)))
    next_heartbeat = 0
    seen = set()
    while not STOP_REQUESTED:
        cycle_started = time.time()
        try:
            if time.time() >= next_heartbeat:
                post_json(api_url, credential, "agent/heartbeat", {"telemetry": telemetry_payload()}, config["requestTimeoutSeconds"])
                next_heartbeat = time.time() + heartbeat_interval
            batch = collect_batch(config)
            batch = [item for item in batch if item["eventId"] not in seen]
            if batch:
                post_json(api_url, credential, "agent/events", {"events": batch}, config["requestTimeoutSeconds"])
                seen.update(item["eventId"] for item in batch)
                seen = set(list(seen)[-1000:])
        except Exception as error:
            print(f"Collection/reporting error: {error}", file=sys.stderr)
        remaining = interval - (time.time() - cycle_started)
        for _ in range(max(1, int(max(0, remaining) * 10))):
            if STOP_REQUESTED:
                break
            time.sleep(0.1)
    print("ZeroShield endpoint agent stopped.")


if __name__ == "__main__":
    main()
