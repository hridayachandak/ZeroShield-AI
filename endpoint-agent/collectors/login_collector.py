import subprocess


def collect(enabled=True):
    if not enabled:
        return {"failureCount": 0, "events": []}
    try:
        command = [
            "wevtutil", "qe", "Security", "/c:50", "/rd:true",
            "/q:*[System[(EventID=4625)]]", "/f:json"
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=15, check=False)
        failures = result.stdout.count('"EventID"') if result.stdout else 0
        return {"failureCount": failures, "events": []}
    except (subprocess.SubprocessError, FileNotFoundError):
        return {"failureCount": 0, "events": [], "status": "unavailable"}
