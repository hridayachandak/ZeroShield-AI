import os
import psutil


def collect():
    processes = []
    for proc in psutil.process_iter(["pid", "name", "exe", "create_time", "ppid"]):
        try:
            info = proc.info
            exe = info.get("exe") or ""
            processes.append({
                "pid": info.get("pid"),
                "name": info.get("name"),
                "ppid": info.get("ppid"),
                "executable": exe,
                "startTime": info.get("create_time"),
                "processPathInTemp": bool(exe and any(part in exe.lower() for part in (r"\temp\\", r"\appdata\local\temp\\"))),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return processes
