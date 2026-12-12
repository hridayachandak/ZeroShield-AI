from .process_collector import collect as collect_processes
from .network_collector import collect as collect_network
from .login_collector import collect as collect_login
from .file_collector import collect as collect_files
from .malware_collector import collect as collect_malware
from .behavior_collector import collect as collect_behavior

__all__ = [
    "collect_processes",
    "collect_network",
    "collect_login",
    "collect_files",
    "collect_malware",
    "collect_behavior",
]
