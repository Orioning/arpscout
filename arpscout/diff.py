import json
from pathlib import Path


def load_hosts(path: str) -> dict[str, dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {host["ip"]: host for host in data}


def diff_hosts(old_path: str, new_path: str) -> dict:
    old = load_hosts(old_path)
    new = load_hosts(new_path)
    return {
        "added": [new[ip] for ip in sorted(new.keys() - old.keys(), key=lambda ip: tuple(map(int, ip.split("."))))],
        "removed": [old[ip] for ip in sorted(old.keys() - new.keys(), key=lambda ip: tuple(map(int, ip.split("."))))],
        "mac_changed": [
            {"ip": ip, "old_mac": old[ip]["mac"], "new_mac": new[ip]["mac"]}
            for ip in sorted(old.keys() & new.keys())
            if old[ip]["mac"].lower() != new[ip]["mac"].lower()
        ],
    }
