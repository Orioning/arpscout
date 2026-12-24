from pathlib import Path
from ipaddress import IPv4Address
from collections import defaultdict
from datetime import datetime
from .models import Host, Reply


def normalize_mac(mac: str) -> str:
    compact = mac.replace("-", "").replace(":", "").replace(".", "").upper()
    if len(compact) != 12:
        raise ValueError(f"invalid MAC address: {mac}")
    return ":".join(compact[i:i+2] for i in range(0, 12, 2))


def load_oui(path: str) -> dict[str, str]:
    oui: dict[str, str] = {}
    file = Path(path)
    if not file.is_file():
        return oui
    for line in file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(",", 1)
        if len(parts) == 2:
            oui[parts[0].replace(":", "").replace("-", "").upper()] = parts[1].strip()
    return oui


def analyze(replies: list[Reply], oui_path: str, proxy_threshold: int = 8) -> list[Host]:
    by_ip: dict[str, set[str]] = defaultdict(set)
    by_mac: dict[str, set[str]] = defaultdict(set)
    oui = load_oui(oui_path)
    hosts: dict[str, Host] = {}
    for reply in replies:
        mac = normalize_mac(reply.mac).lower()
        ip = str(reply.ip)
        by_ip[ip].add(mac)
        by_mac[mac].add(ip)
        if ip not in hosts:
            hosts[ip] = Host(
                ip=ip, mac=mac, rtt_ms=reply.rtt_ms, source=reply.source,
            )
        else:
            hosts[ip].last_seen = datetime.now().astimezone().isoformat(timespec="seconds")
    for ip, macs in by_ip.items():
        if len(macs) >= 2:
            hosts[ip].flags.append("ip_conflict")
    for mac, ips in by_mac.items():
        if len(ips) > proxy_threshold:
            for ip in ips:
                hosts[ip].flags.append("proxy_arp")
    for host in hosts.values():
        first = host.mac.replace(":", "")[:2]
        if int(first, 16) & 0x02:
            host.flags.append("random_mac")
        prefix = host.mac.replace(":", "")[:6].upper()
        host.vendor = oui.get(prefix)
    return sorted(hosts.values(), key=lambda host: tuple(int(x) for x in host.ip.split(".")))
