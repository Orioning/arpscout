from dataclasses import dataclass
from typing import Any

try:
    import psutil
except ImportError:
    psutil = None


@dataclass
class Interface:
    name: str
    ip: str
    netmask: str
    mac: str


def list_interfaces() -> list[Interface]:
    if psutil is None:
        raise RuntimeError("psutil is required; install it with: pip install psutil")
    result = []
    stats = psutil.net_if_addrs()
    for name, addrs in stats.items():
        mac = ""
        ipv4 = ""
        netmask = ""
        for addr in addrs:
            if addr.family.name == "AF_LINK" or getattr(addr.family, "value", None) == 17:
                mac = addr.address
            if getattr(addr.family, "name", "") == "AF_INET":
                ipv4 = addr.address
                netmask = addr.netmask or ""
        if ipv4:
            result.append(Interface(name=name, ip=ipv4, netmask=netmask, mac=mac))
    return result


def get_interface(name: str) -> Interface:
    for iface in list_interfaces():
        if iface.name == name:
            return iface
    raise ValueError(f"interface not found: {name}")
