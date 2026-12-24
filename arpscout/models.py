from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterator, Optional
from ipaddress import IPv4Address


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Reply:
    ip: IPv4Address
    mac: str
    rtt_ms: Optional[float] = None
    source: str = "raw"


@dataclass
class Host:
    ip: str
    mac: str
    vendor: Optional[str] = None
    rtt_ms: Optional[float] = None
    first_seen: str = field(default_factory=utc_now)
    last_seen: str = field(default_factory=utc_now)
    source: str = "raw"
    flags: list[str] = field(default_factory=list)


@dataclass
class ScanOptions:
    iface: str
    rate: int = 500
    retry: int = 1
    timeout: float = 1.0
    randomize: bool = True
