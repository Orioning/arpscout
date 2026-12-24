from abc import ABC, abstractmethod
from collections.abc import Iterator
from ipaddress import IPv4Address

from ..models import Reply, ScanOptions


class Backend(ABC):
    @abstractmethod
    def scan(self, targets: list[IPv4Address], opts: ScanOptions) -> Iterator[Reply]:
        raise NotImplementedError

    def sniff(self, iface: str, duration: float) -> Iterator[Reply]:
        raise NotImplementedError
