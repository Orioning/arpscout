import ctypes
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from ipaddress import IPv4Address
from collections.abc import Iterator

from .base import Backend
from ..models import Reply, ScanOptions
from ..iface import get_interface


class WinSendARPBackend(Backend):
    def scan(self, targets: list[IPv4Address], opts: ScanOptions) -> Iterator[Reply]:
        import ctypes.wintypes
        dll = ctypes.windll.iphlpapi
        iface = get_interface(opts.iface)

        def send_one(ip: IPv4Address) -> Reply | None:
            mac = (ctypes.c_ubyte * 6)()
            length = ctypes.c_ulong(6)
            dest = ctypes.windll.ws2_32.inet_addr(str(ip).encode("ascii"))
            src = ctypes.windll.ws2_32.inet_addr(iface.ip.encode("ascii"))
            result = dll.SendARP(dest, src, ctypes.byref(mac), ctypes.byref(length))
            if result != 0 or length.value == 0:
                return None
            mac_text = ":".join(f"{b:02x}" for b in mac[:length.value])
            return Reply(ip=ip, mac=mac_text, source="sendarp")

        replies = []
        workers = min(128, max(1, len(targets)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(send_one, ip): ip for ip in targets}
            for future in as_completed(futures):
                reply = future.result()
                if reply:
                    replies.append(reply)
        yield from replies
