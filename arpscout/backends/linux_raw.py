import socket
import struct
import threading
import time
from ipaddress import IPv4Address
from collections.abc import Iterator

from .base import Backend
from ..models import Reply, ScanOptions
from ..iface import get_interface
from ..ratelimit import TokenBucket


class LinuxRawBackend(Backend):
    def __init__(self) -> None:
        if not hasattr(__import__("platform"), "linux_distribution"):
            pass

    def _socket(self, iface: str) -> socket.socket:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
        sock.bind((iface, 0))
        sock.settimeout(0.1)
        return sock

    @staticmethod
    def _mac_bytes(mac: str) -> bytes:
        return bytes(int(part, 16) for part in mac.split(":"))

    def scan(self, targets: list[IPv4Address], opts: ScanOptions) -> Iterator[Reply]:
        iface = get_interface(opts.iface)
        sender_mac = self._mac_bytes(iface.mac)
        sender_ip = socket.inet_aton(iface.ip)
        target_set = set(targets)
        replies: dict[IPv4Address, Reply] = {}
        stop = threading.Event()
        sock = self._socket(opts.iface)

        def receive() -> None:
            while not stop.is_set():
                try:
                    frame, _ = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    return
                if len(frame) < 42:
                    continue
                if frame[12:14] != b"\x08\x06":
                    continue
                arp = frame[14:42]
                _htype, ptype, hlen, plen, opcode = struct.unpack("!HHBBH", arp[:8])
                if ptype != 0x0800 or hlen != 6 or plen != 4 or opcode != 2:
                    continue
                sender_hw = arp[8:14]
                sender_prot = arp[14:18]
                target_hw = arp[18:24]
                target_ip = arp[24:28]
                if target_ip != sender_ip:
                    continue
                ip = IPv4Address(sender_prot)
                if ip not in target_set:
                    continue
                mac = ":".join(f"{b:02x}" for b in sender_hw)
                replies.setdefault(ip, Reply(ip=ip, mac=mac, rtt_ms=None, source="raw"))

        thread = threading.Thread(target=receive, daemon=True)
        thread.start()
        bucket = TokenBucket(opts.rate)
        ethernet = b"\xff\xff\xff\xff\xff\xff" + sender_mac + b"\x08\x06"
        for attempt in range(opts.retry + 1):
            unanswered = targets if attempt == 0 else [ip for ip in targets if ip not in replies]
            if not unanswered:
                break
            for ip in unanswered:
                bucket.wait()
                arp = struct.pack(
                    "!HHBBH6s4s6s4s",
                    1, 0x0800, 6, 4, 1,
                    sender_mac, sender_ip,
                    b"\x00\x00\x00\x00\x00\x00", socket.inet_aton(str(ip)),
                )
                sock.send(ethernet + arp)
            time.sleep(opts.timeout)
        stop.set()
        thread.join(timeout=0.5)
        sock.close()
        yield from replies.values()

    def sniff(self, iface: str, duration: float) -> Iterator[Reply]:
        sock = self._socket(iface)
        interface = get_interface(iface)
        local_ip = socket.inet_aton(interface.ip)
        replies: dict[tuple[str, str], Reply] = {}
        end = time.monotonic() + duration
        while time.monotonic() < end:
            try:
                frame, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(frame) < 42 or frame[12:14] != b"\x08\x06":
                continue
            arp = frame[14:42]
            _htype, ptype, hlen, plen, opcode = struct.unpack("!HHBBH", arp[:8])
            if ptype != 0x0800 or hlen != 6 or plen != 4 or opcode not in (1, 2):
                continue
            sender_hw = arp[8:14]
            sender_ip = arp[14:18]
            mac = ":".join(f"{b:02x}" for b in sender_hw)
            ip = IPv4Address(sender_ip)
            key = (str(ip), mac)
            replies.setdefault(key, Reply(ip=ip, mac=mac, source="passive"))
        sock.close()
        yield from replies.values()
