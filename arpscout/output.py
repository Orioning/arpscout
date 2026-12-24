import csv
import json
from pathlib import Path
from dataclasses import asdict
from .models import Host


def escape_csv(value: object) -> str:
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        text = "'" + text
    return text


def print_table(hosts: list[Host]) -> None:
    if not hosts:
        print("No live hosts found.")
        return
    rows = [["IP", "MAC", "Vendor", "RTT(ms)", "Source", "Flags"]]
    for host in hosts:
        rows.append([host.ip, host.mac, host.vendor or "", str(host.rtt_ms or ""), host.source, ",".join(host.flags)])
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    print("  ".join(rows[0][i].ljust(widths[i]) for i in range(len(rows[0]))))
    print("  ".join("-" * width for width in widths))
    for row in rows[1:]:
        print("  ".join(row[i].ljust(widths[i]) for i in range(len(row))))


def write_json(path: str, hosts: list[Host]) -> None:
    Path(path).write_text(json.dumps([asdict(host) for host in hosts], ensure_ascii=False, indent=2), encoding="utf-8")


def write_csv(path: str, hosts: list[Host]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["ip", "mac", "vendor", "rtt_ms", "first_seen", "last_seen", "source", "flags"])
        for host in hosts:
            writer.writerow([escape_csv(v) for v in (
                host.ip, host.mac, host.vendor, host.rtt_ms,
                host.first_seen, host.last_seen, host.source, ",".join(host.flags),
            )])
