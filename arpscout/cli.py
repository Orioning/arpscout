import argparse
import getpass
import json
import platform
import sys
from pathlib import Path

from . import __version__
from .audit import append_audit, sha256
from .targets import ScopeError, load_scope, resolve_targets
from .iface import list_interfaces
from .analyzer import analyze
from .output import print_table, write_csv, write_json
from .diff import diff_hosts
from .models import ScanOptions


DISCLAIMER = """ArpScout is restricted to networks you are authorized to assess.
Scanning or listening may be visible to network monitoring systems.
You are responsible for compliance with applicable authorization and policy."""


def oui_path() -> str:
    return str(Path(__file__).with_name("data") / "oui.csv")


def platform_backend(iface_name: str):
    if sys.platform.startswith("linux"):
        from .backends.linux_raw import LinuxRawBackend
        return LinuxRawBackend()
    if sys.platform.startswith("win"):
        from .backends.win_sendarp import WinSendARPBackend
        return WinSendARPBackend()
    raise RuntimeError("unsupported platform")


def add_scope_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--scope", required=True, help="required authorized IPv4 scope file")
    parser.add_argument("--audit", default="arpscout-audit.jsonl", help="mandatory JSONL audit log")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="arpscout")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="list network interfaces")

    scan = sub.add_parser("scan", help="actively scan IPv4 ARP targets")
    scan.add_argument("-i", "--interface", required=True)
    scan.add_argument("-t", "--targets", required=True, help="IP, CIDR, range, or comma-separated targets")
    scan.add_argument("--rate", type=int, default=500)
    scan.add_argument("--retry", type=int, default=1)
    scan.add_argument("--timeout", type=float, default=1.0)
    scan.add_argument("--no-randomize", action="store_true")
    scan.add_argument("-o", "--output")
    scan.add_argument("--format", choices=("json", "csv"), default="json")
    add_scope_args(scan)

    sniff = sub.add_parser("sniff", help="passively listen for ARP traffic (Linux only)")
    sniff.add_argument("-i", "--interface", required=True)
    sniff.add_argument("--duration", type=float, required=True)
    sniff.add_argument("-o", "--output")
    sniff.add_argument("--format", choices=("json", "csv"), default="json")
    add_scope_args(sniff)

    diff = sub.add_parser("diff", help="compare two JSON scan results")
    diff.add_argument("old")
    diff.add_argument("new")
    diff.add_argument("-o", "--output")
    return parser


def audit_start(args: argparse.Namespace, scope_path: str, params: dict, result_count: int = 0) -> None:
    append_audit(args.audit, {
        "event": "execution",
        "operator": getpass.getuser(),
        "command": args.command,
        "scope_file": scope_path,
        "scope_sha256": sha256(scope_path),
        "parameters": params,
        "result_count": result_count,
        "platform": platform.platform(),
    })


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            rows = list_interfaces()
            print("NAME  IP  NETMASK  MAC")
            for iface in rows:
                print(f"{iface.name}  {iface.ip}  {iface.netmask}  {iface.mac}")
            return 0

        if args.command == "diff":
            result = diff_hosts(args.old, args.new)
            text = json.dumps(result, indent=2, ensure_ascii=False)
            if args.output:
                Path(args.output).write_text(text, encoding="utf-8")
            else:
                print(text)
            return 0

        print(DISCLAIMER)
        if args.command == "sniff" and not sys.platform.startswith("linux"):
            raise PermissionError("passive listening is supported only on Linux")

        audit = Path(args.audit)
        audit.parent.mkdir(parents=True, exist_ok=True)
        append_audit(args.audit, {"event": "startup", "operator": getpass.getuser(), "command": args.command})

        _, excluded = load_scope(args.scope)
        if args.command == "scan":
            targets = resolve_targets(args.targets, args.scope, not args.no_randomize)
            backend = platform_backend(args.interface)
            replies = list(backend.scan(targets, ScanOptions(
                iface=args.interface, rate=args.rate, retry=args.retry,
                timeout=args.timeout, randomize=not args.no_randomize,
            )))
        else:
            targets = []
            include, excluded = load_scope(args.scope)
            scope_set = set(include)
            exclude_set = set(excluded)
            backend = platform_backend(args.interface)
            replies = [
                reply for reply in backend.sniff(args.interface, args.duration)
                if reply.ip in scope_set and reply.ip not in exclude_set
            ]

        hosts = analyze(replies, oui_path())
        print_table(hosts)
        if args.output:
            if args.format == "csv":
                write_csv(args.output, hosts)
            else:
                write_json(args.output, hosts)
        audit_start(args, args.scope, vars(args), len(hosts))
        return 0
    except ScopeError as exc:
        print(f"scope error: {exc}", file=sys.stderr)
        return 3
    except PermissionError as exc:
        print(f"permission error: {exc}", file=sys.stderr)
        return 4
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
