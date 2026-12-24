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


DISCLAIMER = """ArpScout 仅限用于已取得书面授权的网络。
扫描或监听可能触发网络监控告警。
使用者须自行遵守适用法律、组织制度和项目授权要求。"""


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
    parser.add_argument("--scope", required=True, help="必填：授权 IPv4 范围文件")
    parser.add_argument("--audit", default="arpscout-audit.jsonl", help="审计日志路径（JSONL，默认：%(default)s）")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="arpscout",
        description="在书面授权的 IPv4 二层网络中进行 ARP 主机探测。",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="列出网卡名称、IPv4 地址、掩码和 MAC 地址")

    scan = sub.add_parser("scan", help="主动发送 ARP 请求探测目标")
    scan.add_argument("-i", "--interface", required=True, help="出口网卡名称，可先用 list 查看")
    scan.add_argument("-t", "--targets", required=True, help="目标：单 IP、CIDR、起止范围或逗号分隔列表")
    scan.add_argument("--rate", type=int, default=500, help="Linux 探测速率（包/秒，默认：%(default)s）")
    scan.add_argument("--retry", type=int, default=1, help="Linux 对未响应目标的重试次数（默认：%(default)s）")
    scan.add_argument("--timeout", type=float, default=1.0, help="Linux 每轮发送后的等待秒数（默认：%(default)s）")
    scan.add_argument("--no-randomize", action="store_true", help="按解析顺序探测，不随机打乱目标")
    scan.add_argument("-o", "--output", help="结果文件路径；不指定时只显示终端表格")
    scan.add_argument("--format", choices=("json", "csv"), default="json", help="结果文件格式（默认：%(default)s）")
    add_scope_args(scan)

    sniff = sub.add_parser("sniff", help="被动监听 ARP 流量（仅 Linux，不主动发包）")
    sniff.add_argument("-i", "--interface", required=True, help="监听网卡名称")
    sniff.add_argument("--duration", type=float, required=True, help="监听时长，单位：秒")
    sniff.add_argument("-o", "--output", help="结果文件路径；不指定时只显示终端表格")
    sniff.add_argument("--format", choices=("json", "csv"), default="json", help="结果文件格式（默认：%(default)s）")
    add_scope_args(sniff)

    diff = sub.add_parser("diff", help="比较两份 JSON 扫描结果")
    diff.add_argument("old", help="旧版 JSON 结果文件")
    diff.add_argument("new", help="新版 JSON 结果文件")
    diff.add_argument("-o", "--output", help="差异结果文件；不指定时打印到终端")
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
            print("网卡名称  IPv4 地址  子网掩码  MAC 地址")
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
            raise PermissionError("被动监听仅支持 Linux")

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
        print(f"范围校验错误：{exc}", file=sys.stderr)
        return 3
    except PermissionError as exc:
        print(f"权限错误：{exc}", file=sys.stderr)
        return 4
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"运行错误：{exc}", file=sys.stderr)
        return 1
