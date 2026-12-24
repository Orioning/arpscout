from ipaddress import IPv4Address, IPv4Network, summarize_address_range
from pathlib import Path
import random


class ScopeError(ValueError):
    pass


def parse_ip_or_cidr(value: str) -> list[IPv4Address]:
    value = value.strip()
    if not value or value.startswith("#"):
        return []
    if "/" in value:
        net = IPv4Network(value, strict=False)
        return [host for host in net.hosts()]
    if "-" in value:
        start_s, end_s = (part.strip() for part in value.split("-", 1))
        start, end = IPv4Address(start_s), IPv4Address(end_s)
        if int(start) > int(end):
            raise ScopeError(f"invalid range: {value}")
        return [address for subnet in summarize_address_range(start, end)
                for address in subnet]
    return [IPv4Address(value)]


def load_scope(path: str) -> tuple[list[IPv4Address], list[IPv4Address]]:
    scope_path = Path(path)
    if not scope_path.is_file():
        raise ScopeError(f"scope file not found: {path}")
    includes: list[IPv4Address] = []
    excludes: list[IPv4Address] = []
    for line in scope_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        negative = line.startswith("!")
        if negative:
            line = line[1:].strip()
        addresses = parse_ip_or_cidr(line)
        (excludes if negative else includes).extend(addresses)
    if not includes:
        raise ScopeError("scope file contains no authorized targets")
    return list(dict.fromkeys(includes)), list(dict.fromkeys(excludes))


def resolve_targets(spec: str, scope_path: str, randomize: bool = True) -> list[IPv4Address]:
    includes, excludes = load_scope(scope_path)
    scope_set = set(includes)
    exclude_set = set(excludes)
    targets = []
    for item in spec.split(","):
        for address in parse_ip_or_cidr(item):
            if address not in scope_set:
                raise ScopeError(f"target outside authorized scope: {address}")
            if address not in exclude_set:
                targets.append(address)
    targets = list(dict.fromkeys(targets))
    if randomize:
        random.shuffle(targets)
    return targets
