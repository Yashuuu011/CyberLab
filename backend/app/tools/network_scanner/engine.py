"""Safe private-subnet IPv4 discovery engine (no raw sockets, no shell interpolation).

Techniques:
- Strict private/loopback IPv4 validation (blocks public internet scanning).
- Bounded host count (max 254 / /24) and bounded thread pool (max 8 threads, low RAM).
- Read-only TCP connect probe on small port list + local OS ARP table lookup (Windows/Linux).
- Reverse DNS hostname resolution with short timeout.
"""

import ipaddress
import re
import shutil
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

MAX_PREFIX_HOSTS = 254
_MAC_RE = re.compile(r"([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})")


def validate_private_ipv4_target(raw_subnet: str) -> ipaddress.IPv4Network:
    """Validate that input is a private/loopback IPv4 host or subnet <= /24."""
    value = raw_subnet.strip()
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 host or CIDR range: '{value}'.") from exc

    if not isinstance(net, ipaddress.IPv4Network):
        raise ValueError("Only IPv4 addresses/CIDR ranges are supported.")

    if not (net.is_private or net.is_loopback):
        raise ValueError(
            f"Public/non-lab target '{net}' is blocked. Use loopback (127.0.0.1/32) or RFC 1918 private lab subnets."
        )

    if net.num_addresses > 256:
        raise ValueError(
            f"Subnet '{net}' has {net.num_addresses} addresses (exceeds max /24 = 256 addresses)."
        )

    return net


def read_local_arp_table() -> dict[str, str]:
    """Read OS ARP cache (resolved full binary path, argv list, shell=False) for MAC enrichment."""
    arp_bin = shutil.which("arp")
    if not arp_bin:
        return {}
    arp_map: dict[str, str] = {}
    try:
        res = subprocess.run(
            [arp_bin, "-a"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        for line in res.stdout.splitlines():
            ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
            mac_match = _MAC_RE.search(line)
            if ip_match and mac_match:
                ip_str = ip_match.group(0)
                mac_norm = mac_match.group(1).replace("-", ":").lower()
                if mac_norm != "ff:ff:ff:ff:ff:ff":
                    arp_map[ip_str] = mac_norm
    except Exception:
        return {}
    return arp_map


def _probe_single_host(
    ip_str: str,
    ports: list[int],
    timeout: float,
    arp_map: dict[str, str],
) -> dict[str, Any] | None:
    open_ports: list[int] = []
    for port in ports:
        if port < 1 or port > 65535:
            continue
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((ip_str, port)) == 0:
                open_ports.append(port)
        except OSError:
            continue
        finally:
            sock.close()

    in_arp = ip_str in arp_map
    is_loopback_target = ip_str == "127.0.0.1"

    if not open_ports and not in_arp and not is_loopback_target:
        return None

    hostname: str | None = None
    try:
        hostname = socket.gethostbyaddr(ip_str)[0]
    except OSError:
        hostname = "localhost" if is_loopback_target else None

    methods = []
    if open_ports:
        methods.append("tcp_connect")
    if in_arp:
        methods.append("arp_cache")
    if is_loopback_target and not methods:
        methods.append("loopback")

    return {
        "ip": ip_str,
        "hostname": hostname,
        "mac_address": arp_map.get(ip_str),
        "status": "up",
        "open_ports": sorted(open_ports),
        "discovery_method": "+".join(methods),
    }


def discover_hosts(
    subnet: str,
    *,
    probe_ports: list[int] | None = None,
    timeout_seconds: float = 0.25,
    max_hosts: int = 64,
) -> dict[str, Any]:
    """Run bounded, safe discovery across an authorized private IPv4 subnet."""
    started = time.perf_counter()
    net = validate_private_ipv4_target(subnet)
    ports = [p for p in (probe_ports or [22, 80, 443, 8000]) if 1 <= p <= 65535][:12]

    if net.num_addresses <= 2:
        targets = [str(ip) for ip in net]
    else:
        targets = [str(ip) for ip in net.hosts()][: min(max_hosts, MAX_PREFIX_HOSTS)]

    arp_map = read_local_arp_table()
    discovered: list[dict[str, Any]] = []

    worker_count = min(8, max(1, len(targets)))
    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        futures = [
            pool.submit(_probe_single_host, ip, ports, timeout_seconds, arp_map)
            for ip in targets
        ]
        for fut in as_completed(futures):
            result = fut.result()
            if result is not None:
                discovered.append(result)

    discovered.sort(key=lambda h: ipaddress.IPv4Address(h["ip"]))
    elapsed = round(time.perf_counter() - started, 3)

    return {
        "subnet": str(net),
        "hosts_checked": len(targets),
        "active_host_count": len(discovered),
        "duration_seconds": elapsed,
        "hosts": discovered,
    }

