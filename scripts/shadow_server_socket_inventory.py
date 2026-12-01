"""Linux server-side TCP inventory for synthetic admission diagnostics.

Run on the trusted PostgreSQL network namespace, not the gateway namespace.
These are physical socket observations, including pre-authentication sockets.
A snapshot is not retirement authority: it cannot fence new connections,
prove process death, or authorize journal reclamation.
"""
from __future__ import annotations

import sys
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
from typing import NamedTuple


class SocketObservation(NamedTuple):
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    state: int


def _endpoint(value: str, version: int) -> tuple[str, int]:
    address, port = value.split(":")
    if len(address) != (8 if version == 4 else 32) or len(port) != 4:
        raise ValueError("invalid kernel TCP endpoint")
    # Linux prints each native-endian 32-bit word in hexadecimal.
    packed = b"".join(
        int(address[i:i + 8], 16).to_bytes(4, sys.byteorder)
        for i in range(0, len(address), 8)
    )
    if version == 4:
        decoded = str(IPv4Address(packed))
    else:
        ipv6 = IPv6Address(packed)
        decoded = str(ipv6.ipv4_mapped or ipv6)
    return decoded, int(port, 16)


def parse_tcp_table(table: str, version: int) -> tuple[SocketObservation, ...]:
    """Parse all TCP states, including SYN/FIN and TIME_WAIT conservatively."""
    if version not in (4, 6):
        raise ValueError("invalid kernel TCP address family")
    lines = table.splitlines()
    if not lines or lines[0].split()[:4] not in (
        ["sl", "local_address", "rem_address", "st"],
        ["sl", "local_address", "remote_address", "st"],
    ):
        raise ValueError("invalid kernel TCP table header")
    rows = []
    for line in lines[1:]:
        columns = line.split()
        if len(columns) < 10 or not columns[0].endswith(":") or len(columns[3]) != 2:
            raise ValueError("invalid kernel TCP table row")
        local, local_port = _endpoint(columns[1], version)
        remote, remote_port = _endpoint(columns[2], version)
        rows.append(SocketObservation(local, local_port, remote, remote_port, int(columns[3], 16)))
    return tuple(rows)


def route_inventory(
    tcp4: str, tcp6: str, target: str, port: int, source: str,
) -> tuple[SocketObservation, ...]:
    """Report every server-visible TCP state on the exact IPv4 route.

    Both kernel tables are mandatory; IPv4-mapped IPv6 sockets are included.
    No state or absence returned here may be used as a release predicate.
    """
    if (
        str(IPv4Address(target)) != target
        or str(IPv4Address(source)) != source
        or type(port) is not int
        or not 1 <= port <= 65535
    ):
        raise ValueError("invalid server inventory route")
    return tuple(
        row for row in (*parse_tcp_table(tcp4, 4), *parse_tcp_table(tcp6, 6))
        if row.local_address == target and row.local_port == port
        and row.remote_address == source
    )


def local_inventory(target: str, port: int, source: str) -> tuple[SocketObservation, ...]:
    """Read the current Linux network namespace; never silently fall back."""
    return route_inventory(
        Path("/proc/net/tcp").read_text(encoding="ascii"),
        Path("/proc/net/tcp6").read_text(encoding="ascii"),
        target, port, source,
    )
