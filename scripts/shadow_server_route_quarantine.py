"""Owner-only, server-side packet quarantine candidate for a synthetic route.

This is deliberately not wired to admission or capacity release. An independently
administered server host must pin the postmaster namespace and install the fence.
Packets already past the hooks, existing PostgreSQL transactions, administrator
rule changes and namespace restart are NOT covered by the return value. No
unfence operation or retirement authorization is provided.
"""
from __future__ import annotations

import os
import select
import subprocess
from hashlib import sha256
from ipaddress import IPv4Address


def quarantine_table(target: str, target_port: int, source: str, source_port: int) -> str:
    """Derive a stable identifier from a canonical, exact IPv4 route."""
    if (
        str(IPv4Address(target)) != target or str(IPv4Address(source)) != source
        or target == source
        or any(type(port) is not int or not 1 <= port <= 65535
               for port in (target_port, source_port))
    ):
        raise ValueError("invalid quarantine route")
    for address in (IPv4Address(target), IPv4Address(source)):
        if address.is_unspecified or address.is_multicast or address.is_loopback:
            raise ValueError("invalid quarantine address")
    return "gasha_q_" + sha256(
        f"{target}:{target_port}/{source}:{source_port}".encode("ascii"),
    ).hexdigest()[:32]


def install_route_quarantine(
    postmaster_pid: int, namespace_identity: tuple[int, int],
    target: str, target_port: int, source: str, source_port: int,
) -> str:
    """Atomically add ingress and egress drops in a pinned server netns.

    This is an owner-local candidate, not proof of exclusive routing, process
    drainage, durable generation fencing or commit cancellation. A successful
    call only installs the two rules. A failed/ambiguous call must leave the
    reservation quarantined; never reset the journal or remove a rule on error.
    """
    if os.getuid() != 0 or os.geteuid() != 0:
        raise PermissionError("route quarantine requires server owner authority")
    table = quarantine_table(target, target_port, source, source_port)
    if (
        type(postmaster_pid) is not int or postmaster_pid <= 0
        or type(namespace_identity) is not tuple or len(namespace_identity) != 2
        or any(type(value) is not int or value <= 0 for value in namespace_identity)
    ):
        raise ValueError("invalid server namespace identity")
    path = f"/proc/{postmaster_pid}/ns/net"
    pidfd = os.pidfd_open(postmaster_pid)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            poller = select.poll()
            poller.register(pidfd, select.POLLIN)

            def verify() -> None:
                if poller.poll(0):
                    raise ValueError("server process incarnation lost")
                for info in (os.fstat(fd), os.stat(path)):
                    if (info.st_dev, info.st_ino) != namespace_identity:
                        raise ValueError("server network namespace mismatch")

            verify()
            # One atomic nft transaction. 'create' refuses an existing table:
            # no implicit replacement or removal of an earlier quarantine.
            rules = (
                f"create table inet {table}\n"
                f"add chain inet {table} ingress {{ type filter hook input "
                "priority -300; policy accept; }\n"
                f"add chain inet {table} egress {{ type filter hook output "
                "priority -300; policy accept; }\n"
                f"add rule inet {table} ingress ip saddr {source} ip daddr {target} "
                f"tcp sport {source_port} tcp dport {target_port} counter drop\n"
                f"add rule inet {table} egress ip saddr {target} ip daddr {source} "
                f"tcp sport {target_port} tcp dport {source_port} counter drop\n"
            )
            subprocess.run(
                ["/usr/bin/nsenter", f"--net=/proc/self/fd/{fd}",
                 "/usr/sbin/nft", "-f", "-"],
                input=rules, text=True, check=True, capture_output=True, timeout=5,
                pass_fds=(fd,), env={"PATH": "/usr/sbin:/usr/bin"},
            )
            verify()
            return table
        finally:
            os.close(fd)
    finally:
        os.close(pidfd)
