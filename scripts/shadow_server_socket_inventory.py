"""Linux server-side TCP inventory for synthetic admission diagnostics.

Run on the trusted PostgreSQL network namespace, not the gateway namespace.
These are physical socket observations, including pre-authentication sockets.
A snapshot is not retirement authority: it cannot fence new connections,
prove process death, or authorize journal reclamation.
"""
from __future__ import annotations

import os
import select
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


class BackendProcessPin:
    """Live, local kernel process handle; never a serializable release token.

    The protected owner must supply the independently authenticated backend
    PID in the server PID namespace, the pinned postmaster's host PID and
    the exact durable gateway route. This helper does not authenticate those
    inputs or authorize release. It must execute in the server host PID
    namespace with access to the server's proc entries.
    """

    def __init__(
        self, backend_fd: int, postmaster_fd: int, postmaster_pid: int,
        namespace_identity: tuple[int, int], route: tuple[str, int, str, int],
    ):
        self._backend_fd = backend_fd
        self._postmaster_fd = postmaster_fd
        self._postmaster_pid = postmaster_pid
        self._namespace_identity = namespace_identity
        self._route = route

    def route_states(self) -> tuple[int, ...]:
        """Observe the exact pinned route in both server kernel TCP tables.

        Include pre-authentication, closing and TIME_WAIT sockets. Missing
        files, namespace changes and postmaster death fail closed. This is
        a snapshot, not an egress fence or a capacity-release authorization.
        """
        if min(self._backend_fd, self._postmaster_fd) < 0:
            raise ValueError("closed backend process pin")
        parent = self._postmaster_pid
        target, target_port, source, source_port = self._route

        def verify() -> None:
            if _exited(self._postmaster_fd):
                raise ValueError("postmaster incarnation lost")
            if _namespace_identity(parent) != self._namespace_identity:
                raise ValueError("postmaster network namespace changed")

        verify()
        rows = route_inventory(
            Path(f"/proc/{parent}/net/tcp").read_text(encoding="ascii"),
            Path(f"/proc/{parent}/net/tcp6").read_text(encoding="ascii"),
            target, target_port, source,
        )
        verify()
        return tuple(row.state for row in rows if row.remote_port == source_port)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def close(self) -> None:
        for name in ("_backend_fd", "_postmaster_fd"):
            fd = getattr(self, name)
            if fd >= 0:
                setattr(self, name, -1)
                os.close(fd)

    def exited(self) -> bool:
        """Observe the original process, not a possibly recycled numeric PID."""
        if min(self._backend_fd, self._postmaster_fd) < 0:
            raise ValueError("closed backend process pin")
        if _exited(self._postmaster_fd):
            raise ValueError("postmaster incarnation lost")
        result = _exited(self._backend_fd)
        if _exited(self._postmaster_fd):
            raise ValueError("postmaster incarnation lost")
        return result


def _exited(fd: int) -> bool:
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    events = poller.poll(0)
    if not events:
        return False
    if any(flags & (select.POLLERR | select.POLLNVAL) for _, flags in events):
        raise OSError("invalid process handle")
    if not any(flags & select.POLLIN for _, flags in events):
        raise OSError("unknown process handle state")
    return True


def _namespace_identity(pid: int) -> tuple[int, int]:
    info = Path(f"/proc/{pid}/ns/net").stat()
    return info.st_dev, info.st_ino


def _status(pid: int) -> dict[str, str]:
    return dict(
        line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines()
        if ":" in line
    )


def _children(pid: int) -> list[int]:
    try:
        return [int(value) for value in Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]
    except FileNotFoundError:
        # Some kernels do not expose the optional children proc entry.
        # Exact parent, PID namespace and network namespace are still checked.
        return [int(entry.name) for entry in Path("/proc").iterdir() if entry.name.isdecimal()]


def _matches_child(pid: int, parent: int, backend_pid: int) -> bool:
    try:
        status = _status(pid)
        return (
            int(status["PPid"]) == parent
            and int(status["NSpid"].split()[-1]) == backend_pid
            and os.readlink(f"/proc/{pid}/ns/pid") == os.readlink(f"/proc/{parent}/ns/pid")
            and os.readlink(f"/proc/{pid}/ns/net") == os.readlink(f"/proc/{parent}/ns/net")
        )
    except FileNotFoundError:
        return False


def _owned_route_inode(
    pid: int, target: str, target_port: int, source: str, source_port: int,
) -> str:
    # Only a live established socket with a nonzero inode owned by this
    # process is eligible. TIME_WAIT/absence and unowned sockets are not.
    matches = []
    for version, name in ((4, "tcp"), (6, "tcp6")):
        table = Path(f"/proc/{pid}/net/{name}").read_text(encoding="ascii")
        observations = parse_tcp_table(table, version)
        for row, line in zip(observations, table.splitlines()[1:], strict=True):
            if row == SocketObservation(target, target_port, source, source_port, 1):
                matches.append(line.split()[9])
    if len(matches) != 1 or not matches[0].isdigit() or int(matches[0]) <= 0:
        raise ValueError("exact live backend socket not observed")
    inode = matches[0]
    for path in Path(f"/proc/{pid}/fd").iterdir():
        try:
            if os.readlink(path) == f"socket:[{inode}]":
                return inode
        except FileNotFoundError:
            continue
    raise ValueError("exact live socket not owned by backend")


def pin_backend_process(
    postmaster_host_pid: int, backend_pid: int, target: str, target_port: int,
    source: str, source_port: int,
) -> BackendProcessPin:
    """Bind a live process handle to the independently observed exact socket.

    Reject an unknown namespace, missing/ambiguous child, incorrect socket,
    inaccessible proc entries, or any exit during capture. The caller must
    independently revalidate PostgreSQL identity after capture and prevent
    route reuse while this evidence is outstanding. This is one prerequisite
    for retirement, not a gateway accounting or activation mechanism.
    """
    if (
        type(postmaster_host_pid) is not int or postmaster_host_pid <= 0
        or type(backend_pid) is not int or backend_pid <= 0
        or str(IPv4Address(target)) != target or str(IPv4Address(source)) != source
        or any(type(port) is not int or not 1 <= port <= 65535
               for port in (target_port, source_port))
    ):
        raise ValueError("invalid backend process route")
    parent_fd = os.pidfd_open(postmaster_host_pid)
    backend_fd = -1
    try:
        if _exited(parent_fd):
            raise ValueError("postmaster incarnation lost")
        namespace_identity = _namespace_identity(postmaster_host_pid)
        matches = [
            pid for pid in _children(postmaster_host_pid)
            if _matches_child(pid, postmaster_host_pid, backend_pid)
        ]
        if len(matches) != 1:
            raise ValueError("exact postmaster child not observed")
        pid = matches[0]
        backend_fd = os.pidfd_open(pid)
        if _exited(backend_fd) or not _matches_child(pid, postmaster_host_pid, backend_pid):
            raise ValueError("backend incarnation lost")
        inode = _owned_route_inode(pid, target, target_port, source, source_port)
        if (
            _owned_route_inode(pid, target, target_port, source, source_port) != inode
            or not _matches_child(pid, postmaster_host_pid, backend_pid)
            or _namespace_identity(postmaster_host_pid) != namespace_identity
            or _exited(backend_fd) or _exited(parent_fd)
        ):
            raise ValueError("backend incarnation lost")
        result = BackendProcessPin(
            backend_fd, parent_fd, postmaster_host_pid, namespace_identity,
            (target, target_port, source, source_port),
        )
        backend_fd = parent_fd = -1
        return result
    finally:
        for fd in (backend_fd, parent_fd):
            if fd >= 0:
                os.close(fd)
