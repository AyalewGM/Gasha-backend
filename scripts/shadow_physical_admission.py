"""Owner-operated synthetic TCP admission candidate; not installed or activated.

An owner must provision a stable, private, durable journal before first use,
only after proving complete upstream drainage. Its initial bytes are the
versioned route, installation, generation and capacity header. Each admission consumes
one durable slot, even across process death. No automated reclamation or
journal reset is provided: TCP EOF is not proof of PostgreSQL retirement.

The owner must protect the journal directory and provision exactly one
journal for the exclusive upstream route. Network bypass protection and a
trusted retirement verifier are still required. Scoring uses a separate path.
"""
from __future__ import annotations

import argparse
import fcntl
import os
import select
import socket
import stat
from pathlib import Path
from threading import Thread
from time import monotonic
from uuid import UUID


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("physical relay lifetime expired")
    return remaining


def _relay(client: socket.socket, upstream: socket.socket, deadline: float) -> None:
    """Bound all relay waits, including idle negotiation and blocked writes."""
    read_client = True
    while True:
        readers = [upstream, client] if read_client else [upstream]
        ready, _, _ = select.select(readers, [], [], _remaining(deadline))
        if not ready:
            raise TimeoutError("physical relay lifetime expired")
        if upstream in ready:
            upstream.settimeout(_remaining(deadline))
            data = upstream.recv(65536)
            if not data:
                return
            if read_client:
                try:
                    client.settimeout(_remaining(deadline))
                    client.sendall(data)
                except OSError:
                    read_client = False
                    upstream.shutdown(socket.SHUT_WR)
        if read_client and client in ready:
            client.settimeout(_remaining(deadline))
            try:
                data = client.recv(65536)
            except OSError:
                data = b""
            if data:
                upstream.settimeout(_remaining(deadline))
                upstream.sendall(data)
            else:
                read_client = False
                upstream.shutdown(socket.SHUT_WR)


def _serve(client: socket.socket, target: tuple[str, int], lifetime: int) -> None:
    deadline = monotonic() + lifetime
    try:
        with client, socket.create_connection(
            target, timeout=min(5, _remaining(deadline)),
        ) as upstream:
            _relay(client, upstream, deadline)
    except OSError:
        print("physical admission relay ended without retirement proof", flush=True)
    # All slots remain consumed even on orderly EOF. An owner-controlled
    # retirement verifier is required before implementing any reuse.


def _header(
    installation: str, generation: str, target: tuple[str, int], capacity: int,
) -> bytes:
    if any(str(UUID(value)) != value for value in (installation, generation)):
        raise ValueError("invalid physical admission identity")
    socket.inet_pton(socket.AF_INET, target[0])
    if not 1 <= target[1] <= 65535:
        raise ValueError("invalid physical admission target")
    return (
        f"v2 {installation} {generation} {target[0]} {target[1]} {capacity}\n"
    ).encode("ascii")


def _verify_path(path: Path, info: os.stat_result) -> None:
    current = path.stat(follow_symlinks=False)
    if (
        (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
        or current.st_uid != os.geteuid()
        or stat.S_IMODE(current.st_mode) != 0o600
        or current.st_nlink != 1
        or not stat.S_ISREG(current.st_mode)
    ):
        raise ValueError("physical admission journal identity changed")


def run(
    listen: tuple[str, int], target: tuple[str, int], capacity: int,
    journal_path: Path, installation: str, generation: str,
    journal_device: int, journal_inode: int, lifetime: int = 60,
) -> None:
    if type(capacity) is not int or not 1 <= capacity <= 32:
        raise ValueError("invalid physical admission capacity")
    if type(lifetime) is not int or not 1 <= lifetime <= 300:
        raise ValueError("invalid physical relay lifetime")
    header = _header(installation, generation, target, capacity)
    # No O_CREAT or truncation: missing or malformed state must stop startup.
    fd = os.open(journal_path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r+b", buffering=0) as journal:
        info = os.fstat(journal.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or (info.st_dev, info.st_ino) != (journal_device, journal_inode)
        ):
            raise ValueError("invalid physical admission journal")
        fcntl.flock(journal.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        _verify_path(journal_path, info)
        state = journal.read(512)
        if not state.startswith(header):
            raise ValueError("invalid physical admission journal")
        consumed = len(state) - len(header)
        if consumed > capacity or state != header + b"+" * consumed:
            raise ValueError("invalid physical admission journal")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(listen)
            listener.listen(64)
            print(listener.getsockname()[1], flush=True)
            while True:
                client, _ = listener.accept()
                try:
                    _verify_path(journal_path, info)
                    journal.seek(0)
                    if journal.read(512) != header + b"+" * consumed:
                        raise ValueError("physical admission journal state changed")
                    if consumed >= capacity:
                        client.close()
                        continue
                    # Persist before any upstream connection can be attempted.
                    # A failed or uncertain write stops the listener.
                    if journal.write(b"+") != 1:
                        raise OSError("physical admission journal write failed")
                    os.fsync(journal.fileno())
                    consumed += 1
                    Thread(target=_serve, args=(client, target, lifetime), daemon=True).start()
                except (OSError, RuntimeError, ValueError):
                    client.close()
                    raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen-ip", required=True)
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--upstream-ip", required=True)
    parser.add_argument("--upstream-port", type=int, required=True)
    parser.add_argument("--capacity", type=int, required=True)
    parser.add_argument("--journal", type=Path, required=True)
    parser.add_argument("--installation", required=True)
    parser.add_argument("--generation", required=True)
    parser.add_argument("--journal-device", type=int, required=True)
    parser.add_argument("--journal-inode", type=int, required=True)
    parser.add_argument("--lifetime-seconds", type=int, default=60)
    args = parser.parse_args()
    # Numeric IPv4 addresses only: no request-supplied target or DNS fan-out.
    socket.inet_pton(socket.AF_INET, args.listen_ip)
    socket.inet_pton(socket.AF_INET, args.upstream_ip)
    if not 0 <= args.listen_port <= 65535 or not 1 <= args.upstream_port <= 65535:
        raise ValueError("invalid physical admission port")
    run((args.listen_ip, args.listen_port),
        (args.upstream_ip, args.upstream_port), args.capacity,
        args.journal, args.installation, args.generation,
        args.journal_device, args.journal_inode, args.lifetime_seconds)


if __name__ == "__main__":
    main()
