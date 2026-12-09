"""Owner-operated synthetic TCP admission candidate; not installed or activated.

An owner must provision a stable, private, durable journal before first use,
only after proving complete upstream drainage. Its initial bytes are the
versioned route, installation, generation and capacity header. Each admission consumes
one durable slot, even across process death. The gateway binds its upstream
socket and records the source port before any connect; this is route evidence,
not retirement authority. No automated reclamation or
journal reset is provided: TCP EOF is not proof of PostgreSQL retirement.

The owner must protect the journal directory and provision exactly one
journal for the exclusive upstream route. Network bypass protection and a
trusted retirement verifier are still required. Scoring uses a separate path.
Optional witness mode commits an independent append-only digest before local
journal persistence; a crash between the two writes denies subsequent startup.
"""
from __future__ import annotations

import argparse
import fcntl
import os
import select
import signal
import socket
import stat
import struct
from contextlib import nullcontext
from pathlib import Path
from queue import Empty, SimpleQueue
from threading import Thread
from time import monotonic
from uuid import UUID


# Fixed per pristine, non-restartable attempt stream. Do not sample or erase
# accepted wrong-UID evidence: stop the gateway once the last denial commits.
_UNTRUSTED_DENIAL_LIMIT = 32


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


def _serve(
    client: socket.socket, upstream: socket.socket, target: tuple[str, int], lifetime: int,
) -> None:
    deadline = monotonic() + lifetime
    try:
        with client, upstream:
            upstream.settimeout(min(5, _remaining(deadline)))
            upstream.connect(target)
            _relay(client, upstream, deadline)
    except OSError:
        print("physical admission relay ended without retirement proof", flush=True)
    # All slots remain consumed even on orderly EOF. An owner-controlled
    # retirement verifier is required before implementing any reuse.


def _header(
    installation: str, generation: str, target: tuple[str, int], source_ip: str,
    capacity: int,
) -> bytes:
    if any(str(UUID(value)) != value for value in (installation, generation)):
        raise ValueError("invalid physical admission identity")
    socket.inet_pton(socket.AF_INET, target[0])
    source = socket.inet_pton(socket.AF_INET, source_ip)
    if source == bytes(4) or socket.inet_ntop(socket.AF_INET, source) != source_ip:
        raise ValueError("invalid physical admission source")
    if not 1 <= target[1] <= 65535:
        raise ValueError("invalid physical admission target")
    return (
        f"v3 {installation} {generation} {target[0]} {target[1]} {source_ip} {capacity}\n"
    ).encode("ascii")


def _ports(state: bytes, header: bytes, capacity: int) -> set[int]:
    if not state.startswith(header):
        raise ValueError("invalid physical admission journal")
    records = state[len(header):].splitlines(keepends=True)
    ports: set[int] = set()
    if len(records) > capacity:
        raise ValueError("invalid physical admission journal")
    for record in records:
        if not record.endswith(b"\n") or not record[:-1].isdigit():
            raise ValueError("invalid physical admission journal")
        port = int(record[:-1])
        if not 1 <= port <= 65535 or record != f"{port}\n".encode("ascii") or port in ports:
            raise ValueError("invalid physical admission journal")
        ports.add(port)
    return ports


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


def _peer_identity(client: socket.socket) -> tuple[int, int, int] | None:
    """Linux supplies the connecting process credentials, never client bytes."""
    if client.family != socket.AF_UNIX or not hasattr(socket, "SO_PEERCRED"):
        return None
    try:
        pid, uid, gid = struct.unpack(
            "iII", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
        )
    except OSError:
        return None
    if pid <= 0 or uid > 2**32 - 2 or gid > 2**32 - 2:
        return None
    return pid, uid, gid


def _peer_allowed(client: socket.socket, worker_uid: int) -> bool:
    peer = _peer_identity(client)
    return peer is not None and peer[1] == worker_uid


def _peer_disconnected(client: socket.socket) -> bool:
    """Observe a terminal socket state without reading startup data.

    Linux AF_UNIX POLLHUP includes a fully closed peer with buffered data.
    A live peer or write-half shutdown is not a cancellation. Once the
    reservation boundary is crossed, even a later disconnect consumes a slot.
    """
    poller = select.poll()
    terminal = select.POLLHUP | select.POLLERR | select.POLLNVAL
    poller.register(client, terminal)
    return any(events & terminal for _, events in poller.poll(0))


class _AuthorityDeadline:
    """Dedicated Linux gateway process: kernel fail-stop on stale authority.

    SIGALRM keeps its default terminating action, not a Python callback.
    The kernel can close the entire process's descriptors even when the
    owner is blocked in database or journal I/O. No retry or reuse follows.
    """

    seconds = 5.0

    def __enter__(self):
        if (
            signal.getsignal(signal.SIGALRM) != signal.SIG_DFL
            or signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0)
            or signal.SIGALRM in signal.pthread_sigmask(signal.SIG_BLOCK, [])
        ):
            raise RuntimeError("physical authority requires an exclusive unblocked kernel timer")
        self.deadline = monotonic() + self.seconds
        signal.setitimer(signal.ITIMER_REAL, self.seconds)
        return self

    def __exit__(self, *_exc):
        # Only disarm after the listener and every tracked relay have exited.
        signal.setitimer(signal.ITIMER_REAL, 0)

    def require_live(self):
        if monotonic() >= self.deadline:
            raise TimeoutError("physical authority expired")

    def renew(self, started):
        self.require_live()
        # A delayed acknowledgement never grants more time than a fresh probe.
        deadline = started + self.seconds
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("physical authority acknowledgement expired")
        signal.setitimer(signal.ITIMER_REAL, remaining)
        self.deadline = deadline


class _AttemptEvents:
    """Serialize witness writes on the admission owner, never relay threads.

    Fresh-generation candidate only. A relay termination is not upstream
    retirement proof. Lost process/queue state must never be reconstructed.
    """

    def __init__(self, writer, authority=None):
        self.writer = writer
        self.authority = authority
        self.sequence = 0
        self.attempt = 0
        self._untrusted_denials = 0
        self.terminals = SimpleQueue()
        # At most capacity (32) reservations per generation; no slot reuse.
        self.relays = {}
        self.stopped = False
        self._next_owner_check = 0.0

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.stopped = True
        # On owner failure, close every transferred socket, including a relay
        # still connecting. Do not write terminal evidence with lost authority.
        for client, upstream, _thread in self.relays.values():
            for endpoint in (client, upstream):
                try:
                    endpoint.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                endpoint.close()
        deadline = monotonic() + 6
        for _, _, thread in self.relays.values():
            if thread.ident is not None:
                thread.join(max(0, deadline - monotonic()))
        if any(thread.is_alive() for _, _, thread in self.relays.values()):
            raise RuntimeError("physical relay did not stop after owner exit")

    def check_owner_if_due(self):
        # Only the original owner can renew, on an authenticated read-only
        # acknowledgement. The kernel timer remains armed during all I/O.
        if self.stopped:
            raise RuntimeError("attempt event owner stopped")
        if self.authority is not None:
            self.authority.require_live()
        started = monotonic()
        if started >= self._next_owner_check:
            self.writer.check_owner()
            if self.authority is not None:
                self.authority.renew(started)
            self._next_owner_check = monotonic() + 0.5

    def dispatch(self, client, upstream, target, lifetime, attempt, peer, reservation, port):
        if self.stopped or attempt in self.relays:
            raise RuntimeError("physical relay dispatch denied")
        if self.authority is not None:
            self.authority.require_live()
        thread = Thread(
            target=self.serve,
            args=(client, upstream, target, lifetime, attempt, peer, reservation, port),
            daemon=True,
        )
        # Register before start so even a failed start is covered by cleanup.
        self.relays[attempt] = (client, upstream, thread)
        thread.start()

    def emit(self, attempt, peer, phase, reservation=None, port=None):
        if self.stopped:
            raise RuntimeError("attempt event owner stopped")
        if self.authority is not None:
            self.authority.require_live()
        sequence = self.sequence + 1
        self.writer.append_event(sequence, attempt, *peer, phase, reservation, port)
        if self.authority is not None:
            self.authority.require_live()
        self.sequence = sequence

    def accept(self, peer):
        attempt = self.attempt + 1
        self.emit(attempt, peer, "accepted")
        self.attempt = attempt
        return attempt

    def deny_untrusted(self, attempt, peer):
        # The accepted event already committed. Preserve the exact terminal
        # denial even on the last allowed attempt. A failed acknowledgement
        # or exhausted budget unwinds run(), closes the listener and relays,
        # and cannot authorize a new claim on this generation.
        self.emit(attempt, peer, "denied-before-admission")
        self._untrusted_denials += 1
        if self._untrusted_denials >= _UNTRUSTED_DENIAL_LIMIT:
            raise PermissionError("untrusted peer denial budget exhausted")

    def serve(self, client, upstream, target, lifetime, attempt, peer, reservation, port):
        try:
            _serve(client, upstream, target, lifetime)
        except ValueError:
            # select() can observe a descriptor closed by owner teardown.
            # Do not mask unrelated failures while the owner is active.
            if not self.stopped:
                raise
        finally:
            # Only the owner consumes this observation and commits the event.
            self.terminals.put((attempt, peer, reservation, port))

    def drain(self):
        while True:
            try:
                attempt, peer, reservation, port = self.terminals.get_nowait()
            except Empty:
                return
            self.emit(attempt, peer, "reserved-then-terminated", reservation, port)


def run(
    listen: tuple[str, int] | str, target: tuple[str, int], capacity: int,
    journal_path: Path, installation: str, generation: str,
    journal_device: int, journal_inode: int, source_ip: str, lifetime: int = 60,
    *, witness=None, worker_uid: int | None = None, attempt_writer=None,
) -> None:
    # The TCP mode exists only for the diagnostic harness. Protected mode
    # has no TCP fallback and requires both a witness and a kernel peer UID.
    if isinstance(listen, str):
        if (
            type(worker_uid) is not int or not 1 <= worker_uid <= 2**32 - 2
            or witness is None or not hasattr(socket, "SO_PEERCRED")
        ):
            raise ValueError("protected admission requires a worker UID and witness")
        family = socket.AF_UNIX
    else:
        if worker_uid is not None:
            raise ValueError("TCP admission cannot authenticate local peers")
        family = socket.AF_INET
    if attempt_writer is not None and family != socket.AF_UNIX:
        raise ValueError("attempt witness requires protected Unix admission")
    # The v1 gateway is a dedicated process. Diagnostic legacy mode does not
    # gain authority from this timer and retains its existing behavior.
    authority = _AuthorityDeadline() if attempt_writer is not None else None
    events = _AttemptEvents(attempt_writer, authority) if attempt_writer is not None else None
    if type(capacity) is not int or not 1 <= capacity <= 32:
        raise ValueError("invalid physical admission capacity")
    if type(lifetime) is not int or not 1 <= lifetime <= 300:
        raise ValueError("invalid physical relay lifetime")
    header = _header(installation, generation, target, source_ip, capacity)
    # No O_CREAT or truncation: missing or malformed state must stop startup.
    fd = os.open(journal_path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    with (
        os.fdopen(fd, "r+b", buffering=0) as journal,
        authority if authority is not None else nullcontext(),
    ):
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
        # Maximum valid header plus 32 decimal port records is below 512 bytes.
        state = journal.read(513)
        ports = _ports(state, header, capacity)
        if events is not None and ports:
            raise ValueError("v1 restart with historical reservations is not authorized")
        if witness is not None:
            witness.check(state, len(ports))
        # Claim only after validating the local journal and independent digest,
        # but before any bind, listen or readiness.
        if attempt_writer is not None:
            attempt_writer.claim_pristine()
            events.check_owner_if_due()
        with (
            events if events is not None else nullcontext(),
            socket.socket(family, socket.SOCK_STREAM) as listener,
        ):
            if authority is not None:
                authority.require_live()
            listener.bind(listen)
            if isinstance(listen, str):
                # The protected launcher requires a setgid, non-public directory.
                # Group reachability is not authority: SO_PEERCRED is still required.
                os.chmod(listen, 0o660)
            listener.listen(64)
            if authority is not None:
                authority.require_live()
            print(listen if isinstance(listen, str) else listener.getsockname()[1], flush=True)
            while True:
                if events is not None:
                    events.check_owner_if_due()
                    events.drain()
                    if not select.select([listener], [], [], 0.1)[0]:
                        continue
                    events.check_owner_if_due()
                    events.drain()
                client, _ = listener.accept()
                try:
                    peer = None
                    attempt = None
                    if events is not None:
                        peer = _peer_identity(client)
                        if peer is None:
                            raise ValueError("unattributable physical peer")
                        attempt = events.accept(peer)
                        if peer[1] != worker_uid:
                            events.deny_untrusted(attempt, peer)
                            client.close()
                            continue
                    elif worker_uid is not None and not _peer_allowed(client, worker_uid):
                        client.close()
                        continue
                    _verify_path(journal_path, info)
                    journal.seek(0)
                    if journal.read(513) != state:
                        raise ValueError("physical admission journal state changed")
                    if witness is not None:
                        witness.check(state, len(ports))
                    if worker_uid is not None and _peer_disconnected(client):
                        # No upstream socket or durable reservation exists yet.
                        # This is cancellation, never authority to reclaim a slot.
                        if events is not None:
                            events.emit(attempt, peer, "cancelled-before-reservation")
                        client.close()
                        continue
                    if len(ports) >= capacity:
                        if events is not None:
                            events.emit(attempt, peer, "denied-before-admission")
                        client.close()
                        continue
                    # Bind locally without sending an upstream SYN. Never use a
                    # request-supplied or client-reported source endpoint.
                    upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    transferred = False
                    try:
                        upstream.bind((source_ip, 0))
                        port = upstream.getsockname()[1]
                        if port in ports:
                            # Reject just this attempt before connect; retain
                            # the prior reservation and keep the listener alive.
                            if events is not None:
                                events.emit(attempt, peer, "denied-before-admission")
                            client.close()
                            continue
                        record = f"{port}\n".encode("ascii")
                        reservation = len(ports) + 1
                        if events is not None:
                            events.emit(attempt, peer, "reserve-started", reservation, port)
                        # Persist the exact route before any upstream connect.
                        if witness is not None:
                            witness.append(state, record, len(ports))
                        if journal.write(record) != len(record):
                            raise OSError("physical admission journal write failed")
                        os.fsync(journal.fileno())
                        state += record
                        ports.add(port)
                        if events is not None:
                            events.emit(attempt, peer, "reserved", reservation, port)
                            events.check_owner_if_due()
                            events.drain()
                            events.dispatch(
                                client, upstream, target, lifetime, attempt, peer, reservation, port,
                            )
                        else:
                            Thread(
                                target=_serve, args=(client, upstream, target, lifetime), daemon=True,
                            ).start()
                        transferred = True
                    finally:
                        if not transferred:
                            upstream.close()
                except BaseException:
                    client.close()
                    raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen-ip", required=True)
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--upstream-ip", required=True)
    parser.add_argument("--upstream-port", type=int, required=True)
    parser.add_argument("--source-ip", required=True)
    parser.add_argument("--capacity", type=int, required=True)
    parser.add_argument("--journal", type=Path, required=True)
    parser.add_argument("--installation", required=True)
    parser.add_argument("--generation", required=True)
    parser.add_argument("--journal-device", type=int, required=True)
    parser.add_argument("--journal-inode", type=int, required=True)
    parser.add_argument("--lifetime-seconds", type=int, default=60)
    parser.add_argument("--witness", action="store_true",
                        help="require independently provisioned admission witness")
    args = parser.parse_args()
    # Numeric IPv4 addresses only: no request-supplied target or DNS fan-out.
    socket.inet_pton(socket.AF_INET, args.listen_ip)
    socket.inet_pton(socket.AF_INET, args.upstream_ip)
    if not 0 <= args.listen_port <= 65535 or not 1 <= args.upstream_port <= 65535:
        raise ValueError("invalid physical admission port")
    options = (
        (args.listen_ip, args.listen_port), (args.upstream_ip, args.upstream_port),
        args.capacity, args.journal, args.installation, args.generation,
        args.journal_device, args.journal_inode, args.source_ip, args.lifetime_seconds,
    )
    if args.witness:
        import psycopg
        from shadow_admission_witness import ReservationWitness

        # Credentials are provisioned by the owner, never by a client or on argv.
        with psycopg.connect(
            os.environ["GASHA_PHYSICAL_WITNESS_DSN"], autocommit=True,
            connect_timeout=3, options="-c statement_timeout=3000 -c lock_timeout=3000",
        ) as db:
            run(*options, witness=ReservationWitness(db, args.installation, args.generation))
    else:
        run(*options)


if __name__ == "__main__":
    main()
