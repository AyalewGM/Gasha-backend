"""Owner-local, reservation-bound retirement evidence for the synthetic gateway.

Not an installed verifier or release mechanism. The caller must be the
protected route owner; configuration, observer connection and journal identity
must be provisioned independently of materializers. No client descriptors,
backend PIDs, serialized attestations or journal mutations are accepted.
A changed journal, lost process handle or server incarnation requires fenced
drainage; this helper deliberately cannot reconstruct evidence after a crash.
"""
from __future__ import annotations

import os
import stat
from contextlib import contextmanager
from pathlib import Path

from shadow_backend_retirement import _authority, observe_backend, observed_backend_absent
from shadow_physical_admission import _header, _ports
from shadow_server_socket_inventory import pin_backend_process


@contextmanager
def capture_reserved_backend(
    db, *, journal_path: Path, installation: str, generation: str,
    target: tuple[str, int], source: str, capacity: int,
    journal_identity: tuple[int, int, int], source_port: int,
    login: str, database: str, expected_server: tuple,
    postmaster_host_pid: int,
):
    """Hold live handles and bind observations to one unchanged reservation.

    The returned callable is diagnostic only. It must not cross a process
    boundary or authorize capacity release. This conservative implementation
    invalidates evidence even when another reservation is appended.
    """
    if type(capacity) is not int or not 1 <= capacity <= 32:
        raise ValueError("invalid reservation capacity")
    if type(source_port) is not int or not 1 <= source_port <= 65535:
        raise ValueError("invalid reservation port")
    header = _header(installation, generation, target, source, capacity)
    fd = os.open(journal_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb", buffering=0) as journal:
        def snapshot() -> bytes:
            for info in (os.fstat(journal.fileno()), journal_path.stat(follow_symlinks=False)):
                if (
                    (info.st_dev, info.st_ino, info.st_uid) != journal_identity
                    or not stat.S_ISREG(info.st_mode)
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1
                ):
                    raise ValueError("reservation journal identity changed")
            journal.seek(0)
            state = journal.read(513)
            if source_port not in _ports(state, header, capacity):
                raise ValueError("reservation missing")
            return state

        original = snapshot()

        def verify() -> None:
            if snapshot() != original:
                raise ValueError("reservation journal state changed")
            if _authority(db) != expected_server:
                raise ValueError("reservation server incarnation changed")

        verify()
        observation = observe_backend(db, source, source_port, login, database)
        if (observation.system_id, observation.postmaster_started) != expected_server:
            raise ValueError("reservation server incarnation changed")
        with pin_backend_process(
            postmaster_host_pid, observation.pid, *target, source, source_port,
        ) as pin:
            verify()
            if observe_backend(db, source, source_port, login, database) != observation:
                raise ValueError("reservation backend identity changed")

            def observed_exit() -> bool:
                verify()
                # A missing pg_stat_activity row does not cover raw TCP,
                # authentication-in-flight or closing server sockets. Require
                # a pinned server-namespace observation as well. TIME_WAIT
                # alone is diagnostic process drainage, not route retirement;
                # even that tuple remains quarantined by the gateway journal.
                result = (
                    pin.exited()
                    and observed_backend_absent(db, observation)
                    and all(state == 6 for state in pin.route_states())
                )
                verify()
                return (
                    result and pin.exited()
                    and all(state == 6 for state in pin.route_states())
                )

            yield observed_exit
