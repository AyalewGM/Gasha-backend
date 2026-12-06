"""Fixed owner-installed launcher for the synthetic-only shadow worker.

Not an installer or credential issuer. The owner must provision the dedicated
non-login account, root-owned immutable application/venv and provider, and
independent gateway/database controls. The provider source must be root-private
(mode 0400 or 0600). No activation marker is shipped.
"""
from __future__ import annotations

import ctypes
import fcntl
import grp
import os
import pwd
import signal
import socket
import stat
import struct
import subprocess
import sys
from pathlib import Path
from threading import Event, Thread
from types import FrameType

_ROOT = Path("/opt/gasha-shadow")
_ENTRY = _ROOT / "scripts/shadow_worker_service.py"
_NAMESPACE = _ROOT / "scripts/shadow_worker_namespace.sh"
_PYTHON = _ROOT / "venv/bin/python"
_CONFIG = Path("/etc/gasha/shadow-worker")
_MARKER = _CONFIG / "synthetic-enabled"
_PROVIDER = _CONFIG / "provider.py"
_RUN = Path("/run/gasha-shadow-worker")
_ACCOUNT = "gasha-shadow-worker"
_PROVIDER_MAX_BYTES = 1024 * 1024


def _protected_path(path: Path, *, directory: bool = False) -> None:
    # All ancestors, including the final node, must be root-owned and not
    # writable by the service identity. Never accept symlinks/hardlinked files.
    if not path.is_absolute():
        raise PermissionError("absolute installed path required")
    for node in (*reversed(path.parents), path):
        info = node.lstat()
        is_directory = node != path or directory
        if (
            info.st_uid != 0 or info.st_mode & 0o022
            or (is_directory and not stat.S_ISDIR(info.st_mode))
            or (not is_directory and (
                not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            ))
        ):
            raise PermissionError("unprotected installed worker path")


def _read_provider() -> bytes:
    # Only the root launcher reads the credential-bearing adapter. It must
    # not be readable by the dedicated UID (including an unadmitted process).
    _protected_path(_PROVIDER)
    fd = os.open(_PROVIDER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as provider:
        info = os.fstat(provider.fileno())
        if (
            info.st_uid != 0 or not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) not in {0o400, 0o600}
            or not 0 < info.st_size <= _PROVIDER_MAX_BYTES
        ):
            raise PermissionError("provider must be owner-private")
        content = provider.read(_PROVIDER_MAX_BYTES + 1)
    if not 0 < len(content) <= _PROVIDER_MAX_BYTES:
        raise PermissionError("invalid protected provider length")
    return content


def _read_exact(connection: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise PermissionError("incomplete worker admission")
        data.extend(chunk)
    return bytes(data)


def _enabled() -> bool:
    try:
        _MARKER.lstat()
    except FileNotFoundError:
        return False
    _protected_path(_MARKER)
    with _MARKER.open("rb") as marker:
        if marker.read(64) != b"synthetic-shadow-v1\n":
            raise PermissionError("invalid synthetic activation marker")
    return True


def _identity() -> tuple[int, int]:
    account = pwd.getpwnam(_ACCOUNT)
    group = grp.getgrnam(_ACCOUNT)
    if (
        not 0 < account.pw_uid < 2**32 - 1
        or not 0 < account.pw_gid < 2**32 - 1
        or account.pw_gid != group.gr_gid
        or account.pw_shell not in {"/usr/sbin/nologin", "/sbin/nologin"}
    ):
        raise PermissionError("dedicated non-login worker account required")
    return account.pw_uid, account.pw_gid


def _assert_unused_uid(uid: int, proc: Path = Path("/proc")) -> None:
    # Reject an already occupied UID before spawning. This is a startup
    # inventory, not proof against a privileged owner assigning the UID later.
    for process in proc.iterdir():
        if not process.name.isdecimal():
            continue
        try:
            lines = (process / "status").read_text().splitlines()
        except FileNotFoundError:
            continue  # process exited during inventory
        identities = [line.split()[1:] for line in lines if line.startswith("Uid:")]
        if len(identities) != 1 or len(identities[0]) != 4:
            raise PermissionError("worker identity inventory incomplete")
        if uid in map(int, identities[0]):
            raise PermissionError("dedicated worker UID already occupied")


def _peer_identity(connection: socket.socket) -> tuple[int, int, int]:
    return struct.unpack(
        "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )


def _admit_worker(
    listener: socket.socket, pid: int, uid: int, gid: int, provider: bytes,
) -> None:
    # The namespace primitive execs in place (no fork). Only the exact
    # child of this lock-holding root launcher may receive admission.
    with listener.accept()[0] as connection:
        connection.settimeout(5)
        if _peer_identity(connection) != (pid, uid, gid):
            raise PermissionError("unexpected worker launch peer")
        proc = Path("/proc") / str(pid) / "ns"
        if (
            (proc / "net").stat().st_ino == Path("/proc/self/ns/net").stat().st_ino
            or (proc / "user").stat().st_ino != Path("/proc/self/ns/user").stat().st_ino
        ):
            raise PermissionError("worker namespace provenance mismatch")
        if not 0 < len(provider) <= _PROVIDER_MAX_BYTES:
            raise PermissionError("invalid protected provider length")
        # No provider bytes are sent until both PID/UID/GID and namespace
        # checks pass. The owner never imports or executes the adapter.
        connection.sendall(b"1" + struct.pack("!I", len(provider)) + provider)


def _require_owner_launch(uid: int, gid: int) -> bytes:
    # Authenticate the listening root process before loading any provider
    # or application imports. A claimed UID or private namespace alone
    # cannot establish that this process is the selected service child.
    _protected_path(_RUN, directory=True)
    address = _RUN / "admission.sock"
    info = address.lstat()
    if (
        not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0
        or info.st_gid != gid or stat.S_IMODE(info.st_mode) != 0o660
    ):
        raise PermissionError("unprotected worker launch socket")
    parent = os.getppid()
    if parent <= 1 or os.getuid() != uid:
        raise PermissionError("worker service parent missing")
    libc = ctypes.CDLL(None, use_errno=True)
    # If the trusted supervisor dies, the kernel kills the worker rather
    # than leaving it running after the owner lock has been released.
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        raise PermissionError("worker parent lifetime restriction failed")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(str(address))
        if _peer_identity(connection) != (parent, 0, 0):
            raise PermissionError("worker launcher identity mismatch")
        if _read_exact(connection, 1) != b"1" or os.getppid() != parent:
            raise PermissionError("worker launch not admitted")
        (size,) = struct.unpack("!I", _read_exact(connection, 4))
        if not 0 < size <= _PROVIDER_MAX_BYTES:
            raise PermissionError("invalid protected provider length")
        provider = _read_exact(connection, size)
        if os.getppid() != parent:
            raise PermissionError("worker launcher lifetime lost")
        return provider


class _StopRequest:
    """A monotonic flag; signal callbacks must never acquire an Event lock."""

    def __init__(self) -> None:
        self._requested = False

    def request(self, _signum: int, _frame: FrameType | None) -> None:
        # Python invokes this on the main thread, potentially inside Event
        # internals or another signal callback. Only assign a plain flag.
        self._requested = True

    def is_set(self) -> bool:
        return self._requested

    def relay(self, stop: Event) -> None:
        # Ordinary thread context may safely acquire the Event condition.
        # Wake both lanes promptly, including during long failure backoff.
        while True:
            # A lane can wake the Event first after observing the signal.
            # Still acknowledge an observed request in relay context; Event.set
            # is idempotent. A normal (non-signal) exit needs no second wake.
            if self.is_set():
                stop.set()
                return
            if stop.is_set():
                return
            stop.wait(0.1)


def _wait_for_worker(child: subprocess.Popen, stop: _StopRequest) -> int:
    # The systemd mixed-mode hard-stop deadline owns forced termination.
    # During an ordinary stop the launcher remains alive and holds its lock.
    requested = False
    while True:
        if stop.is_set() and not requested:
            child.terminate()
            requested = True
        try:
            return child.wait(timeout=0.2)
        except subprocess.TimeoutExpired:
            continue


def _launch() -> int:
    stop = _StopRequest()
    previous_term = signal.signal(signal.SIGTERM, stop.request)
    previous_int = signal.signal(signal.SIGINT, stop.request)
    try:
        return _launch_with_stop(stop)
    finally:
        signal.signal(signal.SIGINT, previous_int)
        signal.signal(signal.SIGTERM, previous_term)


def _launch_with_stop(stop: _StopRequest) -> int:
    if os.getuid() != 0 or os.geteuid() != 0:
        raise PermissionError("owner service required")
    uid, gid = _identity()
    for path in (_ENTRY, _NAMESPACE, _PYTHON):
        _protected_path(path)
    _protected_path(_RUN, directory=True)
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(_RUN / "owner.lock", flags, 0o600)
    try:
        info = os.fstat(fd)
        if (
            info.st_uid != 0 or not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise PermissionError("unprotected worker service lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _assert_unused_uid(uid)
        provider = _read_provider()
        if stop.is_set():
            return 0
        # Fixed argv, no caller-selected code or ambient environment. The
        # child gets only controlled null stdio, not service-manager sockets.
        address = _RUN / "admission.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(address))
            try:
                os.chown(address, 0, gid)
                address.chmod(0o660)
                listener.listen(1)
                listener.settimeout(10)
                if stop.is_set():
                    return 0
                child = subprocess.Popen(
                    [
                        "/bin/sh", str(_NAMESPACE), str(uid), str(gid),
                        str(_PYTHON), "-I", "-S", str(_ENTRY), "--worker",
                    ],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, close_fds=True,
                    env={"PATH": "/usr/bin:/bin"}, cwd="/",
                )
                try:
                    if stop.is_set():
                        return 0  # no admission, no in-flight delivery
                    _admit_worker(listener, child.pid, uid, gid, provider)
                    # No other caller can receive a launch admission.
                    listener.close()
                    address.unlink()
                    return _wait_for_worker(child, stop)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()
            finally:
                address.unlink(missing_ok=True)
    finally:
        os.close(fd)


def _run_worker() -> int:
    # Install the stop handler before admission, so the parent can request
    # shutdown immediately after the handshake without killing this worker.
    requested = _StopRequest()
    signal.signal(signal.SIGTERM, requested.request)
    signal.signal(signal.SIGINT, requested.request)
    uid, gid = _identity()
    if (
        os.getuid() != uid or os.geteuid() != uid
        or os.getgid() != gid or os.getegid() != gid or os.getgroups()
    ):
        raise PermissionError("worker service identity mismatch")
    # Do not expose credential-bearing process memory or /proc/<pid>/fd
    # through ordinary same-UID ptrace access after entering this process.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(4, 0, 0, 0, 0) != 0 or libc.prctl(3, 0, 0, 0, 0) != 0:
        raise PermissionError("worker dumpability restriction failed")
    provider = _require_owner_launch(uid, gid)
    if requested.is_set():
        return 0
    # -S suppresses site startup hooks before admission. Only the admitted
    # worker initializes the separately owner-protected virtualenv/import tree.
    # Isolated mode disables user site and ambient Python configuration.
    import site

    site.main()
    from gasha.cases.shadow_delivery_supervisor import (
        build_protected_shadow_delivery_supervisor,
    )
    from gasha.cases.shadow_worker_transport import _require_isolated_worker

    # Fixed, separately provisioned trusted owner adapter. It supplies typed
    # policy, endpoint and a live verifier callback; no local identity fallback.
    # Missing adapter/keys/route abort rather than constructing a principal.
    # Execute the root-selected snapshot only in the admitted, non-dumpable
    # worker. No readable provider path or caller-selected module is used.
    namespace = {"__name__": "__gasha_shadow_provider__", "__file__": str(_PROVIDER)}
    exec(compile(provider, str(_PROVIDER), "exec"), namespace)  # noqa: S102 - owner adapter
    values = namespace["configuration"]()
    route = values["gateway_route"]
    if route.worker_uid != uid:
        raise PermissionError("worker gateway identity mismatch")
    _require_isolated_worker(route)
    supervisor = build_protected_shadow_delivery_supervisor(
        values["policy"], values["credential"],
        endpoint=values["endpoint"], gateway_route=route,
        login=values["login"], schema=values["schema"],
        binding_id=values["binding_id"], enabled=True,
    )
    if supervisor is None:
        raise RuntimeError("protected worker unavailable")
    if requested.is_set():
        return 0
    stop = Event()
    relay = Thread(target=requested.relay, args=(stop,), name="shadow-stop", daemon=False)
    relay.start()
    try:
        # The supervisor joins both delivery lanes before returning.
        supervisor.run(stop, stop_requested=requested.is_set)
    finally:
        stop.set()
        relay.join()
    return 0


def main() -> int:
    if sys.argv[1:] not in ([], ["--worker"]):
        return 78
    try:
        if not _enabled():
            return 0
        return _run_worker() if sys.argv[1:] else _launch()
    except Exception:  # noqa: BLE001 - redact all startup/credential diagnostics
        return 78


if __name__ == "__main__":
    raise SystemExit(main())
