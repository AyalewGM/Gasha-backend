"""One-shot TCP-to-Unix transport for end-to-end libpq TLS.

The protected worker needs an owner-installed, exclusive loopback-only network
namespace and a dedicated non-root UID. The gateway authenticates that UID on
the Unix socket. This module does not install the namespace, HBA, service
identity or filesystem policy; the checks below are necessary, not attestation.
No TLS termination, credential parsing, direct route or capacity release.
"""

from __future__ import annotations

import os
import select
import socket
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import Event, Thread
from time import monotonic

_GATEWAY_DIR = Path("/run/gasha-shadow-admission")
_CONNECT_SECONDS = 5
_LIFETIME_SECONDS = 300


@dataclass(frozen=True, slots=True)
class WorkerGatewayRoute:
    listen_port: int
    worker_uid: int

    def __post_init__(self) -> None:
        if (
            type(self.listen_port) is not int or not 1 <= self.listen_port <= 65535
            or type(self.worker_uid) is not int or not 1 <= self.worker_uid <= 2**32 - 2
        ):
            raise ValueError("invalid protected worker gateway route")


def _require_isolated_worker(route: WorkerGatewayRoute) -> None:
    # Interface enumeration is namespace-relative, unlike an inherited sysfs
    # mount. The owner must prevent namespace changes and other callers/UID
    # sharing; a loopback-only interface inventory alone does not prove that.
    if (
        os.getuid() != route.worker_uid or os.geteuid() != route.worker_uid
        or {name for _, name in socket.if_nameindex()} != {"lo"}
    ):
        raise PermissionError("protected worker identity or network namespace mismatch")


def _relay(
    client: socket.socket, gateway: socket.socket, cancelled: Event, deadline: float,
) -> None:
    # libpq owns TLS/SCRAM. Forward opaque bytes without interpreting startup
    # packets. Closing either end never retires a gateway reservation.
    while not cancelled.is_set() and monotonic() < deadline:
        ready, _, _ = select.select([client, gateway], [], [], 0.2)
        for source in ready:
            remaining = deadline - monotonic()
            if remaining <= 0:
                return
            source.settimeout(min(_CONNECT_SECONDS, remaining))
            data = source.recv(65536)
            if not data:
                return
            target = gateway if source is client else client
            target.settimeout(min(_CONNECT_SECONDS, remaining))
            target.sendall(data)


def _serve(listener: socket.socket, path: str, cancelled: Event) -> None:
    deadline = monotonic() + _CONNECT_SECONDS
    try:
        with listener:
            listener.settimeout(0.2)
            while not cancelled.is_set() and monotonic() < deadline:
                try:
                    client, _ = listener.accept()
                except TimeoutError:
                    continue
                break
            else:
                return
        # Close the listening socket before opening the sole upstream route.
        with client, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as gateway:
            if cancelled.is_set():
                return
            gateway.settimeout(_CONNECT_SECONDS)
            gateway.connect(path)
            _relay(client, gateway, cancelled, monotonic() + _LIFETIME_SECONDS)
    except OSError:
        # The libpq caller observes a failed or closed connection. Do not log
        # startup bytes, credentials or driver diagnostics, and never retry.
        return


@contextmanager
def open_worker_route(route: WorkerGatewayRoute) -> Iterator[int]:
    """Expose an ephemeral TCP port for one libpq connection attempt only.

    On successful connection the bounded relay survives until client/gateway
    EOF or timeout. On failed setup cancel it; it never accepts a second client.
    The caller must retain the real server hostname for verify-full and use the
    returned port with hostaddr=127.0.0.1, not a Unix libpq connection.
    """
    if type(route) is not WorkerGatewayRoute:
        raise ValueError("protected worker gateway route required")
    _require_isolated_worker(route)
    path = str(_GATEWAY_DIR / f".s.PGSQL.{route.listen_port}")
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cancelled = Event()
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = int(listener.getsockname()[1])
        thread = Thread(target=_serve, args=(listener, path, cancelled), daemon=True)
        thread.start()
    except BaseException:
        listener.close()
        raise
    try:
        yield port
    except BaseException:
        cancelled.set()
        thread.join(timeout=_CONNECT_SECONDS + 1)
        raise
