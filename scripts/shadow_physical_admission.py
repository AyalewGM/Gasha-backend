"""Owner-operated synthetic TCP admission candidate; not installed or activated.

The listener must be the only reachable route from materializer processes to
the PostgreSQL server. It passes TLS through without inspecting credentials.
Do not auto-restart or change capacity until the old server sockets are drained.
The independent scorer must use a different protected network path.
"""
from __future__ import annotations

import argparse
import select
import socket
from threading import BoundedSemaphore, Thread


def _relay(client: socket.socket, upstream: socket.socket) -> bool:
    """Return true only after observing upstream orderly EOF."""
    read_client = True
    while True:
        readers = [upstream, client] if read_client else [upstream]
        ready, _, _ = select.select(readers, [], [])
        if upstream in ready:
            data = upstream.recv(65536)
            if not data:
                return True
            if read_client:
                try:
                    client.sendall(data)
                except OSError:
                    read_client = False
                    upstream.shutdown(socket.SHUT_WR)
        if read_client and client in ready:
            try:
                data = client.recv(65536)
            except OSError:
                data = b""
            if data:
                upstream.sendall(data)
            else:
                read_client = False
                upstream.shutdown(socket.SHUT_WR)


def _serve(
    client: socket.socket, target: tuple[str, int], slots: BoundedSemaphore,
) -> None:
    retired = False
    try:
        with client, socket.create_connection(target, timeout=5) as upstream:
            upstream.settimeout(None)
            retired = _relay(client, upstream)
    except OSError:
        # An uncertain upstream close must not allow an extra connection.
        # Deliberately lose the slot until an owner verifies complete drainage.
        print("physical admission slot quarantined", flush=True)
        return
    if retired:
        slots.release()


def run(
    listen: tuple[str, int], target: tuple[str, int], capacity: int,
) -> None:
    if type(capacity) is not int or not 1 <= capacity <= 32:
        raise ValueError("invalid physical admission capacity")
    slots = BoundedSemaphore(capacity)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(listen)
        listener.listen(64)
        print(listener.getsockname()[1], flush=True)
        while True:
            client, _ = listener.accept()
            if not slots.acquire(blocking=False):
                client.close()
                continue
            try:
                Thread(target=_serve, args=(client, target, slots), daemon=True).start()
            except RuntimeError:
                # No upstream was opened by this failed thread start.
                client.close()
                slots.release()
                raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen-ip", required=True)
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--upstream-ip", required=True)
    parser.add_argument("--upstream-port", type=int, required=True)
    parser.add_argument("--capacity", type=int, required=True)
    args = parser.parse_args()
    # Numeric IPv4 addresses only: no request-supplied target or DNS fan-out.
    socket.inet_pton(socket.AF_INET, args.listen_ip)
    socket.inet_pton(socket.AF_INET, args.upstream_ip)
    if not 0 <= args.listen_port <= 65535 or not 1 <= args.upstream_port <= 65535:
        raise ValueError("invalid physical admission port")
    run((args.listen_ip, args.listen_port),
        (args.upstream_ip, args.upstream_port), args.capacity)


if __name__ == "__main__":
    main()
