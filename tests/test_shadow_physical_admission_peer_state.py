"""Kernel-level regression of the protected pre-reservation cancellation predicate."""
import runpy
import socket
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux AF_UNIX poll semantics")


@pytest.mark.parametrize("peer_state", ["live", "write-half-closed", "fully-closed"])
@pytest.mark.parametrize("payload", [b"", b"synthetic startup bytes"])
def test_peer_terminal_poll_preserves_pending_data(peer_state, payload):
    script = Path(__file__).resolve().parents[1] / "scripts" / "shadow_physical_admission.py"
    disconnected = runpy.run_path(str(script))["_peer_disconnected"]
    client, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with client, peer:
        client.settimeout(2)
        peer.settimeout(2)
        if payload:
            peer.sendall(payload)
        if peer_state == "write-half-closed":
            peer.shutdown(socket.SHUT_WR)
        elif peer_state == "fully-closed":
            peer.close()

        # Poll must neither block on an idle live peer nor consume queued bytes.
        for _ in range(3):
            assert disconnected(client) is (peer_state == "fully-closed")
        if payload:
            assert client.recv(len(payload), socket.MSG_WAITALL) == payload
        if peer_state == "live":
            peer.sendall(b"next")
            assert client.recv(4, socket.MSG_WAITALL) == b"next"
        else:
            assert client.recv(1) == b""
        if peer_state != "fully-closed":
            # A write-half-closed peer can still receive legitimate responses.
            client.sendall(b"response")
            assert peer.recv(8, socket.MSG_WAITALL) == b"response"
            assert disconnected(client) is False
