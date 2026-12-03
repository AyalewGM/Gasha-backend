"""Real local Linux process/socket pin regression, no bank or database data."""
import os
import runpy
import socket
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux") or not hasattr(os, "pidfd_open"),
    reason="Linux pidfd required",
)

_SERVER = """
import socket, sys
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    print(listener.getsockname()[1], flush=True)
    conn, _ = listener.accept()
    with conn:
        print("accepted", flush=True)
        sys.stdin.readline()
"""


def test_pinned_process_exit_is_distinct_from_peer_socket_closure():
    api = runpy.run_path(str(
        Path(__file__).resolve().parents[1] / "scripts/shadow_server_socket_inventory.py"
    ))
    capture = api["pin_backend_process"]
    with subprocess.Popen(
        [sys.executable, "-u", "-c", _SERVER],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as child:
        try:
            port = int(child.stdout.readline())
            with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
                assert child.stdout.readline().strip() == "accepted"
                source_port = client.getsockname()[1]
                args = (os.getpid(), child.pid, "127.0.0.1", port, "127.0.0.1", source_port)
                with pytest.raises(ValueError, match="child not observed"):
                    capture(os.getpid(), os.getpid(), *args[2:])
                with pytest.raises(ValueError, match="socket not observed"):
                    capture(*args[:-1], source_port % 65535 + 1)
                with capture(*args) as pin:
                    assert pin.exited() is False
                    assert pin.route_states() == (1,)
                    # Missing either kernel table must never imply absence.
                    with pytest.MonkeyPatch.context() as patch:
                        read_text = Path.read_text

                        def missing_tcp6(path, *args, **kwargs):
                            if path == Path(f"/proc/{os.getpid()}/net/tcp6"):
                                raise FileNotFoundError("missing TCP inventory")
                            return read_text(path, *args, **kwargs)

                        patch.setattr(Path, "read_text", missing_tcp6)
                        with pytest.raises(FileNotFoundError, match="missing TCP inventory"):
                            pin.route_states()
                    client.shutdown(socket.SHUT_RDWR)
                    assert pin.exited() is False
                    child.stdin.write("\n")
                    child.stdin.flush()
                    assert child.wait(timeout=5) == 0
                    assert pin.exited() is True
                with pytest.raises(ValueError, match="closed"):
                    pin.exited()
                with pytest.raises(ValueError, match="closed"):
                    pin.route_states()
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
