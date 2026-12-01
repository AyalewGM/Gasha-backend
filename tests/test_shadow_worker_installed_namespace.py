"""Disposable Linux namespace evidence; no Bank connections or deployment."""
import os
import select
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import pytest

from gasha.cases import shadow_delivery_supervisor as supervisor
from gasha.cases.shadow_worker_transport import WorkerGatewayRoute


def test_protected_supervisor_uses_only_protected_two_slot_factory(monkeypatch):
    calls = []
    checkout = object()

    def protected(*args, **kwargs):
        calls.append((args, kwargs))
        return checkout if kwargs["enabled"] else None

    def unexpected(*args, **kwargs):
        pytest.fail("direct diagnostic runtime was called")

    monkeypatch.setattr(supervisor, "build_protected_shadow_delivery_runtime", protected)
    monkeypatch.setattr(supervisor, "build_shadow_delivery_runtime", unexpected)
    configuration, credential, endpoint = object(), object(), object()
    route = WorkerGatewayRoute(15432, 62002)
    binding = uuid4()
    kwargs = {
        "endpoint": endpoint, "gateway_route": route, "login": "worker",
        "schema": "shadow", "binding_id": binding,
    }
    assert supervisor.build_protected_shadow_delivery_supervisor(
        configuration, credential, **kwargs,
    ) is None
    active = supervisor.build_protected_shadow_delivery_supervisor(
        configuration, credential, **kwargs, enabled=True,
    )
    assert isinstance(active, supervisor.ShadowDeliverySupervisor)
    assert active._checkout is checkout
    assert calls == [
        ((configuration, credential), {**kwargs, "enabled": False, "capacity": 2}),
        ((configuration, credential), {**kwargs, "enabled": True, "capacity": 2}),
    ]


@pytest.mark.skipif(
    sys.platform != "linux" or os.getuid() != 0,
    reason="requires disposable privileged Linux CI runner",
)
def test_worker_private_namespace_denies_direct_route_and_relays_through_gateway():
    # Only the owner creates the namespace. Child has no capabilities, no
    # supplemental groups, and cannot acquire privilege through exec.
    # Real kernel namespace/UID/socket boundary, TCP fixture and recording
    # witness only; this is not installed PostgreSQL or HBA acceptance.
    for executable in ("unshare", "ip", "setpriv", "iptables", "nsenter", "python3"):
        assert shutil.which(executable), f"required namespace tool: {executable}"
    service_uid, worker_uid, worker_gid, outsider_uid = 62001, 62002, 62004, 62003
    source = Path(__file__).resolve().parents[1]
    with TemporaryDirectory(prefix="gasha-netns-", dir="/tmp") as scratch:
        root = Path(scratch)
        root.chmod(0o755)
        for module in (
            source / "scripts/shadow_physical_admission.py",
            source / "src/gasha/cases/shadow_worker_transport.py",
            source / "scripts/shadow_worker_namespace.sh",
        ):
            target = root / module.name
            shutil.copyfile(module, target)
            target.chmod(0o444)
        directory = root / "gateway"
        directory.mkdir()
        os.chown(directory, service_uid, worker_gid)
        directory.chmod(0o2750)
        journal = directory / "state"
        evidence = directory / "witness"
        endpoint = str(directory / ".s.PGSQL.15432")
        inherited, peer = socket.socketpair()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as upstream, inherited, peer:
            upstream.bind(("127.0.0.1", 0))
            upstream.listen(1)
            upstream.settimeout(10)
            port = upstream.getsockname()[1]
            installation, generation = str(uuid4()), str(uuid4())
            header = (
                f"v3 {installation} {generation} 127.0.0.1 {port} 127.0.0.1 1\n"
            ).encode()
            journal.write_bytes(header)
            os.chown(journal, service_uid, worker_gid)
            journal.chmod(0o600)
            info = journal.stat()
            gateway_code = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from shadow_physical_admission import run

class Witness:
    def check(self, state, count):
        assert count == 0 and not Path(sys.argv[2]).exists()
    def append(self, state, record, count):
        Path(sys.argv[2]).write_bytes(record)

run(sys.argv[3], ("127.0.0.1", int(sys.argv[4])), 1,
    Path(sys.argv[5]), sys.argv[6], sys.argv[7], int(sys.argv[8]),
    int(sys.argv[9]), "127.0.0.1", 30, witness=Witness(), worker_uid=int(sys.argv[10]))
"""
            gateway_args = [
                sys.executable, "-I", "-B", "-c", gateway_code, str(root),
                str(evidence), endpoint, str(port), str(journal), installation,
                generation, str(info.st_dev), str(info.st_ino), str(worker_uid),
            ]
            worker_code = """
import errno
import os
import socket
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import shadow_worker_transport as transport

assert os.getuid() == os.geteuid() == int(sys.argv[3])
assert os.getgid() == os.getegid() == int(sys.argv[4])
assert os.getgroups() == []
assert os.readlink("/proc/self/ns/net") != sys.argv[5]
assert {name for _, name in socket.if_nameindex()} == {"lo"}
status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines()
              if ":" in line)
assert all(int(status[key].strip(), 16) == 0
           for key in ("CapEff", "CapPrm", "CapBnd", "CapAmb", "CapInh"))
assert status["NoNewPrivs"].strip() == "1"
assert not os.access(Path(sys.argv[1]) / "shadow_worker_transport.py", os.W_OK)
assert not os.access(Path(sys.argv[1]), os.W_OK)
# The owner intentionally passed a live socket descriptor to the launcher.
# It must not survive into the worker; tolerate reuse only for a different inode.
try:
    info = os.fstat(int(sys.argv[7]))
except OSError as exc:
    assert exc.errno == errno.EBADF
else:
    assert (info.st_dev, info.st_ino) != (int(sys.argv[8]), int(sys.argv[9]))
try:
    with socket.create_connection(("127.0.0.1", int(sys.argv[6])), timeout=2):
        raise AssertionError("direct host route unexpectedly reachable")
except OSError:
    pass
# Fixture path only; production uses the fixed owner-provisioned /run path.
transport._GATEWAY_DIR = Path(sys.argv[2])
with transport.open_worker_route(transport.WorkerGatewayRoute(15432, int(sys.argv[3]))) as port:
    print(port, flush=True)
    assert sys.stdin.readline().strip() == "continue"
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        connection.sendall(b"fixture")
        assert connection.recv(2) == b"ok"
"""
            worker_args = [
                "/bin/sh", str(root / "shadow_worker_namespace.sh"),
                str(worker_uid), str(worker_gid),
            ]
            inherited_info = os.fstat(inherited.fileno())
            worker_args += [
                sys.executable, "-I", "-B", "-c", worker_code, str(root),
                str(directory), str(worker_uid), str(worker_gid),
                os.readlink("/proc/self/ns/net"), str(port), str(inherited.fileno()),
                str(inherited_info.st_dev), str(inherited_info.st_ino),
            ]
            with subprocess.Popen(
                gateway_args, user=service_uid, group=worker_gid, extra_groups=[],
                stdout=subprocess.PIPE, text=True,
            ) as gateway:
                try:
                    assert select.select([gateway.stdout], [], [], 10)[0]
                    assert gateway.stdout.readline().strip() == endpoint
                    # A live inherited socket on any standard descriptor must
                    # abort before executing even the owner-selected command.
                    # Distinct exit status rules out a generic namespace failure.
                    for stream in ("stdin", "stdout", "stderr"):
                        stdio = dict.fromkeys(("stdin", "stdout", "stderr"), subprocess.DEVNULL)
                        stdio[stream] = inherited
                        rejected = subprocess.run(
                            worker_args[:4] + [sys.executable, "-I", "-c", "raise SystemExit(99)"],
                            **stdio, check=False, timeout=10,
                        )
                        assert rejected.returncode == 78
                        assert journal.read_bytes() == header
                        assert not evidence.exists()
                        assert not select.select([upstream], [], [], 0)[0]
                    with subprocess.Popen(
                        worker_args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                        pass_fds=(inherited.fileno(),),
                    ) as worker:
                        try:
                            assert select.select([worker.stdout], [], [], 10)[0]
                            relay_port = int(worker.stdout.readline().strip())
                            # The socket was live, not an already-invalid descriptor.
                            inherited.sendall(b"live")
                            peer.settimeout(2)
                            assert peer.recv(4) == b"live"
                            # The root test harness deliberately places a foreign UID
                            # (even in the worker group) in the same network namespace.
                            # Without the owner rule, it can take the one-shot relay.
                            namespace = os.readlink(f"/proc/{worker.pid}/ns/net")
                            outsider_code = """
import os
import socket
import sys
assert os.getuid() == os.geteuid() == int(sys.argv[1])
assert os.getgid() == os.getegid() == int(sys.argv[2])
assert os.readlink("/proc/self/ns/net") == sys.argv[3]
try:
    with socket.create_connection(("127.0.0.1", int(sys.argv[4])), timeout=1):
        raise AssertionError("foreign UID reached the worker relay")
except OSError:
    pass
"""
                            subprocess.run(
                                [
                                    "nsenter", f"--net=/proc/{worker.pid}/ns/net", "--",
                                    "setpriv", f"--reuid={outsider_uid}",
                                    f"--regid={worker_gid}", "--clear-groups",
                                    "--no-new-privs", "--bounding-set=-all",
                                    "--inh-caps=-all", "--ambient-caps=-all",
                                    sys.executable, "-I", "-B", "-c", outsider_code,
                                    str(outsider_uid), str(worker_gid), namespace,
                                    str(relay_port),
                                ],
                                check=True, timeout=3,
                            )
                            assert journal.read_bytes() == header
                            assert not evidence.exists()
                            assert not select.select([upstream], [], [], 0)[0]
                            worker.stdin.write("continue\n")
                            worker.stdin.flush()
                            with upstream.accept()[0] as remote:
                                remote.settimeout(5)
                                assert remote.recv(7) == b"fixture"
                                remote.sendall(b"ok")
                            assert worker.wait(timeout=10) == 0
                        finally:
                            if worker.poll() is None:
                                worker.kill()
                                worker.wait(timeout=5)
                    assert journal.read_bytes() == header + evidence.read_bytes()
                    assert gateway.poll() is None
                finally:
                    gateway.terminate()
                    gateway.wait(timeout=5)
