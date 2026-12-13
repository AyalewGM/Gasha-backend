"""Protected gateway launch negatives, without activating a runtime."""
import json
import os
import select
import shutil
import signal
import socket
import subprocess
import sys
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread, current_thread
from time import monotonic, sleep
from uuid import uuid4

import pytest


@pytest.fixture
def protected(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    import shadow_protected_admission

    return shadow_protected_admission


@pytest.fixture
def manifest():
    return {
        "installation": str(uuid4()),
        "generation": str(uuid4()),
        "attempt_stream": str(uuid4()),
        "listen_port": 15432,
        "upstream_ip": "192.0.2.1",
        "upstream_port": 5432,
        "source_ip": "192.0.2.2",
        "capacity": 2,
        "journal_device": 1,
        "journal_inode": 2,
        "lifetime_seconds": 60,
        "service_uid": 1001,
        "worker_uid": 1002,
        "worker_gid": 1003,
        "witness_host": "witness.example.test",
        "witness_ip": "192.0.2.3",
        "witness_port": 5432,
        "witness_database": "witness",
        "witness_login": "gateway",
        "witness_ca_sha256": sha256(b"fixture ca").hexdigest(),
    }


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("capacity", True),
        ("capacity", 33),
        ("listen_port", 0),
        ("lifetime_seconds", 301),
        ("service_uid", 0),
        ("worker_uid", 0),
        ("worker_uid", True),
        ("worker_uid", 1001),
        ("worker_gid", 0),
        ("worker_gid", True),
        ("journal_inode", 0),
        ("upstream_ip", "localhost"),
        ("source_ip", "0.0.0.0"),
        ("witness_ip", "192.0.2.1"),
        ("witness_ip", "192.0.2.2"),
        ("witness_ip", "127.0.0.1"),
        ("witness_host", "one.example,two.example"),
        ("witness_login", "gateway other"),
        ("witness_database", "host=other"),
        ("witness_ca_sha256", "0" * 63),
        ("installation", "not-a-uuid"),
        ("generation", None),
        ("attempt_stream", "not-a-uuid"),
    ],
)
def test_manifest_rejects_invalid_route_or_identity(protected, manifest, field, value):
    manifest[field] = value
    with pytest.raises(ValueError):
        protected.AdmissionManifest.parse(json.dumps(manifest).encode())


def test_manifest_is_exact_and_rejects_downgrade(protected, manifest):
    valid = json.dumps(manifest).encode()
    parsed = protected.AdmissionManifest.parse(valid)
    assert parsed.capacity == 2
    assert parsed.witness_ip == "192.0.2.3"
    for malformed in (
        valid[:-1] + b', "capacity": 32}',
        valid[:-1] + b', "witness": false}',
        valid[:-1] + b', "dsn": "host=other"}',
        json.dumps({k: v for k, v in manifest.items() if k != "witness_ip"}).encode(),
        json.dumps({k: v for k, v in manifest.items() if k != "attempt_stream"}).encode(),
    ):
        with pytest.raises(ValueError):
            protected.AdmissionManifest.parse(malformed)


def test_configuration_rejects_untrusted_files(protected, monkeypatch, tmp_path):
    # Substitute the test runner as the authority for this private fixture
    # only; production fixes the authority to root and the directory to /etc.
    monkeypatch.setattr(protected, "_TRUSTED_UID", os.getuid())
    tmp_path.chmod(0o700)
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        protected._directory_is_protected(fd)
        path = tmp_path / "manifest.json"
        path.write_bytes(b"fixture")
        path.chmod(0o600)
        assert protected._read_protected(fd, "manifest.json", 10) == b"fixture"
        path.chmod(0o666)
        with pytest.raises(PermissionError):
            protected._read_protected(fd, "manifest.json", 10)
        path.chmod(0o644)
        with pytest.raises(PermissionError):
            protected._read_protected(fd, "manifest.json", 10, secret=True)
        path.chmod(0o600)
        with pytest.raises(PermissionError):
            protected._read_protected(fd, "manifest.json", 2)
        (tmp_path / "alias").symlink_to(path)
        with pytest.raises(OSError):
            protected._read_protected(fd, "alias", 10)
        os.link(path, tmp_path / "hardlink")
        with pytest.raises(PermissionError):
            protected._read_protected(fd, "manifest.json", 10)
        tmp_path.chmod(0o777)
        with pytest.raises(PermissionError):
            protected._directory_is_protected(fd)
    finally:
        tmp_path.chmod(0o700)
        os.close(fd)


@pytest.fixture
def clean_environment(monkeypatch):
    for key in list(os.environ):
        if key.startswith("PG") or key == "GASHA_PHYSICAL_WITNESS_DSN":
            monkeypatch.delenv(key, raising=False)


@pytest.mark.parametrize("key", ["PGHOSTADDR", "PGSERVICE", "GASHA_PHYSICAL_WITNESS_DSN"])
def test_ambient_connection_configuration_rejected(protected, monkeypatch, key, clean_environment):
    monkeypatch.setenv(key, "unexpected")
    with pytest.raises(PermissionError):
        protected._reject_ambient_configuration()


def test_main_requires_witness_and_exact_service_identity(
    protected, manifest, monkeypatch, clean_environment,
):
    data = json.dumps(manifest).encode()
    files = {
        "manifest.json": data,
        "witness-ca.pem": b"fixture ca",
        "witness-password": b"fixture password",
    }
    captured = []
    witness = object()
    writer = object()

    @contextmanager
    def directory():
        yield 7

    @contextmanager
    def connect(config, ca, password):
        assert config == protected.AdmissionManifest.parse(data)
        assert ca == files["witness-ca.pem"] and password == files["witness-password"]
        yield witness, writer

    monkeypatch.setattr(sys, "argv", ["shadow_protected_admission.py"])
    monkeypatch.setattr(protected, "_configuration_directory", directory)
    monkeypatch.setattr(
        protected, "_read_protected", lambda _fd, name, _limit, **_kw: files[name],
    )
    monkeypatch.setattr(protected, "connect_witness", connect)
    monkeypatch.setattr(protected, "_listener_path", lambda _m: "/run/fixture/.s.PGSQL.15432")
    monkeypatch.setattr(protected, "run", lambda *a, **kw: captured.append((a, kw)))
    monkeypatch.setattr(os, "getuid", lambda: manifest["service_uid"])
    monkeypatch.setattr(os, "geteuid", lambda: manifest["service_uid"])
    monkeypatch.setattr(os, "getgid", lambda: manifest["worker_gid"])
    monkeypatch.setattr(os, "getegid", lambda: manifest["worker_gid"])
    protected.main()
    args, kwargs = captured.pop()
    assert args[:3] == ("/run/fixture/.s.PGSQL.15432", ("192.0.2.1", 5432), 2)
    assert kwargs == {
        "witness": witness, "worker_uid": manifest["worker_uid"], "attempt_writer": writer,
    }

    monkeypatch.setattr(sys, "argv", ["shadow_protected_admission.py", "--no-witness"])
    with pytest.raises(SystemExit, match="no arguments"):
        protected.main()
    monkeypatch.setattr(sys, "argv", ["shadow_protected_admission.py"])
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(SystemExit, match="rejected"):
        protected.main()
    monkeypatch.setattr(os, "geteuid", lambda: manifest["service_uid"])
    monkeypatch.setattr(os, "getegid", lambda: 0)
    with pytest.raises(SystemExit, match="rejected"):
        protected.main()
    monkeypatch.setattr(os, "getegid", lambda: manifest["worker_gid"])

    @contextmanager
    def denied(*_args):
        raise PermissionError("unavailable witness")
        yield  # pragma: no cover

    monkeypatch.setattr(protected, "connect_witness", denied)
    with pytest.raises(SystemExit, match="rejected"):
        protected.main()
    assert captured == []


@pytest.mark.skipif(
    not hasattr(socket, "SO_PEERCRED") or os.getuid() == 0,
    reason="requires Linux unprivileged test runner",
)
@pytest.mark.parametrize(("authorized", "fail_reserved"), [(False, False), (True, False), (True, True)])
def test_kernel_peer_gate_precedes_reservation_and_upstream(tmp_path, authorized, fail_reserved):
    # Use a real kernel Unix socket peer and a real TCP upstream listener.
    # The two cases intentionally vary the trusted UID, not client assertions.
    # The witness is a recording double; actual PG witness is tested separately.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as upstream:
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(1)
        upstream.settimeout(2)
        port = upstream.getsockname()[1]
        installation, generation = str(uuid4()), str(uuid4())
        journal = tmp_path / "state"
        header = f"v3 {installation} {generation} 127.0.0.1 {port} 127.0.0.1 1\n".encode()
        journal.write_bytes(header)
        journal.chmod(0o600)
        info = journal.stat()
        endpoint = str(tmp_path / "sock")
        evidence = tmp_path / "witness"
        events_path = tmp_path / "events"
        worker_uid = os.getuid() if authorized else (1 if os.getuid() != 1 else 2)
        script = """
import json
import sys
from pathlib import Path
from threading import current_thread
sys.path.insert(0, sys.argv[1])
from shadow_physical_admission import run

class Witness:
    def check(self, state, count):
        pass
    def append(self, state, record, count):
        Path(sys.argv[2]).write_bytes(record)

class Writer:
    owner = current_thread()
    def claim_pristine(self):
        assert current_thread() is self.owner
    def check_owner(self):
        assert current_thread() is self.owner
    def append_event(self, *event):
        assert current_thread() is self.owner
        with Path(sys.argv[11]).open("a") as output:
            output.write(json.dumps(event) + "\\n")
        if sys.argv[12] == "True" and event[5] == "reserved":
            raise RuntimeError("ambiguous reserved acknowledgement")

run(sys.argv[3], ("127.0.0.1", int(sys.argv[4])), 1,
    Path(sys.argv[5]), sys.argv[6], sys.argv[7], int(sys.argv[8]),
    int(sys.argv[9]), "127.0.0.1", 10, witness=Witness(), worker_uid=int(sys.argv[10]),
    attempt_writer=Writer())
"""
        args = [
            sys.executable, "-c", script,
            str(Path(__file__).resolve().parents[1] / "scripts"),
            str(evidence), endpoint, str(port), str(journal), installation, generation,
            str(info.st_dev), str(info.st_ino), str(worker_uid), str(events_path),
            str(fail_reserved),
        ]
        with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as gateway:
            try:
                assert select.select([gateway.stdout], [], [], 10)[0]
                assert gateway.stdout.readline().strip() == endpoint
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(5)
                    client.connect(endpoint)
                    if authorized and not fail_reserved:
                        with upstream.accept()[0] as remote:
                            # The real upstream cannot be reached before the reserved acknowledgement.
                            rows = [json.loads(line) for line in events_path.read_text().splitlines()]
                            assert [row[5] for row in rows] == ["accepted", "reserve-started", "reserved"]
                            assert all(row[2:5] == [os.getpid(), os.getuid(), os.getgid()] for row in rows)
                            assert rows[-1][7] == remote.getpeername()[1]
                            remote.settimeout(5)
                            client.sendall(b"fixture")
                            assert remote.recv(7) == b"fixture"
                            remote.sendall(b"ok")
                            assert client.recv(2) == b"ok"
                        assert evidence.read_bytes()
                        assert journal.read_bytes() == header + evidence.read_bytes()
                        deadline = monotonic() + 5
                        while monotonic() < deadline:
                            rows = [json.loads(line) for line in events_path.read_text().splitlines()]
                            if len(rows) == 4:
                                break
                            sleep(0.02)
                        assert [row[5] for row in rows] == [
                            "accepted", "reserve-started", "reserved", "reserved-then-terminated",
                        ]
                        assert rows[-1][6:] == rows[-2][6:]
                    elif fail_reserved:
                        assert client.recv(1) == b""
                        assert gateway.wait(timeout=5) != 0
                        with pytest.raises(TimeoutError):
                            upstream.accept()
                        assert journal.read_bytes() == header + evidence.read_bytes()
                        rows = [json.loads(line) for line in events_path.read_text().splitlines()]
                        assert [row[5] for row in rows] == ["accepted", "reserve-started", "reserved"]
                    else:
                        assert client.recv(1) == b""
                        with pytest.raises(TimeoutError):
                            upstream.accept()
                        assert not evidence.exists()
                        assert journal.read_bytes() == header
                        assert gateway.poll() is None
                        rows = [json.loads(line) for line in events_path.read_text().splitlines()]
                        assert [row[5] for row in rows] == ["accepted", "denied-before-admission"]
                        # The other 31 real kernel peers each get their exact
                        # durable denial before the gateway stops accepting.
                        for _ in range(31):
                            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as denied:
                                denied.settimeout(5)
                                denied.connect(endpoint)
                                assert denied.recv(1) == b""
                        assert gateway.wait(timeout=5) != 0
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as excess, pytest.raises(
                            ConnectionRefusedError
                        ):
                            excess.connect(endpoint)
                        rows = [json.loads(line) for line in events_path.read_text().splitlines()]
                        assert len(rows) == 64
                        for ordinal, row in enumerate(rows, 1):
                            assert row[:2] == [ordinal, (ordinal + 1) // 2]
                            assert row[2:5] == [os.getpid(), os.getuid(), os.getgid()]
                            assert row[5] == (
                                "accepted" if ordinal % 2 else "denied-before-admission"
                            )
                            assert row[6:] == [None, None]
                        assert journal.read_bytes() == header
                        assert not evidence.exists()
                        with pytest.raises(TimeoutError):
                            upstream.accept()
            finally:
                gateway.terminate()
                gateway.wait(timeout=5)


def test_socket_directory_requires_private_group_and_setgid(protected, manifest, tmp_path):
    manifest["service_uid"] = os.getuid()
    manifest["worker_gid"] = tmp_path.stat().st_gid
    # Directly instantiate for this filesystem test; parse rejects root in production.
    config = protected.AdmissionManifest(**manifest)
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        tmp_path.chmod(0o2750)
        protected._socket_directory_is_protected(fd, config)
        for mode in (0o755, 0o750, 0o2770, 0o2755):
            tmp_path.chmod(mode)
            with pytest.raises(PermissionError):
                protected._socket_directory_is_protected(fd, config)
    finally:
        tmp_path.chmod(0o700)
        os.close(fd)


@pytest.mark.skipif(
    not hasattr(socket, "SO_PEERCRED") or os.getuid() != 0,
    reason="requires disposable root-capable Linux test runner",
)
def test_distinct_uid_group_socket_admission():
    # Actual OS identities, not mocked UID values. A recording witness and
    # TCP fixture do not establish installed namespace/HBA or PG authority.
    service_uid, worker_uid, outsider_uid = 62001, 62002, 62003
    shared_gid, outsider_gid = 62004, 62005
    with TemporaryDirectory(prefix="gasha-socket-test-", dir="/tmp") as scratch:
        root = Path(scratch)
        root.chmod(0o755)
        module = root / "shadow_physical_admission.py"
        shutil.copyfile(Path(__file__).resolve().parents[1] / "scripts" / module.name, module)
        module.chmod(0o444)
        directory = root / "gateway"
        directory.mkdir()
        os.chown(directory, service_uid, shared_gid)
        directory.chmod(0o2750)
        journal = directory / "state"
        evidence = directory / "witness"
        endpoint = str(directory / "sock")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.listen(1)
            upstream.settimeout(1)
            port = upstream.getsockname()[1]
            installation, generation = str(uuid4()), str(uuid4())
            header = (
                f"v3 {installation} {generation} 127.0.0.1 {port} 127.0.0.1 1\n"
            ).encode()
            journal.write_bytes(header)
            os.chown(journal, service_uid, shared_gid)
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
    int(sys.argv[9]), "127.0.0.1", 10, witness=Witness(), worker_uid=int(sys.argv[10]))
"""
            args = [
                sys.executable, "-B", "-c", gateway_code, str(root), str(evidence),
                endpoint, str(port), str(journal), installation, generation,
                str(info.st_dev), str(info.st_ino), str(worker_uid),
            ]
            client_code = """
import socket
import sys
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    client.settimeout(5)
    try:
        client.connect(sys.argv[1])
    except PermissionError:
        assert sys.argv[2] == "filesystem-denied"
    else:
        if sys.argv[2] == "peer-denied":
            assert client.recv(1) == b""
        else:
            assert sys.argv[2] == "authorized"
            client.sendall(b"fixture")
            assert client.recv(2) == b"ok"
"""

            def client(uid, gid, expected):
                return subprocess.Popen(
                    [sys.executable, "-c", client_code, endpoint, expected],
                    user=uid, group=gid, extra_groups=[],
                )

            with subprocess.Popen(
                args, user=service_uid, group=shared_gid, extra_groups=[],
                stdout=subprocess.PIPE, text=True,
            ) as gateway:
                try:
                    assert select.select([gateway.stdout], [], [], 10)[0]
                    assert gateway.stdout.readline().strip() == endpoint
                    socket_info = Path(endpoint).stat()
                    assert socket_info.st_gid == shared_gid
                    assert socket_info.st_mode & 0o777 == 0o660
                    for gid, expected in (
                        (outsider_gid, "filesystem-denied"), (shared_gid, "peer-denied"),
                    ):
                        with client(outsider_uid, gid, expected) as rejected:
                            assert rejected.wait(timeout=10) == 0
                        with pytest.raises(TimeoutError):
                            upstream.accept()
                        assert journal.read_bytes() == header
                        assert not evidence.exists()
                        assert gateway.poll() is None
                    upstream.settimeout(5)
                    with client(worker_uid, shared_gid, "authorized") as accepted:
                        with upstream.accept()[0] as remote:
                            remote.settimeout(5)
                            assert remote.recv(7) == b"fixture"
                            remote.sendall(b"ok")
                        assert accepted.wait(timeout=10) == 0
                    assert journal.read_bytes() == header + evidence.read_bytes()
                    assert gateway.poll() is None
                finally:
                    gateway.terminate()
                    gateway.wait(timeout=5)


def test_attempt_events_commit_on_owner_and_preserve_peer(protected, monkeypatch):
    import shadow_physical_admission as admission

    records = []
    owner = current_thread()

    class Writer:
        def append_event(self, *args):
            assert current_thread() is owner
            records.append(args)

    events = admission._AttemptEvents(Writer())
    peer = (123, 1002, 1003)
    attempt = events.accept(peer)
    events.emit(attempt, peer, "reserve-started", 1, 12345)
    events.emit(attempt, peer, "reserved", 1, 12345)
    monkeypatch.setattr(admission, "_serve", lambda *_args: None)
    relay = Thread(target=events.serve, args=(None, None, None, 1, attempt, peer, 1, 12345))
    relay.start()
    relay.join()
    assert len(records) == 3
    events.drain()
    assert records == [
        (1, 1, *peer, "accepted", None, None),
        (2, 1, *peer, "reserve-started", 1, 12345),
        (3, 1, *peer, "reserved", 1, 12345),
        (4, 1, *peer, "reserved-then-terminated", 1, 12345),
    ]


def test_attempt_events_failed_accept_does_not_advance(protected):
    import shadow_physical_admission as admission

    class Writer:
        def append_event(self, *_args):
            raise RuntimeError("ambiguous witness")

    events = admission._AttemptEvents(Writer())
    with pytest.raises(RuntimeError, match="ambiguous witness"):
        events.accept((123, 1002, 1003))
    assert events.sequence == events.attempt == 0


def test_untrusted_denial_write_failure_does_not_retry_or_continue(protected):
    import shadow_physical_admission as admission

    records = []

    class Writer:
        def append_event(self, *args):
            if args[5] == "denied-before-admission":
                raise RuntimeError("ambiguous denial acknowledgement")
            records.append(args)

    events = admission._AttemptEvents(Writer())
    peer = (123, 1009, 1003)
    with pytest.raises(RuntimeError, match="ambiguous denial acknowledgement"), events:
        attempt = events.accept(peer)
        events.deny_untrusted(attempt, peer)
    assert records == [(1, 1, *peer, "accepted", None, None)]
    assert events.sequence == events.attempt == 1
    assert events.stopped
    with pytest.raises(RuntimeError, match="owner stopped"):
        events.accept(peer)
    assert len(records) == 1


def test_owner_failure_closes_live_relay_without_terminal_write(protected):
    import shadow_physical_admission as admission

    records = []

    class Writer:
        def append_event(self, *args):
            if args[1] == 2:
                raise RuntimeError("witness owner lost")
            records.append(args)

    events = admission._AttemptEvents(Writer())
    peer = (123, 1002, 1003)
    gateway_client, worker = socket.socketpair()
    with (
        gateway_client, worker,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as target,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as upstream,
    ):
        target.bind(("127.0.0.1", 0))
        target.listen(1)
        target.settimeout(5)
        upstream.bind(("127.0.0.1", 0))
        port = upstream.getsockname()[1]
        worker.settimeout(5)
        with pytest.raises(RuntimeError, match="witness owner lost"), events:
            attempt = events.accept(peer)
            events.emit(attempt, peer, "reserve-started", 1, port)
            events.emit(attempt, peer, "reserved", 1, port)
            events.dispatch(
                gateway_client, upstream, target.getsockname(), 60,
                attempt, peer, 1, port,
            )
            remote, _ = target.accept()
            remote.settimeout(5)
            worker.sendall(b"fixture")
            assert remote.recv(7) == b"fixture"
            events.accept(peer)
        with remote:
            assert remote.recv(1) == b""
            assert worker.recv(1) == b""
        assert gateway_client.fileno() == upstream.fileno() == -1
        assert not events.relays[attempt][2].is_alive()
        assert [row[5] for row in records] == ["accepted", "reserve-started", "reserved"]
        with pytest.raises(RuntimeError, match="owner stopped"):
            events.drain()
        with pytest.raises(RuntimeError, match="dispatch denied"):
            events.dispatch(
                gateway_client, upstream, target.getsockname(), 60, 2, peer, 2, port,
            )
        assert len(records) == 3

def test_idle_owner_probe_cadence_without_attempt_events(protected, monkeypatch):
    import shadow_physical_admission as admission

    now = [1.0]
    calls = []
    owner = current_thread()

    class Writer:
        def check_owner(self):
            assert current_thread() is owner
            calls.append(now[0])
            if len(calls) == 2:
                raise RuntimeError("owner lost")

    monkeypatch.setattr(admission, "monotonic", lambda: now[0])
    events = admission._AttemptEvents(Writer())
    with pytest.raises(RuntimeError, match="owner lost"), events:
        events.check_owner_if_due()
        now[0] = 1.49
        events.check_owner_if_due()
        assert calls == [1.0]
        now[0] = 1.5
        events.check_owner_if_due()
    assert calls == [1.0, 1.5]
    assert events.sequence == events.attempt == 0
    assert events.stopped


@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="requires POSIX kernel timer")
@pytest.mark.parametrize("mode", ["blocked-io", "renewal", "blocked-signal", "existing-timer", "stale-ack"])
def test_kernel_authority_deadline(mode):
    # A subprocess is required: expiry deliberately kills the whole gateway,
    # not just a Python thread, and must not affect the pytest process.
    script = """
import signal, socket, sys
from time import monotonic, sleep
sys.path.insert(0, sys.argv[1])
from shadow_physical_admission import _AuthorityDeadline

_AuthorityDeadline.seconds = 0.8
mode = sys.argv[2]
if mode == "blocked-io":
    with _AuthorityDeadline(), socket.socket(fileno=int(sys.argv[3])) as peer:
        peer.sendall(b"ready")
        peer.recv(1)
elif mode == "renewal":
    with _AuthorityDeadline() as authority:
        sleep(0.4)
        authority.renew(monotonic())
        sleep(0.5)
        authority.require_live()
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
elif mode == "stale-ack":
    with _AuthorityDeadline() as authority:
        try:
            authority.renew(monotonic() - 2)
        except TimeoutError:
            pass
        else:
            raise AssertionError("stale acknowledgement renewed authority")
else:
    if mode == "blocked-signal":
        signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGALRM])
    else:
        signal.setitimer(signal.ITIMER_REAL, 10)
    try:
        with _AuthorityDeadline():
            raise AssertionError("unsafe timer accepted")
    except RuntimeError:
        pass
    if mode == "existing-timer":
        assert signal.getitimer(signal.ITIMER_REAL)[0] > 0
        signal.setitimer(signal.ITIMER_REAL, 0)
"""
    args = [
        sys.executable, "-c", script,
        str(Path(__file__).resolve().parents[1] / "scripts"), mode,
    ]
    if mode == "blocked-io":
        parent, child = socket.socketpair()
        with (
            parent,
            child,
            subprocess.Popen(
                [*args, str(child.fileno())], pass_fds=(child.fileno(),),
            ) as gateway,
        ):
            try:
                child.close()
                parent.settimeout(5)
                assert parent.recv(5) == b"ready"
                assert parent.recv(1) == b""
                assert gateway.wait(timeout=5) == -signal.SIGALRM
            finally:
                if gateway.poll() is None:
                    gateway.kill()
    else:
        subprocess.run(args, check=True, timeout=5)
