"""Filesystem and invocation controls for the read-only quarantine observer."""
import fcntl
import json
import os
import signal
import socket
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import pytest


@pytest.fixture
def recovery(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    import shadow_quarantine_journal_observer

    return shadow_quarantine_journal_observer


@pytest.fixture
def journal(recovery, tmp_path):
    installation, generation = str(uuid4()), str(uuid4())
    path = tmp_path / "admission.state"
    header = f"v3 {installation} {generation} 192.0.2.1 5432 192.0.2.2 2\n".encode()
    state = header + b"12345\n"
    path.write_bytes(state)
    path.chmod(0o600)
    info = path.stat()
    manifest = recovery.AdmissionManifest(
        installation, generation, str(uuid4()), 15432, "192.0.2.1", 5432,
        "192.0.2.2", 2, info.st_dev, info.st_ino, 60, os.getuid(), 1002, 1003,
        "witness.example.test", "192.0.2.3", 5432, "witness", "gateway", "a" * 64,
    )
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield fd, path, manifest, state
    finally:
        os.close(fd)


def test_pinned_journal_is_read_only_and_exclusively_locked(recovery, journal):
    fd, path, manifest, state = journal
    with recovery.locked_journal(fd, path.name, manifest) as acquired:
        assert acquired == state
        with path.open("rb") as rival, pytest.raises(BlockingIOError):
            fcntl.flock(rival.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    assert path.read_bytes() == state
    with path.open("rb") as rival:
        fcntl.flock(rival.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_live_gateway_lock_blocks_observation(recovery, journal):
    fd, path, manifest, state = journal
    with path.open("rb") as gateway:
        fcntl.flock(gateway.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(BlockingIOError), recovery.locked_journal(fd, path.name, manifest):
            pytest.fail("live gateway must prevent journal comparison")
    assert path.read_bytes() == state


@pytest.mark.parametrize("replacement", ["new-inode", "symlink", "hardlink", "mode", "bad-prefix"])
def test_untrusted_journal_is_rejected(recovery, journal, replacement):
    fd, path, manifest, state = journal
    if replacement == "new-inode":
        path.rename(path.with_suffix(".old"))
        path.write_bytes(state)
        path.chmod(0o600)
    elif replacement == "symlink":
        target = path.with_suffix(".old")
        path.rename(target)
        path.symlink_to(target)
    elif replacement == "hardlink":
        os.link(path, path.with_suffix(".alias"))
    elif replacement == "mode":
        path.chmod(0o644)
    else:
        path.write_bytes(state + b"12345\n")
    with (
        pytest.raises((PermissionError, OSError, ValueError)),
        recovery.locked_journal(fd, path.name, manifest),
    ):
        pytest.fail("invalid journal must not reach comparison")


def test_change_during_database_comparison_is_rejected(recovery, journal):
    fd, path, manifest, state = journal
    with (
        pytest.raises(PermissionError, match="changed"),
        recovery.locked_journal(fd, path.name, manifest) as acquired,
    ):
        assert acquired == state
        # Deliberately violate the cooperating writer's lock in this fixture.
        path.write_bytes(state + b"12346\n")


def test_observer_command_refuses_arguments_and_nonroot(recovery, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["observer", "--journal", "/tmp/foreign"])
    with pytest.raises(SystemExit, match="no arguments"):
        recovery.main()
    monkeypatch.setattr(sys, "argv", ["observer"])
    monkeypatch.setattr(os, "getuid", lambda: 1000)
    with pytest.raises(SystemExit, match="requires root"):
        recovery.main()


def test_observer_command_uses_only_separate_credentials(recovery, monkeypatch, journal, capsys):
    from dataclasses import asdict

    fd, path, manifest, state = journal
    data = asdict(manifest)
    # Production parse requires a nonroot service UID. The command path uses
    # fixture-local acquisition here; actual file locking is exercised above.
    data["service_uid"] = 1001
    data["worker_uid"] = 1002
    observed = []

    @contextmanager
    def configuration():
        yield 7

    @contextmanager
    def journal_directory(config):
        assert config.witness_login == "gateway"
        yield fd

    @contextmanager
    def acquire(directory, name, config):
        assert directory == fd and name == "admission.state"
        assert config.witness_login == "gateway"
        yield state

    class Witness:
        def match_quarantine_journal(self, stream, journal_state):
            observed.append((stream, journal_state))

    @contextmanager
    def connect(config, ca, password):
        assert config.witness_login == "observer" and ca == b"ca" and password == b"secret"
        yield Witness(), None

    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(sys, "argv", ["observer"])
    monkeypatch.setattr(recovery, "_reject_ambient_configuration", lambda: None)
    monkeypatch.setattr(recovery, "_configuration_directory", configuration)
    monkeypatch.setattr(recovery, "_journal_directory", journal_directory)
    monkeypatch.setattr(recovery, "locked_journal", acquire)
    monkeypatch.setattr(recovery, "_JOURNAL", path)
    monkeypatch.setattr(
        recovery, "_read_protected",
        lambda _fd, name, _limit: json.dumps(data).encode() if name == "manifest.json" else b"ca",
    )
    monkeypatch.setattr(
        recovery, "_read_observer_secret",
        lambda _fd, name, _limit: b"observer" if name.endswith("login") else b"secret",
    )
    monkeypatch.setattr(recovery, "connect_witness", connect)
    recovery.main()
    assert observed == [(manifest.attempt_stream, state)]
    assert capsys.readouterr().out == "quarantine journal matched; retain quarantine\n"

    monkeypatch.setattr(
        recovery, "_read_observer_secret", lambda *_args: b"gateway",
    )
    with pytest.raises(SystemExit, match="retain quarantine"):
        recovery.main()
    assert len(observed) == 1


def test_observer_deadline_releases_local_lock_on_stalled_io(recovery, journal):
    _, path, _, state = journal
    script = """
import fcntl, os, socket, sys
sys.path.insert(0, sys.argv[1])
import shadow_quarantine_journal_observer as observer

peer = socket.socket(fileno=int(sys.argv[2]))
path = sys.argv[3]
sys.argv = ["observer"]
# Substitute the root check and operation; the process deadline and lock are real.
os.getuid = os.geteuid = lambda: 0
observer._ObserverDeadline.seconds = 1.0

def stalled():
    with open(path, "rb") as journal:
        fcntl.flock(journal.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        peer.sendall(b"ready")
        peer.recv(1)

observer._observe = stalled
observer.main()
"""
    scripts = str(Path(recovery.__file__).parent)
    parent, child = socket.socketpair()
    with parent, child, subprocess.Popen(
        [sys.executable, "-c", script, scripts, str(child.fileno()), str(path)],
        pass_fds=(child.fileno(),), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ) as process:
        child.close()
        try:
            parent.settimeout(5)
            assert parent.recv(5) == b"ready"
            assert parent.recv(1) == b""
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == -signal.SIGALRM
            assert stdout == stderr == b""
        finally:
            if process.poll() is None:
                process.kill()
    assert path.read_bytes() == state
    with path.open("rb") as rival:
        fcntl.flock(rival.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_observer_rejects_existing_timer_before_acquisition(recovery, monkeypatch):
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(sys, "argv", ["observer"])
    monkeypatch.setattr(signal, "getitimer", lambda _timer: (10.0, 0.0))
    monkeypatch.setattr(recovery, "_observe", lambda: pytest.fail("unsafe timer admitted"))
    with pytest.raises(SystemExit, match="retain quarantine"):
        recovery.main()
