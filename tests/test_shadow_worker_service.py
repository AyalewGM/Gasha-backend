"""Fixed launch contract tests; no live Bank credentials or deployment."""
import importlib.util
import os
import select
import shutil
import signal
import socket
import subprocess
import sys
import threading
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep

import pytest

_PATH = Path(__file__).resolve().parents[1] / "scripts/shadow_worker_service.py"
_SPEC = importlib.util.spec_from_file_location("shadow_worker_service", _PATH)
assert _SPEC is not None and _SPEC.loader is not None
service = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(service)


def test_default_off_never_launches_or_loads_adapter(monkeypatch, tmp_path):
    monkeypatch.setattr(service, "_MARKER", tmp_path / "absent")

    def forbidden():
        pytest.fail("disabled worker tried to launch")

    monkeypatch.setattr(service, "_launch", forbidden)
    monkeypatch.setattr(service, "_run_worker", forbidden)
    for args in ([], ["--worker"]):
        monkeypatch.setattr(sys, "argv", ["service", *args])
        assert service.main() == 0
    monkeypatch.setattr(sys, "argv", ["service", "--arbitrary-command"])
    assert service.main() == 78


def test_unprotected_activation_is_rejected_before_launch(monkeypatch, tmp_path):
    marker = tmp_path / "enabled"
    marker.write_text("synthetic-shadow-v1\n")
    marker.chmod(0o666)
    monkeypatch.setattr(service, "_MARKER", marker)
    monkeypatch.setattr(sys, "argv", ["service"])

    def forbidden():
        pytest.fail("unsafe marker tried to launch")

    monkeypatch.setattr(service, "_launch", forbidden)
    assert service.main() == 78


def test_occupied_uid_in_any_kernel_identity_slot_is_rejected(tmp_path):
    process = tmp_path / "123"
    process.mkdir()
    status = process / "status"
    for identities in (
        "62002 1000 1000 1000", "1000 62002 1000 1000",
        "1000 1000 62002 1000", "1000 1000 1000 62002",
    ):
        status.write_text(f"Uid:\t{identities}\n")
        with pytest.raises(PermissionError, match="already occupied"):
            service._assert_unused_uid(62002, tmp_path)
    status.write_text("Uid:\t1000 1000 1000 1000\n")
    service._assert_unused_uid(62002, tmp_path)
    status.write_text("Name:\ttest\n")
    with pytest.raises(PermissionError, match="inventory incomplete"):
        service._assert_unused_uid(62002, tmp_path)


def test_service_unit_is_fixed_and_not_auto_enabled():
    unit = (_PATH.parents[1] / "deploy/systemd/gasha-shadow-worker.service").read_text()
    assert "[Install]" not in {line.strip() for line in unit.splitlines()}
    assert "ConditionPathExists=/etc/gasha/shadow-worker/synthetic-enabled" in unit
    assert (
        "ExecStart=/usr/bin/python3 -I -S /opt/gasha-shadow/scripts/shadow_worker_service.py"
        in unit
    )
    assert all(f"Standard{stream}=null" in unit for stream in ("Input", "Output", "Error"))
    assert "RuntimeDirectoryMode=0711" in unit
    assert "KillMode=mixed" in unit
    assert "TimeoutStopSec=45" in unit
    assert "Restart=no" in unit


@pytest.mark.skipif(sys.platform != "linux", reason="requires POSIX signal delivery")
def test_wait_for_worker_drains_after_sigterm():
    # Exercise the actual stop primitive while the worker's main thread
    # holds the non-reentrant Event condition. A callback that calls
    # Event.set() directly will hang here rather than drain.
    code = (
        "import runpy, signal, threading, time\n"
        f"requested = runpy.run_path({str(_PATH)!r})['_StopRequest']()\n"
        "stop = threading.Event()\n"
        "signal.signal(signal.SIGTERM, requested.request)\n"
        "signal.signal(signal.SIGINT, requested.request)\n"
        "relay = threading.Thread(target=requested.relay, args=(stop,))\n"
        "relay.start()\n"
        "with stop._cond:\n"
        "    print('ready', flush=True)\n"
        "    deadline = time.monotonic() + 5\n"
        "    while not requested.is_set():\n"
        "        assert time.monotonic() < deadline\n"
        "        time.sleep(0.01)\n"
        "    signal.raise_signal(signal.SIGINT)\n"
        "    signal.raise_signal(signal.SIGTERM)\n"
        "    assert not stop.is_set()\n"
        "assert stop.wait(5)\n"
        "relay.join(5)\n"
        "assert not relay.is_alive()\n"
        "time.sleep(0.3)\n"
        "print('drained', flush=True)\n"
    )
    with subprocess.Popen(
        [sys.executable, "-c", code], stdout=subprocess.PIPE, text=True,
    ) as child:
        try:
            assert child.stdout is not None
            assert select.select([child.stdout], [], [], 5)[0]
            assert child.stdout.readline().strip() == "ready"
            stop = service._StopRequest()
            stop.request(signal.SIGTERM, None)
            stop.request(signal.SIGINT, None)
            # A separate watchdog mirrors the service manager's hard deadline;
            # otherwise a deadlock regression would hang the test runner.
            watchdog = threading.Timer(8, child.kill)
            watchdog.start()
            try:
                assert service._wait_for_worker(child, stop) == 0
                assert child.stdout.read().strip() == "drained"
            finally:
                watchdog.cancel()
                watchdog.join()
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)


@pytest.mark.skipif(
    sys.platform != "linux" or os.getuid() != 0,
    reason="requires disposable privileged Linux CI runner",
)
def test_fixed_service_launch_real_namespace_and_occupied_uid(monkeypatch):
    # Exercise the actual fixed launcher and existing namespace primitive,
    # with a disposable noncredential sentinel in place of the worker.
    # This is not a service-manager, real verifier or PostgreSQL acceptance.
    for executable in ("unshare", "ip", "setpriv", "iptables"):
        assert shutil.which(executable)
    uid, gid = 62022, 62024
    with TemporaryDirectory(prefix="gasha-service-ci-", dir="/run") as scratch:
        root = Path(scratch)
        root.chmod(0o755)
        namespace = root / "namespace.sh"
        shutil.copyfile(_PATH.with_name("shadow_worker_namespace.sh"), namespace)
        namespace.chmod(0o444)
        python = root / "python"
        shutil.copyfile(Path("/usr/bin/python3").resolve(), python)
        python.chmod(0o555)
        provider = root / "provider.py"
        provider_source = b"sentinel_value = 'fictional-provider-snapshot'\n"
        provider.write_bytes(provider_source)
        provider.chmod(0o400)
        state = root / "state"
        state.mkdir(mode=0o711)
        result = root / "result"
        result.touch(mode=0o600)
        os.chown(result, uid, gid)
        service_source = root / "service.py"
        shutil.copyfile(_PATH, service_source)
        service_source.chmod(0o444)
        entry = root / "entry.py"
        hold = root / "hold"
        parent_net = os.readlink("/proc/self/ns/net")
        entry.write_text(
            "import os, runpy, stat, sys\n"
            "from pathlib import Path\n"
            "assert sys.flags.isolated and sys.flags.no_site\n"
            "assert 'site' not in sys.modules\n"
            f"gate = runpy.run_path({str(service_source)!r})['_require_owner_launch']\n"
            f"gate.__globals__['_RUN'] = Path({str(state)!r})\n"
            "try:\n"
            f"    payload = gate({uid}, {gid})\n"
            "except OSError:\n"
            "    sys.exit(78)\n"
            f"assert payload == {provider_source!r}\n"
            f"assert os.getuid() == os.geteuid() == {uid}\n"
            f"assert os.getgid() == os.getegid() == {gid}\n"
            "assert not os.getgroups()\n"
            f"assert os.readlink('/proc/self/ns/net') != {parent_net!r}\n"
            "assert sys.argv[1:] == ['--worker']\n"
            "for fd in range(3):\n"
            "    info = os.fstat(fd)\n"
            "    assert stat.S_ISCHR(info.st_mode)\n"
            "    assert (os.major(info.st_rdev), os.minor(info.st_rdev)) == (1, 3)\n"
            f"Path({str(result)!r}).write_text('executed')\n"
            f"if Path({str(hold)!r}).exists():\n"
            "    import time\n"
            f"    Path({str(result)!r}).write_text(str(os.getpid()))\n"
            "    while True:\n"
            "        time.sleep(0.1)\n"
        )
        entry.chmod(0o444)
        for name, path in (
            ("_ENTRY", entry), ("_NAMESPACE", namespace), ("_PYTHON", python),
            ("_PROVIDER", provider), ("_RUN", state),
        ):
            monkeypatch.setattr(service, name, path)
        monkeypatch.setattr(service, "_identity", lambda: (uid, gid))
        # The actual dedicated identity cannot read the private provider
        # from disk, irrespective of whether it attempts the service entry.
        assert subprocess.run(
            ["/usr/bin/cat", str(provider)], user=uid, group=gid, extra_groups=[],
            capture_output=True, timeout=5, check=False,
        ).returncode != 0
        assert service._read_provider() == provider_source
        for mode in (0o444, 0o640, 0o604, 0o700):
            provider.chmod(mode)
            with pytest.raises(PermissionError, match="owner-private"):
                service._read_provider()
        provider.chmod(0o600)
        provider.write_bytes(b"")
        with pytest.raises(PermissionError, match="owner-private"):
            service._read_provider()
        provider.write_bytes(provider_source)
        provider.chmod(0o400)

        # Direct entry as the dedicated account, with no owner launch,
        # must fail in the actual worker before touching the provider.
        direct = root / "direct.py"
        direct.write_text(
            "import runpy, sys\n"
            "from pathlib import Path\n"
            f"worker = runpy.run_path({str(service_source)!r})['_run_worker']\n"
            "config = worker.__globals__\n"
            f"config['_identity'] = lambda: ({uid}, {gid})\n"
            f"config['_RUN'] = Path({str(state)!r})\n"
            f"config['_PROVIDER'] = Path({str(provider)!r})\n"
            "original = config['_protected_path']\n"
            "def observe(path, **kwargs):\n"
            "    if path == config['_PROVIDER']:\n"
            f"        Path({str(result)!r}).write_text('provider touched')\n"
            "    return original(path, **kwargs)\n"
            "config['_protected_path'] = observe\n"
            "try:\n"
            "    worker()\n"
            "except OSError:\n"
            "    sys.exit(78)\n"
        )
        direct.chmod(0o444)
        assert subprocess.run(
            [str(python), "-I", "-S", str(direct), "--worker"],
            user=uid, group=gid, extra_groups=[], check=False,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=10,
        ).returncode == 78
        assert result.read_text() == ""

        # A live root socket must not admit a peer with the correct UID/GID
        # but a different kernel PID from the selected service child.
        address = state / "admission.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(address))
            os.chown(address, 0, gid)
            address.chmod(0o660)
            listener.listen(1)
            listener.settimeout(10)
            with subprocess.Popen(
                [str(python), "-I", "-S", str(entry), "--worker"],
                user=uid, group=gid, extra_groups=[],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ) as outsider:
                with pytest.raises(PermissionError, match="unexpected worker launch peer"):
                    service._admit_worker(listener, outsider.pid + 1, uid, gid, provider_source)
                assert outsider.wait(timeout=10) == 78
        address.unlink()
        assert result.read_text() == ""

        # An actual unrelated process with the worker UID blocks startup.
        with subprocess.Popen(
            ["/usr/bin/sleep", "30"], user=uid, group=gid, extra_groups=[],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ) as occupant:
            try:
                with pytest.raises(PermissionError, match="already occupied"):
                    service._launch()
                assert result.read_text() == ""
            finally:
                occupant.terminate()
                occupant.wait(timeout=5)
        assert service._launch() == 0
        assert result.read_text() == "executed"
        assert not (state / "admission.sock").exists()

        # Kill the real lock-holding launcher after its child has passed the
        # admission handshake. Observe the exact child using a kernel pidfd,
        # rather than interpreting a possibly reused PID as evidence of death.
        hold.touch()
        result.write_text("")
        parent_code = (
            "import runpy, sys\n"
            "from pathlib import Path\n"
            f"launch = runpy.run_path({str(service_source)!r})['_launch']\n"
            "config = launch.__globals__\n"
            f"config['_identity'] = lambda: ({uid}, {gid})\n"
            + "".join(
                f"config[{name!r}] = Path({str(path)!r})\n"
                for name, path in (
                    ("_ENTRY", entry), ("_NAMESPACE", namespace), ("_PYTHON", python),
                    ("_PROVIDER", provider), ("_RUN", state),
                )
            )
            + "sys.exit(launch())\n"
        )
        with subprocess.Popen(
            [str(python), "-I", "-S", "-c", parent_code],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ) as parent:
            pidfd = None
            try:
                deadline = monotonic() + 10
                while True:
                    value = result.read_text()
                    if value.isdecimal() and not (state / "admission.sock").exists():
                        break
                    assert parent.poll() is None and monotonic() < deadline
                    sleep(0.02)
                pidfd = os.pidfd_open(int(value))
                assert not select.select([pidfd], [], [], 0)[0]
                parent.kill()
                assert parent.wait(timeout=5) == -signal.SIGKILL
                assert select.select([pidfd], [], [], 5)[0], "admitted child survived owner loss"
            finally:
                if parent.poll() is None:
                    parent.kill()
                    parent.wait(timeout=5)
                if pidfd is not None:
                    try:
                        if not select.select([pidfd], [], [], 0)[0]:
                            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                    finally:
                        os.close(pidfd)


@pytest.mark.parametrize("reap", [False, True])
@pytest.mark.parametrize("request_stop", [False, True])
def test_dispatch_observes_stop_flag_before_relay(reap, request_stop):
    from gasha.cases.shadow_delivery_supervisor import ShadowDeliverySupervisor

    requested = service._StopRequest()
    pending = [1, 2]
    processed = []

    class Checkout:
        def poll_once(self):
            assert not reap
            processed.append(pending.pop(0))
            return object()

        def reap_once(self):
            assert reap
            processed.append(pending.pop(0))
            return True

    class DelayedRelayEvent(threading.Event):
        def wait(self, timeout=None):
            # No relay runs in this test. Deterministically model the wait
            # expiring after the signal handler ran but before Event.set().
            if len(processed) == 1:
                if request_stop:
                    requested.request(signal.SIGTERM, None)
                    assert requested.is_set() and not self.is_set()
            else:
                # Normal dispatch control, and bounded failure on regression.
                self.set()
            return self.is_set()

    stop = DelayedRelayEvent()
    supervisor = ShadowDeliverySupervisor(Checkout())
    supervisor._run_lane(stop, reap=reap, stop_requested=requested.is_set)
    expected = [1] if request_stop else [1, 2]
    assert processed == expected
    assert pending == ([2] if request_stop else [])
    progress = supervisor.progress()[int(reap)]
    assert progress.successes == progress.effects == len(expected)
    assert progress.failures == 0
    assert not supervisor.fatal_lanes()
    assert stop.is_set()


def test_supervisor_preexisting_signal_flag_stops_both_lanes_without_relay():
    from gasha.cases.shadow_delivery_supervisor import ShadowDeliverySupervisor

    class Checkout:
        def poll_once(self):
            pytest.fail("poll dispatched after stop")

        def reap_once(self):
            pytest.fail("reap dispatched after stop")

    requested = service._StopRequest()
    requested.request(signal.SIGTERM, None)
    stop = threading.Event()
    assert not stop.is_set()
    supervisor = ShadowDeliverySupervisor(Checkout())
    supervisor.run(stop, stop_requested=requested.is_set)
    assert not supervisor.fatal_lanes()
    assert all(item.successes == item.failures == item.effects == 0 for item in supervisor.progress())
    assert stop.is_set()

    # A lane has already woken the Event before the relay runs. The relay
    # must still acknowledge the recorded signal, unlike a normal lane exit.
    class ObservedEvent(threading.Event):
        wakes = 0

        def set(self):
            super().set()
            self.wakes += 1

    observed = ObservedEvent()
    observed.set()
    requested.relay(observed)
    assert observed.wakes == 2
    normal = service._StopRequest()
    normal.relay(observed)
    assert observed.wakes == 2

    # Signal and lane wake occur during the relay's Event observation.
    racing = service._StopRequest()

    class RacingEvent(ObservedEvent):
        def is_set(self):
            if self.wakes == 0:
                racing.request(signal.SIGTERM, None)
                self.set()
            return super().is_set()

    racing_event = RacingEvent()
    racing.relay(racing_event)
    assert racing_event.wakes == 2
