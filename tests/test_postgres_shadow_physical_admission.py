"""Real PostgreSQL/TLS proof for the separate physical admission candidate."""
import json
import os
import select
import socket
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from time import monotonic, sleep
from uuid import uuid4

import pytest
import test_postgres_shadow_alert_intents as intents

pytestmark = pytest.mark.skipif(not intents.alerts.DSN, reason="GASHA_TEST_POSTGRES_DSN not set")
schema = intents.schema
installation = intents.installation
outbox = intents.outbox


@contextmanager
def _process(args, env=None):
    with subprocess.Popen(
        args, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True,
    ) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


def _line(child):
    assert select.select([child.stdout], [], [], 10)[0], "child readiness timeout"
    line = child.stdout.readline().strip()
    assert line, "child exited without readiness"
    return line


def _stop(child):
    child.stdin.write("\n")
    child.stdin.flush()
    assert child.wait(timeout=10) == 0


# Both subprocess clients deliberately stop before session registration.
# A raw client holds a TLS-negotiation socket without presenting credentials.
_RAW = """
import os, socket, struct, sys
with socket.create_connection(("127.0.0.1", int(os.environ["TEST_GATE_PORT"])), 5) as s:
    s.sendall(struct.pack("!II", 8, 80877103))
    assert s.recv(1) == b"S"
    print("raw", flush=True)
    sys.stdin.readline()
"""
_TLS = """
import os, sys, psycopg
from psycopg.conninfo import conninfo_to_dict
p = conninfo_to_dict(os.environ["GASHA_TEST_POSTGRES_DSN"])
p.update(host="localhost", hostaddr="127.0.0.1", port=os.environ["TEST_GATE_PORT"],
         user=os.environ["TEST_GATE_LOGIN"], password=os.environ["TEST_GATE_PASSWORD"],
         sslmode="verify-full", sslrootcert=os.environ["GASHA_TEST_POSTGRES_TLS_CA"],
         connect_timeout=3, autocommit=True)
with psycopg.connect(**p) as db:
    from psycopg.errors import InsufficientPrivilege
    from psycopg import sql
    try:
        db.execute(sql.SQL("SELECT * FROM {}.shadow_alert_delivery").format(
            sql.Identifier(os.environ["TEST_GATE_SCHEMA"])))
    except InsufficientPrivilege:
        pass
    else:
        raise AssertionError("unbound login could read delivery ledger")
    print(db.info.backend_pid, flush=True)
    sys.stdin.readline()
"""
_DENIED = """
import os, socket, struct
with socket.create_connection(("127.0.0.1", int(os.environ["TEST_GATE_PORT"])), 5) as s:
    try:
        s.sendall(struct.pack("!II", 8, 80877103))
        assert s.recv(1) == b""
    except ConnectionResetError:
        pass
print("denied", flush=True)
"""


def _provision(journal, upstream_port, capacity, target="127.0.0.1", source="127.0.0.1"):
    installation, generation = str(uuid4()), str(uuid4())
    header = (
        f"v3 {installation} {generation} {target} {upstream_port} {source} {capacity}\n"
    ).encode()
    journal.write_bytes(header)
    journal.chmod(0o600)
    identity = journal.stat()
    options = [
        "--installation", installation, "--generation", generation,
        "--journal-device", str(identity.st_dev), "--journal-inode", str(identity.st_ino),
    ]
    return header, [*options, "--source-ip", source]


def _reserved_ports(journal, header):
    state = journal.read_bytes()
    assert state.startswith(header)
    records = state[len(header):].splitlines()
    ports = [int(record) for record in records]
    assert len(ports) == len(set(ports))
    assert all(1 <= port <= 65535 for port in ports)
    return ports


def test_physical_gateway_caps_raw_and_authenticated_processes_before_registration(outbox, tmp_path):
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import conninfo_to_dict

    ca = os.environ.get("GASHA_TEST_POSTGRES_TLS_CA")
    assert ca, "disposable PostgreSQL TLS must be configured"
    params = conninfo_to_dict(intents.alerts.DSN)
    login = "gasha_physical_" + uuid4().hex[:12]
    password = uuid4().hex
    event = intents.alerts.event()
    intents.score(outbox, event)
    tables = ("fraud_decision_audit", "shadow_evaluations",
              "evaluation_alert_policy_provenance", "shadow_alert_intents",
              "shadow_alert_delivery")
    with intents.alerts.connect(outbox) as admin:
        before = [admin.execute(sql.SQL("SELECT * FROM {}").format(
            sql.Identifier(table),
        )).fetchall() for table in tables]
    with psycopg.connect(intents.alerts.DSN, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER PASSWORD {}").format(
            sql.Identifier(login), sql.Literal(password),
        ))
        try:
            script = Path(__file__).resolve().parents[1] / "scripts/shadow_physical_admission.py"
            journal = tmp_path / "admission.state"
            header, identity = _provision(journal, params.get("port", 5432), 2)
            args = [
                sys.executable, "-u", str(script), "--listen-ip", "127.0.0.1",
                "--listen-port", "0", "--upstream-ip", "127.0.0.1",
                "--upstream-port", str(params.get("port", 5432)), "--capacity", "2",
                "--journal", str(journal), *identity,
            ]
            with _process(args) as gate:
                port = int(_line(gate))
                # A second local process using the same authority cannot listen.
                second = subprocess.run(args, capture_output=True, timeout=5, check=False)
                assert second.returncode != 0 and not second.stdout
                env = dict(os.environ, TEST_GATE_PORT=str(port), TEST_GATE_LOGIN=login,
                           TEST_GATE_PASSWORD=password, TEST_GATE_SCHEMA=outbox)
                with _process([sys.executable, "-u", "-c", _RAW], env) as raw, _process(
                    [sys.executable, "-u", "-c", _TLS], env,
                ) as tls:
                    assert _line(raw) == "raw"
                    pid = int(_line(tls))
                    with _process([sys.executable, "-u", "-c", _DENIED], env) as excess:
                        assert _line(excess) == "denied"
                    # Scoring uses the independent connection path, not this gate.
                    other = intents.alerts.event(tenant="tenant-b")
                    intents.score(outbox, other, tenant="tenant-b")
                    with intents.alerts.connect(outbox) as check:
                        assert check.execute(
                            "SELECT count(*) AS n FROM shadow_alert_delivery"
                        ).fetchone()["n"] == 2
                        for table in ("evaluation_alerts", "analyst_case_events",
                                      "security_audit_events"):
                            assert intents.count(check, table) == 0
                        for table, rows in zip(tables, before, strict=True):
                            assert check.execute(sql.SQL(
                                "SELECT * FROM {} WHERE tenant_id = 'tenant-a'"
                            ).format(sql.Identifier(table))).fetchall() == rows
                    _stop(tls)
                    deadline = monotonic() + 5
                    while admin.execute(
                        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = %s)", (pid,),
                    ).fetchone()[0]:
                        assert monotonic() < deadline, "old PostgreSQL backend not retired"
                        sleep(0.02)
                    # Even observed EOF and PG retirement do not authorize reuse.
                    with _process([sys.executable, "-u", "-c", _DENIED], env) as denied:
                        assert _line(denied) == "denied"
                    assert len(_reserved_ports(journal, header)) == 2
                    # Abrupt process death while the raw negotiation is still open.
                    gate.kill()
                    gate.wait(timeout=5)
                    assert raw.poll() is None
                    _stop(raw)
            with _process(args) as restarted:
                env["TEST_GATE_PORT"] = str(int(_line(restarted)))
                with _process([sys.executable, "-u", "-c", _DENIED], env) as denied:
                    assert _line(denied) == "denied"
                assert len(_reserved_ports(journal, header)) == 2
                # Restart and exhaustion still do not interrupt independent scoring.
                intents.score(outbox, intents.alerts.event(tenant="tenant-b"), tenant="tenant-b")
                with intents.alerts.connect(outbox) as check:
                    assert check.execute(
                        "SELECT count(*) AS n FROM shadow_alert_delivery"
                    ).fetchone()["n"] == 3
                    for table in ("evaluation_alerts", "analyst_case_events",
                                  "security_audit_events"):
                        assert intents.count(check, table) == 0
                    for table, rows in zip(tables, before, strict=True):
                        assert check.execute(sql.SQL(
                            "SELECT * FROM {} WHERE tenant_id = 'tenant-a'"
                        ).format(sql.Identifier(table))).fetchall() == rows
        finally:
            admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(login)))


def test_physical_gateway_bounds_stalled_tls_without_reclaim(tmp_path):
    from psycopg.conninfo import conninfo_to_dict

    params = conninfo_to_dict(intents.alerts.DSN)
    journal = tmp_path / "admission.state"
    header, identity = _provision(journal, params.get("port", 5432), 1)
    script = Path(__file__).resolve().parents[1] / "scripts/shadow_physical_admission.py"
    args = [
        sys.executable, "-u", str(script), "--listen-ip", "127.0.0.1",
        "--listen-port", "0", "--upstream-ip", "127.0.0.1",
        "--upstream-port", str(params.get("port", 5432)), "--capacity", "1",
        "--journal", str(journal), *identity, "--lifetime-seconds", "2",
    ]
    with _process(args) as gate:
        env = dict(os.environ, TEST_GATE_PORT=_line(gate))
        stalled = """
import os, socket, struct
with socket.create_connection(("127.0.0.1", int(os.environ["TEST_GATE_PORT"])), 5) as s:
    s.sendall(struct.pack("!II", 8, 80877103))
    assert s.recv(1) == b"S"
    assert s.recv(1) == b""
print("closed", flush=True)
"""
        with _process([sys.executable, "-u", "-c", stalled], env) as child:
            assert _line(child) == "closed"
            assert child.wait(timeout=5) == 0
        assert len(_reserved_ports(journal, header)) == 1
        with _process([sys.executable, "-u", "-c", _DENIED], env) as denied:
            assert _line(denied) == "denied"


def test_physical_gateway_rejects_changed_identity_and_preserves_partial_crash(tmp_path):
    from psycopg.conninfo import conninfo_to_dict

    upstream_port = conninfo_to_dict(intents.alerts.DSN).get("port", 5432)
    journal = tmp_path / "admission.state"
    header, identity = _provision(journal, upstream_port, 2)
    script = Path(__file__).resolve().parents[1] / "scripts/shadow_physical_admission.py"
    args = [
        sys.executable, "-u", str(script), "--listen-ip", "127.0.0.1",
        "--listen-port", "0", "--upstream-ip", "127.0.0.1",
        "--upstream-port", str(upstream_port), "--capacity", "2",
        "--journal", str(journal), *identity,
    ]
    for option, replacement in (
        ("--installation", str(uuid4())),
        ("--generation", str(uuid4())),
        ("--upstream-ip", "127.0.0.2"),
        ("--source-ip", "127.0.0.2"),
        ("--journal-inode", "0"),
        ("--capacity", "3"),
    ):
        wrong = args.copy()
        wrong[wrong.index(option) + 1] = replacement
        result = subprocess.run(wrong, capture_output=True, timeout=5, check=False)
        assert result.returncode != 0 and not result.stdout
        assert journal.read_bytes() == header

    with _process(args) as gate:
        env = dict(os.environ, TEST_GATE_PORT=_line(gate))
        with _process([sys.executable, "-u", "-c", _RAW], env) as raw:
            assert _line(raw) == "raw"
            original = _reserved_ports(journal, header)
            assert len(original) == 1
            gate.kill()
            gate.wait(timeout=5)
            _stop(raw)
    with _process(args) as gate:
        env["TEST_GATE_PORT"] = _line(gate)
        with _process([sys.executable, "-u", "-c", _RAW], env) as raw:
            assert _line(raw) == "raw"
            current = _reserved_ports(journal, header)
            assert len(current) == 2 and current[:1] == original
            with _process([sys.executable, "-u", "-c", _DENIED], env) as denied:
                assert _line(denied) == "denied"
            # Replacement of the pinned inode cannot silently reset capacity.
            retired = tmp_path / "retired.state"
            journal.rename(retired)
            journal.write_bytes(header)
            journal.chmod(0o600)
            with socket.create_connection(("127.0.0.1", int(env["TEST_GATE_PORT"])), 5):
                assert gate.wait(timeout=5) != 0
            _stop(raw)
            assert len(_reserved_ports(retired, header)) == 2
            assert journal.read_bytes() == header
    result = subprocess.run(args, capture_output=True, timeout=5, check=False)
    assert result.returncode != 0 and not result.stdout
    assert journal.read_bytes() == header



# The disposable test owner, not the materializer, pins a host process handle.
# The PID originates from the authenticated exact-route observer.
_PROCESS_PIN = """
import json, runpy, sys, time
from datetime import datetime
from pathlib import Path
import psycopg
sys.path.insert(0, str(Path(sys.argv[1]).parent))
from shadow_reservation_retirement import capture_reserved_backend
api = runpy.run_path(sys.argv[1])
capture = api["pin_backend_process"]
parent, backend = map(int, sys.argv[2:4])
target, source = sys.argv[4:6]
target_port, source_port = map(int, sys.argv[6:8])
settings = json.loads(sys.stdin.readline())
dsn, ca = settings.pop("dsn"), settings.pop("ca")
settings["journal_path"] = Path(settings["journal_path"])
settings["journal_identity"] = tuple(settings["journal_identity"])
system_id, started = settings.pop("expected_server")
settings.update(target=(target, target_port), source=source, source_port=source_port,
                expected_server=(system_id, datetime.fromisoformat(started)),
                postmaster_host_pid=parent)
try:
    capture(parent, backend, target, target_port, source, source_port % 65535 + 1)
except ValueError:
    pass
else:
    raise AssertionError("wrong route accepted")
with psycopg.connect(dsn, sslmode="verify-full", sslrootcert=ca,
                     connect_timeout=3, autocommit=True) as db:
    for changed in ({"expected_server": ("0", settings["expected_server"][1])},
                    {"generation": settings["installation"]},
                    {"source_port": source_port % 65535 + 1}):
        try:
            with capture_reserved_backend(db, **(settings | changed)):
                raise AssertionError("wrong reservation accepted")
        except ValueError:
            pass
    with capture(parent, backend, target, target_port, source, source_port) as pin, (
        capture_reserved_backend(db, **settings)
    ) as observed_exit:
        assert not pin.exited()
        assert pin.route_states() == (1,)
        assert not observed_exit()
        print("live", flush=True)
        sys.stdin.readline()
        deadline = time.monotonic() + 5
        while not observed_exit():
            assert time.monotonic() < deadline, "bound backend has not retired"
            time.sleep(0.02)
        assert pin.exited()
        # No live server socket on the exact reserved tuple. TIME_WAIT is
        # still quarantined; the gateway must not reclaim this reservation.
        assert all(state == 6 for state in pin.route_states())
        print("exited", flush=True)
    for closed in (pin.exited, pin.route_states, observed_exit):
        try:
            closed()
        except (ValueError, OSError):
            pass
        else:
            raise AssertionError("closed process evidence accepted")
"""


def _postmaster_host_pid(admin):
    container = os.environ.get("GASHA_TEST_PG_CONTAINER")
    if container:
        return int(subprocess.check_output(
            ["docker", "inspect", "--format", "{{.State.Pid}}", container],
            text=True, timeout=5,
        ).strip())
    # Explicit local PostgreSQL topology only; no guessed namespace mapping.
    assert not os.environ.get("GASHA_TEST_PG_DIRECT_TARGET")
    pid = admin.execute("SELECT pg_backend_pid()").fetchone()[0]
    status = Path(f"/proc/{pid}/status").read_text()
    return int(next(line.split()[1] for line in status.splitlines()
                    if line.startswith("PPid:")))


def test_owner_observer_pins_authenticated_backend_and_denies_live_or_unknown(outbox, tmp_path):
    import runpy

    import psycopg
    from psycopg import sql
    from psycopg.conninfo import conninfo_to_dict

    ca = os.environ.get("GASHA_TEST_POSTGRES_TLS_CA")
    assert ca, "disposable PostgreSQL TLS must be configured"
    scripts = Path(__file__).resolve().parents[1] / "scripts"
    observer = runpy.run_path(str(scripts / "shadow_backend_retirement.py"))
    observe = observer["observe_backend"]
    absent = observer["observed_backend_absent"]
    params = conninfo_to_dict(intents.alerts.DSN)
    # CI pins a direct route, not a published port which may rewrite tuples.
    target = os.environ.get("GASHA_TEST_PG_DIRECT_TARGET")
    source = os.environ.get("GASHA_TEST_PG_DIRECT_SOURCE")
    assert bool(target) == bool(source), "incomplete direct route configuration"
    upstream_port = 5432 if target else params.get("port", 5432)
    target = target or "127.0.0.1"
    source = source or "127.0.0.1"
    login = "gasha_retire_" + uuid4().hex[:12]
    password = uuid4().hex
    tls_options = {"sslmode": "verify-full", "sslrootcert": ca, "connect_timeout": 3}
    intents.score(outbox, intents.alerts.event())
    with psycopg.connect(intents.alerts.DSN, autocommit=True, **tls_options) as admin:
        admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER PASSWORD {}").format(
            sql.Identifier(login), sql.Literal(password),
        ))
        try:
            journal = tmp_path / "admission.state"
            header, identity = _provision(journal, upstream_port, 1, target, source)
            args = [
                sys.executable, "-u", str(scripts / "shadow_physical_admission.py"),
                "--listen-ip", "127.0.0.1", "--listen-port", "0",
                "--upstream-ip", target, "--upstream-port",
                str(upstream_port), "--capacity", "1",
                "--journal", str(journal), *identity,
            ]
            with _process(args) as gate:
                env = dict(os.environ, TEST_GATE_PORT=_line(gate), TEST_GATE_LOGIN=login,
                           TEST_GATE_PASSWORD=password, TEST_GATE_SCHEMA=outbox)
                with _process([sys.executable, "-u", "-c", _TLS], env) as tls:
                    pid = int(_line(tls))
                    # Capture route from the durable gateway journal, not the
                    # materializer-reported PID. Compare the PID only afterwards.
                    address = source
                    [port] = _reserved_ports(journal, header)
                    database = admin.info.dbname
                    # Independent server-side equality assertion for this
                    # unique test login; never substitute its tuple as input.
                    server_routes = admin.execute(
                        "SELECT host(client_addr), client_port FROM pg_stat_activity "
                        "WHERE usename = %s AND datname = %s",
                        (login, database),
                    ).fetchall()
                    assert server_routes == [(address, port)], "direct route translated or ambiguous"
                    pin = observe(admin, address, port, login, database)
                    with pytest.raises(ValueError, match="not observed"):
                        observe(admin, address, port % 65535 + 1, login, database)
                    wrong_address = "127.0.0.2" if address != "127.0.0.2" else "127.0.0.3"
                    with pytest.raises(ValueError, match="not observed"):
                        observe(admin, wrong_address, port, login, database)
                    assert pin.pid == pid
                    assert absent(admin, pin) is False
                    with pytest.raises(TypeError, match="invalid backend observation"):
                        absent(admin, None)
                    with pytest.raises(ValueError, match="not observed"):
                        observe(admin, address, port, login + "_wrong", database)
                    with pytest.raises(ValueError, match="incarnation changed"):
                        absent(admin, pin._replace(system_id="0"))
                    with psycopg.connect(
                        intents.alerts.DSN, user=login, password=password,
                        autocommit=True, **tls_options,
                    ) as restricted:
                        with pytest.raises(PermissionError, match="authority unavailable"):
                            observe(restricted, address, port, login, database)
                        with pytest.raises(PermissionError, match="authority unavailable"):
                            absent(restricted, pin)
                    # A privileged encrypted connection is not necessarily an
                    # independently authenticated observer. Require verify-full.
                    for mode in ("require", "verify-ca"):
                        with psycopg.connect(
                            intents.alerts.DSN, autocommit=True,
                            **(tls_options | {"sslmode": mode}),
                        ) as unverified:
                            assert unverified.execute(
                                "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()"
                            ).fetchone() == (True,)
                            with pytest.raises(PermissionError, match="hostname-verified TLS"):
                                observe(unverified, address, port, login, database)
                            with pytest.raises(PermissionError, match="hostname-verified TLS"):
                                absent(unverified, pin)
                    with (
                        psycopg.connect(intents.alerts.DSN, **tls_options) as transaction,
                        pytest.raises(ValueError, match="autocommit"),
                    ):
                        absent(transaction, pin)
                    parent = _postmaster_host_pid(admin)
                    # CI uses the disposable container's host PID namespace.
                    # Root is needed only in the owner-side test helper to
                    # inspect PostgreSQL's process-owned descriptors.
                    owner_prefix = ["sudo", "-n"] if os.geteuid() != 0 else []
                    with _process([
                        *owner_prefix, sys.executable, "-u", "-c", _PROCESS_PIN,
                        str(scripts / "shadow_server_socket_inventory.py"),
                        str(parent), str(pin.pid), target, source,
                        str(upstream_port), str(port),
                    ]) as owner:
                        identity_stat = journal.stat()
                        owner.stdin.write(json.dumps({
                            "dsn": intents.alerts.DSN, "ca": ca,
                            "journal_path": str(journal),
                            "installation": identity[1], "generation": identity[3],
                            "capacity": 1, "journal_identity": [
                                identity_stat.st_dev, identity_stat.st_ino, identity_stat.st_uid,
                            ],
                            "login": login, "database": database,
                            "expected_server": [pin.system_id, pin.postmaster_started.isoformat()],
                        }) + "\n")
                        owner.stdin.flush()
                        assert _line(owner) == "live"
                        # Ensure the authenticated backend identity did not
                        # change during host process-handle capture.
                        assert observe(admin, address, port, login, database) == pin
                        _stop(tls)
                        owner.stdin.write("\n")
                        owner.stdin.flush()
                        assert _line(owner) == "exited"
                        assert owner.wait(timeout=5) == 0
                    deadline = monotonic() + 5
                    while not absent(admin, pin):
                        assert monotonic() < deadline, "observed backend still visible"
                        sleep(0.02)
                    with pytest.raises(ValueError, match="not observed"):
                        observe(admin, address, port, login, database)
                    # Stats absence is not a release authority: capacity stays consumed.
                    with _process([sys.executable, "-u", "-c", _DENIED], env) as denied:
                        assert _line(denied) == "denied"
                    assert len(_reserved_ports(journal, header)) == 1
                    intents.score(outbox, intents.alerts.event(tenant="tenant-b"), tenant="tenant-b")
                    with intents.alerts.connect(outbox) as check:
                        assert check.execute(
                            "SELECT count(*) AS n FROM shadow_alert_delivery"
                        ).fetchone()["n"] == 2
                        for table in ("evaluation_alerts", "analyst_case_events",
                                      "security_audit_events"):
                            assert intents.count(check, table) == 0
        finally:
            admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(login)))


@pytest.mark.parametrize("suffix", [b"1234", b"1234\n1234\n", b"01234\n", b"0\n"])
def test_physical_gateway_rejects_malformed_route_journal(tmp_path, suffix):
    from psycopg.conninfo import conninfo_to_dict

    upstream_port = conninfo_to_dict(intents.alerts.DSN).get("port", 5432)
    journal = tmp_path / "admission.state"
    header, identity = _provision(journal, upstream_port, 2)
    journal.write_bytes(header + suffix)
    script = Path(__file__).resolve().parents[1] / "scripts/shadow_physical_admission.py"
    result = subprocess.run(
        [
            sys.executable, "-u", str(script), "--listen-ip", "127.0.0.1",
            "--listen-port", "0", "--upstream-ip", "127.0.0.1",
            "--upstream-port", str(upstream_port), "--capacity", "2",
            "--journal", str(journal), *identity,
        ],
        capture_output=True, timeout=5, check=False,
    )
    assert result.returncode != 0 and not result.stdout
    assert journal.read_bytes() == header + suffix

# Inject one reported port collision after an actual bind, before connect.
_COLLISION_GATE = """
import runpy, socket, sys
original = socket.socket
calls = 0

class CollisionSocket(original):
    def getsockname(self):
        global calls
        actual = super().getsockname()
        calls += 1
        if calls == 2:
            return actual[0], 1
        return actual

socket.socket = CollisionSocket
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def test_physical_gateway_rejects_port_collision_without_stopping_listener(tmp_path):
    from psycopg.conninfo import conninfo_to_dict

    upstream_port = conninfo_to_dict(intents.alerts.DSN).get("port", 5432)
    journal = tmp_path / "admission.state"
    header, identity = _provision(journal, upstream_port, 2)
    original = header + b"1\n"
    journal.write_bytes(original)
    script = Path(__file__).resolve().parents[1] / "scripts/shadow_physical_admission.py"
    args = [
        sys.executable, "-u", "-c", _COLLISION_GATE, str(script),
        "--listen-ip", "127.0.0.1", "--listen-port", "0",
        "--upstream-ip", "127.0.0.1", "--upstream-port", str(upstream_port),
        "--capacity", "2", "--journal", str(journal), *identity,
    ]
    with _process(args) as gate:
        env = dict(os.environ, TEST_GATE_PORT=_line(gate))
        with _process([sys.executable, "-u", "-c", _DENIED], env) as denied:
            assert _line(denied) == "denied"
        assert gate.poll() is None and journal.read_bytes() == original
        with _process([sys.executable, "-u", "-c", _RAW], env) as raw:
            assert _line(raw) == "raw"
            ports = _reserved_ports(journal, header)
            assert len(ports) == 2 and ports[0] == 1 and ports[1] != 1
            with _process([sys.executable, "-u", "-c", _DENIED], env) as denied:
                assert _line(denied) == "denied"
            _stop(raw)
        assert _reserved_ports(journal, header) == ports


def _server_route_inventory(target, port, source):
    """Read independent kernel state in the disposable server namespace."""
    import runpy

    script = Path(__file__).resolve().parents[1] / "scripts/shadow_server_socket_inventory.py"
    inventory = runpy.run_path(str(script))
    container = os.environ.get("GASHA_TEST_PG_CONTAINER")
    if container:
        tables = [
            subprocess.check_output(
                ["docker", "exec", container, "cat", table], text=True, timeout=5,
            )
            for table in ("/proc/net/tcp", "/proc/net/tcp6")
        ]
        return inventory["route_inventory"](*tables, target, port, source)
    assert target == source == "127.0.0.1", "server network namespace not configured"
    return inventory["local_inventory"](target, port, source)


def test_server_inventory_counts_pre_auth_sockets_without_authorizing_reuse(outbox, tmp_path):
    from psycopg.conninfo import conninfo_to_dict

    target = os.environ.get("GASHA_TEST_PG_DIRECT_TARGET")
    source = os.environ.get("GASHA_TEST_PG_DIRECT_SOURCE")
    assert bool(target) == bool(source), "incomplete direct route configuration"
    upstream_port = 5432 if target else int(conninfo_to_dict(intents.alerts.DSN).get("port", 5432))
    target = target or "127.0.0.1"
    source = source or "127.0.0.1"
    journal = tmp_path / "admission.state"
    header, identity = _provision(journal, upstream_port, 2, target, source)
    script = Path(__file__).resolve().parents[1] / "scripts/shadow_physical_admission.py"
    args = [
        sys.executable, "-u", str(script), "--listen-ip", "127.0.0.1",
        "--listen-port", "0", "--upstream-ip", target,
        "--upstream-port", str(upstream_port), "--capacity", "2",
        "--journal", str(journal), *identity,
    ]

    def established_ports():
        return {
            row.remote_port for row in _server_route_inventory(target, upstream_port, source)
            if row.state == 1
        }

    intents.score(outbox, intents.alerts.event())
    baseline = established_ports()
    with _process(args) as gate:
        env = dict(os.environ, TEST_GATE_PORT=_line(gate))
        with _process([sys.executable, "-u", "-c", _RAW], env) as first, _process(
            [sys.executable, "-u", "-c", _RAW], env,
        ) as second:
            assert _line(first) == _line(second) == "raw"
            reservations = set(_reserved_ports(journal, header))
            assert len(reservations) == 2
            assert established_ports() - baseline == reservations
            with _process([sys.executable, "-u", "-c", _DENIED], env) as denied:
                assert _line(denied) == "denied"
            assert established_ports() - baseline == reservations
            _stop(first)
            _stop(second)
        # Socket closure, regardless of kernel state, cannot recycle either slot.
        with _process([sys.executable, "-u", "-c", _DENIED], env) as denied:
            assert _line(denied) == "denied"
        assert set(_reserved_ports(journal, header)) == reservations
        intents.score(outbox, intents.alerts.event(tenant="tenant-b"), tenant="tenant-b")
        with intents.alerts.connect(outbox) as check:
            assert intents.count(check, "shadow_alert_delivery") == 2
            for table in ("evaluation_alerts", "analyst_case_events", "security_audit_events"):
                assert intents.count(check, table) == 0


def test_server_inventory_keeps_mapped_ipv6_and_non_established_states():
    import runpy

    script = Path(__file__).resolve().parents[1] / "scripts/shadow_server_socket_inventory.py"
    inventory = runpy.run_path(str(script))
    header = "sl local_address rem_address st tx_queue tr retrnsmt uid timeout inode\n"

    def address(packed):
        return "".join(
            f"{int.from_bytes(packed[i:i + 4], sys.byteorder):08X}"
            for i in range(0, len(packed), 4)
        )

    def row(local, remote, state):
        return f"0: {address(local)}:1538 {address(remote)}:C001 {state} 0 0 0 0 0 0\n"

    local = socket.inet_aton("192.0.2.1")
    remote = socket.inet_aton("192.0.2.2")
    prefix = bytes(10) + b"\xff\xff"
    result = inventory["route_inventory"](
        header + row(local, remote, "06"),
        header + row(prefix + local, prefix + remote, "03"),
        "192.0.2.1", 5432, "192.0.2.2",
    )
    assert [(item.remote_port, item.state) for item in result] == [(49153, 6), (49153, 3)]
    with pytest.raises(ValueError, match="header"):
        inventory["route_inventory"](header, "", "192.0.2.1", 5432, "192.0.2.2")
    with pytest.raises(ValueError, match="row"):
        inventory["route_inventory"](header + "truncated\n", header,
                                     "192.0.2.1", 5432, "192.0.2.2")


def test_witness_rejects_same_inode_rollback_and_preserves_next_reservation(tmp_path):
    """Actual independent commit and restricted-login negatives; no release authority."""
    from concurrent.futures import ThreadPoolExecutor
    from hashlib import sha256
    from threading import Barrier

    import psycopg
    from psycopg import sql
    from psycopg.conninfo import conninfo_to_dict, make_conninfo

    ca = os.environ["GASHA_TEST_POSTGRES_TLS_CA"]
    params = conninfo_to_dict(intents.alerts.DSN)
    upstream_port = params.get("port", 5432)
    root = Path(__file__).resolve().parents[1]
    journal = tmp_path / "witness.state"
    header, identity = _provision(journal, upstream_port, 2)
    owner_login = "gasha_witness_" + uuid4().hex[:12]
    other_login = "gasha_witness_denied_" + uuid4().hex[:12]
    password = uuid4().hex
    tls = {"sslmode": "verify-full", "sslrootcert": ca}
    with psycopg.connect(intents.alerts.DSN, autocommit=True, **tls) as admin:
        for login in (owner_login, other_login):
            admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER PASSWORD {}").format(
                sql.Identifier(login), sql.Literal(password),
            ))
        try:
            admin.execute((root / "db/shadow_physical_admission_witness.sql").read_text())
            admin.execute(sql.SQL("GRANT USAGE ON SCHEMA gasha_physical_witness TO {}").format(
                sql.Identifier(owner_login),
            ))
            admin.execute(
                "INSERT INTO gasha_physical_witness.bindings "
                "SELECT oid, %s, %s, 2, '127.0.0.1'::inet, %s, '127.0.0.1'::inet "
                "FROM pg_catalog.pg_roles WHERE rolname = %s",
                (identity[1], identity[3], upstream_port, owner_login),
            )
            with pytest.raises(psycopg.errors.InvalidParameterValue, match="route seed"):
                admin.execute(
                    "INSERT INTO gasha_physical_witness.reservations VALUES (%s, %s, 0, %s)",
                    (identity[1], identity[3], "a" * 64),
                )
            admin.execute(
                "INSERT INTO gasha_physical_witness.reservations VALUES (%s, %s, 0, %s)",
                (identity[1], identity[3], sha256(header).hexdigest()),
            )
            # A second real login cannot be provisioned for the same installation,
            # even with a fresh generation and a different capacity.
            with pytest.raises(psycopg.errors.UniqueViolation):
                admin.execute(
                    "INSERT INTO gasha_physical_witness.bindings "
                    "SELECT oid, %s, %s, 1, '192.0.2.1'::inet, %s, '192.0.2.2'::inet "
                    "FROM pg_catalog.pg_roles WHERE rolname = %s",
                    (identity[1], str(uuid4()), upstream_port, other_login),
                )
            # A different installation cannot claim the same numeric upstream
            # endpoint even with a different source address and login.
            with pytest.raises(psycopg.errors.UniqueViolation):
                admin.execute(
                    "INSERT INTO gasha_physical_witness.bindings "
                    "SELECT oid, %s, %s, 1, '127.0.0.1'::inet, %s, '192.0.2.2'::inet "
                    "FROM pg_catalog.pg_roles WHERE rolname = %s",
                    (str(uuid4()), str(uuid4()), upstream_port, other_login),
                )
            # Ordinary DML, including owner DML, cannot reset or rebind.
            # A standalone TRUNCATE is rejected by the retirement-history FK
            # before PostgreSQL can invoke the immutable-history trigger.
            tables = (
                "bindings", "reservations", "retirement_observers", "retirement_observations",
                "route_fence_bindings", "route_quarantine_intents", "reservation_writers",
            )

            def history():
                return [
                    admin.execute(sql.SQL("SELECT * FROM gasha_physical_witness.{} ORDER BY 1, 2, 3")
                                  .format(sql.Identifier(table))).fetchall()
                    for table in tables
                ]

            before = history()
            with pytest.raises(psycopg.errors.FeatureNotSupported, match="foreign key"):
                admin.execute("TRUNCATE gasha_physical_witness.reservations")
            assert history() == before
            for statement in (
                "DELETE FROM gasha_physical_witness.bindings",
                "UPDATE gasha_physical_witness.bindings SET generation = gen_random_uuid()",
                "UPDATE gasha_physical_witness.bindings SET capacity = 32",
                "UPDATE gasha_physical_witness.bindings SET login_oid = 0",
                "UPDATE gasha_physical_witness.bindings SET upstream_port = 1",
                "UPDATE gasha_physical_witness.bindings SET source_ip = '192.0.2.2'",
                "UPDATE gasha_physical_witness.reservations SET journal_sha256 = repeat('a', 64)",
                "DELETE FROM gasha_physical_witness.reservations",
                "TRUNCATE gasha_physical_witness.reservations CASCADE",
                (
                    "TRUNCATE gasha_physical_witness.reservations, "
                    "gasha_physical_witness.retirement_observations, "
                    "gasha_physical_witness.route_quarantine_intents, "
                    "gasha_physical_witness.reservation_writers"
                ),
                "UPDATE gasha_physical_witness.reservation_writers SET login_oid = 0",
                "DELETE FROM gasha_physical_witness.reservation_writers",
                "TRUNCATE gasha_physical_witness.reservation_writers",
                "TRUNCATE gasha_physical_witness.bindings CASCADE",
            ):
                with pytest.raises(psycopg.errors.InsufficientPrivilege, match="immutable"):
                    admin.execute(statement)
                assert history() == before
            for signature in ("latest(uuid, uuid)", "append(uuid, uuid, integer, text, text)"):
                admin.execute(sql.SQL(
                    "GRANT EXECUTE ON FUNCTION gasha_physical_witness." + signature + " TO {}"
                ).format(sql.Identifier(owner_login)))
            dsn = make_conninfo(
                intents.alerts.DSN, user=owner_login, password=password, **tls,
            )
            raw_insert = (
                "INSERT INTO gasha_physical_witness.reservations "
                "SELECT installation, generation, 2, journal_sha256 "
                "FROM gasha_physical_witness.reservations"
            )
            with psycopg.connect(dsn, autocommit=True) as restricted:
                for statement in (
                    "SELECT * FROM gasha_physical_witness.reservations",
                    "SELECT * FROM gasha_physical_witness.bindings",
                    raw_insert,
                    "UPDATE gasha_physical_witness.reservations SET reservation_count = 1",
                    "DELETE FROM gasha_physical_witness.reservations",
                    "TRUNCATE gasha_physical_witness.reservations",
                ):
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        restricted.execute(statement)
                digest = sha256(header).hexdigest()
                append = "SELECT gasha_physical_witness.append(%s, %s, %s, %s, %s)"
                for installation, generation in (
                    (str(uuid4()), identity[3]), (identity[1], str(uuid4())),
                ):
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        restricted.execute(append, (installation, generation, 0, digest, "a" * 64))
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        restricted.execute(
                            "SELECT * FROM gasha_physical_witness.latest(%s, %s)",
                            (installation, generation),
                        )
                for count, parent, next_digest in (
                    (1, digest, "a" * 64), (0, "b" * 64, "a" * 64),
                    (0, digest, digest), (0, digest, "malformed"),
                ):
                    with pytest.raises(psycopg.errors.InvalidParameterValue):
                        restricted.execute(
                            append, (identity[1], identity[3], count, parent, next_digest),
                        )
                assert restricted.execute(
                    "SELECT * FROM gasha_physical_witness.latest(%s, %s)",
                    (identity[1], identity[3]),
                ).fetchall() == [(0, digest)]
            with (
                psycopg.connect(
                    intents.alerts.DSN, user=other_login, password=password,
                    autocommit=True, **tls,
                ) as denied,
                pytest.raises(psycopg.errors.InsufficientPrivilege),
            ):
                denied.execute("SELECT * FROM gasha_physical_witness.reservations")
            args = [
                sys.executable, "-u", str(root / "scripts/shadow_physical_admission.py"),
                "--listen-ip", "127.0.0.1", "--listen-port", "0",
                "--upstream-ip", "127.0.0.1", "--upstream-port", str(upstream_port),
                "--capacity", "2", "--journal", str(journal), *identity, "--witness",
            ]
            owner_env = dict(os.environ, GASHA_PHYSICAL_WITNESS_DSN=dsn)
            env = dict(os.environ)
            env.pop("GASHA_PHYSICAL_WITNESS_DSN", None)
            with _process(args, owner_env) as gate:
                env["TEST_GATE_PORT"] = _line(gate)
                with _process([sys.executable, "-u", "-c", _RAW], env) as raw:
                    assert _line(raw) == "raw"
                    committed = journal.read_bytes()
                    assert len(_reserved_ports(journal, header)) == 1
                    assert admin.execute(
                        "SELECT reservation_count, journal_sha256 "
                        "FROM gasha_physical_witness.reservations ORDER BY reservation_count"
                    ).fetchall() == [
                        (0, sha256(header).hexdigest()), (1, sha256(committed).hexdigest()),
                    ]
                    gate.kill()
                    gate.wait(timeout=5)
                    _stop(raw)
            # Simulate a restored old local snapshot on the original pinned inode.
            inode = journal.stat().st_ino
            journal.write_bytes(header)
            assert journal.stat().st_ino == inode
            failed = subprocess.run(args, env=owner_env, capture_output=True, timeout=10, check=False)
            assert failed.returncode != 0 and not failed.stdout
            assert b"physical admission witness mismatch" in failed.stderr
            assert journal.read_bytes() == header
            # Restore the exact committed bytes, not a reset or guessed state.
            journal.write_bytes(committed)
            # A witness write denial must stop admission before any local append.
            admin.execute(sql.SQL(
                "REVOKE EXECUTE ON FUNCTION "
                "gasha_physical_witness.append(uuid, uuid, integer, text, text) FROM {}"
            ).format(sql.Identifier(owner_login)))
            with _process(args, owner_env) as gate:
                env["TEST_GATE_PORT"] = _line(gate)
                with _process([sys.executable, "-u", "-c", _DENIED], env) as denied:
                    assert _line(denied) == "denied"
                assert gate.wait(timeout=10) != 0
            assert journal.read_bytes() == committed
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION "
                "gasha_physical_witness.append(uuid, uuid, integer, text, text) TO {}"
            ).format(sql.Identifier(owner_login)))
            with _process(args, owner_env) as gate:
                env["TEST_GATE_PORT"] = _line(gate)
                with _process([sys.executable, "-u", "-c", _RAW], env) as raw:
                    assert _line(raw) == "raw"
                    assert len(_reserved_ports(journal, header)) == 2
                    with _process([sys.executable, "-u", "-c", _DENIED], env) as excess:
                        assert _line(excess) == "denied"
                    _stop(raw)
            final_digest = sha256(journal.read_bytes()).hexdigest()
            with (
                psycopg.connect(dsn, autocommit=True) as restricted,
                pytest.raises(psycopg.errors.InvalidParameterValue),
            ):
                restricted.execute(
                    "SELECT gasha_physical_witness.append(%s, %s, %s, %s, %s)",
                    (identity[1], identity[3], 2, final_digest, "a" * 64),
                )
            assert admin.execute(
                "SELECT reservation_count, journal_sha256 "
                "FROM gasha_physical_witness.reservations ORDER BY reservation_count"
            ).fetchall() == [
                (0, sha256(header).hexdigest()), (1, sha256(committed).hexdigest()),
                (2, final_digest),
            ]
            # A genuinely separate installation can coexist. Its authenticated
            # gateway must not read or append to the first installation.
            other_identity = (str(uuid4()), str(uuid4()))
            admin.execute(
                "INSERT INTO gasha_physical_witness.bindings "
                "SELECT oid, %s, %s, 3, '192.0.2.1'::inet, %s, '192.0.2.2'::inet "
                "FROM pg_catalog.pg_roles WHERE rolname = %s",
                (*other_identity, upstream_port, other_login),
            )
            other_header = (
                f"v3 {other_identity[0]} {other_identity[1]} "
                f"192.0.2.1 {upstream_port} 192.0.2.2 3\n"
            ).encode()
            other_digest = sha256(other_header).hexdigest()
            admin.execute(
                "INSERT INTO gasha_physical_witness.reservations VALUES (%s, %s, 0, %s)",
                (*other_identity, other_digest),
            )
            admin.execute(sql.SQL("GRANT USAGE ON SCHEMA gasha_physical_witness TO {}").format(
                sql.Identifier(other_login),
            ))
            for signature in ("latest(uuid, uuid)", "append(uuid, uuid, integer, text, text)"):
                admin.execute(sql.SQL(
                    "GRANT EXECUTE ON FUNCTION gasha_physical_witness." + signature + " TO {}"
                ).format(sql.Identifier(other_login)))
            other_dsn = make_conninfo(
                intents.alerts.DSN, user=other_login, password=password, **tls,
            )
            with psycopg.connect(other_dsn, autocommit=True) as peer:
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    peer.execute(
                        "SELECT * FROM gasha_physical_witness.latest(%s, %s)",
                        (identity[1], identity[3]),
                    )
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    peer.execute(append, (identity[1], identity[3], 2, final_digest, "a" * 64))
                assert peer.execute(
                    "SELECT * FROM gasha_physical_witness.latest(%s, %s)", other_identity,
                ).fetchall() == [(0, other_digest)]
            with (
                psycopg.connect(dsn, autocommit=True) as restricted,
                pytest.raises(psycopg.errors.InsufficientPrivilege),
            ):
                restricted.execute(append, (*other_identity, 0, other_digest, "a" * 64))

            # Two live sessions race for the same next reservation ordinal.
            # One may commit; the other must observe the new count and fail.
            start = Barrier(2)

            def compete(next_digest):
                with psycopg.connect(other_dsn, autocommit=True) as peer:
                    peer.execute("SET statement_timeout = '5s'")
                    start.wait(timeout=10)
                    try:
                        assert peer.execute(
                            append, (*other_identity, 0, other_digest, next_digest),
                        ).fetchone() == (1,)
                    except psycopg.errors.InvalidParameterValue:
                        return False
                    return True

            candidates = {
                sha256(other_header + b"12345\n").hexdigest(): other_header + b"12345\n",
                sha256(other_header + b"23456\n").hexdigest(): other_header + b"23456\n",
            }
            with ThreadPoolExecutor(max_workers=2) as pool:
                assert sorted(pool.map(compete, candidates)) == [False, True]
            assert admin.execute(
                "SELECT reservation_count FROM gasha_physical_witness.reservations "
                "WHERE installation = %s ORDER BY reservation_count",
                (other_identity[0],),
            ).fetchall() == [(0,), (1,)]
            assert admin.execute(
                "SELECT reservation_count, journal_sha256 "
                "FROM gasha_physical_witness.reservations "
                "WHERE installation = %s ORDER BY reservation_count",
                (identity[1],),
            ).fetchall() == [
                (0, sha256(header).hexdigest()), (1, sha256(committed).hexdigest()),
                (2, final_digest),
            ]
            # Model a legacy/unattributed committed row. Even when the local
            # journal matches its digest and capacity remains, no read/append
            # can accept it as authoritative or synthesize a writer.
            with psycopg.connect(other_dsn, autocommit=True) as peer:
                tip = peer.execute(
                    "SELECT * FROM gasha_physical_witness.latest(%s, %s)", other_identity,
                ).fetchone()
                assert tip[0] == 1
                restored = candidates[tip[1]] + b"34567\n"
                restored_digest = sha256(restored).hexdigest()
                admin.execute(
                    "INSERT INTO gasha_physical_witness.reservations VALUES (%s, %s, 2, %s)",
                    (*other_identity, restored_digest),
                )
                snapshot = history()
                with pytest.raises(psycopg.errors.InvalidParameterValue, match="incomplete witness"):
                    peer.execute("SELECT * FROM gasha_physical_witness.latest(%s, %s)", other_identity)
                with pytest.raises(psycopg.errors.InvalidParameterValue, match="incomplete witness"):
                    peer.execute(
                        append, (*other_identity, 2, restored_digest, sha256(restored + b"45678\n").hexdigest()),
                    )
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    peer.execute(
                        "SELECT gasha_physical_witness.complete_writer_history(%s, %s)",
                        other_identity,
                    )
                assert history() == snapshot
            # Restart with the exact matching local bytes must fail before
            # listening, even though the restored journal has an unused slot.
            restored_path = tmp_path / "unattributed.state"
            restored_path.write_bytes(restored)
            restored_path.chmod(0o600)
            restored_info = restored_path.stat()
            restart_args = [
                sys.executable, "-u", str(root / "scripts/shadow_physical_admission.py"),
                "--listen-ip", "127.0.0.1", "--listen-port", "0",
                "--upstream-ip", "192.0.2.1", "--upstream-port", str(upstream_port),
                "--source-ip", "192.0.2.2", "--capacity", "3", "--journal", str(restored_path),
                "--installation", other_identity[0], "--generation", other_identity[1],
                "--journal-device", str(restored_info.st_dev),
                "--journal-inode", str(restored_info.st_ino), "--witness",
            ]
            failed = subprocess.run(
                restart_args, env=dict(os.environ, GASHA_PHYSICAL_WITNESS_DSN=other_dsn),
                capture_output=True, timeout=10, check=False,
            )
            assert failed.returncode != 0 and not failed.stdout
            assert b"incomplete witness writer history" in failed.stderr
            assert restored_path.read_bytes() == restored
            assert history() == snapshot
            with psycopg.connect(dsn, autocommit=True) as restricted:
                assert restricted.execute(
                    "SELECT * FROM gasha_physical_witness.latest(%s, %s)",
                    (identity[1], identity[3]),
                ).fetchall() == [(2, final_digest)]
        finally:
            admin.execute("DROP SCHEMA IF EXISTS gasha_physical_witness CASCADE")
            for login in (owner_login, other_login):
                admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(login)))


def test_witness_provisioning_is_atomic_and_restricted(monkeypatch):
    """Separate non-login owner, provisioning login, and gateway login."""
    from hashlib import sha256

    import psycopg
    from psycopg import sql

    root = Path(__file__).resolve().parents[1]
    tls = {"sslmode": "verify-full", "sslrootcert": os.environ["GASHA_TEST_POSTGRES_TLS_CA"]}
    owner, provisioner, gateway, peer = (
        "gasha_w_" + uuid4().hex[:12] for _ in range(4)
    )
    password = uuid4().hex
    identity = (str(uuid4()), str(uuid4()))
    second = (str(uuid4()), str(uuid4()))
    provision = (
        "SELECT gasha_physical_witness.provision(%s, %s, %s, %s, %s, %s, %s)"
    )
    args = (gateway, *identity, 2, "192.0.2.1", 5432, "192.0.2.2")
    digest = sha256(
        f"v3 {identity[0]} {identity[1]} 192.0.2.1 5432 192.0.2.2 2\n".encode()
    ).hexdigest()
    with psycopg.connect(intents.alerts.DSN, autocommit=True, **tls) as admin:
        database = admin.execute("SELECT current_database()").fetchone()[0]
        admin.execute(sql.SQL("CREATE ROLE {} NOLOGIN").format(sql.Identifier(owner)))
        try:
            for login in (provisioner, gateway, peer):
                admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER PASSWORD {}").format(
                    sql.Identifier(login), sql.Literal(password),
                ))
            admin.execute(sql.SQL("GRANT CREATE ON DATABASE {} TO {}").format(
                sql.Identifier(database), sql.Identifier(owner),
            ))
            admin.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(owner)))
            try:
                admin.execute((root / "db/shadow_physical_admission_witness.sql").read_text())
            finally:
                admin.execute("RESET ROLE")
            admin.execute(sql.SQL("REVOKE CREATE ON DATABASE {} FROM {}").format(
                sql.Identifier(database), sql.Identifier(owner),
            ))
            for login in (provisioner, gateway):
                admin.execute(sql.SQL("GRANT USAGE ON SCHEMA gasha_physical_witness TO {}").format(
                    sql.Identifier(login),
                ))
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION gasha_physical_witness."
                "provision(name, uuid, uuid, integer, inet, integer, inet) TO {}"
            ).format(sql.Identifier(provisioner)))
            for signature in ("latest(uuid, uuid)", "append(uuid, uuid, integer, text, text)"):
                admin.execute(sql.SQL(
                    "GRANT EXECUTE ON FUNCTION gasha_physical_witness." + signature + " TO {}"
                ).format(sql.Identifier(gateway)))

            with psycopg.connect(
                intents.alerts.DSN, user=provisioner, password=password, autocommit=True, **tls,
            ) as operator:
                raw_binding = (
                    "INSERT INTO gasha_physical_witness.bindings "
                    "SELECT oid, gen_random_uuid(), gen_random_uuid(), 1, "
                    "'192.0.2.3'::inet, 5432, '192.0.2.4'::inet FROM pg_catalog.pg_roles "
                    "WHERE rolname = session_user"
                )
                raw_history = (
                    "INSERT INTO gasha_physical_witness.reservations "
                    "VALUES (gen_random_uuid(), gen_random_uuid(), 32, repeat('a', 64))"
                )
                raw_append = (
                    "SELECT gasha_physical_witness.append("
                    "gen_random_uuid(), gen_random_uuid(), 0, repeat('a', 64), repeat('b', 64))"
                )
                for statement in (
                    raw_binding,
                    raw_history,
                    "ALTER TABLE gasha_physical_witness.reservations DISABLE TRIGGER ALL",
                    "SELECT * FROM gasha_physical_witness.reservation_writers",
                    "INSERT INTO gasha_physical_witness.reservation_writers DEFAULT VALUES",
                    "UPDATE gasha_physical_witness.reservation_writers SET login_oid = 0",
                    "DELETE FROM gasha_physical_witness.reservation_writers",
                    "TRUNCATE gasha_physical_witness.reservation_writers",
                    "ALTER TABLE gasha_physical_witness.reservation_writers DISABLE TRIGGER ALL",
                    "SELECT * FROM gasha_physical_witness.reservations",
                    "SELECT * FROM gasha_physical_witness.bindings",
                    raw_append,
                    "SELECT * FROM gasha_physical_witness.latest(gen_random_uuid(), gen_random_uuid())",
                ):
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        operator.execute(statement)
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    operator.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(owner)))
                for invalid_login in (owner, provisioner):
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        operator.execute(provision, (invalid_login, *args[1:]))
                # Even an ordinary assumable role is forbidden for a dedicated login.
                for member in (gateway, provisioner):
                    admin.execute(sql.SQL("GRANT {} TO {}").format(
                        sql.Identifier(peer), sql.Identifier(member),
                    ))
                    try:
                        with pytest.raises(psycopg.errors.InsufficientPrivilege):
                            operator.execute(provision, args)
                    finally:
                        admin.execute(sql.SQL("REVOKE {} FROM {}").format(
                            sql.Identifier(peer), sql.Identifier(member),
                        ))
                admin.execute(sql.SQL(
                    "GRANT SELECT (journal_sha256) ON gasha_physical_witness.reservations TO {}"
                ).format(sql.Identifier(gateway)))
                try:
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        operator.execute(provision, args)
                finally:
                    admin.execute(sql.SQL(
                        "REVOKE SELECT (journal_sha256) ON gasha_physical_witness.reservations FROM {}"
                    ).format(sql.Identifier(gateway)))
                # Accidental table and column INSERT privileges on either
                # retirement relation must deny both sides of provisioning.
                for login in (provisioner, gateway):
                    for table in ("retirement_observers", "retirement_observations"):
                        for privilege in ("INSERT", "INSERT (installation)"):
                            grant = sql.SQL("GRANT {} ON gasha_physical_witness.{} TO {}").format(
                                sql.SQL(privilege), sql.Identifier(table), sql.Identifier(login),
                            )
                            revoke = sql.SQL("REVOKE {} ON gasha_physical_witness.{} FROM {}").format(
                                sql.SQL(privilege), sql.Identifier(table), sql.Identifier(login),
                            )
                            admin.execute(grant)
                            try:
                                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                                    operator.execute(provision, args)
                            finally:
                                admin.execute(revoke)
                # Writer history is not a raw runtime privilege, even for a provisioner.
                for login in (provisioner, gateway):
                    for privilege in ("SELECT", "SELECT (login_oid)", "INSERT", "INSERT (installation)"):
                        grant = sql.SQL("GRANT {} ON gasha_physical_witness.reservation_writers TO {}").format(
                            sql.SQL(privilege), sql.Identifier(login),
                        )
                        revoke = sql.SQL("REVOKE {} ON gasha_physical_witness.reservation_writers FROM {}").format(
                            sql.SQL(privilege), sql.Identifier(login),
                        )
                        admin.execute(grant)
                        try:
                            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                                operator.execute(provision, args)
                            assert admin.execute(
                                "SELECT count(*) FROM gasha_physical_witness.reservations"
                            ).fetchone() == (0,)
                        finally:
                            admin.execute(revoke)
                # An explicit rollback must remove both the binding and seed.
                with operator.transaction(force_rollback=True):
                    assert operator.execute(provision, args).fetchone() == (digest,)
                assert admin.execute(
                    "SELECT count(*) FROM gasha_physical_witness.bindings"
                ).fetchone() == (0,)
                assert admin.execute(
                    "SELECT count(*) FROM gasha_physical_witness.reservations"
                ).fetchone() == (0,)
                assert operator.execute(provision, args).fetchone() == (digest,)
                for login in (gateway, provisioner):
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        admin.execute(
                            "INSERT INTO gasha_physical_witness.retirement_observers "
                            "SELECT %s, %s, oid FROM pg_roles WHERE rolname = %s",
                            (*identity, login),
                        )
                with pytest.raises(psycopg.errors.UniqueViolation):
                    operator.execute(provision, (peer, *second, *args[3:]))
                # The existing binding cannot be replaced or seeded again.
                with pytest.raises(psycopg.errors.UniqueViolation):
                    operator.execute(provision, args)
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    operator.execute(
                        "INSERT INTO gasha_physical_witness.reservations VALUES (%s, %s, 32, %s)",
                        (*identity, "a" * 64),
                    )

                for table, columns, values in (
                    ("retirement_observers", "installation, generation, login_oid",
                     (*identity, 0)),
                    (
                        "retirement_observations",
                        (
                            "installation, generation, observation_sequence, reservation_count, "
                            "source_port, reservation_sha256, observer_oid, server_system_id, postmaster_started"
                        ),
                        (*identity, 1, 1, 12345, digest, 0, "123", "2026-01-01T00:00:00+00:00"),
                    ),
                ):
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        operator.execute(sql.SQL("INSERT INTO gasha_physical_witness.{} ({}) VALUES ({})")
                                           .format(sql.Identifier(table), sql.SQL(columns),
                                                   sql.SQL(", ").join(sql.Placeholder() for _ in values)),
                                           values)

            # The protected launcher uses a direct, separately pinned witness
            # endpoint instead of a caller-selected DSN. Exercise actual SCRAM,
            # channel binding, TLS CA pinning and the restricted database login.
            from dataclasses import replace

            monkeypatch.syspath_prepend(str(root / "scripts"))
            from shadow_protected_admission import AdmissionManifest, connect_witness

            ca = Path(tls["sslrootcert"]).read_bytes()
            header = (
                f"v3 {identity[0]} {identity[1]} 192.0.2.1 5432 192.0.2.2 2\n"
            ).encode()
            pinned = AdmissionManifest.parse(json.dumps({
                "installation": identity[0],
                "generation": identity[1],
                # This legacy privilege test opens a pinned session but does
                # not activate a v1 stream or dispatch physical attempts.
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
                "witness_host": "localhost",
                "witness_ip": os.environ["GASHA_TEST_PG_DIRECT_TARGET"],
                "witness_port": 5432,
                "witness_database": database,
                "witness_login": gateway,
                "witness_ca_sha256": sha256(ca).hexdigest(),
            }).encode())
            with connect_witness(pinned, ca, password.encode()) as (witness, _):
                witness.check(header, 0)
                with pytest.raises(ValueError, match="witness mismatch"):
                    witness.check(header.replace(b" 2\n", b" 3\n"), 0)
            with (
                pytest.raises(PermissionError, match="trust anchor mismatch"),
                connect_witness(pinned, b"wrong CA", password.encode()),
            ):
                pytest.fail("unexpected witness connection")
            with (
                connect_witness(replace(pinned, witness_login=peer), ca, password.encode()) as (peer_witness, _),
                pytest.raises(psycopg.errors.InsufficientPrivilege),
            ):
                peer_witness.check(header, 0)

            with psycopg.connect(
                intents.alerts.DSN, user=gateway, password=password, autocommit=True, **tls,
            ) as client:
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    client.execute(provision, (peer, *second, *args[3:]))
                assert client.execute(
                    "SELECT * FROM gasha_physical_witness.latest(%s, %s)", identity,
                ).fetchall() == [(0, digest)]
                for table, columns, values in (
                    ("retirement_observers", "installation, generation, login_oid",
                     (*identity, 0)),
                    (
                        "retirement_observations",
                        (
                            "installation, generation, observation_sequence, reservation_count, "
                            "source_port, reservation_sha256, observer_oid, server_system_id, postmaster_started"
                        ),
                        (*identity, 1, 1, 12345, digest, 0, "123", "2026-01-01T00:00:00+00:00"),
                    ),
                ):
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        client.execute(sql.SQL("INSERT INTO gasha_physical_witness.{} ({}) VALUES ({})")
                                           .format(sql.Identifier(table), sql.SQL(columns),
                                                   sql.SQL(", ").join(sql.Placeholder() for _ in values)),
                                           values)
                for table in ("retirement_observers", "retirement_observations"):
                    for privilege in ("INSERT", "INSERT (installation)"):
                        admin.execute(sql.SQL("GRANT {} ON gasha_physical_witness.{} TO {}").format(
                            sql.SQL(privilege), sql.Identifier(table), sql.Identifier(gateway),
                        ))
                        try:
                            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                                client.execute(
                                    "SELECT * FROM gasha_physical_witness.latest(%s, %s)", identity,
                                )
                            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                                client.execute(
                                    "SELECT gasha_physical_witness.append(%s, %s, 0, %s, %s)",
                                    (*identity, digest, "b" * 64),
                                )
                        finally:
                            admin.execute(sql.SQL("REVOKE {} ON gasha_physical_witness.{} FROM {}").format(
                                sql.SQL(privilege), sql.Identifier(table), sql.Identifier(gateway),
                            ))
                for privilege in ("SELECT", "SELECT (login_oid)", "INSERT", "INSERT (installation)"):
                    admin.execute(sql.SQL("GRANT {} ON gasha_physical_witness.reservation_writers TO {}").format(
                        sql.SQL(privilege), sql.Identifier(gateway),
                    ))
                    try:
                        with pytest.raises(psycopg.errors.InsufficientPrivilege):
                            client.execute(
                                "SELECT * FROM gasha_physical_witness.latest(%s, %s)", identity,
                            )
                        with pytest.raises(psycopg.errors.InsufficientPrivilege):
                            client.execute(
                                "SELECT gasha_physical_witness.append(%s, %s, 0, %s, %s)",
                                (*identity, digest, "b" * 64),
                            )
                        assert admin.execute(
                            "SELECT count(*) FROM gasha_physical_witness.reservation_writers"
                        ).fetchone() == (0,)
                    finally:
                        admin.execute(sql.SQL(
                            "REVOKE {} ON gasha_physical_witness.reservation_writers FROM {}"
                        ).format(sql.SQL(privilege), sql.Identifier(gateway)))
                # Revalidate on the already-authenticated session, not only at provision.
                grant_membership = sql.SQL("GRANT {} TO {}").format(
                    sql.Identifier(peer), sql.Identifier(gateway),
                )
                revoke_membership = sql.SQL("REVOKE {} FROM {}").format(
                    sql.Identifier(peer), sql.Identifier(gateway),
                )
                grant_column = sql.SQL(
                    "GRANT SELECT (journal_sha256) ON gasha_physical_witness.reservations TO {}"
                ).format(sql.Identifier(gateway))
                revoke_column = sql.SQL(
                    "REVOKE SELECT (journal_sha256) ON gasha_physical_witness.reservations FROM {}"
                ).format(sql.Identifier(gateway))
                grant_provision = sql.SQL(
                    "GRANT EXECUTE ON FUNCTION gasha_physical_witness."
                    "provision(name, uuid, uuid, integer, inet, integer, inet) TO {}"
                ).format(sql.Identifier(gateway))
                revoke_provision = sql.SQL(
                    "REVOKE EXECUTE ON FUNCTION gasha_physical_witness."
                    "provision(name, uuid, uuid, integer, inet, integer, inet) FROM {}"
                ).format(sql.Identifier(gateway))
                for grant, revoke in (
                    (grant_membership, revoke_membership),
                    (grant_column, revoke_column),
                    (grant_provision, revoke_provision),
                ):
                    admin.execute(grant)
                    try:
                        with pytest.raises(psycopg.errors.InsufficientPrivilege):
                            client.execute(
                                "SELECT * FROM gasha_physical_witness.latest(%s, %s)", identity,
                            )
                        with pytest.raises(psycopg.errors.InsufficientPrivilege):
                            client.execute(
                                "SELECT gasha_physical_witness.append(%s, %s, 0, %s, %s)",
                                (*identity, digest, "b" * 64),
                            )
                        assert admin.execute(
                            "SELECT reservation_count, journal_sha256 "
                            "FROM gasha_physical_witness.reservations"
                        ).fetchall() == [(0, digest)]
                    finally:
                        admin.execute(revoke)
                assert client.execute(
                    "SELECT gasha_physical_witness.append(%s, %s, 0, %s, %s)",
                    (*identity, digest, "b" * 64),
                ).fetchone() == (1,)
            assert admin.execute(
                "SELECT installation::text, generation::text "
                "FROM gasha_physical_witness.bindings"
            ).fetchall() == [identity]
            assert admin.execute(
                "SELECT reservation_count, journal_sha256 "
                "FROM gasha_physical_witness.reservations ORDER BY reservation_count"
            ).fetchall() == [(0, digest), (1, "b" * 64)]
        finally:
            admin.execute("DROP SCHEMA IF EXISTS gasha_physical_witness CASCADE")
            admin.execute(sql.SQL("REVOKE CREATE ON DATABASE {} FROM {}").format(
                sql.Identifier(database), sql.Identifier(owner),
            ))
            for login in (provisioner, gateway, peer, owner):
                admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(login)))


def test_retirement_observations_are_scoped_monotonic_and_never_release_capacity():
    """Real independent witness SQL: evidence is not an admission reset."""
    from hashlib import sha256

    import psycopg
    from psycopg import sql

    root = Path(__file__).resolve().parents[1]
    tls = {"sslmode": "verify-full", "sslrootcert": os.environ["GASHA_TEST_POSTGRES_TLS_CA"]}
    gateway, observer, foreign = ("gasha_ro_" + uuid4().hex[:12] for _ in range(3))
    password = uuid4().hex
    identity = (str(uuid4()), str(uuid4()))
    header = f"v3 {identity[0]} {identity[1]} 192.0.2.1 5432 192.0.2.2 2\n"
    first = header + "12345\n"
    second = first + "23456\n"
    def digest(state):
        return sha256(state.encode()).hexdigest()

    append = "SELECT gasha_physical_witness.append(%s, %s, %s, %s, %s)"
    record = (
        "SELECT gasha_physical_witness.record_retirement_observation(%s, %s, %s, %s, %s, %s)"
    )
    started = "2026-01-01T00:00:00+00:00"
    with psycopg.connect(intents.alerts.DSN, autocommit=True, **tls) as admin:
        try:
            for login in (gateway, observer, foreign):
                admin.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER PASSWORD {}").format(
                    sql.Identifier(login), sql.Literal(password),
                ))
            admin.execute((root / "db/shadow_physical_admission_witness.sql").read_text())
            admin.execute(
                "INSERT INTO gasha_physical_witness.bindings "
                "SELECT oid, %s, %s, 2, '192.0.2.1', 5432, '192.0.2.2' "
                "FROM pg_roles WHERE rolname = %s",
                (*identity, gateway),
            )
            admin.execute(
                "INSERT INTO gasha_physical_witness.reservations VALUES (%s, %s, 0, %s)",
                (*identity, digest(header)),
            )
            admin.execute(
                "INSERT INTO gasha_physical_witness.retirement_observers "
                "SELECT %s, %s, oid FROM pg_roles WHERE rolname = %s",
                (*identity, observer),
            )
            for login in (gateway, observer, foreign):
                admin.execute(sql.SQL("GRANT USAGE ON SCHEMA gasha_physical_witness TO {}").format(
                    sql.Identifier(login),
                ))
                if login != gateway:
                    # An unbound login must fail even with EXECUTE.
                    admin.execute(sql.SQL(
                        "GRANT EXECUTE ON FUNCTION gasha_physical_witness."
                        "record_retirement_observation(uuid,uuid,integer,text,text,timestamptz) TO {}"
                    ).format(sql.Identifier(login)))
            for signature in ("latest(uuid,uuid)", "append(uuid,uuid,integer,text,text)"):
                admin.execute(sql.SQL(
                    "GRANT EXECUTE ON FUNCTION gasha_physical_witness." + signature + " TO {}"
                ).format(sql.Identifier(gateway)))
            with (
                psycopg.connect(intents.alerts.DSN, user=gateway, password=password,
                                autocommit=True, **tls) as gate,
                psycopg.connect(intents.alerts.DSN, user=observer, password=password,
                                autocommit=True, **tls) as witness,
                psycopg.connect(intents.alerts.DSN, user=foreign, password=password,
                                autocommit=True, **tls) as denied,
            ):
                assert gate.execute(append, (*identity, 0, digest(header), digest(first))).fetchone() == (1,)
                assert gate.execute(append, (*identity, 1, digest(first), digest(second))).fetchone() == (2,)
                # A separate owner binds the server incarnation; neither runtime
                # login can create an intent, even if accidentally granted EXECUTE.
                boot = str(uuid4())
                incarnation = ("123456789", started, boot, 1, 2)
                fence = (
                    "SELECT gasha_physical_witness.record_quarantine_intent("
                    "%s, %s, %s, %s, %s, %s, %s, %s, %s)"
                )
                signature = (
                    "gasha_physical_witness.record_quarantine_intent("
                    "uuid,uuid,integer,text,text,timestamptz,uuid,bigint,bigint)"
                )
                fence_args = (*identity, 2, second, *incarnation)
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    admin.execute(fence, fence_args)
                admin.execute(
                    "INSERT INTO gasha_physical_witness.route_fence_bindings "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s)", (*identity, *incarnation),
                )
                for connection, login in ((gate, gateway), (witness, observer), (denied, foreign)):
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        connection.execute(fence, fence_args)
                    admin.execute(sql.SQL("GRANT EXECUTE ON FUNCTION " + signature + " TO {}").format(
                        sql.Identifier(login),
                    ))
                    try:
                        with pytest.raises(psycopg.errors.InsufficientPrivilege):
                            connection.execute(fence, fence_args)
                    finally:
                        admin.execute(sql.SQL("REVOKE EXECUTE ON FUNCTION " + signature + " FROM {}").format(
                            sql.Identifier(login),
                        ))
                for invalid in (
                    (str(uuid4()), *fence_args[1:]),
                    (identity[0], str(uuid4()), *fence_args[2:]),
                    (*identity, 2, second, "123456788", *incarnation[1:]),
                    (*identity, 2, second, incarnation[0], "2026-01-02T00:00:00Z", *incarnation[2:]),
                    (*identity, 2, second, *incarnation[:2], str(uuid4()), 1, 2),
                    (*fence_args[:-1], 3),
                ):
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        admin.execute(fence, invalid)
                for ordinal, prefix in (
                    (1, second), (2, first), (2, second.replace("23456", "23457")),
                    (2, second.replace("12345", "12346")), (0, first),
                ):
                    with pytest.raises(psycopg.errors.InvalidParameterValue):
                        admin.execute(fence, (*identity, ordinal, prefix, *incarnation))
                with admin.transaction(force_rollback=True):
                    assert admin.execute(fence, fence_args).fetchone() == (23456,)
                assert admin.execute(
                    "SELECT count(*) FROM gasha_physical_witness.route_quarantine_intents"
                ).fetchone() == (0,)
                assert admin.execute(fence, fence_args).fetchone() == (23456,)
                with pytest.raises(psycopg.errors.UniqueViolation):
                    admin.execute(fence, fence_args)
                # Reopen the owner connection to read the durable attempt; a
                # recorded intent does not imply that the kernel fence ran.
                with psycopg.connect(intents.alerts.DSN, autocommit=True, **tls) as restarted:
                    assert restarted.execute(
                        "SELECT reservation_count, source_port, reservation_sha256 "
                        "FROM gasha_physical_witness.route_quarantine_intents"
                    ).fetchall() == [(2, 23456, digest(second))]
                    assert restarted.execute(
                        fence, (*identity, 1, first, *incarnation)
                    ).fetchone() == (12345,)
                for connection, login, statement, values in (
                    (gate, gateway, "SELECT * FROM gasha_physical_witness.latest(%s, %s)", identity),
                    (witness, observer, record, (*identity, 2, second, "123456789", started)),
                ):
                    for table in ("route_fence_bindings", "route_quarantine_intents"):
                        admin.execute(sql.SQL("GRANT SELECT (installation) ON gasha_physical_witness.{} TO {}")
                                      .format(sql.Identifier(table), sql.Identifier(login)))
                        try:
                            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                                connection.execute(statement, values)
                        finally:
                            admin.execute(sql.SQL("REVOKE SELECT (installation) ON gasha_physical_witness.{} "
                                                  "FROM {}").format(sql.Identifier(table), sql.Identifier(login)))
                args = (*identity, 2, second, "123456789", started)
                for connection, login in ((gate, gateway), (witness, observer)):
                    for statement in (
                        "SELECT * FROM gasha_physical_witness.reservation_writers",
                        "INSERT INTO gasha_physical_witness.reservation_writers DEFAULT VALUES",
                        "UPDATE gasha_physical_witness.reservation_writers SET login_oid = 0",
                        "DELETE FROM gasha_physical_witness.reservation_writers",
                        "TRUNCATE gasha_physical_witness.reservation_writers",
                        "ALTER TABLE gasha_physical_witness.reservation_writers DISABLE TRIGGER ALL",
                    ):
                        with pytest.raises(psycopg.errors.InsufficientPrivilege):
                            connection.execute(statement)
                    for privilege in ("SELECT", "SELECT (login_oid)", "INSERT", "INSERT (installation)"):
                        admin.execute(sql.SQL(
                            "GRANT {} ON gasha_physical_witness.reservation_writers TO {}"
                        ).format(sql.SQL(privilege), sql.Identifier(login)))
                        try:
                            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                                if login == gateway:
                                    connection.execute(
                                        "SELECT * FROM gasha_physical_witness.latest(%s, %s)", identity,
                                    )
                                else:
                                    connection.execute(record, args)
                            assert admin.execute(
                                "SELECT count(*) FROM gasha_physical_witness.reservation_writers"
                            ).fetchone() == (2,)
                            assert admin.execute(
                                "SELECT count(*) FROM gasha_physical_witness.retirement_observations"
                            ).fetchone() == (0,)
                        finally:
                            admin.execute(sql.SQL(
                                "REVOKE {} ON gasha_physical_witness.reservation_writers FROM {}"
                            ).format(sql.SQL(privilege), sql.Identifier(login)))
                assert gate.execute(
                    "SELECT * FROM gasha_physical_witness.latest(%s, %s)", identity,
                ).fetchall() == [(2, digest(second))]
                for connection in (gate, denied):
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        connection.execute(record, args)
                # Deliberate cross-role EXECUTE overgrant denies gateway
                # admission as well as unauthorized retirement recording.
                signature = (
                    "gasha_physical_witness."
                    "record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)"
                )
                admin.execute(sql.SQL("GRANT EXECUTE ON FUNCTION " + signature + " TO {}").format(
                    sql.Identifier(gateway),
                ))
                try:
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        gate.execute(record, args)
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        gate.execute("SELECT * FROM gasha_physical_witness.latest(%s, %s)", identity)
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        gate.execute(append, (*identity, 2, digest(second), digest(second + "34567\n")))
                finally:
                    admin.execute(sql.SQL("REVOKE EXECUTE ON FUNCTION " + signature + " FROM {}").format(
                        sql.Identifier(gateway),
                    ))
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    witness.execute(record, (str(uuid4()), *args[1:]))
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    witness.execute("SELECT * FROM gasha_physical_witness.retirement_observations")
                for journal, ordinal in ((first, 1), (second.replace("23456", "23457"), 2),
                                         (second, 0), (second, 3)):
                    with pytest.raises(psycopg.errors.InvalidParameterValue):
                        witness.execute(record, (*identity, ordinal, journal, "123456789", started))
                # Accidental column grants make the observer ineligible.
                admin.execute(sql.SQL(
                    "GRANT SELECT (source_port) ON gasha_physical_witness.retirement_observations TO {}"
                ).format(sql.Identifier(observer)))
                try:
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        witness.execute(record, args)
                finally:
                    admin.execute(sql.SQL(
                        "REVOKE SELECT (source_port) ON gasha_physical_witness.retirement_observations FROM {}"
                    ).format(sql.Identifier(observer)))
                with witness.transaction(force_rollback=True):
                    assert witness.execute(record, args).fetchone() == (1,)
                assert admin.execute(
                    "SELECT count(*) FROM gasha_physical_witness.retirement_observations"
                ).fetchone() == (0,)
                assert witness.execute(record, args).fetchone() == (1,)
                with pytest.raises(psycopg.errors.UniqueViolation):
                    witness.execute(record, args)
                assert witness.execute(
                    record, (*identity, 1, second, "123456789", started)
                ).fetchone() == (2,)
                assert admin.execute(
                    "SELECT observation_sequence, reservation_count, source_port, reservation_sha256 "
                    "FROM gasha_physical_witness.retirement_observations ORDER BY observation_sequence"
                ).fetchall() == [(1, 2, 23456, digest(second)), (2, 1, 12345, digest(first))]
                # Even both committed observations cannot restore a single slot.
                assert gate.execute(
                    "SELECT * FROM gasha_physical_witness.latest(%s, %s)", identity
                ).fetchall() == [(2, digest(second))]
                with pytest.raises(psycopg.errors.InvalidParameterValue):
                    gate.execute(append, (*identity, 2, digest(second), digest(second + "34567\n")))
            # Repeat with populated retirement history, including its durable
            # observation sequence. Neither FK rejection nor trigger rejection
            # may erase any relation's contents.
            def history():
                return [
                    admin.execute(sql.SQL("SELECT * FROM gasha_physical_witness.{} ORDER BY 1, 2, 3")
                                  .format(sql.Identifier(table))).fetchall()
                    for table in (
                        "bindings", "reservations", "retirement_observers", "retirement_observations",
                        "route_fence_bindings", "route_quarantine_intents", "reservation_writers",
                    )
                ]

            before = history()
            assert [len(rows) for rows in before] == [1, 3, 1, 2, 1, 2, 2]
            with pytest.raises(psycopg.errors.FeatureNotSupported, match="foreign key"):
                admin.execute("TRUNCATE gasha_physical_witness.reservations")
            assert history() == before
            for statement in (
                "DELETE FROM gasha_physical_witness.retirement_observations",
                "UPDATE gasha_physical_witness.retirement_observations SET source_port = 1",
                "TRUNCATE gasha_physical_witness.retirement_observations",
                "DELETE FROM gasha_physical_witness.retirement_observers",
                "UPDATE gasha_physical_witness.route_fence_bindings SET namespace_inode = 3",
                "DELETE FROM gasha_physical_witness.route_quarantine_intents",
                "TRUNCATE gasha_physical_witness.route_quarantine_intents",
                "TRUNCATE gasha_physical_witness.reservations CASCADE",
                (
                    "TRUNCATE gasha_physical_witness.reservations, "
                    "gasha_physical_witness.retirement_observations, "
                    "gasha_physical_witness.route_quarantine_intents, "
                    "gasha_physical_witness.reservation_writers"
                ),
                "UPDATE gasha_physical_witness.reservation_writers SET login_oid = 0",
                "DELETE FROM gasha_physical_witness.reservation_writers",
                "TRUNCATE gasha_physical_witness.reservation_writers",
                "TRUNCATE gasha_physical_witness.bindings CASCADE",
            ):
                with pytest.raises(psycopg.errors.InsufficientPrivilege, match="immutable"):
                    admin.execute(statement)
                assert history() == before
        finally:
            admin.execute("DROP SCHEMA IF EXISTS gasha_physical_witness CASCADE")
            for login in (gateway, observer, foreign):
                admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(login)))
