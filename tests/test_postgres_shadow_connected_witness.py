"""Connect a disposable independent PostgreSQL witness to the protected Unix relay.

CI only: two separate PostgreSQL instances, independently owned witness objects,
real TLS/SCRAM and a real private worker network namespace. This exercises the
transport and restricted delivery composition, not systemd installation or
retirement authority.
"""
import json
import os
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import sysconfig
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import monotonic, sleep
from uuid import uuid4

import pytest
import test_postgres_shadow_alert_intents as intents
import test_postgres_shadow_outbox_roles as roles_fixture
from test_postgres_shadow_physical_admission import _line, _process

pytestmark = pytest.mark.skipif(not intents.alerts.DSN, reason="GASHA_TEST_POSTGRES_DSN not set")
schema = intents.schema
installation = intents.installation
outbox = intents.outbox
restricted_outbox = roles_fixture.restricted_outbox
claim_outbox = roles_fixture.claim_outbox


def _docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=45).strip()


def _server_attempt_records(logs, prefix, source, port, login, database):
    """Return allowlisted evidence only; never publish raw server diagnostics."""
    records = []
    for line in logs.splitlines():
        if not line.startswith(prefix + " "):
            continue
        parts = line.split(maxsplit=4)
        if len(parts) < 3 or parts[2] != f"{source}({port})":
            continue
        assert len(parts) == 5, "malformed selected server record"
        _, pid, _, state, message = parts
        assert pid.isdecimal() and len(state) == 5, "malformed selected server identity"
        level, _, detail = message.partition(":")
        detail = detail.strip()
        if level == "LOG" and detail == f"connection received: host={source} port={port}":
            kind = "received"
        elif level == "LOG" and detail.startswith(
            f'connection authenticated: identity="{login}" method=scram-sha-256 ',
        ):
            kind = "authenticated"
        elif level == "LOG" and (
            detail == f"connection authorized: user={login} database={database}"
            or detail.startswith(f"connection authorized: user={login} database={database} ")
        ):
            # PG16 logs authorization before InitializeSessionUserId checks
            # rolcanlogin. This is not ReadyForQuery or SQL admission.
            kind = "authorization-log"
        elif level == "FATAL" and detail == f'role "{login}" is not permitted to log in':
            kind = "login-denied"
        elif (level == "LOG" and state == "08006"
              and detail == "could not receive data from client: Connection reset by peer"):
            kind = "peer-reset"
        elif (level == "LOG" and state == "08P01"
              and detail == "could not accept SSL connection: EOF detected"):
            kind = "pre-auth-tls-eof"
        else:
            # Keep unknown or wrong-role evidence without retaining raw text.
            kind = "unclassified"
        records.append((int(pid), state, kind, sha256(line.encode("utf-8")).hexdigest()))
    return records


def _check_server_startup(records, *, outcome, complete):
    """Check an exact ordered same-backend prefix or complete startup sequence."""
    expected = {
        "dead": [("00000", "received")],
        "allowed": [("00000", "received"), ("00000", "authenticated"),
                    ("00000", "authorization-log")],
        "denied": [("00000", "received"), ("00000", "authenticated"),
                   ("00000", "authorization-log"), ("28000", "login-denied")],
    }[outcome]
    sequences = [expected]
    if outcome == "allowed":
        # Only the separately proven SQL-ready control, after worker and relay
        # exit, may end with this precise transport diagnostic.
        sequences.append([*expected, ("08006", "peer-reset")])
    if outcome == "dead":
        # Caller has proven the exact retired peer/relay terminal boundary.
        # TLS EOF before authentication is distinct from NOLOGIN denial.
        sequences.append([*expected, ("08P01", "pre-auth-tls-eof")])
    assert len({pid for pid, _, _, _ in records}) <= 1, records
    actual = [(state, kind) for _, state, kind, _ in records]
    assert any(actual == (sequence if complete else sequence[:len(actual)])
               for sequence in sequences), ("unexpected startup sequence", records)


def _server_log_snapshot(stdout, stderr, prefix, source, port, login, database, marker=None):
    """Select one Docker stream, and wait for its post-exit server log marker."""
    selected = []
    markers = []
    for stream in (stdout, stderr):
        lines = stream.splitlines()
        records = _server_attempt_records(stream, prefix, source, port, login, database)
        positions = [
            i for i, line in enumerate(lines)
            if marker is not None and line.startswith(prefix + " ")
            and line.partition(" LOG:")[2].strip() == marker
        ]
        assert len(positions) <= 1, "duplicate server log marker"
        if positions:
            assert not _server_attempt_records(
                "\n".join(lines[positions[0] + 1:]), prefix, source, port, login, database,
            ), "selected record after server log marker"
        selected.append(records)
        markers.append(bool(positions))
    assert not (selected[0] and selected[1]), "split server evidence stream"
    assert sum(markers) <= 1, "split server log marker"
    if any(markers):
        index = markers.index(True)
        assert not selected[1 - index], "server log marker on wrong stream"
    return selected[0] or selected[1], any(markers)


def _check_server_log_config(config):
    """Require blocking delivery and no configured rotation (including inherited options)."""
    # Moby enables rotation only when max-size is present and rejects nonpositive
    # explicit values. Absence is the unlimited setting; inspect the merged config.
    assert config == {
        "Type": "json-file",
        "Config": {"mode": "blocking", "max-file": "1"},
    }, "server evidence requires pinned blocking, non-rotating json-file logs"


@contextmanager
def _server_connection_evidence(upstream, container, *, enabled):
    """Pin connection logs on the disposable server and restore fixture settings."""
    if not enabled:
        yield None
        return
    import psycopg
    from psycopg import sql

    prefix = "gasha_ci_conn_" + uuid4().hex
    settings = {"log_connections": "on", "log_line_prefix": prefix + " %p %r %e "}
    previous = {}
    changed = []
    # On this disposable non-TTY service, PostgreSQL emits directly to the
    # container stderr pipe (no asynchronous PostgreSQL logging collector).
    assert _docker("inspect", "--format", "{{.Config.Tty}}", container) == "false"
    _check_server_log_config(json.loads(
        _docker("inspect", "--format", "{{json .HostConfig.LogConfig}}", container),
    ))
    assert upstream.execute("SHOW logging_collector").fetchone() == ("off",)
    assert upstream.execute("SHOW log_destination").fetchone() == ("stderr",)

    def wait_settings(expected):
        deadline = monotonic() + 5
        while True:
            with psycopg.connect(intents.alerts.DSN, autocommit=True) as probe:
                actual = {name: probe.execute(sql.SQL("SHOW {}").format(
                    sql.Identifier(name),
                )).fetchone()[0] for name in expected}
                assert probe.execute("SHOW log_hostname").fetchone() == ("off",)
            if actual == expected:
                return
            assert monotonic() < deadline, "server evidence settings did not converge"
            sleep(0.05)

    def observe(source, port, login, *, denied, admitted_pid=None):
        assert not denied or admitted_pid is None
        outcome = "denied" if denied else ("allowed" if admitted_pid is not None else "dead")

        def read_records(marker=None):
            result = subprocess.run(
                ["docker", "logs", container], check=True, capture_output=True,
                text=True, timeout=5,
            )
            return _server_log_snapshot(
                result.stdout, result.stderr, prefix, source, port, login,
                upstream.info.dbname, marker,
            )

        deadline = monotonic() + 8
        previous_records = []
        while True:
            records, _ = read_records()
            assert records[:len(previous_records)] == previous_records, records
            previous_records = records
            _check_server_startup(records, outcome=outcome, complete=False)
            if records:
                pid = records[0][0]
                assert admitted_pid is None or pid == admitted_pid
                gone = subprocess.run(
                    ["docker", "exec", container, "test", "!", "-d", f"/proc/{pid}"],
                    check=False, capture_output=True, timeout=5,
                )
                assert gone.returncode in (0, 1)
                if gone.returncode == 0:
                    # Once the exact backend exits, emit a unique server LOG
                    # record to the same stderr pipe. The Docker json-file
                    # reader must have consumed preceding pipe writes before
                    # the marker is visible. Process exit alone is insufficient.
                    marker = "gasha_ci_log_barrier_" + uuid4().hex
                    upstream.execute(sql.SQL("DO $$ BEGIN RAISE LOG {}; END $$").format(
                        sql.Literal(marker),
                    ))
                    while True:
                        final, flushed = read_records(marker)
                        assert final[:len(previous_records)] == previous_records, final
                        _check_server_startup(final, outcome=outcome, complete=False)
                        previous_records = final
                        if flushed:
                            break
                        assert monotonic() < deadline, "missing server log barrier"
                        sleep(0.05)
                    # No acceptance on a truncated sequence, even after marker.
                    if flushed:
                        _check_server_startup(final, outcome=outcome, complete=True)
                        if admitted_pid is not None:
                            # Real SQL-ready connection, already proven by the
                            # caller's query and active tuple, then closed.
                            with pytest.raises(AssertionError, match="unexpected startup sequence"):
                                _check_server_startup(final, outcome="denied", complete=True)
                        assert upstream.execute(
                            "SELECT count(*) FROM pg_stat_activity "
                            "WHERE client_addr = %s::inet AND client_port = %s",
                            (source, port),
                        ).fetchone() == (0,)
                        print("synthetic server connection outcome:", {
                            "port": port, "backend_pid": pid, "records": final,
                            "expected": outcome,
                        })
                        return
            assert monotonic() < deadline, "missing terminal server evidence"
            sleep(0.05)

    try:
        for name, value in settings.items():
            active = upstream.execute(sql.SQL("SHOW {}").format(
                sql.Identifier(name),
            )).fetchone()[0]
            auto = upstream.execute(
                "SELECT setting FROM pg_file_settings WHERE name = %s "
                "AND sourcefile LIKE '%%/postgresql.auto.conf' ORDER BY seqno", (name,),
            ).fetchall()
            assert len(auto) <= 1
            previous[name] = (active, auto[0][0] if auto else None)
            upstream.execute(sql.SQL("ALTER SYSTEM SET {} = {}").format(
                sql.Identifier(name), sql.Literal(value),
            ))
            changed.append(name)
        assert upstream.execute("SELECT pg_reload_conf()").fetchone() == (True,)
        wait_settings(settings)
        yield observe
    finally:
        for name in reversed(changed):
            prior = previous[name][1]
            if prior is None:
                statement = sql.SQL("ALTER SYSTEM RESET {}").format(sql.Identifier(name))
            else:
                statement = sql.SQL("ALTER SYSTEM SET {} = {}").format(
                    sql.Identifier(name), sql.Literal(prior),
                )
            upstream.execute(statement)
        if changed:
            assert upstream.execute("SELECT pg_reload_conf()").fetchone() == (True,)
            wait_settings({name: previous[name][0] for name in changed})


_GATE = """
import json, os, socket, struct, sys
from pathlib import Path
from time import monotonic, sleep
sys.path.insert(0, sys.argv[1])
from shadow_protected_admission import AdmissionManifest, connect_witness
import shadow_physical_admission as admission
p = Path(sys.argv[2])
m = AdmissionManifest.parse((p / "manifest.json").read_bytes())

# Test-only observation at the admitted socket boundary: no startup bytes,
# credentials or admission-policy changes.
original_serve = admission._serve
original_peer_identity = admission._peer_identity
original_relay = admission._relay
original_disconnected = admission._peer_disconnected
original_fsync = os.fsync
pending_pid = None
forced_attempt = None
cancel_attempt = None
accept_sequence = 0

def record(event, pid, port, **details):
    data = (json.dumps({"event": event, "pid": pid, "port": port, **details}) + "\\n").encode()
    fd = os.open(p / "admission-trace", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        assert os.write(fd, data) == len(data)
    finally:
        os.close(fd)

def traced_peer_identity(client):
    global pending_pid
    peer = original_peer_identity(client)
    if peer is not None:
        pid, uid, _ = peer
        if uid == m.worker_uid:
            pending_pid = pid
            record("accepted", pending_pid, 0)
        elif (p / "abort-before-connect").exists():
            record("drain-denied", pid, 0)
    return peer

# The retained-port fault case forces a real bind to a previously reserved,
# never-connected port. The production duplicate check and close are untouched.
# Observe the actual accepted socket's terminal close, not just its bind.
class TracedClient(socket.socket):
    def close(self):
        if self.fileno() == -1:
            return
        super().close()
        record(self.trace_kind + "-peer-closed", self.peer_pid, 0, attempt=self.attempt)

class TracedListener(socket.socket):
    def accept(self):
        global forced_attempt, cancel_attempt, accept_sequence
        client, address = super().accept()
        accept_sequence += 1
        forced_attempt = None
        cancel_attempt = None
        forced = (p / "force-retained-port").exists()
        cancelling = ((p / "cancel-before-reservation").exists()
                      or (p / "track-late-retirement").exists())
        if forced or cancelling:
            pid, uid, gid = struct.unpack(
                "iII", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
            )
            tracked = TracedClient(fileno=client.detach())
            tracked.peer_pid = pid
            tracked.attempt = accept_sequence
            tracked.trace_kind = "forced" if forced else "cancel"
            if forced:
                forced_attempt = (pid, accept_sequence)
            else:
                cancel_attempt = (pid, accept_sequence)
            record(tracked.trace_kind + "-peer-accepted", pid, 0,
                   attempt=accept_sequence, uid=uid, gid=gid)
            client = tracked
        return client, address

def traced_disconnected(client):
    if getattr(client, "trace_kind", None) != "cancel":
        return original_disconnected(client)
    record("cancel-check-paused", client.peer_pid, 0, attempt=client.attempt)
    deadline = monotonic() + 10
    while ((p / "cancel-before-reservation").exists()
           and not (p / "release-cancellation").exists()):
        if monotonic() >= deadline:
            raise TimeoutError("test cancellation barrier expired")
        sleep(0.01)
    result = original_disconnected(client)
    record("cancelled-before-reservation" if result else "cancel-check-live",
           client.peer_pid, 0, attempt=client.attempt)
    return result

# Ordinary cases only observe bind; port selection is injected exclusively
# for the separate retained-port denial case.
class TracedUpstream(socket.socket):
    def bind(self, address):
        self.forced_attempt = forced_attempt
        self.cancel_attempt = cancel_attempt
        if self.cancel_attempt is not None:
            pid, attempt = self.cancel_attempt
            record("cancel-upstream-bind", pid, 0, attempt=attempt)
        if self.forced_attempt is not None:
            port = int((p / "force-retained-port").read_text())
            super().bind((address[0], port))
            pid, attempt = self.forced_attempt
            record("forced-bound", pid, 0, attempt=attempt, candidate_port=self.getsockname()[1])
            return
        super().bind(address)
        if ((p / "delay-reservation").exists()
                or (p / "abort-before-connect").exists()):
            port = self.getsockname()[1]
            reserved = {int(line) for line in (p / "journal").read_bytes().splitlines()[1:]}
            record("bound-reused" if port in reserved else "bound-new",
                   pending_pid, 0, candidate_port=port)

    def connect(self, address):
        if self.cancel_attempt is not None:
            pid, attempt = self.cancel_attempt
            record("cancel-upstream-connect", pid, 0, attempt=attempt)
        if self.forced_attempt is not None:
            pid, attempt = self.forced_attempt
            record("forced-upstream-connect", pid, 0, attempt=attempt)
        return super().connect(address)

class AdmissionSocketView:
    def __getattr__(self, name):
        return getattr(socket, name)

    def socket(self, family, kind):
        if family == socket.AF_INET and kind == socket.SOCK_STREAM:
            return TracedUpstream(family, kind)
        if family == socket.AF_UNIX and kind == socket.SOCK_STREAM:
            return TracedListener(family, kind)
        return socket.socket(family, kind)

admission.socket = AdmissionSocketView()

def attempt_details(client):
    if getattr(client, "trace_kind", None) == "cancel":
        return {"attempt": client.attempt}
    return {}

def traced_relay(client, upstream, deadline):
    pid, _, _ = struct.unpack(
        "iII", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
    )
    record("connected", pid, upstream.getsockname()[1], **attempt_details(client))
    return original_relay(client, upstream, deadline)

def traced_serve(client, upstream, target, lifetime):
    pid, _, _ = struct.unpack(
        "iII", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
    )
    port = upstream.getsockname()[1]
    details = attempt_details(client)
    record("start", pid, port, **details)
    try:
        # Hold a durable reservation before any upstream SYN.
        if (p / "hold-reserved-abort").exists():
            with client, upstream:
                record("reserved-abort-paused", pid, port, **details)
                deadline = monotonic() + 10
                while not (p / "release-reserved-abort").exists():
                    if monotonic() >= deadline:
                        raise TimeoutError("test reserved abort barrier expired")
                    sleep(0.01)
                record("aborted-before-connect", pid, port, **details)
            return
        # Test-only injection after durable reservation, before upstream SYN.
        if (p / "abort-before-connect").exists():
            with client, upstream:
                record("aborted-before-connect", pid, port)
            return
        original_serve(client, upstream, target, lifetime)
    finally:
        record("end", pid, port, **details)

def crash_barrier():
    # The parent must kill this gateway while the selected boundary is held.
    deadline = monotonic() + 20
    while monotonic() < deadline:
        sleep(0.02)
    raise TimeoutError("test crash barrier expired")

def traced_fsync(fd):
    original_fsync(fd)
    if (p / "crash-after-journal-sync").exists():
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) == (m.journal_device, m.journal_inode):
            record("journal-synced", pending_pid, 0)
            crash_barrier()

os.fsync = traced_fsync
admission._serve = traced_serve
admission._peer_identity = traced_peer_identity
admission._relay = traced_relay
admission._peer_disconnected = traced_disconnected
run = admission.run
with connect_witness(m, (p / "witness.crt").read_bytes(),
                     (p / "witness.password").read_bytes()) as (w, attempt_writer):
    original_append = w.append
    late_mode = p / "late-commit-mode"
    if late_mode.exists():
        # Disposable fault injection only. Keep the production 3s timeouts
        # intact for the normal control, then test loss of that protection.
        if late_mode.read_text() == "fault":
            attempt_writer._db.execute("SET statement_timeout = 0")
            attempt_writer._db.execute("SET lock_timeout = 0")
        (p / "late-commit-settings").write_text(json.dumps([
            attempt_writer._db.info.backend_pid,
            attempt_writer._db.execute("SHOW statement_timeout").fetchone()[0],
            attempt_writer._db.execute("SHOW lock_timeout").fetchone()[0],
            attempt_writer._db.execute("SHOW client_connection_check_interval").fetchone()[0],
        ]))

    def traced_append(state, reservation, count):
        port = int(reservation)
        details = {"attempt": cancel_attempt[1]} if cancel_attempt is not None else {}
        # Retain the deliberate late-disconnect case on the reserved path:
        # the cancellation observation has already returned live.
        if (p / "delay-admission").exists():
            record("paused", pending_pid, 0)
            deadline = monotonic() + 10
            while (p / "delay-admission").exists():
                if monotonic() >= deadline:
                    raise TimeoutError("test admission barrier expired")
                sleep(0.01)
        # Pause after the kernel bind and duplicate-port check, before the
        # actual witness append. A peer-identity pause alone cannot guarantee
        # a unique source port will be selected.
        if (p / "delay-reservation").exists():
            record("reservation-paused", pending_pid, 0, candidate_port=port, **details)
            deadline = monotonic() + 10
            while (p / "delay-reservation").exists():
                if monotonic() >= deadline:
                    raise TimeoutError("test reservation barrier expired")
                sleep(0.01)
        record("reserve-start", pending_pid, port, **details)
        original_append(state, reservation, count)
        record("reserve-committed", pending_pid, port, **details)
        if (p / "crash-after-witness").exists():
            crash_barrier()

    w.append = traced_append
    original_probe = attempt_writer.check_owner
    original_event = attempt_writer.append_event

    def stalled_witness_call():
        # Test only: a real query that deliberately outlives the production
        # timer. Disable the server statement timeout solely on this fixture
        # session; no change to protected launcher or database grants.
        attempt_writer._db.execute("SET statement_timeout = 0")
        attempt_writer._db.execute("SELECT pg_sleep(30)")

    def traced_probe():
        if (p / "stall-owner-probe").exists():
            stalled_witness_call()
        original_probe()

    def traced_event(*args):
        if (p / "stall-owner-append").exists():
            stalled_witness_call()
        original_event(*args)
        if (p / "hold-committed-event-ack").exists():
            # Test-only: the real autocommit write has completed, but the
            # admission owner has not received its writer-level acknowledgement.
            # A finite independent query lets the server retire without a kill.
            attempt_writer._db.execute("SET statement_timeout = 0")
            attempt_writer._db.execute("SELECT pg_sleep(7)")

    attempt_writer.check_owner = traced_probe
    attempt_writer.append_event = traced_event
    run(str(p / "socket" / ".s.PGSQL.15432"), (m.upstream_ip, m.upstream_port),
        m.capacity, p / "journal", m.installation, m.generation,
        m.journal_device, m.journal_inode, m.source_ip, 30,
        witness=w, worker_uid=m.worker_uid,
        attempt_writer=None if (p / "legacy-diagnostic").exists() else attempt_writer)
"""


_WORKER = """
import os, socket, sys
from pathlib import Path
import psycopg
sys.path.insert(0, sys.argv[1])
import shadow_worker_transport as transport
p = Path(sys.argv[1])
assert os.getuid() == int(sys.argv[2])
assert {name for _, name in socket.if_nameindex()} == {"lo"}
for address in (sys.argv[3], sys.argv[4]):
    try:
        with socket.create_connection((address, 5432), timeout=1):
            raise AssertionError("worker reached direct PostgreSQL route")
    except OSError:
        pass
transport._GATEWAY_DIR = p / "socket"
connected = False
try:
    with transport.open_worker_route(transport.WorkerGatewayRoute(15432, os.getuid())) as port:
        with psycopg.connect(host="localhost", hostaddr="127.0.0.1", port=port,
            dbname=sys.argv[5], user=sys.argv[6], password=sys.stdin.readline().strip(),
            sslmode="verify-full", sslrootcert=str(p / "upstream.crt"),
            sslcertmode="disable", require_auth="scram-sha-256",
            channel_binding="require", gssencmode="disable", connect_timeout=5,
            autocommit=True) as db:
            connected = True
            row = db.execute("SELECT session_user, "
                "(SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid())").fetchone()
            assert row == (sys.argv[6], True)
            if sys.argv[7] == "allowed-observed":
                print(db.info.backend_pid, os.getpid(), flush=True)
            else:
                print(db.info.backend_pid, flush=True)
            sys.stdin.readline()
except psycopg.OperationalError as exc:
    if sys.argv[7] == "revoked":
        # A broken relay, exhausted journal or SQL failure after admission
        # cannot satisfy this startup-denial assertion.
        assert not connected
        assert f'role "{sys.argv[6]}" is not permitted to log in' in str(exc)
        assert exc.sqlstate in (None, "28000")
    elif sys.argv[7] != "denied":
        raise
    if sys.argv[7] == "revoked":
        print("denied", os.getpid(), flush=True)
    else:
        print("denied", flush=True)
"""


_DELIVERY = """
import json, sys
from datetime import datetime
from hashlib import sha256
from pathlib import Path
from uuid import UUID

p = Path(sys.argv[1])
sys.path.insert(0, str(p / "src"))
from gasha.cases import shadow_worker_transport as transport
from gasha.cases.evaluation_alerts import AlertPolicy
from gasha.cases.shadow_delivery_runtime import (
    MaterializerEndpoint, build_protected_shadow_delivery_runtime,
)
from gasha.postgres_evaluations import AlertIntentPolicy
from gasha.security.access import Capability, TrustedPrincipal

values = json.loads(sys.stdin.readline())
principal = TrustedPrincipal(
    subject=values["subject"], issuer=values["issuer"],
    credential_ref=values["credential_ref"], tenant_ids=frozenset({"tenant-a"}),
    capabilities=frozenset(Capability(v) for v in values["capabilities"]),
    expires_at=datetime.fromisoformat(values["expires_at"]),
)
transport._GATEWAY_DIR = p / "socket"
ca = p / "upstream.crt"
endpoint = MaterializerEndpoint(
    host="localhost", port=5432, database=values["database"],
    login=values["login"], ca_file=str(ca),
    ca_sha256=sha256(ca.read_bytes()).hexdigest(), password=values["password"],
)
policy = AlertIntentPolicy("tenant-a", AlertPolicy(
    "synthetic-alerts-v1", 0.7, (("HIGH_DEVICE_SESSION_RISK", "ATO-02"),),
))
checkout = build_protected_shadow_delivery_runtime(
    policy, lambda: principal, endpoint=endpoint,
    gateway_route=transport.WorkerGatewayRoute(15432, int(sys.argv[2])),
    login=values["login"], schema=values["schema"],
    binding_id=UUID(values["binding"]), enabled=True,
)
assert checkout is not None
first = checkout.poll_once()
assert first is not None and checkout.poll_once() == first
print("deduplicated", flush=True)
"""


def _root(*args):
    return subprocess.check_output(["sudo", "-n", *map(str, args)], timeout=90)


# This fragment runs only in the disposable test wrapper/provider.  It
# contains no credentials and must never create or replace a marker inode.
_PID_MARKER_WRITER = """
def publish_fixture_pid(path, install, require_readonly):
    import os
    import stat
    if require_readonly:
        assert os.statvfs(install).f_flag & os.ST_RDONLY
        assert not os.statvfs(path).f_flag & os.ST_RDONLY
    fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        assert (info.st_uid, info.st_gid) == (os.getuid(), os.getgid())
        assert stat.S_IMODE(info.st_mode) == 0o644 and info.st_size == 0
        payload = str(os.getpid()).encode("ascii")
        assert os.write(fd, payload) == len(payload)
    finally:
        os.close(fd)
"""


# Test-only observation after the actual launcher termination call and actual
# worker relay Event.set. Do not replace the signal handler, relay loop or
# supervisor, and do not publish from a signal callback.
_STOP_MARKER_OBSERVER = """
import threading

original_wait = config["_wait_for_worker"]
def observed_wait(child, requested):
    terminate = child.terminate
    def observed_terminate():
        terminate()
        publish_fixture_pid(owner_relay_path, install_path, True)
    child.terminate = observed_terminate
    return original_wait(child, requested)

original_event = config["Event"]
def observed_event():
    event = original_event()
    set_event = event.set
    def observed_set():
        set_event()
        if threading.current_thread().name == "shadow-stop":
            assert event.is_set()
            publish_fixture_pid(worker_stop_path, install_path, True)
    event.set = observed_set
    return event

config["_wait_for_worker"] = observed_wait
config["Event"] = observed_event
"""


def _read_fixture_pid(path, uid, gid):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        assert (info.st_uid, info.st_gid) == (uid, gid)
        assert stat.S_IMODE(info.st_mode) == 0o644
        raw = os.read(fd, 32)
        if not raw:
            return None
        assert raw.isdigit() and 1 < int(raw) and str(int(raw)).encode() == raw
        assert not os.read(fd, 1)
        return int(raw)
    finally:
        os.close(fd)


@contextmanager
def _installed_service(repo, scratch, values, uid, gid, *, systemd=False, observe_reap=False,
                       queue_retirement=False):
    """Disposable owner-staged paths; exercise real launcher, worker and supervisor.

    The CI operator remains the fixture identity issuer. The base interpreter
    and OS are runner supplied, not a separately attested production install.
    """
    staged = Path(_root("mktemp", "-d", "/run/gasha-connected-service-XXXXXX").decode().strip())
    child = None
    unit_path = None
    unit_name = staged.name + ".service"
    runtime_name = staged.name + "-runtime"
    evidence = staged
    try:
        if systemd:
            # Separate writable evidence from the immutable install mount.
            # The worker can write its inode, never replace either marker.
            evidence = Path(_root(
                "mktemp", "-d", "/run/gasha-connected-pids-XXXXXX",
            ).decode().strip())
            _root("chmod", "0755", evidence)
        owner_pid = evidence / "owner.pid"
        worker_pid = evidence / "worker.pid"
        _root("chmod", "0755", staged)
        _root("install", "-d", "-m", "0711", staged / "run")
        _root("install", "-m", "0444", repo / "scripts/shadow_worker_service.py",
              staged / "service.py")
        _root("install", "-m", "0444", repo / "scripts/shadow_worker_namespace.sh",
              staged / "namespace.sh")
        _root(sys.executable, "-m", "venv", "--copies", "--without-pip", staged / "venv")
        interpreter = staged / "venv/bin/python"
        # setup-python can supply a shared libpython relative to its binary.
        # The copied interpreter must work with the namespace-cleared env.
        if sysconfig.get_config_var("Py_ENABLE_SHARED"):
            library = Path(sysconfig.get_config_var("LIBDIR"))
            soname = sysconfig.get_config_var("INSTSONAME")
            source = library / soname
            if not source.is_file():
                source = library / sysconfig.get_config_var("LDLIBRARY")
            _root("cp", "-L", source, staged / "venv/lib" / soname)
        packages = staged / "venv/lib" / f"python{sys.version_info.major}.{sys.version_info.minor}"
        packages = packages / "site-packages"
        _root("cp", "-a", str(Path(sysconfig.get_paths()["purelib"])) + "/.", packages)
        # Do not import the runner-writable editable checkout through a .pth.
        _root("find", packages, "-maxdepth", "1", "-name", "*.pth", "-delete")
        _root("cp", "-a", repo / "src/gasha", packages)
        _root("chown", "-R", "0:0", staged)
        _root("chmod", "-R", "go-w", staged)
        _root("install", "-o", uid, "-g", gid, "-m", "0644", "/dev/null", worker_pid)
        _root("install", "-m", "0644", "/dev/null", owner_pid)
        owner_relay = evidence / "owner.relay"
        worker_stop = evidence / "worker.stop"
        reap_repeat = evidence / "worker.reap-repeat"
        assert not observe_reap or systemd
        if observe_reap:
            _root("install", "-o", uid, "-g", gid, "-m", "0644", "/dev/null", reap_repeat)
        if systemd:
            _root("install", "-m", "0644", "/dev/null", owner_relay)
            _root("install", "-o", uid, "-g", gid, "-m", "0644", "/dev/null", worker_stop)

        entry = staged / "entry.py"
        marker = staged / "enabled"
        provider = staged / "provider.py"
        ca = scratch / "upstream.crt"
        config = {
            "_ENTRY": entry, "_NAMESPACE": staged / "namespace.sh",
            "_PYTHON": interpreter, "_RUN": Path("/run") / runtime_name if systemd else staged / "run",
            "_MARKER": marker, "_PROVIDER": provider,
        }
        # Same real service main in both parent and child. Only disposable
        # path and numeric identity configuration are replaced, not admission.
        wrapper = (
            "import os, runpy, sys\nfrom pathlib import Path\n"
            + _PID_MARKER_WRITER
            + f"main = runpy.run_path({str(staged / 'service.py')!r})['main']\n"
            "config = main.__globals__\n"
            + "".join(f"config[{key!r}] = Path({str(value)!r})\n"
                      for key, value in config.items())
            + f"config['_identity'] = lambda: ({uid}, {gid})\n"
            + f"if not sys.argv[1:] and Path({str(marker)!r}).exists():\n"
            + f"    publish_fixture_pid({str(owner_pid)!r}, {str(staged)!r}, {systemd!r})\n"
            + (
                f"install_path = {str(staged)!r}\n"
                f"owner_relay_path = {str(owner_relay)!r}\n"
                f"worker_stop_path = {str(worker_stop)!r}\n"
                + _STOP_MARKER_OBSERVER if systemd else ""
            )
            + "sys.exit(main())\n"
        )
        # Generated fictional credentials exist only in a private temporary
        # source and the root-private installed provider, never argv or logs.
        adapter = """
import os
from datetime import datetime
from pathlib import Path
from uuid import UUID
from gasha.cases import shadow_worker_transport as transport
from gasha.cases.evaluation_alerts import AlertPolicy
from gasha.cases.shadow_delivery_runtime import MaterializerEndpoint
from gasha.postgres_evaluations import AlertIntentPolicy
from gasha.security.access import Capability, TrustedPrincipal

def configuration():
    principal = TrustedPrincipal(
        subject=values["subject"], issuer=values["issuer"],
        credential_ref=values["credential_ref"], tenant_ids=frozenset({"tenant-a"}),
        capabilities=frozenset(Capability(v) for v in values["capabilities"]),
        expires_at=datetime.fromisoformat(values["expires_at"]),
    )
    transport._GATEWAY_DIR = Path(socket_dir)
    endpoint = MaterializerEndpoint(
        host="localhost", port=5432, database=values["database"],
        login=values["login"], ca_file=ca_file, ca_sha256=ca_digest,
        password=values["password"],
    )
    policy = AlertIntentPolicy("tenant-a", AlertPolicy(
        "synthetic-alerts-v1", 0.7, (("HIGH_DEVICE_SESSION_RISK", "ATO-02"),),
    ))
    publish_fixture_pid(pid_file, install_path, require_readonly)
    if queue_retirement:
        start_retirement_peer()
    return dict(policy=policy, credential=lambda: principal, endpoint=endpoint,
                gateway_route=transport.WorkerGatewayRoute(15432, os.getuid()),
                login=values["login"], schema=values["schema"],
                binding_id=UUID(values["binding"]))
"""
        adapter += _PID_MARKER_WRITER + (
            f"\nvalues = {values!r}\n"
            f"install_path = {str(staged)!r}\nrequire_readonly = {systemd!r}\n"
            f"socket_dir = {str(scratch / 'socket')!r}\n"
            f"ca_file = {str(ca)!r}\nca_digest = {sha256(ca.read_bytes()).hexdigest()!r}\n"
            f"pid_file = {str(worker_pid)!r}\n"
            f"queue_retirement = {queue_retirement!r}\n"
        )
        if queue_retirement:
            adapter += f"\nqueue_request = {str(scratch / 'queue-retirement-peer')!r}\n" + (
                f"queue_ready = {str(scratch / 'queued-retirement-pid')!r}\n"
            ) + """
# Only the disposable provider creates this extra peer. It is a real socket
# from the installed worker process, not a synthetic kernel PID or DB login.
def start_retirement_peer():
    import socket
    from threading import Event, Thread
    from time import monotonic, sleep

    def queued():
        deadline = monotonic() + 30
        while not Path(queue_request).exists():
            if monotonic() >= deadline:
                raise TimeoutError("retirement queue request missing")
            sleep(0.02)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
            peer.settimeout(5)
            peer.connect(str(Path(socket_dir) / ".s.PGSQL.15432"))
            publish_fixture_pid(queue_ready, install_path, False)
            # Hold the peer in the real listen backlog until process death.
            Event().wait(15)

    Thread(target=queued, daemon=True).start()
"""
        if observe_reap:
            adapter += f"\nreap_repeat_path = {str(reap_repeat)!r}\n" + """
# Observe committed reap calls; never substitute a recovery result.
from gasha.cases.shadow_materializer_checkout import DedicatedMaterializerCheckout
original_reap = DedicatedMaterializerCheckout.reap_once
reap_seen = False
repeat_seen = False
def observed_reap(self):
    global reap_seen, repeat_seen
    result = original_reap(self)
    if result is True:
        assert not reap_seen
        reap_seen = True
    elif result is False and reap_seen and not repeat_seen:
        publish_fixture_pid(reap_repeat_path, install_path, True)
        repeat_seen = True
    return result
DedicatedMaterializerCheckout.reap_once = observed_reap
"""
        for destination, contents, mode in (
            (entry, wrapper, "0444"), (provider, adapter, "0400"),
        ):
            with NamedTemporaryFile(mode="w", dir=scratch) as source:
                source.write(contents)
                source.flush()
                _root("install", "-m", mode, source.name, destination)

        command = [str(interpreter), "-I", "-S", str(entry)]
        before = (scratch / "journal").read_bytes()
        _root(*command)  # Default off even with a provisioned private adapter.
        assert worker_pid.read_text() == ""
        with NamedTemporaryFile(mode="w", dir=scratch) as activation:
            activation.write("synthetic-shadow-v1\n")
            activation.flush()
            _root("install", "-m", "0444", activation.name, marker)
        unauthorized = subprocess.run(
            ["sudo", "-n", "setpriv", f"--reuid={uid}", f"--regid={gid}",
             "--clear-groups", "--no-new-privs", *command, "--worker"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=10, check=False,
        )
        assert unauthorized.returncode == 78
        assert worker_pid.read_text() == ""
        assert (scratch / "journal").read_bytes() == before
        if systemd:
            # Preserve the actual service's stop/cgroup and sandbox directives;
            # change only disposable install, marker and runtime paths.
            template = (repo / "deploy/systemd/gasha-shadow-worker.service").read_text()
            for original, replacement in (
                ("ConditionPathExists=/etc/gasha/shadow-worker/synthetic-enabled",
                 f"ConditionPathExists={marker}"),
                ("ExecStart=/usr/bin/python3 -I -S /opt/gasha-shadow/scripts/shadow_worker_service.py",
                 "ExecStart=" + " ".join(command)),
                ("RuntimeDirectory=gasha-shadow-worker", f"RuntimeDirectory={runtime_name}"),
                ("ReadOnlyPaths=/opt/gasha-shadow", f"ReadOnlyPaths={staged}"),
            ):
                assert template.count(original) == 1
                template = template.replace(original, replacement)
            unit_path = Path("/run/systemd/system") / unit_name
            with NamedTemporaryFile(mode="w", dir=scratch) as unit_source:
                unit_source.write(template)
                unit_source.flush()
                _root("install", "-m", "0644", unit_source.name, unit_path)
            _root("systemctl", "daemon-reload")
            assert _read_fixture_pid(owner_pid, 0, 0) is None
            assert _read_fixture_pid(worker_pid, uid, gid) is None
            _root("systemctl", "start", unit_name)
            yield unit_name, owner_pid, worker_pid
            return
        child = subprocess.Popen(
            ["sudo", "-n", *command], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        yield child, owner_pid, worker_pid
    except Exception:
        if unit_path is not None:
            # Allowlisted, structured status only; never dump the provider,
            # raw process environment, command output or credential-bearing logs.
            for prop in (
                "ActiveState", "SubState", "Result", "ExecMainCode",
                "ExecMainStatus", "MainPID", "InvocationID",
            ):
                try:
                    print(f"synthetic systemd failure {prop}={_unit_property(unit_name, prop)}")
                except (OSError, subprocess.SubprocessError):
                    print(f"synthetic systemd failure {prop}=unavailable")
            print("synthetic systemd marker bytes:", owner_pid.stat().st_size,
                  worker_pid.stat().st_size)
        raise
    finally:
        if unit_path is not None:
            try:
                _root("systemctl", "stop", unit_name)
            finally:
                _root("rm", "-f", "--", unit_path)
                _root("systemctl", "daemon-reload")
        if child is not None and child.poll() is None:
            if owner_pid.read_text().isdecimal():
                _root("kill", "-KILL", int(owner_pid.read_text()))
            else:
                child.terminate()
            child.wait(timeout=10)
        _root("rm", "-rf", "--", staged)
        if evidence != staged:
            _root("rm", "-rf", "--", evidence)


@contextmanager
def _scoped_revocation_operator(outbox, upstream, binding):
    """Use the existing watchdog API with an independent restricted login."""
    import psycopg
    from psycopg import sql

    role = "gasha_connected_watch_" + uuid4().hex[:12]
    password = uuid4().hex
    ident = sql.Identifier(role)
    upstream.execute(sql.SQL(
        "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
        "NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD {}"
    ).format(ident, sql.Literal(password)))
    try:
        with intents.alerts.connect(outbox) as admin:
            admin.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(
                sql.Identifier(outbox), ident,
            ))
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION shadow_run_scoped_watchdog(uuid,integer) TO {}"
            ).format(ident))
            admin.execute(
                "INSERT INTO shadow_watchdog_operator_scope "
                "(operator_oid, binding_id, max_age_seconds) VALUES (%s::regrole::oid, %s, 30)",
                (role, binding),
            )
        with psycopg.connect(
            intents.alerts.DSN, user=role, password=password, autocommit=True,
        ) as operator:
            operator.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(outbox)))
            yield operator
    finally:
        with intents.alerts.connect(outbox) as admin:
            admin.execute(
                "DELETE FROM shadow_watchdog_operator_scope WHERE operator_oid = %s::regrole::oid",
                (role,),
            )
        upstream.execute(sql.SQL("DROP OWNED BY {}").format(ident))
        upstream.execute(sql.SQL("DROP ROLE {}").format(ident))


def _revoke_active_worker(upstream, operator, login, binding, foreign_binding, active_pids):
    """Fence first, then signal through the existing scoped server operation."""
    from psycopg import sql
    from psycopg.errors import InsufficientPrivilege

    scoped = "SELECT * FROM shadow_run_scoped_watchdog(%s, %s)"
    with pytest.raises(InsufficientPrivilege):
        operator.execute(scoped, (foreign_binding, 30))
    with pytest.raises(InsufficientPrivilege):
        operator.execute(scoped, (binding, 1))
    with pytest.raises(InsufficientPrivilege):
        operator.execute("SELECT pg_terminate_backend(%s)", (active_pids[0],))
    started = monotonic()
    upstream.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(login)))
    assert upstream.execute(
        "SELECT rolcanlogin FROM pg_roles WHERE rolname = %s", (login,),
    ).fetchone() == (False,)
    terminated = operator.execute(scoped, (binding, 30)).fetchall()
    assert set(active_pids) <= {pid for pid, success in terminated if success}
    while upstream.execute(
        "SELECT count(*) FROM pg_stat_activity WHERE usename = %s", (login,),
    ).fetchone() != (0,):
        assert monotonic() - started < 5, "fenced worker sessions did not drain"
        sleep(0.05)
    assert monotonic() - started < 5
    assert operator.execute(scoped, (binding, 30)).fetchall() == []


def _exercise_installed_service(
    repo, scratch, values, uid, gid, outbox, upstream, login, *, revocation=None,
):
    with _installed_service(repo, scratch, values, uid, gid) as (parent, owner, worker):
        deadline = monotonic() + 20
        while True:
            with intents.alerts.connect(outbox) as check:
                if intents.count(check, "shadow_delivery_receipts") == 2:
                    break
            assert parent.poll() is None and monotonic() < deadline, "installed delivery failed"
            sleep(0.05)
        assert owner.read_text().isdecimal() and worker.read_text().isdecimal()
        pidfd = os.pidfd_open(int(worker.read_text()))
        try:
            # Hold a real DB lock to observe an in-flight supervisor session,
            # then kill the actual owner launcher, not the sudo wrapper.
            with intents.alerts.connect(outbox) as blocker:
                blocker.execute("LOCK TABLE shadow_alert_delivery IN ACCESS EXCLUSIVE MODE")
                deadline = monotonic() + 4
                while True:
                    active = upstream.execute(
                        "SELECT pid FROM pg_stat_activity WHERE usename = %s "
                        "AND wait_event_type = 'Lock'", (login,),
                    ).fetchall()
                    if active:
                        assert len(active) <= 2
                        break
                    assert parent.poll() is None and monotonic() < deadline
                    sleep(0.05)
                assert not select.select([pidfd], [], [], 0)[0]
                if revocation is not None:
                    operator, binding, foreign_binding = revocation
                    _revoke_active_worker(
                        upstream, operator, login, binding, foreign_binding,
                        [row[0] for row in active],
                    )
                _root("kill", "-KILL", int(owner.read_text()))
                assert parent.wait(timeout=10) != 0
                assert select.select([pidfd], [], [], 5)[0], "installed worker survived owner"
            # Actual server sessions must disappear; this is NOT authority to
            # recycle the journal slots or a bound on credential revocation.
            deadline = monotonic() + 10
            while upstream.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE usename = %s", (login,),
            ).fetchone() != (0,):
                assert monotonic() < deadline
                sleep(0.05)
        finally:
            os.close(pidfd)
        return int(worker.read_text())


def _unit_property(unit, name):
    return _root("systemctl", "show", "--value", "--property", name, unit).decode().strip()


@contextmanager
def _connected_scratch(systemd):
    # PrivateTmp hides the runner's /tmp. Stage the fixture under /run
    # instead of weakening the service's sandbox directives.
    if not systemd:
        with TemporaryDirectory(prefix="gasha-connected-", dir="/tmp") as scratch:
            yield scratch
        return
    scratch = _root("mktemp", "-d", "/run/gasha-connected-data-XXXXXX").decode().strip()
    try:
        _root("chown", f"{os.getuid()}:{os.getgid()}", scratch)
        yield scratch
    finally:
        _root("rm", "-rf", "--", scratch)


def _exercise_systemd_graceful_service(
    repo, scratch, values, uid, gid, outbox, upstream, login, *, forced=False,
    parent_loss=False, final_attempt=False, binding=None, prior_claim=None,
):
    """Actual installed stop or loss during a qualified PostgreSQL effect."""
    assert not (forced and parent_loss)
    assert not final_attempt or (parent_loss and binding is not None and prior_claim is not None)
    interrupted = forced or parent_loss
    attempt = 3 if final_attempt else 1
    def wait_receipts(expected):
        deadline = monotonic() + 20
        while True:
            with intents.alerts.connect(outbox) as check:
                if intents.count(check, "shadow_delivery_receipts") == expected:
                    return
            assert monotonic() < deadline, "qualified delivery did not commit"
            sleep(0.05)

    def foreign_rows():
        with intents.alerts.connect(outbox) as check:
            return check.execute(
                "SELECT to_jsonb(d) AS row FROM shadow_alert_delivery d "
                "WHERE tenant_id = 'tenant-b' ORDER BY to_jsonb(d)::text"
            ).fetchall()

    foreign_before = foreign_rows()
    assert len(foreign_before) == 1
    with intents.alerts.connect(outbox) as blocker:
        # SHARE permits reads and claim, but blocks the atomic audit insert.
        blocker.execute("LOCK TABLE security_audit_events IN SHARE MODE")
        blocker_pid = blocker.execute("SELECT pg_backend_pid() AS pid").fetchone()["pid"]
        with _installed_service(repo, scratch, values, uid, gid, systemd=True) as (
            unit, owner, worker,
        ):
            deadline = monotonic() + 20
            while True:
                blocked = upstream.execute(
                    "SELECT pid, backend_start FROM pg_stat_activity WHERE usename = %s "
                    "AND query LIKE '%%shadow_complete_claimed_alert%%' "
                    "AND %s = ANY(pg_blocking_pids(pid))", (login, blocker_pid),
                ).fetchall()
                owner_id = _read_fixture_pid(owner, 0, 0)
                worker_id = _read_fixture_pid(worker, uid, gid)
                if blocked and owner_id is not None and worker_id is not None:
                    break
                assert _unit_property(unit, "ActiveState") == "active"
                assert monotonic() < deadline, "no qualified effect blocked on audit insert"
                sleep(0.05)
            assert len(blocked) == 1
            with intents.alerts.connect(outbox) as check:
                assert intents.count(check, "shadow_delivery_receipts") == 0
                assert intents.count(check, "evaluation_alerts") == 0
                assert intents.count(check, "analyst_case_events") == 0
                claimed = check.execute(
                    "SELECT event_id, lease_token FROM shadow_alert_delivery "
                    "WHERE tenant_id = 'tenant-a' AND state = 'pending' "
                    "AND lease_token IS NOT NULL AND attempts = %s", (attempt,),
                ).fetchall()
                assert len(claimed) == 1
                if final_attempt:
                    assert claimed[0]["event_id"] == prior_claim["event_id"]
                    assert claimed[0]["lease_token"] != prior_claim["lease_token"]
                untouched = check.execute(
                    "SELECT to_jsonb(d) AS row FROM shadow_alert_delivery d "
                    "WHERE tenant_id = 'tenant-a' AND state = 'pending' "
                    "AND attempts = 0 AND lease_token IS NULL"
                ).fetchall()
                assert len(untouched) == 1
            owner_relay = owner.with_name("owner.relay")
            worker_stop = worker.with_name("worker.stop")
            assert _read_fixture_pid(owner_relay, 0, 0) is None
            assert _read_fixture_pid(worker_stop, uid, gid) is None
            assert owner_id is not None and worker_id is not None
            assert owner_id != worker_id
            assert int(_unit_property(unit, "MainPID")) == owner_id
            invocation = _unit_property(unit, "InvocationID")
            assert len(invocation) == 32 and int(invocation, 16) != 0
            assert _unit_property(unit, "KillMode") == "mixed"
            assert _unit_property(unit, "TimeoutStopUSec") == "45s"
            owner_fd = os.pidfd_open(owner_id)
            worker_fd = os.pidfd_open(worker_id)
            try:
                assert not select.select([owner_fd, worker_fd], [], [], 0)[0]
                status = dict(
                    line.split(":", 1) for line in
                    _root("cat", f"/proc/{worker_id}/status").decode().splitlines()
                    if ":" in line
                )
                assert int(status["PPid"]) == owner_id
                assert list(map(int, status["Uid"].split())) == [uid] * 4
                assert list(map(int, status["Gid"].split())) == [gid] * 4
                cgroup = _unit_property(unit, "ControlGroup")
                assert cgroup.startswith("/") and cgroup.endswith("/" + unit)
                for pid in (owner_id, worker_id):
                    assert f"0::{cgroup}" in _root(
                        "cat", f"/proc/{pid}/cgroup",
                    ).decode().splitlines()
                assert _unit_property(unit, "InvocationID") == invocation
                assert not select.select([owner_fd, worker_fd], [], [], 0)[0]
                def worker_status():
                    return dict(
                        line.split(":", 1) for line in
                        _root("cat", f"/proc/{worker_id}/status").decode().splitlines()
                        if ":" in line
                    )

                if forced:
                    # Freeze the real admitted worker while the qualified SQL
                    # completion is blocked. This creates a non-cooperative
                    # process without extending production database timeouts.
                    _root("kill", "-STOP", worker_id)
                    deadline = monotonic() + 2
                    while worker_status()["State"].split()[0] != "T":
                        assert monotonic() < deadline
                        sleep(0.02)
                    assert upstream.execute(
                        "SELECT %s = ANY(pg_blocking_pids(%s))", (blocker_pid, blocked[0][0]),
                    ).fetchone() == (True,)
                lock = Path("/run") / (unit.removesuffix(".service") + "-runtime") / "owner.lock"

                # Check the original exclusion boundary before any signal.
                def assert_owner_lock():
                    lock_probe = subprocess.run(
                        ["sudo", "-n", "flock", "-n", "-E", "73", str(lock), "true"],
                        capture_output=True, timeout=5, check=False,
                    )
                    assert lock_probe.returncode == 73

                assert_owner_lock()
                if parent_loss:
                    # Kill the exact main process, not the unit/cgroup. systemd
                    # may also clean up the child; this proves installed
                    # containment, not exclusive attribution to PR_SET_PDEATHSIG.
                    assert upstream.execute(
                        "SELECT %s = ANY(pg_blocking_pids(%s))", (blocker_pid, blocked[0][0]),
                    ).fetchone() == (True,)
                    assert _unit_property(unit, "InvocationID") == invocation
                    assert not select.select([owner_fd, worker_fd], [], [], 0)[0]
                    _root("kill", "-KILL", owner_id)
                    assert select.select([owner_fd], [], [], 5)[0]
                    assert select.select([worker_fd], [], [], 5)[0]
                    # Retain the blocker until the original login sessions have
                    # gone, so the interrupted effect cannot commit on release.
                    deadline = monotonic() + 20
                    while upstream.execute(
                        "SELECT count(*) FROM pg_stat_activity WHERE usename = %s", (login,),
                    ).fetchone() != (0,):
                        assert monotonic() < deadline, "parent-loss sessions survived"
                        sleep(0.05)
                    blocker.commit()
                else:
                    stop_started = monotonic()
                    _root("systemctl", "stop", "--no-block", unit)
                    deadline = monotonic() + 2
                    while _unit_property(unit, "ActiveState") != "deactivating":
                        assert monotonic() < deadline
                        sleep(0.02)
                    if forced:
                        # In mixed mode the child only receives TERM from the
                        # launcher. A stopped child cannot run its handler; the
                        # kernel's shared pending signal proves actual forwarding.
                        deadline = monotonic() + 2
                        while True:
                            pending = worker_status()
                            assert pending["State"].split()[0] == "T"
                            if int(pending["ShdPnd"], 16) & (1 << (signal.SIGTERM - 1)):
                                break
                            assert monotonic() < deadline, "launcher did not forward TERM"
                            sleep(0.02)
                    else:
                        # Observe the real launcher relay and the worker's actual
                        # stop Event becoming set, while the original SQL is blocked.
                        deadline = monotonic() + 2
                        while True:
                            relayed = _read_fixture_pid(owner_relay, 0, 0)
                            acknowledged = _read_fixture_pid(worker_stop, uid, gid)
                            assert relayed in (None, owner_id)
                            assert acknowledged in (None, worker_id)
                            assert not select.select([owner_fd, worker_fd], [], [], 0)[0]
                            assert _unit_property(unit, "InvocationID") == invocation
                            if relayed == owner_id and acknowledged == worker_id:
                                break
                            assert monotonic() < deadline, "ordinary stop not acknowledged"
                            sleep(0.02)
                        assert upstream.execute(
                            "SELECT pid, backend_start FROM pg_stat_activity "
                            "WHERE pid = %s AND backend_start = %s AND usename = %s "
                            "AND %s = ANY(pg_blocking_pids(pid))",
                            (*blocked[0], login, blocker_pid),
                        ).fetchall() == blocked
                        with intents.alerts.connect(outbox) as check:
                            assert check.execute(
                                "SELECT to_jsonb(d) AS row FROM shadow_alert_delivery d "
                                "WHERE tenant_id = 'tenant-a' AND state = 'pending' "
                                "AND attempts = 0 AND lease_token IS NULL"
                            ).fetchall() == untouched
                    assert not select.select([owner_fd, worker_fd], [], [], 0)[0]
                    # The launcher retains the lock while draining.
                    assert_owner_lock()
                    if forced:
                        # The real SQL lock timeout is 5s (statement timeout 15s).
                        # Observe the blocking relation disappear while the process still
                        # owns its lease; do not pretend SQL stays active for 45s.
                        deadline = monotonic() + 15
                        while upstream.execute(
                            "SELECT %s = ANY(pg_blocking_pids(%s))", (blocker_pid, blocked[0][0]),
                        ).fetchone() != (False,):
                            assert monotonic() < deadline, "qualified SQL blocking relation persisted"
                            sleep(0.05)
                        # Keep the audit blocker held through the actual hard
                        # deadline. Verify lock ownership shortly before expiry.
                        while monotonic() - stop_started < 40:
                            assert _unit_property(unit, "ActiveState") == "deactivating"
                            assert not select.select([owner_fd, worker_fd], [], [], 0)[0]
                            sleep(0.2)
                        assert_owner_lock()
                        assert select.select([owner_fd], [], [], 15)[0]
                        assert select.select([worker_fd], [], [], 5)[0]
                        assert 44 <= monotonic() - stop_started <= 60
                        # Release only after both real processes are gone.
                        blocker.commit()
                    else:
                        assert upstream.execute(
                            "SELECT %s = ANY(pg_blocking_pids(%s))", (blocker_pid, blocked[0][0]),
                        ).fetchone() == (True,)
                        blocker.commit()
                        assert select.select([owner_fd], [], [], 10)[0]
                        assert select.select([worker_fd], [], [], 5)[0]
            finally:
                os.close(worker_fd)
                os.close(owner_fd)
            deadline = monotonic() + 5
            while _unit_property(unit, "ActiveState") == "deactivating":
                assert monotonic() < deadline
                sleep(0.05)
            if parent_loss:
                assert _unit_property(unit, "ActiveState") == "failed"
                assert _unit_property(unit, "Result") == "signal"
                assert _unit_property(unit, "ExecMainStatus") == str(signal.SIGKILL.value)
                assert _unit_property(unit, "MainPID") == "0"
            elif forced:
                assert _unit_property(unit, "ActiveState") == "failed"
                assert _unit_property(unit, "Result") == "timeout"
                assert _unit_property(unit, "ExecMainStatus") == str(signal.SIGKILL.value)
            else:
                assert _unit_property(unit, "ActiveState") == "inactive"
                assert _unit_property(unit, "Result") == "success"
            expected = 0 if interrupted else 1
            wait_receipts(expected)
            if parent_loss:
                # A prompt parent exit may leave a still-live durable lease.
                # Wait for its natural expiry without changing lease or clock.
                deadline = monotonic() + 60
                while True:
                    with intents.alerts.connect(outbox) as check:
                        lease = check.execute(
                            "SELECT event_id, lease_token, "
                            "leased_until <= clock_timestamp() AS expired "
                            "FROM shadow_alert_delivery WHERE tenant_id = 'tenant-a' "
                            "AND state = 'pending' AND attempts = %s", (attempt,),
                        ).fetchall()
                    assert len(lease) == 1
                    assert lease[0]["event_id"] == claimed[0]["event_id"]
                    assert lease[0]["lease_token"] == claimed[0]["lease_token"]
                    if lease[0]["expired"]:
                        break
                    assert monotonic() < deadline, "original lease did not expire"
                    sleep(0.1)
            with intents.alerts.connect(outbox) as check:
                assert intents.count(check, "evaluation_alerts") == expected
                assert intents.count(check, "analyst_case_events") == expected
                assert check.execute(
                    "SELECT count(*) AS n FROM security_audit_events "
                    "WHERE action = 'alert.generate'"
                ).fetchone()["n"] == expected
                if interrupted:
                    expired = check.execute(
                        "SELECT event_id, lease_token FROM shadow_alert_delivery "
                        "WHERE tenant_id = 'tenant-a' AND state = 'pending' "
                        "AND attempts = %s AND leased_until <= clock_timestamp()", (attempt,),
                    ).fetchall()
                    assert expired == claimed
                assert check.execute(
                    "SELECT count(*) AS n FROM shadow_alert_delivery "
                    "WHERE tenant_id = 'tenant-a' AND state = 'pending' "
                    "AND attempts = 0 AND lease_token IS NULL"
                ).fetchone()["n"] == 1
                if final_attempt:
                    assert check.execute(
                        "SELECT count(*) AS n FROM security_audit_events "
                        "WHERE action = 'alert.dead_letter'"
                    ).fetchone()["n"] == 0
                    terminal_before = check.execute(
                        "SELECT * FROM shadow_alert_delivery WHERE tenant_id = 'tenant-a' "
                        "AND event_id = %s", (claimed[0]["event_id"],),
                    ).fetchone()
                    assert terminal_before["lease_owner_binding_id"] == binding
                if not interrupted or final_attempt:
                    assert check.execute(
                        "SELECT to_jsonb(d) AS row FROM shadow_alert_delivery d "
                        "WHERE tenant_id = 'tenant-a' AND state = 'pending' "
                        "AND attempts = 0 AND lease_token IS NULL"
                    ).fetchall() == untouched
            deadline = monotonic() + 5
            while upstream.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE usename = %s", (login,),
            ).fetchone() != (0,):
                assert monotonic() < deadline
                sleep(0.05)
            assert foreign_rows() == foreign_before
            print("synthetic systemd stop:", {
                "forced": forced, "parent_loss": parent_loss,
                "committed": expected, "unclaimed": 1,
            })
    # A separate owner invocation reconciles the remaining intent through
    # the same witnessed route; outer assertions require one deduped case.
    with _installed_service(
        repo, scratch, values, uid, gid, systemd=True, observe_reap=final_attempt,
    ) as (unit, restart_owner, restart_worker):
        wait_receipts(1 if final_attempt else 2)
        if final_attempt:
            deadline = monotonic() + 10
            repeat = restart_worker.with_name("worker.reap-repeat")
            while _read_fixture_pid(repeat, uid, gid) is None:
                assert _unit_property(unit, "ActiveState") == "active"
                assert monotonic() < deadline, "no committed reap followed by empty recovery"
                sleep(0.02)
            assert _read_fixture_pid(repeat, uid, gid) == _read_fixture_pid(
                restart_worker, uid, gid,
            )
        restart_invocation = _unit_property(unit, "InvocationID")
        assert len(restart_invocation) == 32 and int(restart_invocation, 16) != 0
        assert restart_invocation != invocation
        assert _read_fixture_pid(restart_owner, 0, 0) == int(_unit_property(unit, "MainPID"))
        assert _read_fixture_pid(restart_worker, uid, gid) is not None
        with intents.alerts.connect(outbox) as check:
            deliveries = check.execute(
                "SELECT event_id, state, attempts, lease_token FROM shadow_alert_delivery "
                "WHERE tenant_id = 'tenant-a' ORDER BY event_id"
            ).fetchall()
            assert len(deliveries) == 2
            for delivery in deliveries:
                if final_attempt and delivery["event_id"] == claimed[0]["event_id"]:
                    assert delivery == {
                        "event_id": claimed[0]["event_id"], "state": "dead_letter",
                        "attempts": 3, "lease_token": None,
                    }
                    continue
                assert delivery["state"] == "delivered" and delivery["lease_token"] is None
                assert delivery["attempts"] == (
                    2 if interrupted and delivery["event_id"] == claimed[0]["event_id"] else 1
                )
        assert foreign_rows() == foreign_before
        _root("systemctl", "stop", unit)
        assert _unit_property(unit, "Result") == "success"
        if final_attempt:
            with intents.alerts.connect(outbox) as check:
                terminal = check.execute(
                    "SELECT * FROM shadow_alert_delivery WHERE tenant_id = 'tenant-a' "
                    "AND event_id = %s", (claimed[0]["event_id"],),
                ).fetchone()
                assert terminal == {
                    **terminal_before, "state": "dead_letter", "failure_category": "lease_expired",
                    "lease_token": None, "lease_owner_binding_id": None, "leased_until": None,
                }
                audits = check.execute(
                    "SELECT * FROM security_audit_events WHERE action = 'alert.dead_letter'"
                ).fetchall()
                assert len(audits) == 1
                audit = audits[0]
                assert audit["tenant_ref"] == sha256(b"tenant-a").hexdigest()
                assert audit["actor_ref"] == sha256(
                    f'["gasha-db-binding-v1", "{binding}"]'.encode()
                ).hexdigest()
                event_id = claimed[0]["event_id"]
                assert audit["event_ref"] == sha256(
                    f'["gasha-db-terminal-event-v1", "tenant-a", "{event_id}"]'.encode()
                ).hexdigest()
                assert audit["context_ref"] == roles_fixture.claim_args()[2]
                assert audit["reason"] == "lease_expired" and audit["result"] == "allowed"
                assert len(audit["attempt_ref"]) == 32 and int(audit["attempt_ref"], 16) != 0
                for table in ("evaluation_alerts", "shadow_delivery_receipts"):
                    assert check.execute(
                        f"SELECT count(*) AS n FROM {table} WHERE tenant_id = 'tenant-a' "
                        "AND event_id = %s", (event_id,),
                    ).fetchone()["n"] == 0
            assert foreign_rows() == foreign_before


def _exercise_retiring_service(
    repo, scratch, values, uid, gid, outbox, upstream, login, operator, binding,
    *, journal, header, observer, read_trace, drain_accept_queue,
    cancel_before_reservation=False, late_upstream=False, server_evidence=None,
):
    """Pause the actual installed worker at a selected admission boundary.

    This is the real owner/worker composition with CI-only gateway fault
    injection, not a systemd retirement attestation or permission to reuse slots.
    """
    from psycopg import sql

    def effects():
        with intents.alerts.connect(outbox) as check:
            return tuple(check.execute(query).fetchall() for query in (
                (
                    "SELECT to_jsonb(d) AS row FROM shadow_alert_delivery d "
                    "ORDER BY to_jsonb(d)::text"
                ),
                (
                    "SELECT to_jsonb(r) AS row FROM shadow_delivery_receipts r "
                    "ORDER BY to_jsonb(r)::text"
                ),
                (
                    "SELECT to_jsonb(s) AS row FROM security_audit_events s "
                    "ORDER BY to_jsonb(s)::text"
                ),
                (
                    "SELECT to_jsonb(a) AS row FROM evaluation_alerts a "
                    "ORDER BY to_jsonb(a)::text"
                ),
                (
                    "SELECT to_jsonb(c) AS row FROM analyst_case_events c "
                    "ORDER BY to_jsonb(c)::text"
                ),
            ))

    marker = scratch / (
        "cancel-before-reservation" if cancel_before_reservation else "delay-reservation"
    )
    release = scratch / "release-cancellation"
    abort = scratch / "abort-before-connect"
    cancellation = scratch / "cancel-before-reservation"
    tracking = scratch / "track-late-retirement"
    queue_request = scratch / "queue-retirement-peer"
    queue_ready = scratch / "queued-retirement-pid"
    if late_upstream:
        tracking.touch()
        _root("install", "-o", uid, "-g", gid, "-m", "0644", "/dev/null", queue_ready)
    with _installed_service(
        repo, scratch, values, uid, gid, queue_retirement=late_upstream,
    ) as (parent, owner, worker):
        deadline = monotonic() + 20
        while True:
            with intents.alerts.connect(outbox) as check:
                if intents.count(check, "shadow_delivery_receipts") == 2:
                    break
            assert parent.poll() is None and monotonic() < deadline
            sleep(0.05)
        assert owner.read_text().isdecimal() and worker.read_text().isdecimal()
        installed_pid = int(worker.read_text())
        pidfd = os.pidfd_open(installed_pid)
        try:
            snapshot = effects()
            marker.touch()
            try:
                pause_event = (
                    "cancel-check-paused" if cancel_before_reservation else "reservation-paused"
                )
                deadline = monotonic() + 5
                while True:
                    trace = read_trace()
                    paused = [
                        i for i, row in enumerate(trace)
                        if row["event"] == pause_event and row["pid"] == installed_pid
                    ]
                    if paused:
                        break
                    assert parent.poll() is None and monotonic() < deadline, trace
                    sleep(0.02)
                assert len(paused) == 1
                pause_index = paused[0]
                before = journal.read_bytes()
                witness_before = observer.execute(
                    "SELECT reservation_count, journal_sha256 "
                    "FROM gasha_physical_witness.reservations ORDER BY reservation_count"
                ).fetchall()
                if not cancel_before_reservation:
                    candidate = trace[pause_index]["candidate_port"]
                    assert candidate not in {
                        int(line) for line in before[len(header):].splitlines()
                    }, trace
                if late_upstream:
                    selected_attempt = trace[pause_index]["attempt"]
                    selected = [row for row in trace if row.get("attempt") == selected_attempt]
                    assert selected[0]["event"] == "cancel-peer-accepted", selected
                    assert selected[0]["uid"] == uid and selected[0]["gid"] == gid
                    assert all(row["pid"] == installed_pid for row in selected), selected
                    assert any(row["event"] == "cancel-check-live" for row in selected), selected
                    queue_request.touch()
                    deadline = monotonic() + 5
                    while _read_fixture_pid(queue_ready, uid, gid) != installed_pid:
                        assert parent.poll() is None and monotonic() < deadline
                        sleep(0.02)
                    # The installed worker has connected a second peer while the
                    # first attempt is still paused before the witness append.
                    assert journal.read_bytes() == before
                    assert not any(row["event"] == "reserve-start"
                                   for row in read_trace() if row.get("attempt") == selected_attempt)
                # The actual service child is alive; no new witness append has occurred.
                assert not select.select([pidfd], [], [], 0)[0]
                upstream.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(
                    sql.Identifier(login),
                ))
                assert upstream.execute(
                    "SELECT rolcanlogin FROM pg_roles WHERE rolname = %s", (login,),
                ).fetchone() == (False,)
                _root("kill", "-KILL", int(owner.read_text()))
                assert parent.wait(timeout=5) != 0
                assert select.select([pidfd], [], [], 3)[0]
                assert journal.read_bytes() == before
                if cancel_before_reservation:
                    # Release the real poll only after both producers have exited.
                    # Keep the marker through the FIFO drain so queued peers
                    # receive their own kernel identity and terminal event.
                    release.touch()
                    drain_accept_queue()
                    # EOF can reach the drain client before the gateway logs
                    # the actual close. Wait for the explicit terminal event.
                    deadline = monotonic() + 5
                    while True:
                        tail = read_trace()
                        drain = [
                            row for row in tail
                            if row["event"] == "cancel-peer-accepted" and row["uid"] == 62003
                        ]
                        if drain and any(
                            row["event"] == "cancel-peer-closed"
                            and row.get("attempt") == drain[-1]["attempt"]
                            for row in tail
                        ):
                            break
                        assert monotonic() < deadline, tail
                        sleep(0.02)
                    accepted = [row for row in tail if row["event"] == "cancel-peer-accepted"]
                    workers = [row for row in accepted if row["uid"] == uid]
                    outsiders = [row for row in accepted if row["uid"] != uid]
                    assert workers and len(workers) <= 2, tail
                    assert len(outsiders) == 1 and outsiders[0]["uid"] == 62003, tail
                    assert workers[-1]["attempt"] < outsiders[0]["attempt"], tail
                    for row in workers:
                        assert row["pid"] == installed_pid and row["gid"] == gid, tail
                        events = [e for e in tail if e.get("attempt") == row["attempt"]]
                        assert [e["event"] for e in events] == [
                            "cancel-peer-accepted", "cancel-check-paused",
                            "cancelled-before-reservation", "cancel-peer-closed",
                        ], events
                        assert all(e["pid"] == installed_pid for e in events), events
                    denied = [
                        e["event"] for e in tail
                        if e.get("attempt") == outsiders[0]["attempt"]
                    ]
                    assert denied == ["cancel-peer-accepted", "cancel-peer-closed"], tail
                    assert not any(
                        e["event"] in {"reserve-start", "reserve-committed"}
                        for e in tail[pause_index + 1:]
                    ), tail
                    assert journal.read_bytes() == before
                    assert observer.execute(
                        "SELECT reservation_count, journal_sha256 "
                        "FROM gasha_physical_witness.reservations ORDER BY reservation_count"
                    ).fetchall() == witness_before
                    operator.execute(
                        "SELECT * FROM shadow_run_scoped_watchdog(%s, %s)", (binding, 30),
                    ).fetchall()
                    prior_ports = {
                        int(line) for line in before[len(header):].splitlines()
                    }
                    deadline = monotonic() + 5
                    while True:
                        ends = {
                            row["port"] for row in read_trace() if row["event"] == "end"
                        }
                        sessions = upstream.execute(
                            "SELECT count(*) FROM pg_stat_activity WHERE usename = %s", (login,),
                        ).fetchone()
                        if prior_ports <= ends and sessions == (0,):
                            break
                        assert monotonic() < deadline, read_trace()
                        sleep(0.05)
                    assert effects() == snapshot
                    assert journal.read_bytes() == before
                    assert observer.execute(
                        "SELECT reservation_count, journal_sha256 "
                        "FROM gasha_physical_witness.reservations ORDER BY reservation_count"
                    ).fetchall() == witness_before
                    print("synthetic pre-reservation cancellation:", accepted)
                    return installed_pid
                if late_upstream:
                    # The selected worker passed the live-peer check before
                    # retirement. Let its real relay connect after revocation
                    # and process exit; do not substitute an injected abort.
                    # Any later queued worker peer must instead cancel before
                    # reserve. The accept loop is still at the witness barrier.
                    release.touch()
                    cancellation.touch()
                    marker.unlink()
                    drain_accept_queue()
                    deadline = monotonic() + 5
                    previous_ports = {int(line) for line in before[len(header):].splitlines()}
                    while True:
                        trace = read_trace()
                        tail = trace[pause_index + 1:]
                        denied = [row for row in tail if row["event"] == "cancel-peer-accepted"
                                  and row["uid"] == 62003]
                        ends = [row["port"] for row in trace if row["event"] == "end"]
                        if (previous_ports | {candidate}) <= set(ends) and denied and any(
                            row["event"] == "cancel-peer-closed"
                            and row.get("attempt") == denied[-1]["attempt"] for row in tail
                        ):
                            break
                        assert monotonic() < deadline, trace
                        sleep(0.02)
                    assert len(denied) == 1, trace
                    assert all(ends.count(port) == 1 for port in previous_ports | {candidate})
                    assert [(row["event"], row["pid"]) for row in trace
                            if row["port"] == candidate] == [
                        ("reserve-start", installed_pid), ("reserve-committed", installed_pid),
                        ("start", installed_pid), ("connected", installed_pid),
                        ("end", installed_pid),
                    ], trace
                    reserved = [row for row in trace if row.get("attempt") == selected_attempt]
                    assert all(row["pid"] == installed_pid for row in reserved), reserved
                    assert [row["event"] for row in reserved] == [
                        "cancel-peer-accepted", "cancel-check-paused", "cancel-check-live",
                        "cancel-upstream-bind", "reservation-paused", "reserve-start",
                        "reserve-committed", "start", "cancel-upstream-connect", "connected",
                        "cancel-peer-closed", "end",
                    ], reserved
                    queued = [row for row in tail if row["event"] == "cancel-peer-accepted"
                              and row["uid"] == uid]
                    assert queued, "required installed-worker queue branch missing"
                    assert all(selected_attempt < row["attempt"] < denied[0]["attempt"]
                               for row in queued), queued
                    for peer in (row for row in tail if row["event"] == "cancel-peer-accepted"):
                        events = [row for row in tail if row.get("attempt") == peer["attempt"]]
                        assert all(row["pid"] == peer["pid"] for row in events), events
                        if peer["uid"] == uid:
                            assert peer["pid"] == installed_pid and peer["gid"] == gid, events
                            assert peer["attempt"] < denied[0]["attempt"], events
                            assert [row["event"] for row in events] == [
                                "cancel-peer-accepted", "cancel-check-paused",
                                "cancelled-before-reservation", "cancel-peer-closed",
                            ], events
                        else:
                            assert peer == denied[0], events
                            assert [row["event"] for row in events] == [
                                "cancel-peer-accepted", "cancel-peer-closed",
                            ], events
                    after = before + f"{candidate}\n".encode("ascii")
                    assert journal.read_bytes() == after, trace
                    witness_after = witness_before + [(
                        len(previous_ports) + 1, sha256(after).hexdigest(),
                    )]
                    query = ("SELECT reservation_count, journal_sha256 "
                             "FROM gasha_physical_witness.reservations ORDER BY reservation_count")
                    assert observer.execute(query).fetchall() == witness_after
                    operator.execute(
                        "SELECT * FROM shadow_run_scoped_watchdog(%s, %s)", (binding, 30),
                    ).fetchall()
                    deadline = monotonic() + 5
                    while upstream.execute(
                        "SELECT count(*) FROM pg_stat_activity WHERE usename = %s", (login,),
                    ).fetchone() != (0,):
                        assert monotonic() < deadline, trace
                        sleep(0.05)
                    assert upstream.execute(
                        "SELECT rolcanlogin FROM pg_roles WHERE rolname = %s", (login,),
                    ).fetchone() == (False,)
                    assert server_evidence is not None
                    server_evidence(os.environ["GASHA_TEST_PG_DIRECT_SOURCE"], candidate,
                                    login, denied=False)
                    assert effects() == snapshot
                    assert journal.read_bytes() == after
                    assert observer.execute(query).fetchall() == witness_after
                    print("synthetic late-upstream retirement:", {
                        "pid": installed_pid, "port": candidate, "reserved": reserved,
                        "queued_attempts": [row["attempt"] for row in queued], "trace": tail,
                    })
                    return installed_pid
                # The selected attempt passed the disconnect check before
                # retirement and must consume exactly one reservation. Peers
                # still queued after producer exit must cancel before reserve.
                # Track their actual kernel identity and socket close, not
                # merely a missing bind. Keep tracking through the FIFO drain.
                tracking.touch()
                abort.touch()
                marker.unlink()
                drain_pid = drain_accept_queue()
                after = journal.read_bytes()
                assert after == before + f"{candidate}\n".encode("ascii"), read_trace()
                ports = [candidate]
                deadline = monotonic() + 5
                while True:
                    trace = read_trace()
                    ends = {row["port"] for row in trace if row["event"] == "end"}
                    if set(ports) <= ends:
                        break
                    assert monotonic() < deadline, trace
                    sleep(0.05)
                deadline = monotonic() + 5
                while True:
                    trace = read_trace()
                    tail = trace[pause_index + 1:]
                    drain = [row for row in tail if row["event"] == "cancel-peer-accepted"
                             and row["pid"] == drain_pid and row["uid"] == 62003]
                    if len(drain) == 1 and any(
                        row["event"] == "cancel-peer-closed"
                        and row.get("attempt") == drain[0]["attempt"] for row in tail
                    ):
                        break
                    assert monotonic() < deadline, trace
                    sleep(0.02)
                drains = [row for row in tail if row["event"] == "drain-denied"]
                assert drains == [{"event": "drain-denied", "pid": drain_pid, "port": 0}], trace
                peers = [row for row in tail if row["event"] == "cancel-peer-accepted"]
                queued = [row for row in peers if row != drain[0]]
                accepted = [row for row in tail if row["event"] == "accepted"]
                assert len(accepted) == len(queued) <= 1, trace
                assert peers[-1] == drain[0] and drain[0]["gid"] == gid, trace
                for peer in peers:
                    attempt = peer["attempt"]
                    events = [row for row in tail if row.get("attempt") == attempt]
                    assert all(row["pid"] == peer["pid"] for row in events), trace
                    assert all(row["port"] == 0 for row in events), trace
                    if peer == drain[0]:
                        expected = ["cancel-peer-accepted", "cancel-peer-closed"]
                    else:
                        assert (peer["pid"], peer["uid"], peer["gid"]) == (
                            installed_pid, uid, gid,
                        ), trace
                        assert accepted == [
                            {"event": "accepted", "pid": installed_pid, "port": 0},
                        ], trace
                        assert attempt < drain[0]["attempt"], trace
                        expected = [
                            "cancel-peer-accepted", "cancel-check-paused",
                            "cancelled-before-reservation", "cancel-peer-closed",
                        ]
                    assert [row["event"] for row in events] == expected, trace
                assert not any(row["event"] in {"bound-new", "bound-reused"}
                               for row in tail), trace
                tracking.unlink()
                print("synthetic retirement reservation boundary:", {
                    "candidate": candidate, "ports": ports, "trace": trace,
                })
                for port in ports:
                    assert [(row["event"], row["pid"]) for row in trace
                            if row["port"] == port] == [
                        ("reserve-start", installed_pid), ("reserve-committed", installed_pid),
                        ("start", installed_pid), ("aborted-before-connect", installed_pid),
                        ("end", installed_pid),
                    ], trace
                prefixes = [header]
                for line in after[len(header):].splitlines(keepends=True):
                    prefixes.append(prefixes[-1] + line)
                assert observer.execute(
                    "SELECT reservation_count, journal_sha256 "
                    "FROM gasha_physical_witness.reservations ORDER BY reservation_count"
                ).fetchall() == [
                    (count, sha256(prefix).hexdigest())
                    for count, prefix in enumerate(prefixes)
                ]
                assert journal.read_bytes() == after
                # No server connection was opened for the aborted ports.
                # Drain any older registered connections through scoped authority.
                operator.execute(
                    "SELECT * FROM shadow_run_scoped_watchdog(%s, %s)", (binding, 30),
                ).fetchall()
                deadline = monotonic() + 5
                while upstream.execute(
                    "SELECT count(*) FROM pg_stat_activity WHERE usename = %s", (login,),
                ).fetchone() != (0,):
                    assert monotonic() < deadline
                    sleep(0.05)
                assert effects() == snapshot

                # Deliberately exercise retained-port denial twice after the
                # reserved relay has ended. This port never sent an upstream
                # SYN, so the real kernel bind is not dependent on TIME_WAIT.
                abort.unlink()
                forced = scratch / "force-retained-port"
                witness_before = observer.execute(
                    "SELECT reservation_count, journal_sha256 "
                    "FROM gasha_physical_witness.reservations ORDER BY reservation_count"
                ).fetchall()
                raw_peer = (
                    "import os, socket, sys; "
                    "s = socket.socket(socket.AF_UNIX); s.settimeout(5); "
                    "s.connect(sys.argv[1]); assert s.recv(1) == b''; "
                    "print(os.getpid(), flush=True); s.close()"
                )
                attempts = []
                for _ in range(2):
                    start = len(read_trace())
                    forced.write_text(str(candidate))
                    try:
                        result = subprocess.run(
                            ["sudo", "-n", "setpriv", f"--reuid={uid}", f"--regid={gid}",
                             "--clear-groups", "--no-new-privs", sys.executable, "-I", "-c",
                             raw_peer, str(scratch / "socket" / ".s.PGSQL.15432")],
                            check=True, capture_output=True, text=True, timeout=10,
                        )
                    finally:
                        forced.unlink(missing_ok=True)
                    drain_accept_queue()
                    events = read_trace()[start:]
                    pid = int(result.stdout.strip())
                    assert [row["event"] for row in events] == [
                        "forced-peer-accepted", "accepted", "forced-bound", "forced-peer-closed",
                    ], events
                    attempt = events[0]["attempt"]
                    assert all(row["pid"] == pid for row in events), events
                    assert events[0]["uid"] == uid and events[0]["gid"] == gid
                    assert events[2]["attempt"] == events[3]["attempt"] == attempt
                    assert events[2]["candidate_port"] == candidate
                    attempts.append(attempt)
                    assert journal.read_bytes() == after
                    assert observer.execute(
                        "SELECT reservation_count, journal_sha256 "
                        "FROM gasha_physical_witness.reservations ORDER BY reservation_count"
                    ).fetchall() == witness_before
                    assert upstream.execute(
                        "SELECT count(*) FROM pg_stat_activity WHERE usename = %s", (login,),
                    ).fetchone() == (0,)
                    assert effects() == snapshot
                    print("synthetic retained-port denial:", events)
                assert attempts[0] < attempts[1]
            finally:
                marker.unlink(missing_ok=True)
                release.unlink(missing_ok=True)
                abort.unlink(missing_ok=True)
                cancellation.unlink(missing_ok=True)
                tracking.unlink(missing_ok=True)
                queue_request.unlink(missing_ok=True)
                queue_ready.unlink(missing_ok=True)
        finally:
            os.close(pidfd)
    return installed_pid


def _wait_for_crash_trace(gate, read_trace, pid, terminal):
    deadline = monotonic() + 10
    trace_seen = False
    previous = []
    events = []
    while True:
        assert gate.poll() is None and monotonic() < deadline, (trace_seen, events)
        try:
            rows = read_trace()
        except FileNotFoundError:
            if trace_seen:
                raise
        else:
            trace_seen = True
            assert rows[:len(previous)] == previous, (previous, rows)
            previous = rows
            assert all(row["pid"] == pid for row in rows), rows
            events = [row for row in rows if row["pid"] == pid]
            if events and events[-1]["event"] == terminal:
                return events
        sleep(0.02)


def _exercise_witness_crash(
    mode, scratch, gate, command, env, worker_args, journal, header,
    observer, upstream, worker_login, delivery_login, outbox,
    read_trace, drain_accept_queue, worker_password,
):
    """Real witness commit and journal fsync boundaries, with actual SIGKILL."""
    from psycopg import sql

    legacy = mode.startswith("restricted-legacy-")
    nonexhausted = mode.endswith("-nonexhausted")
    synced = mode != "restricted-witness-crash"
    marker = scratch / ("crash-after-journal-sync" if synced else "crash-after-witness")
    endpoint = scratch / "socket" / ".s.PGSQL.15432"
    raw_peer = (
        "import os, socket, sys; "
        "s = socket.socket(socket.AF_UNIX); s.settimeout(15); "
        "s.connect(sys.argv[1]); print(os.getpid(), flush=True); "
        "assert s.recv(1) == b''; s.close()"
    )
    args = [*worker_args[:10], raw_peer, str(endpoint)]
    tables = (
        "shadow_alert_delivery", "shadow_delivery_receipts", "security_audit_events",
        "evaluation_alerts", "analyst_case_events",
    )

    def effects():
        with intents.alerts.connect(outbox) as check:
            return [
                check.execute(sql.SQL(
                    "SELECT to_jsonb(t) AS row FROM {} t ORDER BY to_jsonb(t)::text"
                ).format(sql.Identifier(table))).fetchall()
                for table in tables
            ]

    def witness_rows():
        return observer.execute(
            "SELECT reservation_count, journal_sha256 "
            "FROM gasha_physical_witness.reservations ORDER BY reservation_count"
        ).fetchall()

    before = effects()
    assert len(before[0]) == 3
    assert witness_rows() == [(0, sha256(header).hexdigest())]
    marker.touch()
    try:
        with _process(args) as client:
            pid = int(_line(client))
            terminal = "journal-synced" if synced else "reserve-committed"
            events = _wait_for_crash_trace(gate, read_trace, pid, terminal)
            expected_events = ["accepted", "reserve-start", "reserve-committed"]
            if synced:
                expected_events.append("journal-synced")
            assert [row["event"] for row in events] == expected_events
            port = events[2]["port"]
            assert 1 <= port <= 65535 and events[1]["port"] == port
            full = header + f"{port}\n".encode()
            expected_rows = [(0, sha256(header).hexdigest()), (1, sha256(full).hexdigest())]
            assert witness_rows() == expected_rows
            expected_journal = full if synced else header
            assert journal.read_bytes() == expected_journal
            gate.kill()
            assert gate.wait(timeout=5) == -9
            assert client.wait(timeout=5) == 0
    finally:
        marker.unlink()
    assert journal.read_bytes() == expected_journal
    assert witness_rows() == expected_rows
    assert not any(row["event"] in ("start", "connected") for row in read_trace())
    assert upstream.execute(
        "SELECT count(*) FROM pg_stat_activity WHERE usename IN (%s, %s)",
        (worker_login, delivery_login),
    ).fetchone() == (0,)
    # Only the disposable socket name is removed. No journal mutation,
    # witness repair, replacement identity or capacity reset is authorized.
    endpoint.unlink()
    if synced and legacy:
        # Diagnostic protocol only: retain the previous restart/capacity test.
        # The production v1 launcher cannot select this path.
        with _process(command, env) as restarted:
            assert _line(restarted) == str(endpoint)
            if nonexhausted:
                # The consumed port never connected upstream. Rebind it
                # deterministically while one independent slot remains.
                forced = scratch / "force-retained-port"
                start = len(read_trace())
                forced.write_text(str(port))
                try:
                    with _process(args) as denied:
                        denied_pid = int(_line(denied))
                        assert denied.wait(timeout=5) == 0
                finally:
                    forced.unlink()
                drain_accept_queue()
                rows = read_trace()[start:]
                assert [row["event"] for row in rows] == [
                    "forced-peer-accepted", "accepted", "forced-bound", "forced-peer-closed",
                ], rows
                assert all(row["pid"] == denied_pid for row in rows), rows
                assert rows[0]["attempt"] == rows[2]["attempt"] == rows[3]["attempt"]
                assert rows[2]["candidate_port"] == port
                assert journal.read_bytes() == expected_journal
                assert witness_rows() == expected_rows
                assert effects() == before
                assert not any(row["event"] in ("start", "connected") for row in read_trace())
                # Remaining capacity must be usable by a real TLS/SCRAM
                # database login, not merely a raw kernel-authenticated peer.
                start = len(read_trace())
                with _process([*worker_args, "allowed"]) as worker:
                    worker.stdin.write(worker_password + "\n")
                    worker.stdin.flush()
                    backend_pid = int(_line(worker))
                    state = journal.read_bytes()
                    assert state.startswith(expected_journal)
                    new_ports = state[len(expected_journal):].splitlines()
                    assert len(new_ports) == 1
                    new_port = int(new_ports[0])
                    assert 1 <= new_port <= 65535 and new_port != port
                    assert upstream.execute(
                        "SELECT client_port, usename FROM pg_stat_activity WHERE pid = %s",
                        (backend_pid,),
                    ).fetchone() == (new_port, worker_login)
                    expected_journal += f"{new_port}\n".encode()
                    expected_rows.append((2, sha256(expected_journal).hexdigest()))
                    assert state == expected_journal
                    assert witness_rows() == expected_rows
                    worker.stdin.write("\n")
                    worker.stdin.flush()
                    assert worker.wait(timeout=10) == 0
                drain_accept_queue()
                deadline = monotonic() + 5
                while True:
                    rows = read_trace()[start:]
                    if rows and rows[-1]["event"] == "end":
                        break
                    assert monotonic() < deadline and restarted.poll() is None, rows
                    sleep(0.02)
                assert [row["event"] for row in rows] == [
                    "accepted", "reserve-start", "reserve-committed",
                    "start", "connected", "end",
                ], rows
                assert len({row["pid"] for row in rows}) == 1, rows
                assert rows[0]["port"] == 0
                assert all(row["port"] == new_port for row in rows[1:]), rows
                deadline = monotonic() + 5
                while upstream.execute(
                    "SELECT count(*) FROM pg_stat_activity WHERE usename = %s",
                    (worker_login,),
                ).fetchone() != (0,):
                    assert monotonic() < deadline
                    sleep(0.05)
            else:
                with _process(args) as denied:
                    denied_pid = int(_line(denied))
                    assert denied.wait(timeout=5) == 0
                drain_accept_queue()
                assert [row for row in read_trace() if row["pid"] == denied_pid] == [
                    {"event": "accepted", "pid": denied_pid, "port": 0},
                ]
            assert restarted.poll() is None
    else:
        # Both exhausted and nonexhausted v1 histories must fail closed. A
        # journal matching its reservation witness is not restart authority.
        def history():
            return [
                observer.execute(sql.SQL(
                    "SELECT to_jsonb(t) FROM gasha_physical_witness.{} t ORDER BY to_jsonb(t)::text"
                ).format(sql.Identifier(table))).fetchall()
                for table in ("attempt_events_v1", "reservation_writers", "attempt_streams_v1",
                              "attempt_claims_v1")
            ]

        retained_history = history()
        assert retained_history[0], "missing authenticated pre-crash attempt history"
        trace_before = read_trace()
        reason = ("v1 restart with historical reservations is not authorized"
                  if synced else "physical admission witness mismatch")
        for _ in range(2):
            result = subprocess.run(command, env=env, text=True, capture_output=True,
                                    timeout=10, check=False)
            assert result.returncode != 0 and not result.stdout
            assert result.stderr.rstrip().splitlines()[-1].endswith(": " + reason)
            assert not endpoint.exists()
            assert journal.read_bytes() == expected_journal
            assert witness_rows() == expected_rows
            assert history() == retained_history
            assert read_trace() == trace_before
            assert upstream.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE usename IN (%s, %s)",
                (worker_login, delivery_login),
            ).fetchone() == (0,)
            assert effects() == before
    assert journal.read_bytes() == expected_journal
    assert witness_rows() == expected_rows
    assert effects() == before
    if not (legacy and nonexhausted):
        assert not any(row["event"] in ("start", "connected") for row in read_trace())
    # Scoring remains independent even when the gateway cannot restart or
    # has no capacity. No alert/case/audit effect is invented for the intent.
    intents.score(outbox, intents.alerts.event(tenant="tenant-b"), tenant="tenant-b")
    after = effects()
    assert len(after[0]) == len(before[0]) + 1
    assert all(row in after[0] for row in before[0])
    assert after[1:] == before[1:]
    with intents.alerts.connect(outbox) as check:
        assert check.execute(
            "SELECT count(*) AS n FROM shadow_alert_delivery "
            "WHERE tenant_id = 'tenant-b' AND state = 'pending' AND attempts = 0"
        ).fetchone()["n"] == 2


def _check_ordinary_reconnect_trace(rows, *, pid, uid, gid, port, drain_pid):
    """Classify every suffix row as the reserved reconnect or the denied drain."""
    accepted = [row for row in rows if row["event"] == "accepted"]
    assert accepted == [{"event": "accepted", "pid": pid, "port": 0}], rows
    peers = [row for row in rows if row["event"] == "cancel-peer-accepted"]
    assert len(peers) == 2, rows
    worker, drain = peers
    assert (worker["pid"], worker["uid"], worker["gid"]) == (pid, uid, gid), rows
    assert (drain["pid"], drain["uid"], drain["gid"]) == (drain_pid, 62003, gid), rows
    attempt, drain_attempt = worker["attempt"], drain["attempt"]
    assert attempt < drain_attempt, rows
    assert all(
        row["event"] == "accepted" or row.get("attempt") in (attempt, drain_attempt)
        for row in rows
    ), rows
    events = [row for row in rows if row.get("attempt") == attempt]
    assert [row["event"] for row in events] == [
        "cancel-peer-accepted", "cancel-check-paused", "cancel-check-live",
        "cancel-upstream-bind", "reserve-start", "reserve-committed", "start",
        "cancel-upstream-connect", "connected", "cancel-peer-closed", "end",
    ], events
    assert all(row["pid"] == pid for row in events), events
    assert [row["port"] for row in events] == [
        0, 0, 0, 0, port, port, port, 0, port, 0, port,
    ], events
    denied = [row for row in rows if row.get("attempt") == drain_attempt]
    assert [row["event"] for row in denied] == [
        "cancel-peer-accepted", "cancel-peer-closed",
    ], denied
    assert all(row["pid"] == drain_pid and row["port"] == 0 for row in denied), denied
    assert [row["port"] for row in rows if row["port"]] == [port] * 5, rows


def _ordinary_reconnect_fixture():
    events = [
        "cancel-peer-accepted", "cancel-check-paused", "cancel-check-live",
        "cancel-upstream-bind", "reserve-start", "reserve-committed", "start",
        "cancel-upstream-connect", "connected", "cancel-peer-closed", "end",
    ]
    rows = [
        {"event": event, "pid": 101, "port": port, "attempt": 13}
        for event, port in zip(events, [0, 0, 0, 0, 42001, 42001, 42001, 0, 42001, 0, 42001],
                               strict=True)
    ]
    rows[0].update(uid=62002, gid=1001)
    rows.insert(1, {"event": "accepted", "pid": 101, "port": 0})
    rows.extend([
        {"event": "cancel-peer-accepted", "pid": 102, "port": 0,
         "attempt": 14, "uid": 62003, "gid": 1001},
        {"event": "cancel-peer-closed", "pid": 102, "port": 0, "attempt": 14},
    ])
    return rows


def test_ordinary_reconnect_trace_classifies_both_attempts():
    _check_ordinary_reconnect_trace(
        _ordinary_reconnect_fixture(), pid=101, uid=62002, gid=1001,
        port=42001, drain_pid=102,
    )


@pytest.mark.parametrize("damage", [
    "unclosed-drain", "extra-peer", "unknown-row", "wrong-drain-pid",
    "wrong-drain-uid", "wrong-drain-gid", "drain-port", "duplicate-close",
    "wrong-order", "wrong-worker-gid", "misplaced-port",
])
def test_ordinary_reconnect_trace_rejects_unclassified_attempts(damage):
    rows = _ordinary_reconnect_fixture()
    if damage == "unclosed-drain":
        rows.pop()
    elif damage == "extra-peer":
        rows.append({"event": "cancel-peer-accepted", "pid": 103, "port": 0,
                     "attempt": 15, "uid": 62004, "gid": 1001})
    elif damage == "unknown-row":
        rows.append({"event": "unknown", "pid": 102, "port": 0})
    elif damage == "wrong-drain-pid":
        rows[-2]["pid"] = 103
    elif damage == "wrong-drain-uid":
        rows[-2]["uid"] = 62004
    elif damage == "wrong-drain-gid":
        rows[-2]["gid"] = 1002
    elif damage == "drain-port":
        rows[-1]["port"] = 42002
    elif damage == "duplicate-close":
        rows.append(dict(rows[-1]))
    elif damage == "wrong-order":
        rows[-2], rows[-1] = rows[-1], rows[-2]
    elif damage == "wrong-worker-gid":
        rows[0]["gid"] = 1002
    else:
        rows[2]["port"], rows[5]["port"] = rows[5]["port"], rows[2]["port"]
    with pytest.raises(AssertionError):
        _check_ordinary_reconnect_trace(
            rows, pid=101, uid=62002, gid=1001, port=42001, drain_pid=102,
        )


class _ConcurrentAdmissionTrace:
    """Pin the complete append-only test trace across all overlap rounds."""

    def __init__(self, path):
        self.path = path
        self.identity = None
        self.prefix = b""

    def read(self):
        try:
            stream = self.path.open("rb")
        except FileNotFoundError:
            assert self.identity is None, "admission trace disappeared after creation"
            # Only the bounded initial readiness poll may see no file yet.
            return []
        with stream:
            info = os.fstat(stream.fileno())
            identity = (info.st_dev, info.st_ino)
            if self.identity is None:
                self.identity = identity
            assert identity == self.identity, "admission trace replaced"
            raw = stream.read()
        current = self.path.stat()
        assert (current.st_dev, current.st_ino) == identity, "admission trace replaced"
        assert raw.startswith(self.prefix), "admission trace prefix changed or truncated"
        assert not raw or raw.endswith(b"\n"), "incomplete admission trace record"
        rows = []
        attempts = set()
        for line in raw.splitlines():
            assert line.strip(), "empty admission trace record"
            row = json.loads(line)
            assert isinstance(row, dict), "malformed admission trace record"
            assert isinstance(row.get("event"), str) and row["event"].strip()
            assert type(row.get("pid")) is int and row["pid"] > 0
            assert type(row.get("port")) is int and 0 <= row["port"] <= 65535
            if row["event"] in ("cancel-peer-accepted", "forced-peer-accepted"):
                attempt = row.get("attempt")
                assert type(attempt) is int and attempt > 0
                assert attempt not in attempts, "duplicate admission attempt"
                attempts.add(attempt)
            elif "attempt" in row:
                assert type(row["attempt"]) is int and row["attempt"] in attempts
            rows.append(row)
        self.prefix = raw
        return rows


def test_server_log_config_accepts_pinned_fixture():
    _check_server_log_config(json.loads(
        '{"Type":"json-file","Config":{"mode":"blocking","max-file":"1"}}',
    ))


@pytest.mark.parametrize("damage", [
    "implicit", "non-blocking", "rotation", "retention", "missing-option",
    "other-driver", "buffer", "missing-config",
])
def test_server_log_config_rejects_unpinned_fixture(damage):
    config = {
        "Type": "json-file",
        "Config": {"mode": "blocking", "max-file": "1"},
    }
    if damage == "implicit":
        config["Config"] = {}
    elif damage == "non-blocking":
        config["Config"]["mode"] = "non-blocking"
    elif damage == "rotation":
        config["Config"]["max-size"] = "10m"
    elif damage == "retention":
        config["Config"]["max-file"] = "2"
    elif damage == "missing-option":
        del config["Config"]["max-file"]
    elif damage == "other-driver":
        config["Type"] = "local"
    elif damage == "buffer":
        config["Config"]["max-buffer-size"] = "1m"
    else:
        config = None
    with pytest.raises(AssertionError, match="requires pinned blocking"):
        _check_server_log_config(config)


def _startup_fixture_logs():
    prefix = "gasha_ci_conn_fixture"
    head = f"{prefix} 101 172.18.0.1(42001)"
    return prefix, [
        f"{head} 00000 LOG:  connection received: host=172.18.0.1 port=42001",
        f'{head} 00000 LOG:  connection authenticated: identity="fixture" method=scram-sha-256 (hba:1)',
        f"{head} 00000 LOG:  connection authorized: user=fixture database=synthetic",
        f'{head} 28000 FATAL:  role "fixture" is not permitted to log in',
    ]


def test_server_attempt_records_filters_other_ports_and_redacts_raw_messages():
    prefix, lines = _startup_fixture_logs()
    lines.insert(1, f"{prefix} 102 172.18.0.1(42002) 00000 LOG:  connection authorized: user=other")
    records = _server_attempt_records(
        "\n".join(lines), prefix, "172.18.0.1", 42001, "fixture", "synthetic",
    )
    assert [record[:3] for record in records] == [
        (101, "00000", "received"), (101, "00000", "authenticated"),
        (101, "00000", "authorization-log"), (101, "28000", "login-denied"),
    ]
    for count in range(len(records) + 1):
        _check_server_startup(records[:count], outcome="denied", complete=False)
    _check_server_startup(records, outcome="denied", complete=True)
    _check_server_startup(records[:1], outcome="dead", complete=True)
    _check_server_startup(records[:3], outcome="allowed", complete=True)


@pytest.mark.parametrize("damage", [
    "wrong-role-auth", "wrong-role-authorization", "wrong-role-denial",
    "wrong-state", "missing-terminal", "duplicate", "reordered", "wrong-database",
    "different-pid", "unknown", "extra-after-denial",
])
def test_server_startup_denial_rejects_ambiguous_evidence(damage):
    prefix, lines = _startup_fixture_logs()
    if damage == "wrong-role-auth":
        lines[1] = lines[1].replace('"fixture"', '"other"')
    elif damage == "wrong-role-authorization":
        lines[2] = lines[2].replace("user=fixture ", "user=other ")
    elif damage == "wrong-database":
        lines[2] = lines[2].replace("database=synthetic", "database=synthetic_other")
    elif damage == "wrong-role-denial":
        lines[3] = lines[3].replace('"fixture"', '"other"')
    elif damage == "wrong-state":
        lines[3] = lines[3].replace("28000", "28P01")
    elif damage == "missing-terminal":
        lines.pop()
    elif damage == "duplicate":
        lines.insert(2, lines[1])
    elif damage == "reordered":
        lines[1], lines[2] = lines[2], lines[1]
    elif damage == "different-pid":
        lines[3] = lines[3].replace(" 101 ", " 102 ")
    else:
        unknown = f"{prefix} 101 172.18.0.1(42001) 00000 LOG:  synthetic unknown detail"
        lines.insert(2 if damage == "unknown" else len(lines), unknown)
    records = _server_attempt_records(
        "\n".join(lines), prefix, "172.18.0.1", 42001, "fixture", "synthetic",
    )
    assert "synthetic unknown detail" not in repr(records)
    with pytest.raises(AssertionError):
        _check_server_startup(records, outcome="denied", complete=True)



@pytest.mark.parametrize("terminal", ["clean", "reset"])
def test_server_allowed_teardown(terminal):
    prefix, lines = _startup_fixture_logs()
    lines.pop()
    if terminal == "reset":
        lines.append(f"{prefix} 101 172.18.0.1(42001) 08006 LOG:  "
                     "could not receive data from client: Connection reset by peer")
    records = _server_attempt_records(
        "\n".join(lines), prefix, "172.18.0.1", 42001, "fixture", "synthetic",
    )
    for count in range(len(records) + 1):
        _check_server_startup(records[:count], outcome="allowed", complete=False)
    _check_server_startup(records, outcome="allowed", complete=True)
    for outcome in ("denied", "dead"):
        with pytest.raises(AssertionError):
            _check_server_startup(records, outcome=outcome, complete=True)


@pytest.mark.parametrize("damage", [
    "generic-08006", "wrong-state", "wrong-level", "wrong-pid", "wrong-role",
    "duplicate", "reordered", "missing-auth", "extra", "denial-reset",
])
def test_server_allowed_teardown_rejects_ambiguous_evidence(damage):
    prefix, lines = _startup_fixture_logs()
    denial = lines.pop()
    reset = (f"{prefix} 101 172.18.0.1(42001) 08006 LOG:  "
             "could not receive data from client: Connection reset by peer")
    lines.append(reset)
    if damage == "generic-08006":
        lines[-1] = reset.replace("Connection reset by peer", "unexpected transport failure")
    elif damage == "wrong-state":
        lines[-1] = reset.replace("08006", "00000")
    elif damage == "wrong-level":
        lines[-1] = reset.replace("LOG:", "FATAL:")
    elif damage == "wrong-pid":
        lines[-1] = reset.replace(" 101 ", " 102 ")
    elif damage == "wrong-role":
        lines[2] = lines[2].replace("user=fixture ", "user=other ")
    elif damage == "duplicate":
        lines.append(reset)
    elif damage == "reordered":
        lines[-2], lines[-1] = lines[-1], lines[-2]
    elif damage == "missing-auth":
        lines.pop(1)
    elif damage == "extra":
        lines.append(reset.replace("Connection reset by peer", "unknown"))
    else:
        lines.insert(-1, denial)
    records = _server_attempt_records(
        "\n".join(lines), prefix, "172.18.0.1", 42001, "fixture", "synthetic",
    )
    for outcome in ("allowed", "denied", "dead"):
        with pytest.raises(AssertionError):
            _check_server_startup(records, outcome=outcome, complete=True)


def test_server_reset_on_foreign_tuple_is_not_attributed():
    prefix, lines = _startup_fixture_logs()
    lines.pop()
    lines.append(f"{prefix} 101 172.18.0.1(42002) 08006 LOG:  "
                 "could not receive data from client: Connection reset by peer")
    records = _server_attempt_records(
        "\n".join(lines), prefix, "172.18.0.1", 42001, "fixture", "synthetic",
    )
    assert len(records) == 3 and all(kind != "peer-reset" for _, _, kind, _ in records)
    _check_server_startup(records, outcome="allowed", complete=True)


@pytest.mark.parametrize("damage", [
    "none", "generic", "state", "level", "pid", "duplicate", "reordered",
    "post-auth", "later-auth", "missing-receipt",
])
def test_server_pre_auth_tls_eof(damage):
    prefix, startup = _startup_fixture_logs()
    eof = (f"{prefix} 101 172.18.0.1(42001) 08P01 LOG:  "
           "could not accept SSL connection: EOF detected")
    lines = [startup[0], eof]
    if damage == "generic":
        lines[1] = eof.replace("EOF detected", "unexpected protocol failure")
    elif damage == "state":
        lines[1] = eof.replace("08P01", "08006")
    elif damage == "level":
        lines[1] = eof.replace("LOG:", "FATAL:")
    elif damage == "pid":
        lines[1] = eof.replace(" 101 ", " 102 ")
    elif damage == "duplicate":
        lines.append(eof)
    elif damage == "reordered":
        lines.reverse()
    elif damage == "post-auth":
        lines.insert(1, startup[1])
    elif damage == "later-auth":
        lines.extend(startup[1:])
    elif damage == "missing-receipt":
        lines.pop(0)
    records = _server_attempt_records(
        "\n".join(lines), prefix, "172.18.0.1", 42001, "fixture", "synthetic",
    )
    if damage == "none":
        for count in range(len(records) + 1):
            _check_server_startup(records[:count], outcome="dead", complete=False)
        _check_server_startup(records, outcome="dead", complete=True)
    else:
        with pytest.raises(AssertionError):
            _check_server_startup(records, outcome="dead", complete=True)
    for outcome in ("allowed", "denied"):
        with pytest.raises(AssertionError):
            _check_server_startup(records, outcome=outcome, complete=True)


def test_server_log_marker_waits_for_delayed_tail_and_binds_stream():
    prefix, lines = _startup_fixture_logs()
    marker = "gasha_ci_log_barrier_fixture"
    barrier = f"{prefix} 200 172.18.0.1(42002) 00000 LOG:  {marker}"
    args = (prefix, "172.18.0.1", 42001, "fixture", "synthetic", marker)
    early, flushed = _server_log_snapshot("", lines[0], *args)
    assert not flushed
    _check_server_startup(early, outcome="dead", complete=False)
    final, flushed = _server_log_snapshot("", "\n".join([*lines, barrier]), *args)
    assert flushed and final[:len(early)] == early
    with pytest.raises(AssertionError):
        _check_server_startup(final, outcome="dead", complete=True)
    with pytest.raises(AssertionError, match="wrong stream"):
        _server_log_snapshot(barrier, lines[0], *args)
    with pytest.raises(AssertionError, match="after server log marker"):
        _server_log_snapshot("", "\n".join([lines[0], barrier, lines[1]]), *args)
    with pytest.raises(AssertionError, match="duplicate server log marker"):
        _server_log_snapshot("", "\n".join([lines[0], barrier, barrier]), *args)


def test_server_log_identity_detects_same_class_rewrite_and_malformed_record():
    prefix, lines = _startup_fixture_logs()
    args = (prefix, "172.18.0.1", 42001, "fixture", "synthetic")
    original = _server_attempt_records("\n".join(lines), *args)
    changed = _server_attempt_records("\n".join(lines).replace("(hba:1)", "(hba:2)"), *args)
    assert [row[:3] for row in original] == [row[:3] for row in changed]
    assert original != changed
    with pytest.raises(AssertionError, match="malformed selected server record"):
        _server_attempt_records(f"{prefix} 101 172.18.0.1(42001) 00000", *args)


def _trace_record(attempt=1):
    return (json.dumps({
        "event": "cancel-peer-accepted", "pid": 10, "port": 0, "attempt": attempt,
    }) + "\n").encode()


def test_concurrent_trace_initial_creation_and_append(tmp_path):
    path = tmp_path / "admission-trace"
    trace = _ConcurrentAdmissionTrace(path)
    assert trace.read() == []
    path.touch()
    assert trace.read() == []
    path.write_bytes(_trace_record())
    assert [row["attempt"] for row in trace.read()] == [1]
    with path.open("ab") as stream:
        stream.write(_trace_record(2))
    assert [row["attempt"] for row in trace.read()] == [1, 2]


@pytest.mark.parametrize("damage", [
    "missing", "truncated", "rewritten", "replaced", "incomplete",
    "empty-record", "malformed", "bad-shape", "duplicate-attempt",
])
def test_concurrent_trace_rejects_changed_evidence(tmp_path, damage):
    path = tmp_path / "admission-trace"
    trace = _ConcurrentAdmissionTrace(path)
    initial = _trace_record()
    path.write_bytes(initial)
    assert len(trace.read()) == 1
    if damage == "missing":
        path.unlink()
    elif damage == "truncated":
        path.write_bytes(b"")
    elif damage == "rewritten":
        path.write_bytes(_trace_record(2))
    elif damage == "replaced":
        replacement = tmp_path / "replacement"
        replacement.write_bytes(initial)
        replacement.replace(path)
    else:
        additions = {
            "incomplete": b'{"event":',
            "empty-record": b"\n",
            "malformed": b"not-json\n",
            "bad-shape": b"{}\n",
            "duplicate-attempt": initial,
        }
        with path.open("ab") as stream:
            stream.write(additions[damage])
    with pytest.raises((AssertionError, ValueError)):
        trace.read()


def _exercise_concurrent_terminal_outcomes(
    scratch, gate, worker_args, journal, header, observer, upstream,
    worker_login, delivery_login, outbox, read_trace, drain_accept_queue, worker_password,
    *, abort=False,
):
    """A live or reserved-aborted relay overlaps closed peers and a denied UID."""
    from psycopg import sql

    trace_offset = len(read_trace())
    full_trace = read_trace

    def read_trace():
        return full_trace()[trace_offset:]

    def effects():
        with intents.alerts.connect(outbox) as check:
            return [
                check.execute(sql.SQL(
                    "SELECT to_jsonb(t) AS row FROM {} t ORDER BY to_jsonb(t)::text"
                ).format(sql.Identifier(table))).fetchall()
                for table in (
                    "shadow_alert_delivery", "shadow_delivery_receipts",
                    "security_audit_events", "evaluation_alerts", "analyst_case_events",
                )
            ]

    def witness_rows():
        return observer.execute(
            "SELECT reservation_count, journal_sha256 "
            "FROM gasha_physical_witness.reservations ORDER BY reservation_count"
        ).fetchall()

    def wait_for(predicate, *, live=None):
        deadline = monotonic() + 5
        while True:
            assert gate.poll() is None, "admission gateway exited"
            if live is not None:
                assert live.poll() is None, "initial peer exited before readiness"
            rows = read_trace()
            if predicate(rows):
                return rows
            assert monotonic() < deadline, rows
            sleep(0.02)

    def events_for(rows, attempt):
        return [row for row in rows if row.get("attempt") == attempt]

    marker = scratch / "cancel-before-reservation"
    release = scratch / "release-cancellation"
    endpoint = scratch / "socket" / ".s.PGSQL.15432"
    # Both peers connect before the first can leave the held cancellation check.
    # The same PID deliberately creates two independent kernel sockets.
    raw = (
        "import os, socket, sys; "
        "a = socket.socket(socket.AF_UNIX); b = socket.socket(socket.AF_UNIX); "
        "a.connect(sys.argv[1]); b.connect(sys.argv[1]); "
        "print(os.getpid(), flush=True); sys.stdin.readline(); a.close(); b.close()"
    )
    before = effects()
    initial = journal.read_bytes()
    initial_rows = witness_rows()
    assert initial.startswith(header)
    prefixes = [header]
    for line in initial[len(header):].splitlines(keepends=True):
        prefixes.append(prefixes[-1] + line)
    assert initial_rows == [(i, sha256(value).hexdigest()) for i, value in enumerate(prefixes)]
    if not abort:
        assert len(before[0]) == 3 and initial == header
    hold_abort = scratch / "hold-reserved-abort"
    release_abort = scratch / "release-reserved-abort"
    raw_wait = (
        "import os, socket, sys; "
        "s = socket.socket(socket.AF_UNIX); s.settimeout(15); "
        "s.connect(sys.argv[1]); print(os.getpid(), flush=True); "
        "assert s.recv(1) == b''; s.close()"
    )
    marker.touch()
    release.touch()
    if abort:
        hold_abort.touch()
    args = [*worker_args[:10], raw_wait, str(endpoint)] if abort else [
        *worker_args, "allowed",
    ]
    try:
        with _process(args) as live:
            if not abort:
                live.stdin.write(worker_password + "\n")
                live.stdin.flush()
            peer_or_backend_pid = int(_line(live))
            boundary = "reserved-abort-paused" if abort else "connected"
            rows = wait_for(
                lambda rows: any(row["event"] == boundary for row in rows), live=live,
            )
            state = journal.read_bytes()
            assert state.startswith(initial)
            port = int(state[len(initial):].strip())
            assert state == initial + f"{port}\n".encode()
            assert port not in {int(line) for line in initial[len(header):].splitlines()}
            reserved_rows = [*initial_rows, (len(initial_rows), sha256(state).hexdigest())]
            assert witness_rows() == reserved_rows
            accepted = [row for row in rows if row["event"] == "cancel-peer-accepted"]
            assert len(accepted) == 1, rows
            first = accepted[0]
            assert first["uid"] == 62002
            def assert_first_session():
                if abort:
                    assert first["pid"] == peer_or_backend_pid
                    assert upstream.execute(
                        "SELECT count(*) FROM pg_stat_activity WHERE usename = %s",
                        (worker_login,),
                    ).fetchone() == (0,)
                else:
                    assert upstream.execute(
                        "SELECT client_port, usename FROM pg_stat_activity WHERE pid = %s",
                        (peer_or_backend_pid,),
                    ).fetchone() == (port, worker_login)

            assert_first_session()
            release.unlink()
            with _process([*worker_args[:10], raw, str(endpoint)]) as peers:
                peer_pid = int(_line(peers))
                rows = wait_for(lambda rows: any(
                    row["event"] == "cancel-check-paused" and row["pid"] == peer_pid
                    for row in rows
                ))
                assert peer_pid != first["pid"]
                peers.stdin.write("\n")
                peers.stdin.flush()
                assert peers.wait(timeout=5) == 0
            # The two peers are closed before either can reserve capacity.
            release.touch()
            drain_accept_queue()
            rows = wait_for(lambda rows: any(
                row["event"] == "cancel-peer-closed"
                and row.get("attempt") in {
                    entry["attempt"] for entry in rows
                    if entry["event"] == "cancel-peer-accepted" and entry["uid"] == 62003
                }
                for row in rows
            ))
            accepted = [row for row in rows if row["event"] == "cancel-peer-accepted"]
            assert len(accepted) == 4, rows
            assert [row["uid"] for row in accepted] == [62002, 62002, 62002, 62003]
            assert len({row["attempt"] for row in accepted}) == 4
            assert [row["pid"] for row in accepted[1:3]] == [peer_pid, peer_pid]
            for entry in accepted[1:3]:
                events = events_for(rows, entry["attempt"])
                assert [row["event"] for row in events] == [
                    "cancel-peer-accepted", "cancel-check-paused",
                    "cancelled-before-reservation", "cancel-peer-closed",
                ], events
                assert all(row["pid"] == peer_pid for row in events)
            denied = events_for(rows, accepted[3]["attempt"])
            assert [row["event"] for row in denied] == [
                "cancel-peer-accepted", "cancel-peer-closed",
            ], denied
            assert all(row["pid"] == accepted[3]["pid"] for row in denied)
            # The first reserved relay remains held across both cancellations.
            assert not any(row["event"] == "end" for row in events_for(rows, first["attempt"]))
            assert_first_session()
            assert journal.read_bytes() == state and witness_rows() == reserved_rows
            assert effects() == before
            if abort:
                release_abort.touch()
            else:
                live.stdin.write("\n")
                live.stdin.flush()
            assert live.wait(timeout=5) == 0
        rows = wait_for(lambda rows: any(
            row["event"] == "end" and row.get("attempt") == first["attempt"] for row in rows
        ))
        events = events_for(rows, first["attempt"])
        terminal = (
            ["reserved-abort-paused", "aborted-before-connect"] if abort
            else ["cancel-upstream-connect", "connected"]
        )
        assert [row["event"] for row in events] == [
            "cancel-peer-accepted", "cancel-check-paused", "cancel-check-live",
            "cancel-upstream-bind", "reserve-start", "reserve-committed", "start",
            *terminal, "cancel-peer-closed", "end",
        ], events
        assert all(row["pid"] == first["pid"] for row in events)
        assert [row["port"] for row in events if row["port"]] == [port] * (6 if abort else 5)
        assert journal.read_bytes() == state and witness_rows() == reserved_rows
        deadline = monotonic() + 5
        while upstream.execute(
            "SELECT count(*) FROM pg_stat_activity WHERE usename IN (%s, %s)",
            (worker_login, delivery_login),
        ).fetchone() != (0,):
            assert monotonic() < deadline
            sleep(0.02)
        assert effects() == before
        if abort:
            # Even with spare capacity, a real bind to the consumed port must
            # be denied without an upstream connection or another reservation.
            hold_abort.unlink()
            forced = scratch / "force-retained-port"
            offset = len(read_trace())
            forced.write_text(str(port))
            try:
                with _process([*worker_args[:10], raw_wait, str(endpoint)]) as denied_peer:
                    denied_pid = int(_line(denied_peer))
                    assert denied_peer.wait(timeout=5) == 0
                rows = wait_for(lambda rows: any(
                    row["event"] == "forced-peer-closed" for row in rows[offset:]
                ))
                rejected = rows[offset:]
                assert [row["event"] for row in rejected] == [
                    "forced-peer-accepted", "accepted", "forced-bound", "forced-peer-closed",
                ], rejected
                assert all(row["pid"] == denied_pid for row in rejected)
                assert rejected[0]["attempt"] == rejected[2]["attempt"] == rejected[3]["attempt"]
                assert rejected[2]["candidate_port"] == port
            finally:
                forced.unlink()
            assert journal.read_bytes() == state and witness_rows() == reserved_rows
            assert effects() == before
        # Preserve the independent non-enforcing scoring path at quiescence.
        intents.score(outbox, intents.alerts.event(tenant="tenant-b"), tenant="tenant-b")
        after = effects()
        assert len(after[0]) == len(before[0]) + 1
        assert all(row in after[0] for row in before[0])
        assert after[1:] == before[1:]
        assert journal.read_bytes() == state and witness_rows() == reserved_rows
    finally:
        release.touch()
        release_abort.touch()
        marker.unlink(missing_ok=True)
        release.unlink(missing_ok=True)
        hold_abort.unlink(missing_ok=True)
        release_abort.unlink(missing_ok=True)


def _exercise_late_event_commit(p, gate, observer, owner_pid, prefix, started, *, fault):
    """Hold the real append transaction at a deferred server-side commit barrier."""
    import psycopg

    identity = prefix[0][:2]
    observe = "SELECT gasha_physical_witness.observe_attempt_quarantine_v1(%s,%s)"
    # Verify effective settings on the actual writer session, not the observer.
    settings = json.loads((p / "late-commit-settings").read_text())
    expected = "0" if fault else "3s"
    assert settings == [owner_pid, expected, expected, "0"], settings
    # Disposable witness only: no production trigger or writer monkeypatch.
    # PostgreSQL's default does not poll for client disconnect during a query.
    observer.execute("""
        CREATE FUNCTION gasha_physical_witness.test_late_event_commit()
        RETURNS trigger LANGUAGE plpgsql AS $late_commit$
        BEGIN
            PERFORM pg_catalog.pg_advisory_xact_lock(470200);
            RETURN NEW;
        END;
        $late_commit$
    """)
    observer.execute("""
        CREATE CONSTRAINT TRIGGER test_late_event_commit
        AFTER INSERT ON gasha_physical_witness.attempt_events_v1
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
        WHEN (NEW.phase = 'accepted')
        EXECUTE FUNCTION gasha_physical_witness.test_late_event_commit()
    """)

    def events():
        return observer.execute(
            "SELECT * FROM gasha_physical_witness.attempt_events_v1 ORDER BY sequence"
        ).fetchall()

    def blocked():
        return observer.execute(
            "SELECT count(*) FROM pg_locks WHERE pid=%s "
            "AND locktype='advisory' AND NOT granted", (owner_pid,),
        ).fetchone() == (1,)

    observer.execute("SELECT pg_advisory_lock(470200)")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as pending:
            pending.connect(str(p / "socket" / ".s.PGSQL.15432"))
            while not blocked():
                assert monotonic() < started + 3, "append did not reach deferred commit"
                assert gate.poll() is None
                sleep(0.02)
            # The actual event insert remains invisible to the independent observer.
            assert events() == prefix
            activity = observer.execute(
                "SELECT state, wait_event_type, wait_event, backend_xid IS NOT NULL "
                "FROM pg_stat_activity WHERE pid=%s", (owner_pid,),
            ).fetchone()
            assert activity == ("active", "Lock", "advisory", True), (owner_pid, activity)
            status = gate.wait(timeout=8)
            stderr = gate.stderr.read()
            if fault:
                assert status == -signal.SIGALRM, (owner_pid, settings, activity, status, stderr)
            else:
                # The real protected connection normally has shorter server
                # timeouts than its kernel authority timer. Require a specific
                # PostgreSQL cancellation, not merely an arbitrary exit code.
                assert status == 1, (owner_pid, settings, activity, status, stderr)
                assert (
                    "psycopg.errors.QueryCanceled: canceling statement due to statement timeout"
                    in stderr
                    or "psycopg.errors.LockNotAvailable: canceling statement due to lock timeout"
                    in stderr
                ), (owner_pid, settings, activity, stderr)
            assert monotonic() < started + 8
            pending.settimeout(1)
            assert pending.recv(1) == b""
            if fault:
                # Do not terminate the server backend. It must still own the
                # uncommitted transaction after the client process is gone.
                assert blocked(), (owner_pid, settings, activity, stderr)
                # The gateway is dead but the server transaction still owns
                # the binding. Even the schema owner cannot observe final state.
                observer.execute("SET ROLE witness_owner")
                try:
                    with pytest.raises(psycopg.errors.LockNotAvailable):
                        observer.execute(observe, identity)
                    assert observer.execute(
                        "SELECT count(*) FROM gasha_physical_witness.attempt_quarantine_v1"
                    ).fetchone() == (0,)
                finally:
                    observer.execute("RESET ROLE")
            else:
                assert not blocked()
            assert events() == prefix
    finally:
        assert observer.execute("SELECT pg_advisory_unlock(470200)").fetchone() == (True,)

    # Release only after client authority has expired. Require the actual
    # server-side commit and natural backend retirement, not an injected row.
    while observer.execute(
        "SELECT count(*) FROM pg_stat_activity WHERE pid=%s", (owner_pid,),
    ).fetchone() != (0,):
        assert monotonic() < started + 12, "late-commit witness did not retire"
        sleep(0.05)
    committed = events()
    # Both outcomes now have a retired original writer. The immutable
    # observation must include the actual final prefix, not the pre-death view.
    observer.execute("SET ROLE witness_owner")
    try:
        assert observer.execute(observe, identity).fetchone() == (True,)
        reservation = observer.execute(
            "SELECT reservation_count, journal_sha256 "
            "FROM gasha_physical_witness.reservations ORDER BY reservation_count DESC LIMIT 1"
        ).fetchone()
        assert observer.execute(
            "SELECT writer_backend_pid, event_sequence, reservation_count, "
            "journal_sha256, unresolved_attempts FROM gasha_physical_witness.attempt_quarantine_v1"
        ).fetchone() == (owner_pid, committed[-1][2], *reservation, 2 if fault else 1)
    finally:
        observer.execute("RESET ROLE")
    if not fault:
        assert committed == prefix, (owner_pid, settings, activity, stderr)
        return committed
    assert len(committed) == len(prefix) + 1 and committed[:-1] == prefix
    assert committed[-1][2:10] == (
        prefix[-1][2] + 1, max(row[3] for row in prefix) + 1,
        os.getpid(), os.getuid(), os.getgid(), "accepted", None, None,
    )
    assert committed[-1][10:13] == prefix[-1][10:13]
    assert committed[-1][11] == owner_pid
    assert committed[-1][13] != prefix[-1][13]
    return committed


@pytest.mark.parametrize(
    "mode", ["restricted", "restricted-exhaustion", "restricted-concurrent-terminal",
             "restricted-claim-startup", "restricted-claim-nonpristine", "restricted-owner-idle-loss",
             "restricted-owner-stalled-probe", "restricted-owner-stalled-append",
             "restricted-owner-committed-ack-lost", "restricted-owner-late-commit",
             "restricted-owner-commit-timeout", "restricted-concurrent-reserved-abort",
             "restricted-witness-crash",
             "restricted-journal-crash", "restricted-journal-crash-nonexhausted",
             "restricted-legacy-journal-crash", "restricted-legacy-journal-crash-nonexhausted",
             "installed-service", "installed-systemd-graceful", "installed-systemd-forced",
             "installed-systemd-parent-loss", "installed-systemd-final-attempt",
             "installed-revocation",
             "installed-revocation-delayed", "installed-revocation-retiring",
              "installed-revocation-late-upstream",
             "installed-revocation-cancelled", "installed-revocation-cancelled-repeat"],
)
def test_connected_independent_witness_denies_unwitnessed_gateway_and_preserves_scoring(
    claim_outbox, mode,
):
    import psycopg
    from psycopg import sql

    exhaustion = mode == "restricted-exhaustion"
    legacy_diagnostic = mode.startswith("restricted-legacy-")
    crash = mode in ("restricted-witness-crash", "restricted-journal-crash",
                     "restricted-journal-crash-nonexhausted") or legacy_diagnostic
    installed = not mode.startswith("restricted")
    systemd = mode.startswith("installed-systemd-")
    final_attempt = mode == "installed-systemd-final-attempt"
    expected_delivered = 1 if final_attempt else 2
    revoked = mode.startswith("installed-revocation")
    delayed = mode == "installed-revocation-delayed"
    ordinary_reconnect = mode == "installed-revocation"
    late_upstream = mode == "installed-revocation-late-upstream"
    outbox, connect, roles = claim_outbox
    delivery_login = roles["work_a"][0]
    principal = intents.alerts.principal()
    with intents.alerts.connect(outbox) as admin:
        for script in ("shadow_outbox_delivery_guard.sql", "shadow_outbox_complete.sql"):
            admin.execute((intents.alerts.MIGRATIONS.parent / script).read_text())
        admin.execute(
            """INSERT INTO shadow_materializer_authority
               (binding_id, actor_ref, credential_digest, expires_at)
               SELECT binding_id, %s, %s, %s FROM shadow_outbox_role_bindings
               WHERE role_oid = %s::regrole::oid""",
            (principal.audit_actor, sha256(principal.credential_ref.encode()).hexdigest(),
             principal.expires_at, delivery_login),
        )
        for function in ("shadow_read_claimed_alert", "shadow_read_claimed_case_history"):
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION {}(uuid,uuid,text,text,text) TO {}"
            ).format(sql.Identifier(function), sql.Identifier(delivery_login)))
        for function in ("shadow_complete_claimed_alert", "shadow_recover_delivery"):
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION {}(uuid,uuid,text,text,text,text,text) TO {}"
            ).format(sql.Identifier(function), sql.Identifier(delivery_login)))
    roles_fixture.grant_claim(outbox, delivery_login)
    binding = roles_fixture._grant_session_registration(outbox, delivery_login)
    with connect("work_a") as probe:
        delivery_config = {
            "subject": principal.subject, "issuer": principal.issuer,
            "credential_ref": principal.credential_ref,
            "capabilities": sorted(cap.value for cap in principal.capabilities),
            "expires_at": principal.expires_at.isoformat(),
            "database": probe.info.dbname, "login": delivery_login,
            "password": probe.info.password, "schema": outbox, "binding": str(binding),
        }
    prior_claim = None
    if final_attempt:
        # Seed only the history preceding the installed attempt, using real
        # restricted claims and natural expiry before introducing the second intent.
        with connect("work_a") as seed:
            for number in (1, 2):
                claim = seed.execute(
                    roles_fixture.CLAIM_SQL, (*roles_fixture.claim_args()[:3], 1),
                ).fetchone()
                assert claim is not None
                if prior_claim is not None:
                    assert claim["event_id"] == prior_claim["event_id"]
                    assert claim["lease_token"] != prior_claim["lease_token"]
                prior_claim = claim
                deadline = monotonic() + 5
                while True:
                    with intents.alerts.connect(outbox) as check:
                        row = check.execute(
                            "SELECT attempts, lease_token, "
                            "leased_until <= clock_timestamp() AS expired "
                            "FROM shadow_alert_delivery WHERE tenant_id = 'tenant-a' "
                            "AND event_id = %s", (claim["event_id"],),
                        ).fetchone()
                    assert row["attempts"] == number
                    assert row["lease_token"] == claim["lease_token"]
                    if row["expired"]:
                        break
                    assert monotonic() < deadline
                    sleep(0.05)
    second = intents.alerts.event()
    intents.score(outbox, second)
    source = os.environ["GASHA_TEST_PG_DIRECT_SOURCE"]
    target = os.environ["GASHA_TEST_PG_DIRECT_TARGET"]
    upstream_container = os.environ["GASHA_TEST_PG_CONTAINER"]
    network = _docker("inspect", "--format",
                      "{{range $name, $v := .NetworkSettings.Networks}}{{$name}}{{end}}",
                      upstream_container)
    root = Path(__file__).resolve().parents[1]
    token = uuid4().hex[:12]
    container = "gasha-witness-ci-" + token
    admin_password, worker_password, witness_password, provision_password = (
        uuid4().hex for _ in range(4)
    )
    worker_login = "gasha_connected_" + token
    capacity = 2 if mode.endswith("-nonexhausted") else (
        1 if crash else (32 if installed else 4)
    )
    uid, gid = 62002, os.getgid()
    assert os.getuid() != uid
    with _connected_scratch(systemd) as scratch:
        p = Path(scratch)
        p.chmod(0o755)
        ca, key = p / "witness.crt", p / "witness.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
             "-keyout", str(key), "-out", str(ca)],
            check=True, capture_output=True, timeout=15,
        )
        key.chmod(0o600)
        try:
            _docker("run", "-d", "--name", container, "--network", network,
                    "-e", "POSTGRES_USER=witness_admin", "-e", "POSTGRES_DB=witness_test",
                    "-e", "POSTGRES_PASSWORD=" + admin_password, "postgres:16")
            deadline = monotonic() + 30
            while True:
                ready = subprocess.run(
                    ["docker", "exec", container, "pg_isready", "-h", "127.0.0.1",
                     "-U", "witness_admin", "-d", "witness_test"],
                    capture_output=True, check=False, timeout=5,
                )
                if ready.returncode == 0:
                    break
                assert monotonic() < deadline, "independent witness did not start"
                sleep(0.2)
            witness_ip = _docker("inspect", "--format",
                                 "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                                 container)
            assert len({source, target, witness_ip}) == 3
            _docker("cp", str(key), container + ":/tmp/server.key")
            _docker("cp", str(ca), container + ":/tmp/server.crt")
            _docker("exec", "-u", "root", container, "sh", "-ec",
                    'install -o postgres -g postgres -m 0600 /tmp/server.key "$PGDATA/server.key"; '
                    'install -o postgres -g postgres -m 0644 /tmp/server.crt "$PGDATA/server.crt"; '
                    'rm /tmp/server.key /tmp/server.crt')
            key.unlink()
            _docker("exec", container, "psql", "-U", "witness_admin", "-d", "witness_test",
                    "-v", "ON_ERROR_STOP=1", "-c", "ALTER SYSTEM SET ssl = on")
            hba = (
                "local all witness_admin trust\n"
                f"hostssl witness_test witness_admin {source}/32 scram-sha-256\n"
                f"hostssl witness_test witness_gateway {source}/32 scram-sha-256\n"
                f"hostssl witness_test witness_provisioner {source}/32 scram-sha-256\n"
                "host all all all reject\n"
            )
            _docker("exec", "-u", "postgres", container, "sh", "-ec",
                    'printf "%s" "$1" > "$PGDATA/pg_hba.conf"', "sh", hba)
            _docker("exec", container, "psql", "-U", "witness_admin", "-d", "witness_test",
                    "-c", "SELECT pg_reload_conf()")
            witness_options = {
                "host": "localhost", "hostaddr": witness_ip, "port": 5432,
                "dbname": "witness_test", "sslmode": "verify-full", "sslrootcert": str(ca),
                "connect_timeout": 3, "autocommit": True,
            }
            deadline = monotonic() + 15
            while True:
                try:
                    witness_admin = psycopg.connect(
                        **witness_options, user="witness_admin", password=admin_password,
                    )
                    break
                except psycopg.OperationalError:
                    assert monotonic() < deadline, "witness TLS did not become ready"
                    sleep(0.2)
            with (
                witness_admin as observer,
                psycopg.connect(intents.alerts.DSN, autocommit=True) as upstream,
                _server_connection_evidence(
                    upstream, upstream_container, enabled=late_upstream or ordinary_reconnect,
                ) as server_evidence,
            ):
                observer.execute("CREATE ROLE witness_owner NOLOGIN")
                for login, password in (
                    ("witness_gateway", witness_password),
                    ("witness_provisioner", provision_password),
                ):
                    observer.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                        sql.Identifier(login), sql.Literal(password),
                    ))
                observer.execute("REVOKE TEMP ON DATABASE witness_test FROM PUBLIC")
                observer.execute("GRANT CREATE, TEMP ON DATABASE witness_test TO witness_owner")
                assert observer.execute(
                    "SELECT rolcanlogin, rolsuper FROM pg_roles WHERE rolname='witness_owner'"
                ).fetchone() == (False, False)
                assert observer.execute(
                    "SELECT has_database_privilege('witness_owner','witness_test','TEMP'),"
                    "has_database_privilege('witness_gateway','witness_test','TEMP')"
                ).fetchone() == (True, False)
                observer.execute("SET ROLE witness_owner")
                observer.execute((root / "db/shadow_physical_admission_witness.sql").read_text())
                observer.execute((root / "db/witness-migrations/001_attempt_stream_v1.sql").read_text())
                observer.execute("RESET ROLE")
                observer.execute("REVOKE CREATE ON DATABASE witness_test FROM witness_owner")
                observer.execute("GRANT USAGE ON SCHEMA gasha_physical_witness "
                                 "TO witness_gateway, witness_provisioner")
                observer.execute("GRANT EXECUTE ON FUNCTION gasha_physical_witness."
                                 "provision(name,uuid,uuid,integer,inet,integer,inet) "
                                 "TO witness_provisioner")
                for signature in ("latest(uuid,uuid)", "append(uuid,uuid,integer,text,text)"):
                    observer.execute("GRANT EXECUTE ON FUNCTION gasha_physical_witness."
                                     + signature + " TO witness_gateway")
                observer.execute(
                    "GRANT EXECUTE ON FUNCTION gasha_physical_witness.append_attempt_v1"
                    "(uuid,uuid,uuid,bigint,bigint,integer,bigint,bigint,text,integer,integer) TO witness_gateway"
                )
                observer.execute(
                    "GRANT EXECUTE ON FUNCTION gasha_physical_witness.claim_attempt_stream_v1"
                    "(uuid,uuid,uuid) TO witness_gateway"
                )
                observer.execute(
                    "GRANT EXECUTE ON FUNCTION gasha_physical_witness.check_attempt_owner_v1"
                    "(uuid,uuid,uuid) TO witness_gateway"
                )
                identity = str(uuid4()), str(uuid4())
                attempt_stream = str(uuid4())
                header = (
                    f"v3 {identity[0]} {identity[1]} {target} 5432 {source} {capacity}\n"
                ).encode()
                with psycopg.connect(
                    **witness_options, user="witness_provisioner", password=provision_password,
                ) as provisioner:
                    assert provisioner.execute(
                        "SELECT gasha_physical_witness.provision(%s,%s,%s,%s,%s,%s,%s)",
                        ("witness_gateway", *identity, capacity, target, 5432, source),
                    ).fetchone() == (sha256(header).hexdigest(),)
                with pytest.raises(psycopg.OperationalError):
                    psycopg.connect(
                        **(witness_options | {"sslmode": "disable"}),
                        user="witness_gateway", password=witness_password,
                    )
                # A scoped append and its server-derived writer row must
                # roll back together, even when the login has no table access.
                with psycopg.connect(
                    **witness_options, user="witness_gateway", password=witness_password,
                ) as writer:
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        writer.execute("SELECT * FROM gasha_physical_witness.reservation_writers")
                    with writer.transaction(force_rollback=True):
                        assert writer.execute(
                            "SELECT gasha_physical_witness.append(%s,%s,0,%s,%s)",
                            (*identity, sha256(header).hexdigest(),
                             sha256(header + b"12345\n").hexdigest()),
                        ).fetchone() == (1,)
                        assert writer.execute(
                            "SELECT reservation_count FROM gasha_physical_witness.latest(%s,%s)",
                            identity,
                        ).fetchone() == (1,)
                    assert writer.execute(
                        "SELECT reservation_count FROM gasha_physical_witness.latest(%s,%s)",
                        identity,
                    ).fetchone() == (0,)
                assert observer.execute(
                    "SELECT count(*) FROM gasha_physical_witness.reservation_writers"
                ).fetchone() == (0,)
                # Seed only after the legacy rollback probe; the v1 shared
                # reservation guard requires a committed reserve-start event.
                if legacy_diagnostic:
                    # This marker is consumed only by the test child, never the
                    # protected launcher. No v1 stream is provisioned.
                    (p / "legacy-diagnostic").touch()
                elif mode != "restricted-claim-startup":
                    observer.execute(
                        "INSERT INTO gasha_physical_witness.attempt_streams_v1 VALUES (%s,%s,%s)",
                        (*identity, attempt_stream),
                    )
                journal = p / "journal"
                journal.write_bytes(header)
                journal.chmod(0o600)
                inode = journal.stat()
                (p / "socket").mkdir()
                (p / "socket").chmod(0o2750)
                secret = p / "witness.password"
                secret.write_text(witness_password)
                secret.chmod(0o600)
                (p / "manifest.json").write_text(json.dumps({
                    "installation": identity[0], "generation": identity[1],
                    "attempt_stream": attempt_stream,
                    "listen_port": 15432, "upstream_ip": target, "upstream_port": 5432,
                    "source_ip": source, "capacity": capacity, "journal_device": inode.st_dev,
                    "journal_inode": inode.st_ino, "lifetime_seconds": 30,
                    "service_uid": os.getuid(), "worker_uid": uid, "worker_gid": gid,
                    "witness_host": "localhost", "witness_ip": witness_ip, "witness_port": 5432,
                    "witness_database": "witness_test", "witness_login": "witness_gateway",
                    "witness_ca_sha256": sha256(ca.read_bytes()).hexdigest(),
                }))
                for relative in ("scripts/shadow_worker_namespace.sh",
                                 "src/gasha/cases/shadow_worker_transport.py"):
                    dst = p / Path(relative).name
                    shutil.copyfile(root / relative, dst)
                    dst.chmod(0o444)
                upstream_ca = p / "upstream.crt"
                shutil.copyfile(os.environ["GASHA_TEST_POSTGRES_TLS_CA"], upstream_ca)
                upstream_ca.chmod(0o444)
                subprocess.run(["sudo", "-n", "chown", "0:0", str(upstream_ca)],
                               check=True, timeout=10)
                shutil.copytree(root / "src" / "gasha", p / "src" / "gasha",
                                ignore=shutil.ignore_patterns("__pycache__"))
                upstream.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(worker_login), sql.Literal(worker_password),
                ))
                try:
                    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
                    command = [sys.executable, "-I", "-u", "-c", _GATE,
                               str(root / "scripts"), str(p)]
                    worker_args = [
                        "sudo", "-n", "/bin/sh", str(p / "shadow_worker_namespace.sh"),
                        str(uid), str(gid), sys.executable, "-I", "-u", "-c", _WORKER,
                        str(p), str(uid), target, witness_ip, upstream.info.dbname, worker_login,
                    ]
                    if mode in ("restricted-claim-startup", "restricted-claim-nonpristine"):
                        endpoint = p / "socket" / ".s.PGSQL.15432"

                        def deny_start(reason):
                            result = subprocess.run(
                                command, env=env, text=True, capture_output=True,
                                timeout=10, check=False,
                            )
                            assert result.returncode != 0 and not result.stdout
                            error_type = {
                                "unbound attempt writer": "InsufficientPrivilege",
                                "unsafe attempt owner marker": "InsufficientPrivilege",
                                "attempt stream is not pristine or already claimed": "InvalidParameterValue",
                            }[reason]
                            stderr_lines = result.stderr.rstrip().splitlines()
                            # Psycopg renders the SQLSTATE-specific exception before
                            # PostgreSQL's multiline CONTEXT diagnostic.
                            assert stderr_lines[-2] == f"psycopg.errors.{error_type}: {reason}"
                            assert stderr_lines[-1].startswith(
                                "CONTEXT:  PL/pgSQL function "
                                "gasha_physical_witness.claim_attempt_stream_v1(uuid,uuid,uuid)"
                            )
                            assert not endpoint.exists() and journal.read_bytes() == header
                            assert observer.execute(
                                "SELECT max(reservation_count) FROM gasha_physical_witness.reservations"
                            ).fetchone() == (0,)
                            assert upstream.execute(
                                "SELECT count(*) FROM pg_stat_activity WHERE usename IN (%s, %s)",
                                (worker_login, delivery_login),
                            ).fetchone() == (0,)

                        with intents.alerts.connect(outbox) as check:
                            tables = ("shadow_alert_delivery", "evaluation_alerts",
                                      "analyst_case_events", "shadow_delivery_receipts")
                            before = [intents.count(check, table) for table in tables]
                        if mode == "restricted-claim-nonpristine":
                            # Privileged diagnostic fixture only: model an
                            # unclaimed dirty stream without authorizing a
                            # production preclaim append or claiming observation.
                            observer.execute(
                                "INSERT INTO gasha_physical_witness.attempt_events_v1 "
                                "(installation,generation,sequence,attempt,pid,uid,gid,phase,"
                                "writer_oid,writer_backend_pid,witness_started,writer_xid) "
                                "VALUES (%s,%s,1,1,123,1000,1000,'accepted',"
                                "(SELECT oid FROM pg_roles WHERE rolname='witness_gateway'),"
                                "pg_backend_pid(),pg_postmaster_start_time(),pg_current_xact_id())",
                                identity,
                            )
                            deny_start("attempt stream is not pristine or already claimed")
                            assert observer.execute(
                                "SELECT count(*) FROM gasha_physical_witness.attempt_claims_v1"
                            ).fetchone() == (0,)
                            assert observer.execute(
                                "SELECT phase FROM gasha_physical_witness.attempt_events_v1"
                            ).fetchall() == [("accepted",)]
                        else:
                            deny_start("unbound attempt writer")
                            observer.execute(
                                "INSERT INTO gasha_physical_witness.attempt_streams_v1 VALUES (%s,%s,%s)",
                                (*identity, attempt_stream),
                            )
                            manifest_path = p / "manifest.json"
                            original_manifest = manifest_path.read_text()
                            manifest = json.loads(original_manifest)
                            manifest["attempt_stream"] = str(uuid4())
                            manifest_path.write_text(json.dumps(manifest))
                            deny_start("unbound attempt writer")
                            manifest_path.write_text(original_manifest)
                            # Named default ACL drift after migration affects
                            # only newly created objects, including the marker.
                            for privilege in ("UPDATE", "SELECT"):
                                observer.execute(
                                    "ALTER DEFAULT PRIVILEGES FOR ROLE witness_owner "
                                    f"GRANT {privilege} ON TABLES TO witness_gateway"
                                )
                                try:
                                    deny_start("unsafe attempt owner marker")
                                    assert observer.execute(
                                        "SELECT count(*) FROM gasha_physical_witness.attempt_claims_v1"
                                    ).fetchone() == (0,)
                                    assert observer.execute(
                                        "SELECT count(*) FROM gasha_physical_witness.attempt_events_v1"
                                    ).fetchone() == (0,)
                                    assert observer.execute(
                                        "SELECT count(*) FROM gasha_physical_witness.reservation_writers"
                                    ).fetchone() == (0,)
                                finally:
                                    observer.execute(
                                        "ALTER DEFAULT PRIVILEGES FOR ROLE witness_owner "
                                        f"REVOKE {privilege} ON TABLES FROM witness_gateway"
                                    )
                            with _process(command, env) as gate:
                                assert _line(gate) == str(endpoint)
                                claim = observer.execute(
                                    "SELECT * FROM gasha_physical_witness.attempt_claims_v1"
                                ).fetchall()
                                assert len(claim) == 1
                                assert observer.execute(
                                    "SELECT count(*) FROM gasha_physical_witness.attempt_events_v1"
                                ).fetchone() == (0,)
                            # Test-owner socket cleanup is not restart authority.
                            endpoint.unlink(missing_ok=True)
                            for _ in range(2):
                                deny_start("attempt stream is not pristine or already claimed")
                                assert observer.execute(
                                    "SELECT * FROM gasha_physical_witness.attempt_claims_v1"
                                ).fetchall() == claim
                                assert observer.execute(
                                    "SELECT count(*) FROM gasha_physical_witness.attempt_events_v1"
                                ).fetchone() == (0,)
                        with intents.alerts.connect(outbox) as check:
                            assert [intents.count(check, table) for table in tables] == before
                        intents.score(outbox, intents.alerts.event(tenant="tenant-b"), tenant="tenant-b")
                        with intents.alerts.connect(outbox) as check:
                            assert [intents.count(check, table) for table in tables] == [
                                before[0] + 1, *before[1:],
                            ]
                        return
                    if mode in ("restricted-owner-late-commit", "restricted-owner-commit-timeout"):
                        (p / "late-commit-mode").write_text(
                            "fault" if mode == "restricted-owner-late-commit" else "default"
                        )
                    with _process(command, env) as gate:
                        assert _line(gate) == str(p / "socket" / ".s.PGSQL.15432")
                        if not legacy_diagnostic:
                            assert observer.execute(
                                "SELECT count(*) FROM gasha_physical_witness.attempt_claims_v1"
                            ).fetchone() == (1,)
                        # Group reachability alone must not allocate a slot.
                        outsider = (
                            "import os, socket, sys; "
                            "s = socket.socket(socket.AF_UNIX); s.settimeout(5); "
                            "s.connect(sys.argv[1]); assert s.recv(1) == b''; "
                            "print(os.getpid(), flush=True)"
                        )
                        def drain_accept_queue():
                            # A denied peer behind exited producers is a FIFO
                            # accept-loop barrier; it must never reserve a slot.
                            result = subprocess.run(
                                ["sudo", "-n", "setpriv", "--reuid=62003", f"--regid={gid}",
                                 "--clear-groups", "--no-new-privs", sys.executable, "-I", "-c",
                                 outsider, str(p / "socket" / ".s.PGSQL.15432")],
                                check=True, timeout=10, capture_output=True, text=True,
                            )
                            assert result.stdout.strip().isdecimal()
                            return int(result.stdout.strip())

                        strict_trace = _ConcurrentAdmissionTrace(p / "admission-trace")

                        def read_trace():
                            if late_upstream or ordinary_reconnect:
                                return strict_trace.read()
                            raw = (p / "admission-trace").read_text()
                            if crash:
                                assert not raw or raw.endswith("\n"), "incomplete crash trace record"
                                return [json.loads(line) for line in raw.splitlines()]
                            return [json.loads(line) for line in raw.splitlines() if line]

                        drain_accept_queue()
                        assert journal.read_bytes() == header
                        assert observer.execute(
                            "SELECT max(reservation_count) FROM gasha_physical_witness.reservations"
                        ).fetchone() == (0,)
                        if mode in ("restricted-concurrent-terminal",
                                    "restricted-concurrent-reserved-abort"):
                            abort = mode == "restricted-concurrent-reserved-abort"
                            trace = _ConcurrentAdmissionTrace(p / "admission-trace")
                            for _ in range(2 if abort else 1):
                                _exercise_concurrent_terminal_outcomes(
                                    p, gate, worker_args, journal, header, observer, upstream,
                                    worker_login, delivery_login, outbox, trace.read,
                                    drain_accept_queue, worker_password, abort=abort,
                                )
                            assert trace.read(), "missing concurrent admission evidence"
                            with connect("work_b") as foreign:
                                assert foreign.execute("SELECT 1 AS n").fetchone()["n"] == 1
                            return
                        if crash:
                            _exercise_witness_crash(
                                mode, p, gate, command, env, worker_args, journal, header,
                                observer, upstream, worker_login, delivery_login, outbox,
                                read_trace, drain_accept_queue, worker_password,
                            )
                            return
                        with _process([
                            *worker_args, "allowed-observed" if late_upstream else "allowed",
                        ]) as worker:
                            worker.stdin.write(worker_password + "\n")
                            worker.stdin.flush()
                            ready = _line(worker).split()
                            assert len(ready) == (2 if late_upstream else 1)
                            assert all(value.isdecimal() for value in ready)
                            pid = int(ready[0])
                            healthy_peer_pid = int(ready[1]) if late_upstream else None
                            state = journal.read_bytes()
                            port = int(state[len(header):].strip())
                            assert upstream.execute(
                                "SELECT host(client_addr), client_port, usename "
                                "FROM pg_stat_activity WHERE pid = %s", (pid,),
                            ).fetchone() == (source, port, worker_login)
                            assert observer.execute(
                                "SELECT reservation_count, journal_sha256 "
                                "FROM gasha_physical_witness.reservations ORDER BY reservation_count"
                            ).fetchall() == [(0, sha256(header).hexdigest()),
                                             (1, sha256(state).hexdigest())]
                            if mode in ("restricted-owner-idle-loss", "restricted-owner-stalled-probe",
                                        "restricted-owner-stalled-append",
                                        "restricted-owner-committed-ack-lost",
                                        "restricted-owner-late-commit",
                                        "restricted-owner-commit-timeout"):
                                lost_ack = mode == "restricted-owner-committed-ack-lost"
                                late_commit = mode in (
                                    "restricted-owner-late-commit", "restricted-owner-commit-timeout",
                                )
                                # No new peer, relay traffic or terminal observation
                                # stimulates detection. Keep the actual upstream
                                # PostgreSQL session open until after it is retired.
                                prefix = observer.execute(
                                    "SELECT * FROM gasha_physical_witness.attempt_events_v1 "
                                    "ORDER BY sequence"
                                ).fetchall()
                                reservation_prefix = observer.execute(
                                    "SELECT * FROM gasha_physical_witness.reservations "
                                    "ORDER BY reservation_count"
                                ).fetchall()
                                # Independently bind the live upstream session to the exact
                                # committed reservation and capture untouched effect/lease state.
                                # This is fixture evidence, not a production retirement certificate.
                                reserved = [row for row in prefix if row[7] == "reserved"]
                                assert len(reserved) == 1
                                assert tuple(map(str, reserved[0][:2])) == identity
                                assert reserved[0][8:10] == (1, port)
                                assert state == header + f"{port}\n".encode()
                                incarnation = upstream.execute(
                                    "SELECT pg_postmaster_start_time(), current_database()"
                                ).fetchone()
                                session = upstream.execute(
                                    "SELECT pid, backend_start, datname, usename, "
                                    "host(client_addr), client_port, backend_type "
                                    "FROM pg_stat_activity "
                                    "WHERE client_addr = %s::inet AND client_port = %s",
                                    (source, port),
                                ).fetchall()
                                assert len(session) == 1 and session[0][1] is not None
                                assert session[0][0] == pid
                                assert session[0][2:] == (
                                    upstream.info.dbname, worker_login, source, port, "client backend",
                                )

                                def recovery_effects():
                                    with intents.alerts.connect(outbox) as check:
                                        return [
                                            check.execute(sql.SQL(
                                                "SELECT to_jsonb(t) AS row FROM {} t "
                                                "ORDER BY to_jsonb(t)::text"
                                            ).format(sql.Identifier(table))).fetchall()
                                            for table in (
                                                "shadow_alert_delivery", "shadow_delivery_receipts",
                                                "security_audit_events", "evaluation_alerts",
                                                "analyst_case_events",
                                            )
                                        ]

                                original_effects = recovery_effects()
                                # Normal idle control spans multiple probe periods.
                                sleep(1.2)
                                assert gate.poll() is None and worker.poll() is None
                                assert upstream.execute(
                                    "SELECT count(*) FROM pg_stat_activity WHERE pid=%s", (pid,),
                                ).fetchone() == (1,)
                                owner_pid = observer.execute(
                                    "SELECT writer_backend_pid FROM "
                                    "gasha_physical_witness.attempt_claims_v1"
                                ).fetchone()[0]
                                started = monotonic()
                                if mode == "restricted-owner-idle-loss":
                                    assert observer.execute(
                                        "SELECT pg_terminate_backend(%s, 5000)", (owner_pid,),
                                    ).fetchone() == (True,)
                                    assert gate.wait(timeout=10) != 0
                                elif late_commit:
                                    prefix = _exercise_late_event_commit(
                                        p, gate, observer, owner_pid, prefix, started,
                                        fault=mode == "restricted-owner-late-commit",
                                    )
                                else:
                                    # Keep the first genuine upstream session
                                    # idle while the owner blocks in PostgreSQL.
                                    # No further input after observing PgSleep.
                                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as pending:
                                        if mode == "restricted-owner-stalled-probe":
                                            (p / "stall-owner-probe").touch()
                                        else:
                                            marker = ("hold-committed-event-ack" if lost_ack
                                                      else "stall-owner-append")
                                            (p / marker).touch()
                                            pending.connect(str(p / "socket" / ".s.PGSQL.15432"))
                                        while observer.execute(
                                            "SELECT wait_event FROM pg_stat_activity WHERE pid=%s",
                                            (owner_pid,),
                                        ).fetchone() != ("PgSleep",):
                                            assert monotonic() < started + 3, "witness did not stall"
                                            assert gate.poll() is None
                                            sleep(0.02)
                                        if lost_ack:
                                            committed = observer.execute(
                                                "SELECT * FROM gasha_physical_witness.attempt_events_v1 "
                                                "ORDER BY sequence"
                                            ).fetchall()
                                            assert committed[:-1] == prefix
                                            assert len(committed) == len(prefix) + 1
                                            assert committed[-1][2:10] == (
                                                prefix[-1][2] + 1,
                                                max(row[3] for row in prefix) + 1,
                                                os.getpid(), os.getuid(), os.getgid(),
                                                "accepted", None, None,
                                            )
                                            prefix = committed
                                        assert gate.wait(timeout=8) == -signal.SIGALRM
                                        assert monotonic() < started + 8
                                        if mode == "restricted-owner-stalled-append" or lost_ack:
                                            pending.settimeout(1)
                                            assert pending.recv(1) == b""
                                    # The blocked database statement may outlive
                                    # the gateway socket; fixture-only cleanup.
                                    if not lost_ack:
                                        observer.execute(
                                            "SELECT pg_terminate_backend(%s, 5000)", (owner_pid,),
                                        )
                                deadline = started + 10
                                while upstream.execute(
                                    "SELECT count(*) FROM pg_stat_activity WHERE pid=%s", (pid,),
                                ).fetchone() != (0,):
                                    assert monotonic() < deadline, "upstream session survived owner loss"
                                    sleep(0.05)
                                assert monotonic() < deadline
                                assert worker.poll() is None
                                # Reject PID reuse, a surviving/replacement route or a postmaster
                                # change: PID absence alone is not a retirement observation.
                                assert upstream.execute(
                                    "SELECT pg_postmaster_start_time(), current_database()"
                                ).fetchone() == incarnation
                                assert upstream.execute(
                                    "SELECT pid, backend_start FROM pg_stat_activity "
                                    "WHERE pid = %s OR (client_addr = %s::inet AND client_port = %s) "
                                    "OR usename = %s",
                                    (pid, source, port, worker_login),
                                ).fetchall() == []
                                if lost_ack or late_commit:
                                    # No pg_terminate_backend: observe natural retirement
                                    # of the actual writer after the finite fixture query.
                                    while observer.execute(
                                        "SELECT count(*) FROM pg_stat_activity WHERE pid=%s",
                                        (owner_pid,),
                                    ).fetchone() != (0,):
                                        assert monotonic() < started + 12, "witness did not retire"
                                        sleep(0.05)
                                    endpoint = p / "socket" / ".s.PGSQL.15432"
                                    endpoint.unlink(missing_ok=True)
                                    if lost_ack:
                                        (p / "hold-committed-event-ack").unlink()
                                    if late_commit:
                                        (p / "late-commit-mode").unlink()
                                    for _ in range(2):
                                        result = subprocess.run(
                                            command, env=env, text=True, capture_output=True,
                                            timeout=10, check=False,
                                        )
                                        assert result.returncode != 0 and not result.stdout
                                        assert "v1 restart with historical reservations is not authorized" in result.stderr
                                        assert not endpoint.exists()
                                assert journal.read_bytes() == state
                                assert observer.execute(
                                    "SELECT * FROM gasha_physical_witness.attempt_events_v1 "
                                    "ORDER BY sequence"
                                ).fetchall() == prefix
                                assert observer.execute(
                                    "SELECT * FROM gasha_physical_witness.reservations "
                                    "ORDER BY reservation_count"
                                ).fetchall() == reservation_prefix
                                if late_commit:
                                    # The committed quarantine identifies the same reservation
                                    # prefix and final event stream; unresolved attempts stay
                                    # unresolved even though the observed upstream session retired.
                                    quarantine = observer.execute(
                                        "SELECT event_sequence, reservation_count, journal_sha256, "
                                        "unresolved_attempts FROM "
                                        "gasha_physical_witness.attempt_quarantine_v1 "
                                        "WHERE installation = %s AND generation = %s", identity,
                                    ).fetchone()
                                    assert quarantine == (
                                        prefix[-1][2], 1, sha256(state).hexdigest(),
                                        2 if mode == "restricted-owner-late-commit" else 1,
                                    )
                                assert recovery_effects() == original_effects
                                assert upstream.execute(
                                    "SELECT pg_postmaster_start_time(), current_database()"
                                ).fetchone() == incarnation
                                assert upstream.execute(
                                    "SELECT count(*) FROM pg_stat_activity "
                                    "WHERE pid = %s OR (client_addr = %s::inet AND client_port = %s) "
                                    "OR usename = %s",
                                    (pid, source, port, worker_login),
                                ).fetchone() == (0,)
                                with intents.alerts.connect(outbox) as check:
                                    before = intents.count(check, "shadow_alert_delivery")
                                intents.score(outbox, intents.alerts.event(tenant="tenant-b"), tenant="tenant-b")
                                with intents.alerts.connect(outbox) as check:
                                    assert intents.count(check, "shadow_alert_delivery") == before + 1
                                return
                            worker.stdin.write("\n")
                            worker.stdin.flush()
                            assert worker.wait(timeout=10) == 0
                        if late_upstream:
                            assert server_evidence is not None and healthy_peer_pid is not None
                            # The SQL-ready control returned its kernel peer PID
                            # and exited normally. Wait for this exact relay to
                            # finish before interpreting any terminal diagnostic.
                            drain_accept_queue()
                            deadline = monotonic() + 5
                            while True:
                                events = [
                                    (row["event"], row["pid"]) for row in read_trace()
                                    if row["port"] == port
                                ]
                                if any(event == "end" for event, _ in events):
                                    break
                                assert monotonic() < deadline, events
                                sleep(0.05)
                            assert events == [
                                (event, healthy_peer_pid) for event in (
                                    "reserve-start", "reserve-committed", "start", "connected", "end",
                                )
                            ], events
                            server_evidence(source, port, worker_login, denied=False, admitted_pid=pid)
                            assert journal.read_bytes() == state
                            assert observer.execute(
                                "SELECT reservation_count, journal_sha256 "
                                "FROM gasha_physical_witness.reservations ORDER BY reservation_count"
                            ).fetchall() == [(0, sha256(header).hexdigest()),
                                             (1, sha256(state).hexdigest())]
                        # The same real witness and private namespace now carry
                        # actual restricted materialization, not raw test SQL.
                        if revoked:
                            with intents.alerts.connect(outbox) as admin:
                                foreign_binding = admin.execute(
                                    "SELECT binding_id FROM shadow_outbox_role_bindings "
                                    "WHERE role_oid = %s::regrole::oid", (roles["work_b"][0],),
                                ).fetchone()["binding_id"]
                            with (
                                _scoped_revocation_operator(outbox, upstream, binding) as operator,
                                connect("work_b") as foreign,
                            ):
                                cancelled = mode.startswith("installed-revocation-cancelled")
                                if (mode == "installed-revocation-retiring"
                                        or cancelled or late_upstream):
                                    installed_pid = _exercise_retiring_service(
                                        root, p, delivery_config, uid, gid, outbox, upstream,
                                        delivery_login, operator, binding, journal=journal,
                                        header=header, observer=observer, read_trace=read_trace,
                                        drain_accept_queue=drain_accept_queue,
                                        cancel_before_reservation=cancelled,
                                        late_upstream=late_upstream,
                                        server_evidence=server_evidence,
                                    )
                                else:
                                    installed_pid = _exercise_installed_service(
                                        root, p, delivery_config, uid, gid, outbox, upstream,
                                        delivery_login, revocation=(operator, binding, foreign_binding),
                                    )
                                assert foreign.execute("SELECT 1 AS n").fetchone()["n"] == 1
                            # Re-attempt the exact old login over the witnessed route.
                            # Admission must reserve a slot, but PostgreSQL must deny it.
                            before = journal.read_bytes()
                            reconnect_offset = None
                            reconnect_drain_pid = None
                            reconnect_marker = p / "track-late-retirement"
                            if ordinary_reconnect:
                                # Preserve the original post-worker baseline. A
                                # late reservation during drainage is a failure,
                                # never silently absorbed into a new baseline.
                                drain_accept_queue()
                                prior_ports = {
                                    int(line) for line in before[len(header):].splitlines()
                                }
                                deadline = monotonic() + 5
                                while True:
                                    trace = read_trace()
                                    assert journal.read_bytes() == before, {
                                        "installed_pid": installed_pid,
                                        "before_count": len(prior_ports),
                                        "journal_sha256": sha256(journal.read_bytes()).hexdigest(),
                                        "trace": trace,
                                    }
                                    ends = [row["port"] for row in trace if row["event"] == "end"]
                                    if prior_ports <= set(ends):
                                        break
                                    assert monotonic() < deadline, trace
                                    sleep(0.05)
                                assert all(ends.count(port) == 1 for port in prior_ports), trace
                                reconnect_offset = len(trace)
                                reconnect_marker.touch()
                            old_args = [*worker_args[:-1], delivery_login, "revoked"]
                            abandoned_pid = None
                            if delayed:
                                # Separate deterministic fault case, not an
                                # excuse for extra reservations in ordinary reconnect.
                                drain_accept_queue()
                                assert journal.read_bytes() == before, read_trace()
                                marker = p / "delay-admission"
                                marker.touch()
                                abandoned = (
                                    "import os, socket, sys; "
                                    "s = socket.socket(socket.AF_UNIX); "
                                    "s.connect(sys.argv[1]); "
                                    "print(os.getpid(), flush=True); sys.stdin.readline(); "
                                    "s.close()"
                                )
                                try:
                                    with _process([
                                        *worker_args[:10], abandoned,
                                        str(p / "socket" / ".s.PGSQL.15432"),
                                    ]) as client:
                                        abandoned_pid = int(_line(client))
                                        deadline = monotonic() + 5
                                        while not any(
                                            row["event"] == "paused"
                                            and row["pid"] == abandoned_pid
                                            for row in read_trace()
                                        ):
                                            assert monotonic() < deadline, read_trace()
                                            sleep(0.05)
                                        assert journal.read_bytes() == before
                                        client.stdin.write("\n")
                                        client.stdin.flush()
                                        assert client.wait(timeout=10) == 0
                                finally:
                                    marker.unlink()
                            try:
                                with _process(old_args) as worker:
                                    worker.stdin.write(delivery_config["password"] + "\n")
                                    worker.stdin.flush()
                                    result, reconnect_pid = _line(worker).split()
                                    assert result == "denied" and reconnect_pid.isdecimal()
                                    assert worker.wait(timeout=10) == 0
                                reconnect_drain_pid = drain_accept_queue()
                            finally:
                                if ordinary_reconnect:
                                    reconnect_marker.unlink()
                            after = journal.read_bytes()
                            assert after.startswith(before)
                            new_ports = [int(line) for line in after[len(before):].splitlines()]
                            # Wait only for diagnostic relay-end records, not for a
                            # different journal baseline. Preserve exact accounting.
                            deadline = monotonic() + 5
                            while True:
                                trace = read_trace()
                                ended = {row["port"] for row in trace if row["event"] == "end"}
                                drain_closed = not ordinary_reconnect or any(
                                    row["event"] == "cancel-peer-closed"
                                    and row["pid"] == reconnect_drain_pid
                                    for row in trace[reconnect_offset:]
                                )
                                if (set(new_ports) <= ended and drain_closed) or monotonic() >= deadline:
                                    break
                                sleep(0.05)
                            witness_rows = observer.execute(
                                "SELECT reservation_count, journal_sha256 "
                                "FROM gasha_physical_witness.reservations "
                                "ORDER BY reservation_count"
                            ).fetchall()
                            active = upstream.execute(
                                "SELECT pid, client_port FROM pg_stat_activity WHERE usename = %s",
                                (delivery_login,),
                            ).fetchall()
                            diagnostic = {
                                "installed_pid": installed_pid,
                                "abandoned_pid": abandoned_pid,
                                "reconnect_pid": int(reconnect_pid),
                                "before_count": len(before[len(header):].splitlines()),
                                "new_ports": new_ports,
                                "trace": trace,
                                "witness_rows": witness_rows,
                                "journal_sha256": sha256(after).hexdigest(),
                                "revoked_active_sessions": active,
                            }
                            print("synthetic revoked reconnect accounting:", diagnostic)
                            expected_pids = (
                                [abandoned_pid, int(reconnect_pid)] if delayed
                                else [int(reconnect_pid)]
                            )
                            # Preserve one reservation for the ordinary case.
                            # The delayed case explicitly introduces one extra
                            # kernel-authenticated attempt and accounts for both.
                            assert len(new_ports) == len(expected_pids), diagnostic
                            for port, pid in zip(new_ports, expected_pids, strict=True):
                                assert [
                                    (row["event"], row["pid"]) for row in trace
                                    if row["port"] == port
                                ] == [
                                    ("reserve-start", pid), ("reserve-committed", pid),
                                    ("start", pid), ("connected", pid), ("end", pid),
                                ], diagnostic
                            assert set(new_ports) <= ended and not active, diagnostic
                            if ordinary_reconnect:
                                assert reconnect_offset is not None and reconnect_drain_pid is not None
                                _check_ordinary_reconnect_trace(
                                    trace[reconnect_offset:], pid=int(reconnect_pid),
                                    uid=uid, gid=gid, port=new_ports[0], drain_pid=reconnect_drain_pid,
                                )
                                reconnect_trace = trace
                            if late_upstream or ordinary_reconnect:
                                assert server_evidence is not None
                                server_evidence(source, new_ports[0], delivery_login, denied=True)
                            assert journal.read_bytes() == after, diagnostic
                            prefixes = [header]
                            for line in after[len(header):].splitlines(keepends=True):
                                prefixes.append(prefixes[-1] + line)
                            assert witness_rows == [
                                (count, sha256(prefix).hexdigest())
                                for count, prefix in enumerate(prefixes)
                            ], diagnostic
                        elif systemd:
                            _exercise_systemd_graceful_service(
                                root, p, delivery_config, uid, gid, outbox, upstream,
                                delivery_login, forced=mode == "installed-systemd-forced",
                                parent_loss=mode in ("installed-systemd-parent-loss",
                                                     "installed-systemd-final-attempt"),
                                final_attempt=final_attempt, binding=binding,
                                prior_claim=prior_claim,
                            )
                        elif installed:
                            _exercise_installed_service(
                                root, p, delivery_config, uid, gid, outbox, upstream,
                                delivery_login,
                            )
                        else:
                            delivery_args = [
                                *worker_args[:10], _DELIVERY, str(p), str(uid),
                            ]
                            result = subprocess.run(
                                delivery_args, input=json.dumps(delivery_config) + "\n",
                                text=True, capture_output=True, timeout=45, check=False,
                            )
                            assert result.returncode == 0, "restricted delivery child failed"
                            assert result.stdout.strip() == "deduplicated"
                        state = journal.read_bytes()
                        reserved = len(state[len(header):].splitlines())
                        if installed:
                            assert 3 <= reserved < capacity
                        else:
                            assert reserved == 3
                        assert observer.execute(
                            "SELECT max(reservation_count) FROM gasha_physical_witness.reservations"
                        ).fetchone() == (reserved,)
                        assert observer.execute(
                            "SELECT journal_sha256 FROM gasha_physical_witness.reservations "
                            "WHERE reservation_count = %s", (reserved,),
                        ).fetchone() == (sha256(state).hexdigest(),)
                        with intents.alerts.connect(outbox) as check:
                            assert intents.count(check, "evaluation_alerts") == expected_delivered
                            assert intents.count(check, "analyst_case_events") == 1
                            assert intents.count(check, "shadow_delivery_receipts") == expected_delivered
                            assert check.execute(
                                "SELECT count(*) AS n FROM shadow_delivery_receipts r "
                                "JOIN evaluation_alerts a USING (tenant_id, event_id) "
                                "JOIN shadow_alert_delivery d USING (tenant_id, event_id) "
                                "JOIN security_audit_events s ON s.event_ref = r.event_ref "
                                "AND s.attempt_ref = r.attempt_ref AND s.actor_ref = r.actor_ref "
                                "AND s.delivery_effect_xid = r.effect_xid "
                                "WHERE r.tenant_id = 'tenant-a' AND r.binding_id = %s "
                                "AND d.state = 'delivered' AND s.action = 'alert.generate' "
                                "AND s.result = 'allowed' AND a.delivery_effect_xid = r.effect_xid",
                                (binding,),
                            ).fetchone()["n"] == expected_delivered
                            assert check.execute(
                                "SELECT state, attempts FROM shadow_alert_delivery "
                                "WHERE tenant_id = 'tenant-b'"
                            ).fetchone() == {"state": "pending", "attempts": 0}
                            assert check.execute(
                                "SELECT count(*) AS n FROM security_audit_events "
                                "WHERE action = 'alert.generate'"
                            ).fetchone()["n"] == expected_delivered
                        # Closing clients is not release authority, but verify
                        # the actual server sees both diagnostic and delivery
                        # sessions gone before testing witness loss.
                        deadline = monotonic() + 10
                        while upstream.execute(
                            "SELECT count(*) FROM pg_stat_activity WHERE usename IN (%s, %s)",
                            (worker_login, delivery_login),
                        ).fetchone() != (0,):
                            assert monotonic() < deadline, "server sessions failed to drain"
                            sleep(0.05)
                        if ordinary_reconnect:
                            # Re-pin after server denial, witness reconciliation,
                            # tenant/audit checks and server-session drainage.
                            assert read_trace() == reconnect_trace
                            assert journal.read_bytes() == after
                            assert observer.execute(
                                "SELECT reservation_count, journal_sha256 "
                                "FROM gasha_physical_witness.reservations ORDER BY reservation_count"
                            ).fetchall() == witness_rows
                        if exhaustion:
                            # The fourth slot is durably consumed even when the
                            # relay aborts before connecting. No reset on EOF.
                            assert reserved == capacity - 1
                            raw_peer = (
                                "import os, socket, sys; "
                                "s = socket.socket(socket.AF_UNIX); s.settimeout(5); "
                                "s.connect(sys.argv[1]); assert s.recv(1) == b''; "
                                "print(os.getpid(), flush=True); s.close()"
                            )
                            args = [
                                *worker_args[:10], raw_peer,
                                str(p / "socket" / ".s.PGSQL.15432"),
                            ]
                            drain_accept_queue()
                            assert journal.read_bytes() == state
                            # Accept-loop drainage is not relay drainage: an
                            # earlier relay can still append its terminal trace.
                            prior_ports = {
                                int(line) for line in state[len(header):].splitlines()
                            }
                            assert len(prior_ports) == reserved
                            deadline = monotonic() + 5
                            while True:
                                trace = read_trace()
                                prior_ends = [
                                    row["port"] for row in trace if row["event"] == "end"
                                ]
                                if prior_ports <= set(prior_ends):
                                    break
                                assert monotonic() < deadline, trace
                                sleep(0.05)
                            assert all(prior_ends.count(port) == 1 for port in prior_ports)
                            assert journal.read_bytes() == state
                            # Compare complete pre-existing tenant-B and alert
                            # provenance rows, not only counts or connectivity.
                            with intents.alerts.connect(outbox) as check:
                                foreign_before = check.execute(
                                    "SELECT to_jsonb(d) AS row FROM shadow_alert_delivery d "
                                    "WHERE tenant_id = 'tenant-b' ORDER BY to_jsonb(d)::text"
                                ).fetchall()
                                audit_before = check.execute(
                                    "SELECT to_jsonb(s) AS row FROM security_audit_events s "
                                    "WHERE action = 'alert.generate' ORDER BY to_jsonb(s)::text"
                                ).fetchall()
                                receipts_before = check.execute(
                                    "SELECT to_jsonb(r) AS row FROM shadow_delivery_receipts r "
                                    "ORDER BY to_jsonb(r)::text"
                                ).fetchall()
                            assert len(foreign_before) == 1
                            assert len(audit_before) == len(receipts_before) == 2
                            marker = p / "abort-before-connect"
                            marker.touch()
                            try:
                                with _process(args) as client:
                                    aborted_pid = int(_line(client))
                                    assert client.wait(timeout=10) == 0
                            finally:
                                marker.unlink()
                            drain_accept_queue()
                            full = journal.read_bytes()
                            assert full.startswith(state)
                            new_port = int(full[len(state):].strip())
                            deadline = monotonic() + 5
                            while True:
                                events = [
                                    row for row in read_trace() if row["port"] == new_port
                                ]
                                if any(row["event"] == "end" for row in events):
                                    break
                                assert monotonic() < deadline, events
                                sleep(0.05)
                            assert [(row["event"], row["pid"]) for row in events] == [
                                ("reserve-start", aborted_pid), ("reserve-committed", aborted_pid),
                                ("start", aborted_pid), ("aborted-before-connect", aborted_pid),
                                ("end", aborted_pid),
                            ]
                            prefixes = [header]
                            for line in full[len(header):].splitlines(keepends=True):
                                prefixes.append(prefixes[-1] + line)
                            assert len(prefixes) == capacity + 1
                            rows = observer.execute(
                                "SELECT reservation_count, journal_sha256 "
                                "FROM gasha_physical_witness.reservations "
                                "ORDER BY reservation_count"
                            ).fetchall()
                            assert rows == [
                                (count, sha256(prefix).hexdigest())
                                for count, prefix in enumerate(prefixes)
                            ]
                            # Another authenticated OS peer receives EOF at
                            # exhaustion; no witness append or upstream connect.
                            before_trace = len(read_trace())
                            with _process(args) as client:
                                denied_pid = int(_line(client))
                                assert client.wait(timeout=10) == 0
                            drain_accept_queue()
                            assert read_trace()[before_trace:] == [
                                {"event": "accepted", "pid": denied_pid, "port": 0},
                            ]
                            assert gate.poll() is None and journal.read_bytes() == full
                            assert observer.execute(
                                "SELECT reservation_count, journal_sha256 "
                                "FROM gasha_physical_witness.reservations "
                                "ORDER BY reservation_count"
                            ).fetchall() == rows
                            assert upstream.execute(
                                "SELECT count(*) FROM pg_stat_activity "
                                "WHERE usename IN (%s, %s)", (worker_login, delivery_login),
                            ).fetchone() == (0,)
                            with connect("work_b") as foreign:
                                assert foreign.execute("SELECT 1 AS n").fetchone()["n"] == 1
                            with intents.alerts.connect(outbox) as check:
                                assert check.execute(
                                    "SELECT to_jsonb(d) AS row FROM shadow_alert_delivery d "
                                    "WHERE tenant_id = 'tenant-b' ORDER BY to_jsonb(d)::text"
                                ).fetchall() == foreign_before
                                assert check.execute(
                                    "SELECT to_jsonb(s) AS row FROM security_audit_events s "
                                    "WHERE action = 'alert.generate' ORDER BY to_jsonb(s)::text"
                                ).fetchall() == audit_before
                                assert check.execute(
                                    "SELECT to_jsonb(r) AS row FROM shadow_delivery_receipts r "
                                    "ORDER BY to_jsonb(r)::text"
                                ).fetchall() == receipts_before
                        else:
                            observer.execute("REVOKE EXECUTE ON FUNCTION gasha_physical_witness."
                                             "append(uuid,uuid,integer,text,text) FROM witness_gateway")
                            with _process([*worker_args, "denied"]) as worker:
                                worker.stdin.write(worker_password + "\n")
                                worker.stdin.flush()
                                assert _line(worker) == "denied"
                                assert worker.wait(timeout=10) == 0
                            assert gate.wait(timeout=10) != 0
                            assert journal.read_bytes() == state
                            assert observer.execute(
                                "SELECT max(reservation_count) FROM gasha_physical_witness.reservations"
                            ).fetchone() == (reserved,)
                    # The gateway has exited. Writer provenance must remain
                    # durable, one row per non-seed reservation, with no
                    # authority granted to the gateway to rewrite history.
                    writer_rows = observer.execute(
                        "SELECT w.reservation_count, w.login_oid = b.login_oid, "
                        "w.backend_pid > 0, "
                        "w.server_started_at = pg_postmaster_start_time(), "
                        "w.recorded_at >= w.server_started_at, "
                        "w.transaction_id::text "
                        "FROM gasha_physical_witness.reservation_writers w "
                        "JOIN gasha_physical_witness.bindings b USING (installation, generation) "
                        "ORDER BY w.reservation_count"
                    ).fetchall()
                    counts = observer.execute(
                        "SELECT reservation_count FROM gasha_physical_witness.reservations "
                        "WHERE reservation_count > 0 ORDER BY reservation_count"
                    ).fetchall()
                    assert counts
                    assert [row[:5] for row in writer_rows] == [
                        (count, True, True, True, True) for (count,) in counts
                    ]
                    assert len({row[5] for row in writer_rows}) == len(counts)
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        observer.execute(
                            "UPDATE gasha_physical_witness.reservation_writers "
                            "SET backend_pid = backend_pid"
                        )
                    # The independent scoring connection must still commit.
                    intents.score(outbox, intents.alerts.event())
                    with intents.alerts.connect(outbox) as check:
                        assert intents.count(check, "shadow_alert_delivery") == 4
                        assert intents.count(check, "evaluation_alerts") == expected_delivered
                        assert intents.count(check, "analyst_case_events") == 1
                        assert intents.count(check, "shadow_delivery_receipts") == expected_delivered
                        assert check.execute(
                            "SELECT count(*) AS n FROM shadow_alert_delivery WHERE state = 'pending'"
                        ).fetchone()["n"] == 2
                finally:
                    upstream.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(worker_login)))
        finally:
            subprocess.run(["docker", "rm", "-f", container],
                           capture_output=True, check=False, timeout=15)
