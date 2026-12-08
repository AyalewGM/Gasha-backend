"""Disposable real PostgreSQL test of the server packet quarantine candidate."""
import json
import os
import runpy
import select
import socket
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from time import monotonic, sleep
from uuid import uuid4

import pytest
import test_postgres_shadow_alert_intents as intents

pytestmark = pytest.mark.skipif(not intents.alerts.DSN, reason="GASHA_TEST_POSTGRES_DSN not set")
schema = intents.schema
installation = intents.installation
outbox = intents.outbox

_INSTALL = """
import runpy, sys
module = runpy.run_path(sys.argv[1])
print(module["install_route_quarantine"](
    int(sys.argv[2]), (int(sys.argv[3]), int(sys.argv[4])),
    sys.argv[5], int(sys.argv[6]), sys.argv[7], int(sys.argv[8]),
))
"""


_INSTALL_ATTESTED = """
import json, runpy, sys
module = runpy.run_path(sys.argv[1])
install = module["install_attested_route_quarantine"]
install.__globals__["_ROUTE_POLICY_PATH"] = sys.argv[2]
print(install(json.loads(sys.argv[3]), int(sys.argv[4])))
"""


# Read-only diagnostics in the disposable server namespace. Never rewrite the
# live lockfile or relax the production identity predicate.
_PROBE_POSTMASTER = """
import io, json, runpy, sys
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

module = runpy.run_path(sys.argv[1])
policy = json.loads(sys.argv[2])
proc = Path("/proc") / str(policy["postmaster_pid"])
lockfile = str(proc / "root") + policy["data_directory"] + "/postmaster.pid"
def snapshot():
    status = (proc / "status").read_text().splitlines()
    pids = [line.split()[1:] for line in status if line.startswith("NSpid:")]
    with open(lockfile, encoding="utf-8") as stream:
        raw = stream.read(4097)
    fields = raw.splitlines()
    assert len(pids) == 1 and pids[0] and len(fields) >= 4
    return pids[0][-1], fields

pid, fields = snapshot()
expected_start = policy["postmaster_lockfile_epoch"]
sql_start = int(datetime.fromisoformat(policy["postmaster_started"]).timestamp())
diagnostics = {
    "namespace_pid_matches": fields[0] == pid,
    "directory_matches": fields[1] == policy["data_directory"],
    "startup_epoch_matches": int(fields[2]) == expected_start,
    "startup_epoch_delta_seconds": int(fields[2]) - expected_start,
    "sql_start_delta_seconds": int(fields[2]) - sql_start,
    "port_matches": int(fields[3]) == policy["target_port"],
}
print(json.dumps(diagnostics, sort_keys=True), flush=True)
verify = module["_verify_live_postmaster"]
verify(policy)
module["_verify_local_listener"](policy)
# A separately attested epoch must be exact even if only one second wrong.
for wrong_epoch in (expected_start - 1, expected_start + 1, True, None, str(expected_start)):
    try:
        verify({**policy, "postmaster_lockfile_epoch": wrong_epoch})
    except PermissionError:
        pass
    else:
        raise AssertionError("wrong or malformed declared lockfile epoch accepted")

# Exercise each individual lockfile predicate against the live baseline.
# Only the verifier's lockfile read is substituted, in this subprocess.
# No database, process, packet filter or filesystem state is modified.
real_open = open
for index, replacement in enumerate((
    str(int(fields[0]) + 1),
    fields[1] + "/wrong",
    str(int(fields[2]) + 1),
    str(int(fields[3]) + 1),
)):
    altered = fields.copy()
    altered[index] = replacement
    def substituted_open(path, *args, **kwargs):
        if str(path) == lockfile:
            return io.StringIO("\\n".join(altered) + "\\n")
        return real_open(path, *args, **kwargs)
    with patch("builtins.open", side_effect=substituted_open):
        try:
            verify(policy)
        except PermissionError as exc:
            assert str(exc) == "live PostgreSQL postmaster file mismatch", str(exc)
        else:
            raise AssertionError(f"lockfile predicate {index} did not reject")
# The identity fields, not the changing readiness/status tail, must be stable.
after_pid, after_fields = snapshot()
assert (after_pid, after_fields[:4]) == (pid, fields[:4])
verify(policy)
"""


def test_server_packet_quarantine_blocks_exact_route_not_scoring(outbox):
    import psycopg
    from psycopg.conninfo import conninfo_to_dict

    target = os.environ["GASHA_TEST_PG_DIRECT_TARGET"]
    source = os.environ["GASHA_TEST_PG_DIRECT_SOURCE"]
    container = os.environ["GASHA_TEST_PG_CONTAINER"]
    postmaster = int(subprocess.check_output(
        ["docker", "inspect", "--format", "{{.State.Pid}}", container],
        text=True, timeout=5,
    ))
    device, inode = map(int, subprocess.check_output(
        ["sudo", "-n", "stat", "-Lc", "%d:%i", f"/proc/{postmaster}/ns/net"],
        text=True, timeout=5,
    ).split(":"))
    script = Path(__file__).resolve().parents[1] / "scripts/shadow_server_route_quarantine.py"
    tables = []
    policy_dir = None

    def install(port, *, namespace_inode=inode, check=True):
        return subprocess.run(
            ["sudo", "-n", sys.executable, "-I", "-c", _INSTALL,
             str(script), str(postmaster), str(device), str(namespace_inode),
             target, "5432", source, str(port)],
            check=check, capture_output=True, text=True, timeout=10,
        )

    params = conninfo_to_dict(intents.alerts.DSN)
    params.update(
        host="localhost", hostaddr=target, port=5432,
        sslmode="verify-full", sslrootcert=os.environ["GASHA_TEST_POSTGRES_TLS_CA"],
        connect_timeout=3, autocommit=True,
    )
    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as prospective,
        psycopg.connect(**params) as authenticated,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as spare,
    ):
        raw.bind((source, 0))
        raw.settimeout(3)
        raw.connect((target, 5432))
        # The server has accepted TCP and started SSL negotiation, but has
        # not yet authenticated the client.
        raw.sendall(struct.pack("!II", 8, 80877103))
        assert raw.recv(1) == b"S"
        prospective.bind((source, 0))
        prospective.settimeout(0.5)
        raw_port = raw.getsockname()[1]
        next_port = prospective.getsockname()[1]
        address, authenticated_port = authenticated.execute(
            "SELECT host(inet_client_addr()), inet_client_port()",
        ).fetchone()
        assert address == source
        spare.bind((source, 0))
        spare_port = spare.getsockname()[1]
        assert len({raw_port, next_port, authenticated_port, spare_port}) == 4
        try:
            denied = install(raw_port, namespace_inode=inode + 1, check=False)
            assert denied.returncode != 0 and "namespace mismatch" in denied.stderr
            # Existing authenticated query still works after rejected owner input.
            assert authenticated.execute("SELECT 1").fetchone() == (1,)
            # Compose the real owner intent with the real kernel fence. The
            # test delegates only the root-only OS call to the existing sudo
            # runner; the writer/reader are separate live TLS sessions.
            module = runpy.run_path(str(script))
            quarantine = module["quarantine_committed_reservation"]
            policy_dir = subprocess.check_output(
                ["sudo", "-n", "mktemp", "-d", "/run/gasha-witness-test.XXXXXXXX"],
                text=True, timeout=5,
            ).strip()
            subprocess.run(
                ["sudo", "-n", "chmod", "0755", policy_dir], check=True, timeout=5,
            )
            policy_path = str(Path(policy_dir) / "storage.json")
            quarantine.__globals__["_STORAGE_POLICY_PATH"] = policy_path
            route_path = str(Path(policy_dir) / "route.json")
            quarantine.__globals__["_ROUTE_POLICY_PATH"] = route_path

            def write_policy(policy, path=policy_path):
                subprocess.run(
                    ["sudo", "-n", "tee", path], input=json.dumps(policy),
                    text=True, capture_output=True, check=True, timeout=5,
                )
                subprocess.run(
                    ["sudo", "-n", "chmod", "0644", path], check=True, timeout=5,
                )
            gateway = "gasha_q_" + uuid4().hex[:12]
            identity = (str(uuid4()), str(uuid4()))
            header = f"v3 {identity[0]} {identity[1]} {target} 5432 {source} 4\n"
            prefixes = [
                header + "".join(f"{p}\n" for p in ports)
                for ports in (
                    (raw_port,), (raw_port, next_port),
                    (raw_port, next_port, authenticated_port),
                    (raw_port, next_port, authenticated_port, spare_port),
                )
            ]
            from psycopg import sql

            with psycopg.connect(**params) as writer, psycopg.connect(**params) as reader:
                owner = writer.execute("SELECT session_user").fetchone()[0]
                system_id, started = writer.execute(
                    "SELECT system_identifier::text, pg_postmaster_start_time() "
                    "FROM pg_control_system()"
                ).fetchone()
                boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                incarnation = (system_id, started, boot, device, inode)
                writer.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER").format(
                    sql.Identifier(gateway),
                ))
                wrong_gateway = gateway + "_wrong"
                writer.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER").format(
                    sql.Identifier(wrong_gateway),
                ))
                try:
                    writer.execute(
                        (script.parents[1] / "db/shadow_physical_admission_witness.sql").read_text()
                    )
                    writer.execute(
                        "INSERT INTO gasha_physical_witness.bindings "
                        "SELECT oid, %s, %s, 4, %s, 5432, %s FROM pg_roles WHERE rolname = %s",
                        (*identity, target, source, gateway),
                    )
                    for ordinal, prefix in enumerate([header, *prefixes]):
                        writer.execute(
                            "INSERT INTO gasha_physical_witness.reservations VALUES (%s,%s,%s,%s)",
                            (*identity, ordinal, sha256(prefix.encode()).hexdigest()),
                        )
                    writer.execute(
                        "INSERT INTO gasha_physical_witness.route_fence_bindings "
                        "VALUES (%s,%s,%s,%s,%s,%s,%s)", (*identity, *incarnation),
                    )

                    # A separately persisted but incorrect endpoint must not
                    # be accepted merely because both TLS sessions agree.
                    wrong_identity = (str(uuid4()), str(uuid4()))
                    wrong_target = "192.0.2.1"
                    if target == wrong_target:
                        wrong_target = "192.0.2.2"
                    writer.execute(
                        "INSERT INTO gasha_physical_witness.bindings "
                        "SELECT oid, %s, %s, 1, %s, 5432, %s FROM pg_roles WHERE rolname = %s",
                        (*wrong_identity, wrong_target, source, wrong_gateway),
                    )
                    writer.execute(
                        "INSERT INTO gasha_physical_witness.route_fence_bindings "
                        "VALUES (%s,%s,%s,%s,%s,%s,%s)", (*wrong_identity, *incarnation),
                    )

                    def install_attested(route_policy, port, *, check=True):
                        return subprocess.run(
                            ["sudo", "-n", sys.executable, "-I", "-c", _INSTALL_ATTESTED,
                             str(script), route_path, json.dumps(route_policy), str(port)],
                            check=check, capture_output=True, text=True, timeout=10,
                        )

                    def fence(route_policy, port):
                        assert route_policy == attestation
                        # Observe committed intent from a third live connection
                        # before actually invoking the kernel operation.
                        with psycopg.connect(**params) as independent:
                            assert independent.execute(
                                "SELECT count(*) FROM gasha_physical_witness."
                                "route_quarantine_intents WHERE installation=%s "
                                "AND generation=%s AND source_port=%s",
                                (*identity, port),
                            ).fetchone() == (1,)
                        table = install_attested(route_policy, port).stdout.strip()
                        tables.append(table)
                        return table

                    quarantine.__globals__["install_attested_route_quarantine"] = fence

                    def attempt(ordinal, prefix, **overrides):
                        options = {
                            "owner_login": owner,
                            "installation": identity[0],
                            "generation": identity[1],
                            "ordinal": ordinal,
                            "prefix": prefix,
                            "server_incarnation": incarnation,
                            "postmaster_pid": postmaster,
                        }
                        options.update(overrides)
                        return quarantine(writer, reader, **options)

                    with pytest.raises(PermissionError, match="live TLS endpoint"):
                        attempt(
                            1, prefixes[0], installation=wrong_identity[0],
                            generation=wrong_identity[1],
                        )

                    with (
                        writer.transaction(force_rollback=True),
                        pytest.raises(ValueError, match="idle autocommit"),
                    ):
                        attempt(1, prefixes[0])
                    with pytest.raises(ValueError, match="incarnation mismatch"):
                        attempt(1, prefixes[0], server_incarnation=(*incarnation[:-1], inode + 1))
                    with pytest.raises(PermissionError, match="owner or role isolation"):
                        attempt(1, prefixes[0], owner_login=gateway)
                    with pytest.raises(PermissionError, match="storage policy unavailable"):
                        attempt(1, prefixes[0])
                    wal_method, data_dir = writer.execute(
                        "SELECT current_setting('wal_sync_method'), "
                        "current_setting('data_directory')"
                    ).fetchone()
                    policy = {
                        "scope": "synthetic-witness",
                        "storage_contract": "flush-and-ordering-reviewed",
                        "storage_review_reference": "synthetic-ci-fixture-not-physical-attestation",
                        "wal_sync_method": wal_method,
                        "data_directory": data_dir,
                        "system_identifier": system_id,
                        "postmaster_started": started.isoformat(),
                    }
                    write_policy({**policy, "system_identifier": "wrong-server"})
                    with pytest.raises(PermissionError, match="does not match server"):
                        attempt(1, prefixes[0])
                    write_policy(policy)
                    subprocess.run(
                        ["sudo", "-n", "chmod", "0666", policy_path], check=True, timeout=5,
                    )
                    with pytest.raises(
                        PermissionError, match="storage policy unavailable or unsafe",
                    ):
                        attempt(1, prefixes[0])
                    write_policy(policy)

                    def await_fsync(expected):
                        deadline = monotonic() + 5
                        while any(
                            db.execute("SHOW fsync").fetchone() != (expected,)
                            for db in (writer, reader)
                        ):
                            assert monotonic() < deadline, "fsync reload did not take effect"
                            sleep(0.05)

                    # Actual SIGHUP configuration change, only in disposable CI PG.
                    assert writer.execute("SHOW fsync").fetchone() == ("on",)
                    writer.execute("ALTER SYSTEM SET fsync = off")
                    try:
                        assert writer.execute("SELECT pg_reload_conf()").fetchone() == (True,)
                        await_fsync("off")
                        with pytest.raises(PermissionError, match="unsafe witness PostgreSQL"):
                            attempt(1, prefixes[0])
                        assert tables == []
                        assert reader.execute(
                            "SELECT count(*) FROM gasha_physical_witness.route_quarantine_intents"
                        ).fetchone() == (0,)
                    finally:
                        writer.execute("ALTER SYSTEM RESET fsync")
                        assert writer.execute("SELECT pg_reload_conf()").fetchone() == (True,)
                        await_fsync("on")
                    # Route declarations are independently installed, not supplied
                    # by the reservation caller. The actual root operation checks
                    # the live kernel process and PG lockfile in its namespace.
                    with pytest.raises(PermissionError, match="policy unavailable"):
                        attempt(1, prefixes[0])
                    proc_stat = subprocess.check_output(
                        ["sudo", "-n", "cat", f"/proc/{postmaster}/stat"],
                        text=True, timeout=5,
                    )
                    start_ticks = int(proc_stat.rsplit(")", 1)[1].split()[19])
                    # Obtain the independently recorded lockfile epoch from the
                    # actual server namespace, not from the SQL start timestamp.
                    lockfile = subprocess.check_output(
                        ["sudo", "-n", "cat", f"/proc/{postmaster}/root{data_dir}/postmaster.pid"],
                        text=True, timeout=5,
                    ).splitlines()
                    lockfile_epoch = int(lockfile[2])
                    assert lockfile_epoch > 0
                    # CI uses the disposable PostgreSQL owner. Confirm the SQL
                    # endpoint sees the same lockfile, without granting a new role.
                    for db in (writer, reader):
                        server_lockfile = db.execute(
                            "SELECT pg_catalog.pg_read_file('postmaster.pid')"
                        ).fetchone()[0].splitlines()
                        assert server_lockfile[:4] == lockfile[:4]
                    attestation = {
                        "scope": "synthetic-witness",
                        "route_contract": "exclusive-route-reviewed",
                        "route_review_reference": "synthetic-ci-route-not-installed-proof",
                        "installation": identity[0],
                        "generation": identity[1],
                        "system_identifier": system_id,
                        "postmaster_started": started.isoformat(),
                        "boot_id": boot,
                        "namespace_device": device,
                        "namespace_inode": inode,
                        "postmaster_pid": postmaster,
                        "process_start_ticks": start_ticks,
                        "postmaster_lockfile_epoch": lockfile_epoch,
                        "target": target,
                        "target_port": 5432,
                        "source": source,
                        "data_directory": data_dir,
                    }
                    write_policy(attestation, route_path)
                    with pytest.raises(PermissionError, match="route policy does not match"):
                        attempt(1, prefixes[0], postmaster_pid=postmaster + 1)
                    for mismatch in (
                        {"generation": str(uuid4())},
                        {"source": target},
                        {"boot_id": str(uuid4())},
                        {"postmaster_lockfile_epoch": True},
                        {"postmaster_lockfile_epoch": 0},
                        {"postmaster_lockfile_epoch": str(lockfile_epoch)},
                    ):
                        write_policy({**attestation, **mismatch}, route_path)
                        with pytest.raises(PermissionError, match="route policy does not match"):
                            attempt(1, prefixes[0])
                    legacy = dict(attestation)
                    del legacy["postmaster_lockfile_epoch"]
                    write_policy(legacy, route_path)
                    with pytest.raises(PermissionError, match="route policy does not match"):
                        attempt(1, prefixes[0])
                    stale = {**attestation, "process_start_ticks": start_ticks + 1}
                    write_policy(stale, route_path)
                    denied = install_attested(stale, raw_port, check=False)
                    assert denied.returncode != 0 and "live postmaster identity mismatch" in (
                        denied.stderr
                    )
                    # Separate the live-instance positive control from the
                    # wrong-local negative so an earlier denial cannot mask it.
                    probe = subprocess.run(
                        ["sudo", "-n", sys.executable, "-I", "-c", _PROBE_POSTMASTER,
                         str(script), json.dumps(attestation)],
                        check=False, capture_output=True, text=True, timeout=15,
                    )
                    assert probe.returncode == 0, (
                        f"postmaster identity probe: {probe.stdout}\n{probe.stderr}"
                    )
                    diagnostic = json.loads(probe.stdout)
                    # The SQL/lockfile delta is diagnostic only: do not require
                    # equality or allow a tolerance on either exact identity.
                    assert diagnostic.pop("sql_start_delta_seconds") == (
                        lockfile_epoch - int(started.timestamp())
                    )
                    assert diagnostic == {
                        "namespace_pid_matches": True,
                        "directory_matches": True,
                        "startup_epoch_matches": True,
                        "startup_epoch_delta_seconds": 0,
                        "port_matches": True,
                    }
                    for db in (writer, reader):
                        assert db.execute(
                            "SELECT system_identifier::text, pg_postmaster_start_time(), "
                            "current_setting('data_directory'), current_setting('port')::int "
                            "FROM pg_control_system()"
                        ).fetchone() == (system_id, started, data_dir, 5432)
                    assert authenticated.execute("SELECT 1").fetchone() == (1,)
                    for delta in (-1, 1):
                        wrong_epoch = {
                            **attestation, "postmaster_lockfile_epoch": lockfile_epoch + delta,
                        }
                        write_policy(wrong_epoch, route_path)
                        denied = install_attested(wrong_epoch, raw_port, check=False)
                        assert denied.returncode != 0 and "live PostgreSQL postmaster file mismatch" in (
                            denied.stderr
                        )
                    wrong_local = {**attestation, "target": wrong_target}
                    write_policy(wrong_local, route_path)
                    denied = install_attested(wrong_local, raw_port, check=False)
                    assert denied.returncode != 0 and "not uniquely assigned" in denied.stderr
                    write_policy(attestation, route_path)
                    assert authenticated.execute("SELECT 1").fetchone() == (1,)
                    with pytest.raises(psycopg.errors.InvalidParameterValue):
                        attempt(1, prefixes[1])
                    writer.execute(sql.SQL("GRANT {} TO {}").format(
                        sql.Identifier(owner), sql.Identifier(gateway),
                    ))
                    try:
                        with pytest.raises(PermissionError, match="owner or role isolation"):
                            attempt(1, prefixes[0])
                    finally:
                        writer.execute(sql.SQL("REVOKE {} FROM {}").format(
                            sql.Identifier(owner), sql.Identifier(gateway),
                        ))
                    assert tables == []
                    assert reader.execute(
                        "SELECT count(*) FROM gasha_physical_witness.route_quarantine_intents"
                    ).fetchone() == (0,)
                    for ordinal, prefix in enumerate(prefixes[:3], 1):
                        table = attempt(ordinal, prefix)
                        assert table.startswith("gasha_q_") and len(table) == 40
                    with pytest.raises(psycopg.errors.UniqueViolation):
                        attempt(1, prefixes[0])
                    assert len(tables) == 3

                    # Inject a real configuration reload after the fourth
                    # intent commits but before the physical fence. Preserve
                    # the consumed reservation and never undo prior fences.
                    original_owner_route = quarantine.__globals__["_owner_route"]
                    calls = 0

                    def await_full_page_writes(expected):
                        deadline = monotonic() + 5
                        while any(
                            db.execute("SHOW full_page_writes").fetchone() != (expected,)
                            for db in (writer, reader)
                        ):
                            assert monotonic() < deadline, "full_page_writes reload timed out"
                            sleep(0.05)

                    def mutate_after_commit(*args):
                        nonlocal calls
                        calls += 1
                        result = original_owner_route(*args)
                        if calls == 3:
                            assert reader.execute(
                                "SELECT count(*) FROM gasha_physical_witness."
                                "route_quarantine_intents WHERE installation=%s "
                                "AND generation=%s AND source_port=%s",
                                (*identity, spare_port),
                            ).fetchone() == (1,)
                            writer.execute("ALTER SYSTEM SET full_page_writes = off")
                            assert writer.execute("SELECT pg_reload_conf()").fetchone() == (True,)
                            await_full_page_writes("off")
                        return result

                    assert writer.execute("SHOW full_page_writes").fetchone() == ("on",)
                    quarantine.__globals__["_owner_route"] = mutate_after_commit
                    try:
                        with pytest.raises(PermissionError, match="unsafe witness PostgreSQL"):
                            attempt(4, prefixes[3])
                    finally:
                        quarantine.__globals__["_owner_route"] = original_owner_route
                        writer.execute("ALTER SYSTEM RESET full_page_writes")
                        assert writer.execute("SELECT pg_reload_conf()").fetchone() == (True,)
                        await_full_page_writes("on")
                    assert calls == 3 and len(tables) == 3
                    assert reader.execute(
                        "SELECT source_port, reservation_sha256 FROM gasha_physical_witness."
                        "route_quarantine_intents WHERE installation=%s "
                        "AND generation=%s AND reservation_count=4", identity,
                    ).fetchone() == (spare_port, sha256(prefixes[3].encode()).hexdigest())
                    spare_table = module["quarantine_table"](target, 5432, source, spare_port)
                    absent = subprocess.run(
                        ["sudo", "-n", "/usr/bin/nsenter", "-t", str(postmaster), "-n",
                         "/usr/sbin/nft", "list", "table", "inet", spare_table],
                        capture_output=True, text=True, timeout=5, check=False,
                    )
                    assert absent.returncode != 0 and "No such file" in absent.stderr
                finally:
                    writer.execute("DROP SCHEMA IF EXISTS gasha_physical_witness CASCADE")
                    writer.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(gateway)))
                    writer.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(wrong_gateway)))
            # Duplicate installation must not replace or remove the prior rule.
            assert install(next_port, check=False).returncode != 0

            raw.settimeout(0.5)
            raw.sendall(b"\x16\x03\x03\x00\x01\x00")
            with pytest.raises(TimeoutError):
                raw.recv(1)
            with pytest.raises(TimeoutError):
                prospective.connect((target, 5432))

            # Nonblocking libpq query on an already authenticated socket.
            # The fence is not evidence of cancelling a previously sent COMMIT.
            authenticated.pgconn.send_query(b"SELECT 42")
            assert authenticated.pgconn.flush() == 0
            assert not select.select([authenticated.pgconn.socket], [], [], 0.5)[0]

            # Independent scoring remains available on a different tuple and
            # persists a durable intent without invoking alert materialization.
            event = intents.alerts.event(tenant="tenant-b")
            intents.score(outbox, event, tenant="tenant-b")
            with intents.alerts.connect(outbox) as check:
                assert check.execute(
                    "SELECT count(*) AS n FROM shadow_alert_delivery",
                ).fetchone()["n"] == 1
                for table in ("evaluation_alerts", "analyst_case_events", "security_audit_events"):
                    assert intents.count(check, table) == 0
        finally:
            if policy_dir is not None:
                subprocess.run(
                    ["sudo", "-n", "rm", "-f", "--", str(Path(policy_dir) / "storage.json"),
                     str(Path(policy_dir) / "route.json")],
                    check=True, timeout=5,
                )
                subprocess.run(
                    ["sudo", "-n", "rmdir", "--", policy_dir], check=True, timeout=5,
                )
            # Test-fixture teardown ONLY, in the disposable CI server namespace.
            # Production candidate exposes no removal operation or release API.
            for table in reversed(tables):
                subprocess.run(
                    ["sudo", "-n", "/usr/bin/nsenter", "-t", str(postmaster), "-n",
                     "/usr/sbin/nft", "delete", "table", "inet", table],
                    check=True, capture_output=True, timeout=5,
                )
            # Drain the test query if it was sent before context exit.
            if authenticated.pgconn.is_busy():
                authenticated.close()
