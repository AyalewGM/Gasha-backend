"""Disposable real PostgreSQL test of the server packet quarantine candidate."""
import os
import select
import socket
import struct
import subprocess
import sys
from pathlib import Path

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
        assert len({raw_port, next_port, authenticated_port}) == 3
        try:
            denied = install(raw_port, namespace_inode=inode + 1, check=False)
            assert denied.returncode != 0 and "namespace mismatch" in denied.stderr
            # Existing authenticated query still works after rejected owner input.
            assert authenticated.execute("SELECT 1").fetchone() == (1,)
            for port in (raw_port, next_port, authenticated_port):
                table = install(port).stdout.strip()
                assert table.startswith("gasha_q_") and len(table) == 40
                tables.append(table)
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
