"""Connect a disposable independent PostgreSQL witness to the protected Unix relay.

CI only: two separate PostgreSQL instances, independently owned witness objects,
real TLS/SCRAM and a real private worker network namespace. This exercises the
transport and restricted delivery composition, not systemd installation or
retirement authority.
"""
import json
import os
import shutil
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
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


_GATE = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from shadow_protected_admission import AdmissionManifest, connect_witness
from shadow_physical_admission import run
p = Path(sys.argv[2])
m = AdmissionManifest.parse((p / "manifest.json").read_bytes())
with connect_witness(m, (p / "witness.crt").read_bytes(),
                     (p / "witness.password").read_bytes()) as w:
    run(str(p / "socket" / ".s.PGSQL.15432"), (m.upstream_ip, m.upstream_port),
        m.capacity, p / "journal", m.installation, m.generation,
        m.journal_device, m.journal_inode, m.source_ip, 30,
        witness=w, worker_uid=m.worker_uid)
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
try:
    with transport.open_worker_route(transport.WorkerGatewayRoute(15432, os.getuid())) as port:
        with psycopg.connect(host="localhost", hostaddr="127.0.0.1", port=port,
            dbname=sys.argv[5], user=sys.argv[6], password=sys.stdin.readline().strip(),
            sslmode="verify-full", sslrootcert=str(p / "upstream.crt"),
            sslcertmode="disable", require_auth="scram-sha-256",
            channel_binding="require", gssencmode="disable", connect_timeout=5,
            autocommit=True) as db:
            row = db.execute("SELECT session_user, "
                "(SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid())").fetchone()
            assert row == (sys.argv[6], True)
            print(db.info.backend_pid, flush=True)
            sys.stdin.readline()
except psycopg.OperationalError:
    if sys.argv[7] != "denied":
        raise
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


def test_connected_independent_witness_denies_unwitnessed_gateway_and_preserves_scoring(
    claim_outbox,
):
    import psycopg
    from psycopg import sql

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
    uid, gid = 62002, os.getgid()
    assert os.getuid() != uid
    with TemporaryDirectory(prefix="gasha-connected-", dir="/tmp") as scratch:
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
            with witness_admin as observer, psycopg.connect(
                intents.alerts.DSN, autocommit=True,
            ) as upstream:
                observer.execute("CREATE ROLE witness_owner NOLOGIN")
                for login, password in (
                    ("witness_gateway", witness_password),
                    ("witness_provisioner", provision_password),
                ):
                    observer.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                        sql.Identifier(login), sql.Literal(password),
                    ))
                observer.execute("GRANT CREATE ON DATABASE witness_test TO witness_owner")
                observer.execute("SET ROLE witness_owner")
                observer.execute((root / "db/shadow_physical_admission_witness.sql").read_text())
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
                identity = str(uuid4()), str(uuid4())
                header = f"v3 {identity[0]} {identity[1]} {target} 5432 {source} 4\n".encode()
                with psycopg.connect(
                    **witness_options, user="witness_provisioner", password=provision_password,
                ) as provisioner:
                    assert provisioner.execute(
                        "SELECT gasha_physical_witness.provision(%s,%s,%s,%s,%s,%s,%s)",
                        ("witness_gateway", *identity, 4, target, 5432, source),
                    ).fetchone() == (sha256(header).hexdigest(),)
                with pytest.raises(psycopg.OperationalError):
                    psycopg.connect(
                        **(witness_options | {"sslmode": "disable"}),
                        user="witness_gateway", password=witness_password,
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
                    "listen_port": 15432, "upstream_ip": target, "upstream_port": 5432,
                    "source_ip": source, "capacity": 4, "journal_device": inode.st_dev,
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
                    with _process(command, env) as gate:
                        assert _line(gate) == str(p / "socket" / ".s.PGSQL.15432")
                        # Group reachability alone must not allocate a slot.
                        outsider = (
                            "import socket, sys; "
                            "s = socket.socket(socket.AF_UNIX); s.settimeout(5); "
                            "s.connect(sys.argv[1]); assert s.recv(1) == b''"
                        )
                        subprocess.run(
                            ["sudo", "-n", "setpriv", "--reuid=62003", f"--regid={gid}",
                             "--clear-groups", "--no-new-privs", sys.executable, "-I", "-c",
                             outsider, str(p / "socket" / ".s.PGSQL.15432")],
                            check=True, timeout=10,
                        )
                        assert journal.read_bytes() == header
                        assert observer.execute(
                            "SELECT max(reservation_count) FROM gasha_physical_witness.reservations"
                        ).fetchone() == (0,)
                        with _process([*worker_args, "allowed"]) as worker:
                            worker.stdin.write(worker_password + "\n")
                            worker.stdin.flush()
                            pid = int(_line(worker))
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
                            worker.stdin.write("\n")
                            worker.stdin.flush()
                            assert worker.wait(timeout=10) == 0
                        # The same real witness and private namespace now carry
                        # actual restricted materialization, not raw test SQL.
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
                        assert observer.execute(
                            "SELECT max(reservation_count) FROM gasha_physical_witness.reservations"
                        ).fetchone() == (3,)
                        assert observer.execute(
                            "SELECT journal_sha256 FROM gasha_physical_witness.reservations "
                            "WHERE reservation_count = 3"
                        ).fetchone() == (sha256(state).hexdigest(),)
                        with intents.alerts.connect(outbox) as check:
                            assert intents.count(check, "evaluation_alerts") == 2
                            assert intents.count(check, "analyst_case_events") == 1
                            assert intents.count(check, "shadow_delivery_receipts") == 2
                            assert check.execute(
                                "SELECT state, attempts FROM shadow_alert_delivery "
                                "WHERE tenant_id = 'tenant-b'"
                            ).fetchone() == {"state": "pending", "attempts": 0}
                            assert check.execute(
                                "SELECT count(*) AS n FROM security_audit_events "
                                "WHERE action = 'alert.generate'"
                            ).fetchone()["n"] == 2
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
                        ).fetchone() == (3,)
                    # The independent scoring connection must still commit.
                    intents.score(outbox, intents.alerts.event())
                    with intents.alerts.connect(outbox) as check:
                        assert intents.count(check, "shadow_alert_delivery") == 4
                        assert intents.count(check, "evaluation_alerts") == 2
                        assert intents.count(check, "analyst_case_events") == 1
                        assert intents.count(check, "shadow_delivery_receipts") == 2
                        assert check.execute(
                            "SELECT count(*) AS n FROM shadow_alert_delivery WHERE state = 'pending'"
                        ).fetchone()["n"] == 2
                finally:
                    upstream.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(worker_login)))
        finally:
            subprocess.run(["docker", "rm", "-f", container],
                           capture_output=True, check=False, timeout=15)
