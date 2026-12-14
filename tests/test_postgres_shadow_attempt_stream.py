"""Disposable PostgreSQL tests for the additive v1 witness stream migration."""
import os
import socket
import subprocess
import sys
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import pytest

DSN = os.environ.get("GASHA_TEST_POSTGRES_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="GASHA_TEST_POSTGRES_DSN not set")
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "gasha_physical_witness"
APPEND = f"SELECT {SCHEMA}.append_attempt_v1(" + ",".join(["%s"] * 11) + ")"


def test_attempt_stream_v1_authenticated_append_and_restart(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import conninfo_to_dict
    from shadow_attempt_writer import AttemptStreamWriter
    from shadow_observer_retirement import provision_disabled_observer
    from shadow_protected_admission import AdmissionManifest
    from shadow_quarantine_journal_observer import locked_journal

    names = ["attempt_" + uuid4().hex[:16] for _ in range(4)]
    writer, foreign, provisioner, observer = names
    password = uuid4().hex
    identity = (str(uuid4()), str(uuid4()))
    stream = str(uuid4())
    header = f"v3 {identity[0]} {identity[1]} 127.0.0.1 5432 127.0.0.1 2\n".encode()

    def connect(login, *, bounded_observer=False):
        params = conninfo_to_dict(DSN)
        params.update(user=login, password=password)
        if login == observer or bounded_observer:
            params["options"] = (
                "-c statement_timeout=3000 -c lock_timeout=3000 "
                "-c idle_in_transaction_session_timeout=3000 -c idle_session_timeout=3000"
            )
        return psycopg.connect(**params, autocommit=True)

    def append(db, sequence, attempt, phase, reservation=None, port=None, *, pid=123, sid=stream):
        return db.execute(
            APPEND, (*identity, sid, sequence, attempt, pid, 1000, 1000, phase, reservation, port),
        ).fetchone()

    with psycopg.connect(DSN, autocommit=True) as admin:
        assert admin.execute("SELECT to_regnamespace(%s)", (SCHEMA,)).fetchone() == (None,)
        created = []
        installed = False
        try:
            for login in names[:-1]:
                admin.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(login), sql.Literal(password),
                ))
                created.append(login)
            admin.execute((ROOT / "db/shadow_physical_admission_witness.sql").read_text())
            installed = True
            admin.execute((ROOT / "db/witness-migrations/001_attempt_stream_v1.sql").read_text())
            for login in names[:-1]:
                admin.execute(sql.SQL("GRANT USAGE ON SCHEMA gasha_physical_witness TO {}").format(
                    sql.Identifier(login),
                ))
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION gasha_physical_witness."
                "provision(name,uuid,uuid,integer,inet,integer,inet) TO {}"
            ).format(sql.Identifier(provisioner)))
            for login in (writer, foreign):
                admin.execute(sql.SQL(
                    "GRANT EXECUTE ON FUNCTION gasha_physical_witness.append_attempt_v1"
                    "(uuid,uuid,uuid,bigint,bigint,integer,bigint,bigint,text,integer,integer) TO {}"
                ).format(sql.Identifier(login)))
            for login in (writer, foreign):
                admin.execute(sql.SQL(
                    "GRANT EXECUTE ON FUNCTION gasha_physical_witness.claim_attempt_stream_v1"
                    "(uuid,uuid,uuid) TO {}"
                ).format(sql.Identifier(login)))
                admin.execute(sql.SQL(
                    "GRANT EXECUTE ON FUNCTION gasha_physical_witness.check_attempt_owner_v1"
                    "(uuid,uuid,uuid) TO {}"
                ).format(sql.Identifier(login)))
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION gasha_physical_witness.append(uuid,uuid,integer,text,text) TO {}"
            ).format(sql.Identifier(writer)))
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION gasha_physical_witness.latest(uuid,uuid) TO {}"
            ).format(sql.Identifier(writer)))

            def reserve(db, next_port=12345, *, previous=0):
                prefix = header if previous == 0 else header + b"12345\n"
                return db.execute(
                    "SELECT gasha_physical_witness.append(%s,%s,%s,%s,%s)",
                    (*identity, previous, sha256(prefix).hexdigest(),
                     sha256(prefix + f"{next_port}\n".encode()).hexdigest()),
                ).fetchone()

            def latest(db):
                return db.execute(
                    "SELECT * FROM gasha_physical_witness.latest(%s,%s)", identity,
                ).fetchone()

            with connect(provisioner) as owner:
                assert owner.execute(
                    "SELECT gasha_physical_witness.provision(%s,%s,%s,2,'127.0.0.1',5432,'127.0.0.1')",
                    (writer, *identity),
                ).fetchone() == (sha256(header).hexdigest(),)
            admin.execute(
                "INSERT INTO gasha_physical_witness.attempt_streams_v1 VALUES (%s,%s,%s)",
                (*identity, stream),
            )
            match_journal = (
                "SELECT gasha_physical_witness.match_attempt_quarantine_journal_v1(%s,%s,%s,%s)"
            )
            # Provision a new identity without authorizing authentication.
            with connect(foreign) as db, pytest.raises(
                PermissionError, match="trusted observer provisioning",
            ):
                provision_disabled_observer(db, *identity, observer)
            with pytest.raises(PermissionError, match="missing observer generation"):
                provision_disabled_observer(admin, identity[0], str(uuid4()), observer)
            with pytest.raises(psycopg.errors.DuplicateObject):
                provision_disabled_observer(admin, *identity, writer)
            assert admin.execute(
                "SELECT * FROM gasha_physical_witness.retirement_observers",
            ).fetchall() == []
            assert admin.execute(
                "SELECT rolname FROM pg_roles WHERE rolname = %s", (observer,),
            ).fetchone() is None
            # Inject a failure after CREATE ROLE, inside the binding transaction.
            admin.execute(
                "CREATE TRIGGER reject_test_observer_insert BEFORE INSERT "
                "ON gasha_physical_witness.retirement_observers FOR EACH ROW "
                "EXECUTE FUNCTION gasha_physical_witness.reject_mutation()",
            )
            try:
                with pytest.raises(psycopg.errors.InsufficientPrivilege, match="immutable physical"):
                    provision_disabled_observer(admin, *identity, observer)
                assert admin.execute(
                    "SELECT oid FROM pg_roles WHERE rolname = %s", (observer,),
                ).fetchone() is None
                assert admin.execute(
                    "SELECT * FROM gasha_physical_witness.retirement_observers",
                ).fetchall() == []
            finally:
                admin.execute(
                    "DROP TRIGGER reject_test_observer_insert "
                    "ON gasha_physical_witness.retirement_observers",
                )

            # Direct DML must reject disabled identities with a password,
            # a membership in either direction, or raw migrated-object access.
            binding_sql = (
                "INSERT INTO gasha_physical_witness.retirement_observers "
                "(installation, generation, login_oid) VALUES (%s,%s,%s)"
            )
            with admin.transaction(force_rollback=True):
                admin.execute(sql.SQL("CREATE ROLE {} NOLOGIN NOINHERIT").format(
                    sql.Identifier(observer),
                ))
                candidate = admin.execute(
                    "SELECT oid FROM pg_roles WHERE rolname = %s", (observer,),
                ).fetchone()[0]
                mutations = (
                    sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                        sql.Identifier(observer), sql.Literal(password),
                    ),
                    sql.SQL("GRANT {} TO {}").format(
                        sql.Identifier(foreign), sql.Identifier(observer),
                    ),
                    sql.SQL("GRANT {} TO {}").format(
                        sql.Identifier(observer), sql.Identifier(foreign),
                    ),
                    sql.SQL(
                        "GRANT SELECT (installation) ON gasha_physical_witness.attempt_events_v1 TO {}"
                    ).format(sql.Identifier(observer)),
                    sql.SQL(
                        "GRANT EXECUTE ON FUNCTION gasha_physical_witness."
                        "match_attempt_quarantine_journal_v1(uuid,uuid,uuid,bytea) TO {}"
                    ).format(sql.Identifier(observer)),
                    sql.SQL(
                        "GRANT SELECT ON gasha_physical_witness.attempt_events_v1 TO PUBLIC"
                    ),
                )
                for mutation in mutations:
                    with admin.transaction(force_rollback=True):
                        admin.execute(mutation)
                        with pytest.raises(psycopg.errors.InsufficientPrivilege), admin.transaction():
                            admin.execute(binding_sql, (*identity, candidate))
                assert admin.execute(
                    "SELECT * FROM gasha_physical_witness.retirement_observers",
                ).fetchall() == []
                assert admin.execute(
                    "SELECT gasha_physical_witness.restricted_login(%s)", (candidate,),
                ).fetchone() == (False,)
            disabled_oid = provision_disabled_observer(admin, *identity, observer)
            created.append(observer)
            assert admin.execute(
                "SELECT rolcanlogin, rolpassword IS NULL FROM pg_authid WHERE oid = %s",
                (disabled_oid,),
            ).fetchone() == (False, True)
            assert admin.execute(
                "SELECT login_oid FROM gasha_physical_witness.retirement_observers "
                "WHERE installation = %s AND generation = %s", identity,
            ).fetchone() == (disabled_oid,)
            with pytest.raises(psycopg.OperationalError):
                connect(observer).close()
            duplicate = observer + "_duplicate"
            with pytest.raises(PermissionError, match="already bound"):
                provision_disabled_observer(admin, *identity, duplicate)
            assert admin.execute(
                "SELECT rolname FROM pg_roles WHERE rolname = %s", (duplicate,),
            ).fetchone() is None
            # Test fixture only: exercise the legacy active-observer cutoff.
            # No production admission or credential issuance is introduced.
            admin.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(observer), sql.Literal(password),
            ))
            admin.execute(sql.SQL("GRANT USAGE ON SCHEMA gasha_physical_witness TO {}").format(
                sql.Identifier(observer),
            ))
            for login in (observer, foreign, writer):
                admin.execute(sql.SQL(
                    "GRANT EXECUTE ON FUNCTION gasha_physical_witness."
                    "match_attempt_quarantine_journal_v1(uuid,uuid,uuid,bytea) TO {}"
                ).format(sql.Identifier(login)))
            with (
                connect(observer) as db,
                pytest.raises(psycopg.errors.InvalidParameterValue, match="missing committed"),
            ):
                db.execute(match_journal, (*identity, stream, header))
            with connect(foreign, bounded_observer=True) as db:
                with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unbound quarantine"):
                    db.execute(match_journal, (*identity, stream, header))
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    append(db, 1, 1, "accepted")
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    AttemptStreamWriter(db, *identity, stream).check_owner()
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    AttemptStreamWriter(db, *identity, stream).claim_pristine()
            with connect(writer) as db:
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    AttemptStreamWriter(db, *identity, str(uuid4())).claim_pristine()
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    AttemptStreamWriter(db, str(uuid4()), identity[1], stream).claim_pristine()
                with (
                    db.transaction(force_rollback=True),
                    pytest.raises(RuntimeError, match="idle autocommit"),
                ):
                    blocked_claim = AttemptStreamWriter(db, *identity, stream)
                    blocked_claim.claim_pristine()
                assert admin.execute(
                    "SELECT count(*) FROM gasha_physical_witness.attempt_claims_v1"
                ).fetchone() == (0,)
                with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unowned attempt"):
                    append(db, 1, 1, "accepted")
                with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unowned attempt"):
                    reserve(db)
                assert latest(db) == (0, sha256(header).hexdigest())
                claim_sql = "SELECT gasha_physical_witness.claim_attempt_stream_v1(%s,%s,%s)"
                # Claim and temporary marker must roll back together; an
                # uncommitted claim never authorizes either write boundary.
                with db.transaction(force_rollback=True):
                    assert db.execute(claim_sql, (*identity, stream)).fetchone() == (True,)
                    with pytest.raises(
                        psycopg.errors.InsufficientPrivilege, match="unowned attempt",
                    ), db.transaction():
                        append(db, 1, 1, "accepted")
                    with pytest.raises(
                        psycopg.errors.InsufficientPrivilege, match="unowned attempt",
                    ), db.transaction():
                        reserve(db)
                    # The second genuine session contends on the binding row.
                    with connect(writer) as rival:
                        rival.execute("SET lock_timeout = '200ms'")
                        with pytest.raises(psycopg.errors.LockNotAvailable):
                            rival.execute(claim_sql, (*identity, stream))
                assert admin.execute(
                    "SELECT count(*) FROM gasha_physical_witness.attempt_claims_v1"
                ).fetchone() == (0,)
                AttemptStreamWriter(db, *identity, stream).claim_pristine()
                AttemptStreamWriter(db, *identity, stream).check_owner()
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    AttemptStreamWriter(db, *identity, str(uuid4())).check_owner()
                assert admin.execute(
                    "SELECT writer_backend_pid FROM gasha_physical_witness.attempt_claims_v1"
                ).fetchone() == (db.info.backend_pid,)
                with connect(writer) as rival, pytest.raises(
                    psycopg.errors.InvalidParameterValue, match="not pristine or already claimed",
                ):
                    AttemptStreamWriter(rival, *identity, stream).claim_pristine()
                with connect(writer) as rival:
                    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unowned attempt"):
                        AttemptStreamWriter(rival, *identity, stream).check_owner()
                    # Caller-owned namesake is not the definer's session marker.
                    rival.execute(
                        "CREATE TEMP TABLE gasha_attempt_owner_v1 "
                        "(installation uuid, generation uuid, claim_xid xid8)"
                    )
                    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unowned attempt"):
                        append(rival, 1, 1, "accepted")
                    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unowned attempt"):
                        reserve(rival)
                assert admin.execute(
                    "SELECT count(*) FROM gasha_physical_witness.attempt_events_v1"
                ).fetchone() == (0,)
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    append(db, 1, 1, "accepted", sid=str(uuid4()))
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    db.execute("SELECT * FROM gasha_physical_witness.attempt_events_v1")
                assert latest(db) == (0, sha256(header).hexdigest())
                for relation in ("attempt_streams_v1", "attempt_events_v1", "attempt_claims_v1"):
                    for privilege in ("SELECT", "SELECT (installation)"):
                        grant = sql.SQL(
                            "GRANT {} ON gasha_physical_witness.{} TO {}"
                        ).format(sql.SQL(privilege), sql.Identifier(relation), sql.Identifier(writer))
                        revoke = sql.SQL(
                            "REVOKE {} ON gasha_physical_witness.{} FROM {}"
                        ).format(sql.SQL(privilege), sql.Identifier(relation), sql.Identifier(writer))
                        admin.execute(grant)
                        try:
                            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                                append(db, 1, 1, "accepted")
                            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                                latest(db)
                            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                                reserve(db)
                        finally:
                            admin.execute(revoke)
                # Acknowledgement under weaker WAL settings is not v1 evidence.
                for setting in ("off", "local", "remote_write"):
                    db.execute(sql.SQL("SET synchronous_commit = {}").format(sql.Literal(setting)))
                    try:
                        with pytest.raises(psycopg.errors.InvalidParameterValue, match="durable primary"):
                            append(db, 1, 1, "accepted")
                    finally:
                        db.execute("SET synchronous_commit = on")
                with pytest.raises(psycopg.errors.InvalidParameterValue):
                    reserve(db)
                with pytest.raises(psycopg.errors.InvalidParameterValue):
                    append(db, 2, 1, "accepted")
                with db.transaction(force_rollback=True):
                    assert append(db, 1, 1, "accepted") == (1,)
                # Even an autocommit session can enter an explicit transaction.
                # Do not permit a function result to authorize physical progress
                # before COMMIT or allow a later change to synchronous_commit.
                blocked = AttemptStreamWriter(db, *identity, stream)
                with db.transaction(force_rollback=True):
                    with pytest.raises(RuntimeError, match="idle autocommit"):
                        blocked.append_event(1, 1, 123, 1000, 1000, "accepted")
                    db.execute("SET LOCAL synchronous_commit = off")
                with pytest.raises(RuntimeError, match="quarantined"):
                    blocked.append_event(1, 1, 123, 1000, 1000, "accepted")
                assert admin.execute(
                    "SELECT count(*) FROM gasha_physical_witness.attempt_events_v1"
                ).fetchone() == (0,)
                writer_boundary = AttemptStreamWriter(db, *identity, stream)
                writer_boundary.append_event(1, 1, 123, 1000, 1000, "accepted")
                assert admin.execute(
                    "SELECT count(*) FROM gasha_physical_witness.attempt_events_v1"
                ).fetchone() == (1,)
                with pytest.raises(psycopg.errors.InvalidParameterValue):
                    append(db, 2, 1, "cancelled-before-reservation", pid=124)
                assert append(db, 2, 1, "cancelled-before-reservation") == (2,)
                assert append(db, 3, 2, "accepted") == (3,)
                with db.transaction(force_rollback=True):
                    assert append(db, 4, 2, "reserve-started", 1, 12345) == (4,)
                    with pytest.raises(psycopg.errors.InvalidParameterValue), db.transaction():
                        reserve(db)
                with pytest.raises(psycopg.errors.InvalidParameterValue):
                    reserve(db)
                assert append(db, 4, 2, "reserve-started", 1, 12345) == (4,)
                with connect(writer) as rival:
                    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unowned attempt"):
                        reserve(rival)
                    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unowned attempt"):
                        append(rival, 5, 2, "reserved", 1, 12345)
                assert latest(db) == (0, sha256(header).hexdigest())
                db.execute("SET synchronous_commit = off")
                try:
                    with pytest.raises(psycopg.errors.InvalidParameterValue, match="durable primary"):
                        reserve(db)
                    assert latest(db) == (0, sha256(header).hexdigest())
                finally:
                    db.execute("SET synchronous_commit = on")
                with pytest.raises(psycopg.errors.InvalidParameterValue):
                    reserve(db, 12346)
                with pytest.raises(psycopg.errors.InvalidParameterValue):
                    append(db, 5, 2, "reserved", 1, 12345)
                assert reserve(db) == (1,)
                db.execute("SET synchronous_commit = off")
                try:
                    with pytest.raises(psycopg.errors.InvalidParameterValue, match="durable primary"):
                        append(db, 5, 2, "reserved", 1, 12345)
                finally:
                    db.execute("SET synchronous_commit = on")
                first_backend = db.info.backend_pid
                with pytest.raises(psycopg.errors.InvalidParameterValue):
                    append(db, 1, 1, "accepted")
                with pytest.raises(psycopg.errors.InvalidParameterValue):
                    append(db, 5, 2, "reserved", 1, 12346)
                assert append(db, 5, 2, "reserved", 1, 12345) == (5,)
                assert append(db, 6, 2, "reserved-then-terminated", 1, 12345) == (6,)
                observe = "SELECT gasha_physical_witness.observe_attempt_quarantine_v1(%s,%s)"
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    db.execute(observe, identity)
                with pytest.raises(psycopg.errors.InvalidParameterValue, match="PID not retired"):
                    admin.execute(observe, identity)
                with db.transaction(force_rollback=True):
                    assert append(db, 7, 3, "accepted") == (7,)
                    with pytest.raises(psycopg.errors.LockNotAvailable):
                        admin.execute(observe, identity)
                assert admin.execute(
                    "SELECT count(*) FROM gasha_physical_witness.attempt_quarantine_v1"
                ).fetchone() == (0,)
                # Owner loss while a valid next reservation is pending.
                assert append(db, 7, 3, "accepted") == (7,)
                assert append(db, 8, 3, "reserve-started", 2, 12346) == (8,)
                # A connection reset cannot inherit the committed claim,
                # even if the physical backend PID has not changed.
                db.execute("DISCARD TEMP")
                assert db.info.backend_pid == first_backend
                with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unowned attempt"):
                    AttemptStreamWriter(db, *identity, stream).check_owner()
                with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unowned attempt"):
                    append(db, 9, 3, "reserved", 2, 12346)
                with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unowned attempt"):
                    reserve(db, 12346, previous=1)
                assert latest(db) == (1, sha256(header + b"12345\n").hexdigest())
            with connect(writer) as db:
                with pytest.raises(psycopg.errors.InvalidParameterValue, match="not pristine or already claimed"):
                    AttemptStreamWriter(db, *identity, stream).claim_pristine()
                with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unowned attempt"):
                    reserve(db, 12346, previous=1)
                with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unowned attempt"):
                    append(db, 9, 3, "reserved", 2, 12346)
                assert latest(db) == (1, sha256(header + b"12345\n").hexdigest())
            # Observe only after PostgreSQL actually retires the original writer.
            for _ in range(100):
                if not admin.execute(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = %s)",
                    (first_backend,),
                ).fetchone()[0]:
                    break
                admin.execute("SELECT pg_sleep(0.05)")
            assert admin.execute(observe, identity).fetchone() == (True,)
            assert admin.execute(
                "SELECT writer_backend_pid, event_sequence, reservation_count, "
                "journal_sha256, unresolved_attempts FROM gasha_physical_witness.attempt_quarantine_v1"
            ).fetchone() == (first_backend, 8, 1, sha256(header + b"12345\n").hexdigest(), 1)
            journal = header + b"12345\n"
            local_path = tmp_path / "admission.state"
            local_path.write_bytes(journal)
            local_path.chmod(0o600)
            local_info = local_path.stat()
            # Fixture-only route/UID bypasses the production manifest parser.
            manifest = AdmissionManifest(
                *identity, stream, 15432, "127.0.0.1", 5432, "127.0.0.1",
                2, local_info.st_dev, local_info.st_ino, 60, os.getuid(), 1002, 1003,
                "witness.example.test", "192.0.2.3", 5432, "witness", writer, "a" * 64,
            )
            directory = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with (
                    connect(observer) as db,
                    locked_journal(directory, local_path.name, manifest) as local_state,
                ):
                    assert db.execute(
                        match_journal, (*identity, stream, local_state),
                    ).fetchone() == (True,)
                # A real, canonical but divergent local journal is not repaired.
                local_path.write_bytes(header + b"12346\n")
                with (
                    connect(observer) as db,
                    locked_journal(directory, local_path.name, manifest) as local_state,
                    pytest.raises(psycopg.errors.InvalidParameterValue, match="digest mismatch"),
                ):
                    db.execute(match_journal, (*identity, stream, local_state))
                assert local_path.read_bytes() == header + b"12346\n"
            finally:
                os.close(directory)
            # A direct observer can keep an explicit transaction open. The
            # comparison must work read-only and cannot retain a binding row
            # lock that blocks a separate authority's reconciliation.
            with connect(observer) as db:
                db.execute("BEGIN READ ONLY")
                try:
                    assert db.execute(
                        match_journal, (*identity, stream, journal),
                    ).fetchone() == (True,)
                    assert admin.execute(
                        "SELECT 1 FROM gasha_physical_witness.bindings "
                        "WHERE installation = %s AND generation = %s FOR UPDATE NOWAIT",
                        identity,
                    ).fetchone() == (1,)
                finally:
                    db.execute("ROLLBACK")
            # Genuine direct sessions must have all four timeouts bounded at
            # match admission. Test both disabled and excessive settings.
            with connect(observer) as db:
                for setting in (
                    "statement_timeout", "lock_timeout",
                    "idle_in_transaction_session_timeout", "idle_session_timeout",
                ):
                    for unsafe in ("0", "3001"):
                        db.execute("SELECT set_config(%s, %s, false)", (setting, unsafe))
                        with pytest.raises(
                            psycopg.errors.InvalidParameterValue, match="bounded server timeouts",
                        ):
                            db.execute(match_journal, (*identity, stream, journal))
                    db.execute("SELECT set_config(%s, '3000', false)", (setting,))
                assert db.execute(match_journal, (*identity, stream, journal)).fetchone() == (True,)

            # Hold the three witness relations whose row types or initial
            # lookups could otherwise block before validation. The caller's
            # 1s statement timeout is only a test watchdog: the expected
            # rejection is the admission guard, not cancellation or lock wait.
            with connect(observer) as db:
                db.execute("SET statement_timeout = 1000")
                db.execute("SET lock_timeout = 0")
                with admin.transaction():
                    admin.execute(
                        "LOCK TABLE gasha_physical_witness.bindings, "
                        "gasha_physical_witness.attempt_quarantine_v1, "
                        "gasha_physical_witness.attempt_claims_v1 IN ACCESS EXCLUSIVE MODE"
                    )
                    with pytest.raises(
                        psycopg.errors.InvalidParameterValue, match="bounded server timeouts",
                    ):
                        db.execute(match_journal, (*identity, stream, journal))
                    # An admitted caller still gets an ordinary bounded lock
                    # error rather than bypassing the held relation locks.
                    db.execute("SET lock_timeout = 200")
                    with pytest.raises(psycopg.errors.LockNotAvailable):
                        db.execute(match_journal, (*identity, stream, journal))
                assert db.execute(match_journal, (*identity, stream, journal)).fetchone() == (True,)
                # A previous successful match does not exempt the next call.
                # Arbitrary commands and idle limits remain caller-controlled;
                # this is not a total direct-client lifetime fence.
                db.execute("SET lock_timeout = 0")
                for _ in range(3):
                    assert db.execute("SELECT 1").fetchone() == (1,)
                with pytest.raises(
                    psycopg.errors.InvalidParameterValue, match="bounded server timeouts",
                ):
                    db.execute(match_journal, (*identity, stream, journal))
                db.execute("SET lock_timeout = 3000")
                assert db.execute(match_journal, (*identity, stream, journal)).fetchone() == (True,)

            # Observe actual server-side retirement of both idle and abandoned
            # transaction sessions without asking the client to close first.
            for in_transaction in (False, True):
                with connect(observer) as db:
                    db.execute("SET idle_in_transaction_session_timeout = 1000")
                    db.execute("SET idle_session_timeout = 1000")
                    if in_transaction:
                        db.execute("BEGIN READ ONLY")
                    assert db.execute(
                        match_journal, (*identity, stream, journal),
                    ).fetchone() == (True,)
                    pid = db.info.backend_pid
                    for _ in range(100):
                        if not admin.execute(
                            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = %s)",
                            (pid,),
                        ).fetchone()[0]:
                            break
                        admin.execute("SELECT pg_sleep(0.05)")
                    else:
                        pytest.fail("idle observer backend did not retire")
                    # Do not ask a known-retired session to commit on context exit.
                    db.close()

            with connect(observer) as db:
                assert db.execute(match_journal, (*identity, stream, journal)).fetchone() == (True,)
                for bad_journal in (header, header + b"12346\n", journal + b"12346\n", None):
                    with pytest.raises(psycopg.errors.InvalidParameterValue, match="digest mismatch"):
                        db.execute(match_journal, (*identity, stream, bad_journal))
                for bad_identity in ((str(uuid4()), identity[1], stream), (*identity, str(uuid4()))):
                    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unbound quarantine"):
                        db.execute(match_journal, (*bad_identity, journal))
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    db.execute("SELECT * FROM gasha_physical_witness.attempt_quarantine_v1")
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    db.execute(observe, identity)
                grant = sql.SQL(
                    "GRANT SELECT ON gasha_physical_witness.attempt_quarantine_v1 TO {}"
                ).format(sql.Identifier(observer))
                revoke = sql.SQL(
                    "REVOKE SELECT ON gasha_physical_witness.attempt_quarantine_v1 FROM {}"
                ).format(sql.Identifier(observer))
                admin.execute(grant)
                try:
                    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="unbound quarantine"):
                        db.execute(match_journal, (*identity, stream, journal))
                finally:
                    admin.execute(revoke)
                assert db.execute(match_journal, (*identity, stream, journal)).fetchone() == (True,)
            with (
                connect(writer, bounded_observer=True) as db,
                pytest.raises(psycopg.errors.InsufficientPrivilege, match="unbound quarantine"),
            ):
                db.execute(match_journal, (*identity, stream, journal))
            with pytest.raises(psycopg.errors.UniqueViolation):
                admin.execute(observe, identity)
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                admin.execute("DELETE FROM gasha_physical_witness.attempt_quarantine_v1")
            with connect(writer) as db:
                with pytest.raises(psycopg.errors.InvalidParameterValue, match="already claimed"):
                    AttemptStreamWriter(db, *identity, stream).claim_pristine()
                assert latest(db) == (1, sha256(header + b"12345\n").hexdigest())
            rows = admin.execute(
                "SELECT sequence, writer_oid, writer_backend_pid FROM "
                "gasha_physical_witness.attempt_events_v1 ORDER BY sequence"
            ).fetchall()
            oid = admin.execute("SELECT oid FROM pg_roles WHERE rolname = %s", (writer,)).fetchone()[0]
            assert rows == [(i, oid, first_backend) for i in range(1, 9)]
            assert admin.execute(
                "SELECT count(*) FROM gasha_physical_witness.reservation_writers"
            ).fetchone() == (1,)
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                admin.execute("DELETE FROM gasha_physical_witness.attempt_events_v1")

            # Independent admin cutoff, not an observer-controlled timeout.
            # Keep the writer and unrelated client connected through the seal.
            from concurrent.futures import ThreadPoolExecutor

            from shadow_observer_retirement import (
                arm_observer_deadline,
                discover_retirement_work,
                enforce_observer_deadline,
                recover_sealed_observer,
                retire_observer_login,
            )

            observer_oid = admin.execute(
                "SELECT oid FROM pg_roles WHERE rolname = %s", (observer,),
            ).fetchone()[0]
            snapshot = admin.execute(
                "SELECT * FROM gasha_physical_witness.attempt_quarantine_v1",
            ).fetchall()
            with (
                ExitStack() as stack,
                connect(writer) as unaffected_writer,
                connect(foreign) as unaffected_foreign,
            ):
                idle = connect(observer)
                stack.callback(idle.close)
                active = connect(observer)
                stack.callback(active.close)
                for db in (idle, active):
                    db.execute("SET statement_timeout = 0")
                    db.execute("SET lock_timeout = 0")
                    db.execute("SET idle_session_timeout = 0")
                    db.execute("SET idle_in_transaction_session_timeout = 0")
                    for _ in range(3):
                        assert db.execute("SELECT 1").fetchone() == (1,)
                with pytest.raises(PermissionError):
                    retire_observer_login(admin, *identity, writer, oid)
                with pytest.raises(PermissionError):
                    retire_observer_login(admin, *identity, observer, oid)
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    retire_observer_login(idle, *identity, observer, observer_oid)
                assert idle.execute("SELECT 1").fetchone() == (1,)
                with pytest.raises(PermissionError, match="missing bound observer cutoff seal"):
                    recover_sealed_observer(admin, *identity)
                assert admin.execute(
                    "SELECT rolcanlogin FROM pg_authid WHERE oid = %s", (observer_oid,),
                ).fetchone() == (True,)

                assert discover_retirement_work(admin, identity[0]) == []
                with pytest.raises(PermissionError, match="trusted observer discovery"):
                    discover_retirement_work(idle, identity[0])
                with pytest.raises(PermissionError, match="missing bound observer deadline"):
                    enforce_observer_deadline(admin, *identity)
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    arm_observer_deadline(idle, *identity)
                with pytest.raises(PermissionError):
                    arm_observer_deadline(admin, identity[0], str(uuid4()))
                with pytest.raises(ValueError):
                    arm_observer_deadline(admin, *identity, lifetime_seconds=11)

                pid = active.info.backend_pid
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(active.execute, "SELECT pg_sleep(30)")
                    for _ in range(100):
                        if admin.execute(
                            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity "
                            "WHERE pid = %s AND state = 'active' AND query = 'SELECT pg_sleep(30)')",
                            (pid,),
                        ).fetchone() == (True,):
                            break
                        admin.execute("SELECT pg_sleep(0.05)")
                    else:
                        pytest.fail("active observer was not independently visible")
                    assert admin.execute(
                        "SELECT rolvaliduntil FROM pg_authid WHERE oid = %s", (observer_oid,),
                    ).fetchone() == (None,)
                    arm_observer_deadline(admin, *identity, lifetime_seconds=2)
                    deadline = admin.execute(
                        "SELECT * FROM gasha_physical_witness.observer_deadlines_v1",
                    ).fetchone()
                    assert deadline[2:4] == (observer_oid, observer)
                    assert admin.execute(
                        "SELECT rolvaliduntil FROM pg_authid WHERE oid = %s", (observer_oid,),
                    ).fetchone() == (deadline[-1],)
                    # The ordinary observer cannot extend its own expiry.
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        idle.execute(sql.SQL("ALTER ROLE {} VALID UNTIL 'infinity'").format(
                            sql.Identifier(observer),
                        ))
                    with pytest.raises(PermissionError, match="already armed"):
                        arm_observer_deadline(admin, *identity)
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        admin.execute("DELETE FROM gasha_physical_witness.observer_deadlines_v1")
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        enforce_observer_deadline(idle, *identity)
                    # Lose a separate controller before sealing, after it has read
                    # the committed deadline. The restarted controller must use the
                    # original record, not arm a replacement.
                    lost = subprocess.run(
                        [
                            sys.executable, "-c",
                            (
                                "import os, sys; "
                                "from psycopg.conninfo import conninfo_to_dict; "
                                "sys.path.insert(0, sys.argv[1]); "
                                "import shadow_observer_retirement as retirement; "
                                "from shadow_observer_controller_service import "
                                "run_configured_deadline; "
                                "retirement.sleep = lambda _: os.kill(os.getpid(), 9); "
                                "run_configured_deadline(conninfo_to_dict("
                                "os.environ['GASHA_TEST_POSTGRES_DSN']), *sys.argv[2:4])"
                            ),
                            str(ROOT / "scripts"), *identity,
                        ],
                        capture_output=True, timeout=12, check=False,
                    )
                    assert lost.returncode == -9
                    assert admin.execute(
                        "SELECT * FROM gasha_physical_witness.observer_deadlines_v1",
                    ).fetchone() == deadline
                    assert admin.execute(
                        "SELECT * FROM gasha_physical_witness.observer_cutoff_seals_v1",
                    ).fetchall() == []
                    assert admin.execute(
                        "SELECT rolcanlogin FROM pg_authid WHERE oid = %s", (observer_oid,),
                    ).fetchone() == (True,)
                    # Independently rediscover the committed deadline once due.
                    for _ in range(100):
                        if discover_retirement_work(admin, identity[0]) == [(identity[1], False)]:
                            break
                        admin.execute("SELECT pg_sleep(0.05)")
                    else:
                        pytest.fail("durable overdue deadline not discovered")
                    assert discover_retirement_work(admin, str(uuid4())) == []
                    # Before any NOLOGIN seal or controller recovery, password
                    # authentication itself must reject a fresh connection.
                    assert admin.execute(
                        "SELECT rolcanlogin, rolpassword IS NOT NULL, "
                        "rolvaliduntil <= clock_timestamp() FROM pg_authid WHERE oid = %s",
                        (observer_oid,),
                    ).fetchone() == (True, True, True)
                    with pytest.raises(psycopg.OperationalError, match="password authentication failed"):
                        connect(observer).close()
                    assert admin.execute(
                        "SELECT * FROM gasha_physical_witness.observer_cutoff_seals_v1",
                    ).fetchall() == []
                    assert idle.execute("SELECT 1").fetchone() == (1,)
                    # Run the independent deadline controller in a distinct process.
                    # Inject abrupt exit at the recovery boundary, after the
                    # controller itself commits the seal. The DSN stays in env.
                    child = subprocess.run(
                        [
                            sys.executable, "-c",
                            (
                                "import os, sys; "
                                "from psycopg.conninfo import conninfo_to_dict; "
                                "sys.path.insert(0, sys.argv[1]); "
                                "import shadow_observer_retirement as retirement; "
                                "from shadow_observer_controller_service import run_retirement_sweep; "
                                "retirement.recover_sealed_observer = lambda *a: os._exit(73); "
                                "run_retirement_sweep(conninfo_to_dict("
                                "os.environ['GASHA_TEST_POSTGRES_DSN']), sys.argv[2])"
                            ),
                            str(ROOT / "scripts"), *identity,
                        ],
                        capture_output=True, timeout=12, check=False,
                    )
                    assert child.returncode == 73
                    seal = admin.execute(
                        "SELECT * FROM gasha_physical_witness.observer_cutoff_seals_v1",
                    ).fetchall()
                    assert len(seal) == 1
                    assert seal[0][2:4] == (observer_oid, observer)
                    assert seal[0][-1] >= deadline[-1]
                    assert idle.execute("SELECT 1").fetchone() == (1,)
                    with pytest.raises(psycopg.OperationalError):
                        connect(observer).close()
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        idle.execute("SELECT * FROM gasha_physical_witness.observer_cutoff_seals_v1")
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        admin.execute("DELETE FROM gasha_physical_witness.observer_cutoff_seals_v1")
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        recover_sealed_observer(idle, *identity)
                    with pytest.raises(PermissionError, match="missing bound observer cutoff seal"):
                        recover_sealed_observer(admin, identity[0], str(uuid4()))
                    assert idle.execute("SELECT 1").fetchone() == (1,)
                    from shadow_observer_controller_service import run_configured_deadline

                    run_configured_deadline(conninfo_to_dict(DSN), *identity)
                    with pytest.raises(psycopg.OperationalError):
                        future.result(timeout=5)
                with pytest.raises(psycopg.OperationalError):
                    idle.execute("SELECT 1")
                with pytest.raises(psycopg.OperationalError):
                    connect(observer).close()
                # A restarted supervisor must not sleep on an already committed
                # seal, even if a clock discontinuity makes the deadline future.
                # Test the sealed branch without changing the witness server clock.
                import shadow_observer_controller_service as service
                import shadow_observer_retirement as retirement

                def unexpected_wait(_):
                    pytest.fail("sealed retirement must not wait for its deadline")

                with monkeypatch.context() as patch:
                    patch.setattr(retirement, "sleep", unexpected_wait)
                    enforce_observer_deadline(admin, *identity)

                # Rediscover the sealed generation on every sweep, with fresh
                # admin connections. The foreign installation must remain empty.
                assert discover_retirement_work(admin, identity[0]) == [(identity[1], True)]
                assert discover_retirement_work(admin, str(uuid4())) == []
                # Execute three consecutive retirement samples; stop at the
                # third sleep boundary. No pinned generation is supplied.
                original_recover = retirement.recover_sealed_observer
                sampled = []

                def record_recovery(db, installation, generation):
                    original_recover(db, installation, generation)
                    sampled.append(db.info.backend_pid)

                def stop_after_samples(_):
                    if len(sampled) == 3:
                        raise InterruptedError("test supervisor stop")

                with monkeypatch.context() as patch:
                    patch.setattr(retirement, "recover_sealed_observer", record_recovery)
                    patch.setattr(service, "sleep", stop_after_samples)
                    with pytest.raises(InterruptedError, match="test supervisor stop"):
                        service.supervise_installation(conninfo_to_dict(DSN), identity[0])
                assert len(sampled) == 3
                assert len(set(sampled)) == 3
                # Fault injection: a missing generation must not suppress a
                # later sealed generation's real recovery, nor report success.
                missing = str(uuid4())
                with monkeypatch.context() as patch:
                    patch.setattr(
                        retirement, "discover_retirement_work",
                        lambda *_: [(missing, False), (identity[1], True)],
                    )
                    patch.setattr(retirement, "recover_sealed_observer", record_recovery)
                    with pytest.raises(RuntimeError, match="retirement sweep incomplete"):
                        service.run_retirement_sweep(conninfo_to_dict(DSN), identity[0])
                assert len(sampled) == 4
                assert admin.execute(
                    "SELECT * FROM gasha_physical_witness.observer_deadlines_v1",
                ).fetchone() == deadline
                recover_sealed_observer(admin, *identity)
                assert admin.execute(
                    "SELECT * FROM gasha_physical_witness.observer_cutoff_seals_v1",
                ).fetchall() == seal
                assert admin.execute(
                    "SELECT rolcanlogin, rolpassword IS NULL FROM pg_authid WHERE oid = %s",
                    (observer_oid,),
                ).fetchone() == (False, True)
                assert latest(unaffected_writer) == (1, sha256(journal).hexdigest())
                assert unaffected_foreign.execute("SELECT 1").fetchone() == (1,)
            assert admin.execute(
                "SELECT * FROM gasha_physical_witness.attempt_quarantine_v1",
            ).fetchall() == snapshot
        finally:
            if installed:
                admin.execute("DROP SCHEMA gasha_physical_witness CASCADE")
            for login in created:
                admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(login)))


def test_attempt_owner_backend_termination_closes_live_relay(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import conninfo_to_dict
    from shadow_attempt_writer import AttemptStreamWriter
    from shadow_physical_admission import _AttemptEvents

    writer, provisioner = ("attempt_" + uuid4().hex[:16] for _ in range(2))
    password = uuid4().hex
    identity = (str(uuid4()), str(uuid4()))
    stream = str(uuid4())

    def connect(login):
        params = conninfo_to_dict(DSN)
        params.update(user=login, password=password)
        return psycopg.connect(**params, autocommit=True)

    with psycopg.connect(DSN, autocommit=True) as admin, ExitStack() as sockets:
        assert admin.execute("SELECT to_regnamespace(%s)", (SCHEMA,)).fetchone() == (None,)
        target = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        target.bind(("127.0.0.1", 0))
        target.listen(1)
        target.settimeout(5)
        target_port = target.getsockname()[1]
        upstream = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        upstream.bind(("127.0.0.1", 0))
        port = upstream.getsockname()[1]
        client, worker = socket.socketpair()
        sockets.enter_context(client)
        sockets.enter_context(worker)
        worker.settimeout(5)
        header = (
            f"v3 {identity[0]} {identity[1]} 127.0.0.1 {target_port} 127.0.0.1 2\n"
        ).encode()
        digest = sha256(header + f"{port}\n".encode()).hexdigest()
        created = []
        installed = False
        try:
            for login in (writer, provisioner):
                admin.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(login), sql.Literal(password),
                ))
                created.append(login)
            admin.execute((ROOT / "db/shadow_physical_admission_witness.sql").read_text())
            installed = True
            admin.execute((ROOT / "db/witness-migrations/001_attempt_stream_v1.sql").read_text())
            for login in created:
                admin.execute(sql.SQL("GRANT USAGE ON SCHEMA gasha_physical_witness TO {}").format(
                    sql.Identifier(login),
                ))
            for signature, login in (
                ("provision(name,uuid,uuid,integer,inet,integer,inet)", provisioner),
                ("claim_attempt_stream_v1(uuid,uuid,uuid)", writer),
                ("append_attempt_v1(uuid,uuid,uuid,bigint,bigint,integer,bigint,bigint,text,integer,integer)",
                 writer),
                ("append(uuid,uuid,integer,text,text)", writer),
            ):
                admin.execute(sql.SQL(
                    "GRANT EXECUTE ON FUNCTION gasha_physical_witness.{} TO {}"
                ).format(sql.SQL(signature), sql.Identifier(login)))
            with connect(provisioner) as owner:
                assert owner.execute(
                    "SELECT gasha_physical_witness.provision(%s,%s,%s,2,'127.0.0.1',%s,'127.0.0.1')",
                    (writer, *identity, target_port),
                ).fetchone() == (sha256(header).hexdigest(),)
            admin.execute(
                "INSERT INTO gasha_physical_witness.attempt_streams_v1 VALUES (%s,%s,%s)",
                (*identity, stream),
            )
            peer = (123, 1000, 1000)
            with connect(writer) as db:
                boundary = AttemptStreamWriter(db, *identity, stream)
                boundary.claim_pristine()
                events = _AttemptEvents(boundary)
                with pytest.raises((RuntimeError, psycopg.OperationalError)) as failure, events:
                    attempt = events.accept(peer)
                    events.emit(attempt, peer, "reserve-started", 1, port)
                    assert db.execute(
                        "SELECT gasha_physical_witness.append(%s,%s,0,%s,%s)",
                        (*identity, sha256(header).hexdigest(), digest),
                    ).fetchone() == (1,)
                    events.emit(attempt, peer, "reserved", 1, port)
                    events.dispatch(client, upstream, target.getsockname(), 60, attempt, peer, 1, port)
                    remote, _ = target.accept()
                    sockets.enter_context(remote)
                    remote.settimeout(5)
                    worker.sendall(b"fixture")
                    assert remote.recv(7) == b"fixture"
                    assert admin.execute(
                        "SELECT pg_terminate_backend(%s, 5000)", (db.info.backend_pid,),
                    ).fetchone() == (True,)
                    events.accept(peer)
                if isinstance(failure.value, RuntimeError):
                    assert "idle autocommit" in str(failure.value)
                assert remote.recv(1) == worker.recv(1) == b""
                assert not events.relays[attempt][2].is_alive()
                with pytest.raises(RuntimeError, match="owner stopped"):
                    events.drain()
                with pytest.raises(RuntimeError, match="quarantined"):
                    boundary.append_event(4, 2, *peer, "accepted")
            assert admin.execute(
                "SELECT sequence, phase FROM gasha_physical_witness.attempt_events_v1 ORDER BY sequence"
            ).fetchall() == [(1, "accepted"), (2, "reserve-started"), (3, "reserved")]
            assert admin.execute(
                "SELECT reservation_count, journal_sha256 FROM gasha_physical_witness.reservations "
                "ORDER BY reservation_count"
            ).fetchall() == [(0, sha256(header).hexdigest()), (1, digest)]
            assert admin.execute(
                "SELECT count(*) FROM gasha_physical_witness.reservation_writers"
            ).fetchone() == (1,)
            with connect(writer) as replacement, pytest.raises(
                psycopg.errors.InvalidParameterValue, match="not pristine or already claimed",
            ):
                AttemptStreamWriter(replacement, *identity, stream).claim_pristine()
        finally:
            if installed:
                admin.execute("DROP SCHEMA gasha_physical_witness CASCADE")
            for login in created:
                admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(login)))

def test_v2_disabled_registration_under_protected_owner(monkeypatch):
    """Candidate migration denies new legacy login registration; never activates."""
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    import psycopg
    import shadow_observer_retirement as retirement
    from psycopg import sql
    from psycopg.conninfo import conninfo_to_dict
    from shadow_observer_retirement import (
        contain_unquarantined_legacy_observer,
        discover_legacy_containment,
        provision_disabled_observer,
    )

    (
        owner, provisioner, gateway, old_gateway, legacy, active, observer,
        concurrent_gateway, concurrent_observer,
    ) = ("v2_" + uuid4().hex[:16] for _ in range(9))
    password = uuid4().hex
    identity = (str(uuid4()), str(uuid4()))
    old_identity = (str(uuid4()), str(uuid4()))
    concurrent_identity = (str(uuid4()), str(uuid4()))
    binding = (
        "INSERT INTO gasha_physical_witness.retirement_observers "
        "(installation, generation, login_oid) SELECT %s, %s, oid "
        "FROM pg_roles WHERE rolname = %s"
    )
    migration = (ROOT / "db/witness-migrations/002_disabled_observer_registration.sql").read_text()
    inventory_migration = (ROOT / "db/witness-migrations/003_legacy_observer_inventory.sql").read_text()

    def connect(login):
        params = conninfo_to_dict(DSN)
        params.update(user=login, password=password)
        return psycopg.connect(**params, autocommit=True)

    with psycopg.connect(DSN, autocommit=True) as admin:
        assert admin.execute("SELECT to_regnamespace(%s)", (SCHEMA,)).fetchone() == (None,)
        created = []
        installed = False
        database = admin.execute("SELECT current_database()").fetchone()[0]
        try:
            admin.execute(sql.SQL("CREATE ROLE {} NOLOGIN").format(sql.Identifier(owner)))
            created.append(owner)
            for login in (provisioner, gateway, old_gateway, legacy, active, concurrent_gateway):
                admin.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(login), sql.Literal(password),
                ))
                created.append(login)
            admin.execute(sql.SQL("GRANT CREATE ON DATABASE {} TO {}").format(
                sql.Identifier(database), sql.Identifier(owner),
            ))
            admin.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(owner)))
            try:
                admin.execute((ROOT / "db/shadow_physical_admission_witness.sql").read_text())
                installed = True
                admin.execute((ROOT / "db/witness-migrations/001_attempt_stream_v1.sql").read_text())
            finally:
                admin.execute("RESET ROLE")
            admin.execute(sql.SQL("REVOKE CREATE ON DATABASE {} FROM {}").format(
                sql.Identifier(database), sql.Identifier(owner),
            ))
            assert admin.execute(
                "SELECT has_table_privilege(%s, 'pg_catalog.pg_authid', 'SELECT')",
                (owner,),
            ).fetchone() == (False,)
            admin.execute(sql.SQL("GRANT USAGE ON SCHEMA gasha_physical_witness TO {}").format(
                sql.Identifier(provisioner),
            ))
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION gasha_physical_witness."
                "provision(name,uuid,uuid,integer,inet,integer,inet) TO {}"
            ).format(sql.Identifier(provisioner)))
            with connect(provisioner) as db:
                for login, target, port in (
                    (gateway, identity, 5432), (old_gateway, old_identity, 5433),
                    (concurrent_gateway, concurrent_identity, 5434),
                ):
                    db.execute(
                        "SELECT gasha_physical_witness.provision(%s,%s,%s,2,"
                        "'127.0.0.1',%s,'127.0.0.1')",
                        (login, *target, port),
                    )
            # Preserve a preexisting legacy binding; the migration never rewrites history.
            admin.execute(binding, (*old_identity, legacy))
            prior = admin.execute(
                "SELECT * FROM gasha_physical_witness.retirement_observers"
            ).fetchall()
            definition = (
                "SELECT pg_get_functiondef("
                "'gasha_physical_witness.validate_observer_binding()'::regprocedure)"
            )
            old_definition = admin.execute(definition).fetchone()
            with pytest.raises(psycopg.errors.InsufficientPrivilege), admin.transaction():
                admin.execute(migration)
            # NOLOGIN alone does not make the schema owner protected.
            owner_name = sql.Identifier(owner)
            provisioner_name = sql.Identifier(provisioner)
            for drift in (
                sql.SQL("GRANT {} TO {}").format(owner_name, provisioner_name),
                sql.SQL("GRANT {} TO {}").format(provisioner_name, owner_name),
                sql.SQL("ALTER ROLE {} CREATEROLE").format(owner_name),
                sql.SQL("ALTER ROLE {} CREATEDB").format(owner_name),
                sql.SQL("ALTER ROLE {} REPLICATION").format(owner_name),
                sql.SQL("ALTER ROLE {} BYPASSRLS").format(owner_name),
                sql.SQL("GRANT SELECT ON pg_catalog.pg_authid TO {}").format(owner_name),
                sql.SQL("GRANT SELECT (rolpassword) ON pg_catalog.pg_authid TO {}").format(owner_name),
                sql.SQL("ALTER TABLE gasha_physical_witness.observer_deadlines_v1 OWNER TO {}").format(
                    provisioner_name,
                ),
            ):
                with admin.transaction(force_rollback=True):
                    admin.execute(drift)
                    with pytest.raises(psycopg.errors.InsufficientPrivilege), admin.transaction():
                        admin.execute(sql.SQL("SET LOCAL ROLE {}").format(owner_name))
                        admin.execute(migration)
                    assert admin.execute(definition).fetchone() == old_definition
            # The same schema drift must be rejected both before v2 capture and
            # after a genuine v2 receipt, even with no duplicate registrations.
            registration_drifts = (
                (
                    "ALTER TABLE gasha_physical_witness.retirement_observers "
                    "DROP CONSTRAINT retirement_observers_login_oid_key"
                ),
                (
                    "ALTER TABLE gasha_physical_witness.retirement_observers "
                    "ALTER COLUMN login_oid DROP NOT NULL"
                ),
                (
                    "ALTER TABLE gasha_physical_witness.retirement_observers "
                    "ALTER COLUMN login_oid TYPE bigint USING login_oid::bigint"
                ),
                (
                    "ALTER TABLE gasha_physical_witness.retirement_observers "
                    "DROP CONSTRAINT retirement_observers_installation_generation_fkey, "
                    "ADD FOREIGN KEY (installation, generation) "
                    "REFERENCES gasha_physical_witness.bindings (installation, generation) "
                    "ON DELETE RESTRICT ON UPDATE RESTRICT NOT VALID"
                ),
            )
            # An unsafe inherited guard must not be recorded as a trusted baseline.
            for drift in (
                *registration_drifts,
                (
                    "ALTER TABLE gasha_physical_witness.retirement_observers "
                    "DISABLE TRIGGER immutable_retirement_observer"
                ),
                (
                    "ALTER TABLE gasha_physical_witness.retirement_observers "
                    "ENABLE REPLICA TRIGGER immutable_retirement_observer"
                ),
                (
                    "CREATE OR REPLACE FUNCTION gasha_physical_witness.reject_mutation() "
                    "RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp "
                    "AS $guard$ BEGIN RETURN NULL; END; $guard$"
                ),
                (
                    "ALTER FUNCTION gasha_physical_witness.reject_mutation() "
                    "SET search_path = public"
                ),
                (
                    "CREATE TRIGGER unexpected_registration_guard BEFORE INSERT "
                    "ON gasha_physical_witness.retirement_observers FOR EACH STATEMENT "
                    "EXECUTE FUNCTION gasha_physical_witness.reject_mutation()"
                ),
                sql.SQL("GRANT CREATE ON SCHEMA gasha_physical_witness TO {}").format(
                    provisioner_name,
                ),
                sql.SQL(
                    "ALTER DEFAULT PRIVILEGES FOR ROLE {} GRANT SELECT ON TABLES TO {}"
                ).format(owner_name, provisioner_name),
            ):
                with admin.transaction(force_rollback=True):
                    admin.execute(drift)
                    with pytest.raises(psycopg.errors.InsufficientPrivilege), admin.transaction():
                        admin.execute(sql.SQL("SET LOCAL ROLE {}").format(owner_name))
                        admin.execute(migration)
                    assert admin.execute(definition).fetchone() == old_definition
                    assert admin.execute(
                        "SELECT to_regclass('gasha_physical_witness.registration_receipt_v2')"
                    ).fetchone() == (None,)
                    assert admin.execute(
                        "SELECT * FROM gasha_physical_witness.retirement_observers"
                    ).fetchall() == prior
            # A forced policy can hide an existing row even from the protected
            # owner. Prove that precondition, then refuse to attest it.
            with admin.transaction(force_rollback=True):
                admin.execute(
                    "ALTER TABLE gasha_physical_witness.retirement_observers ENABLE ROW LEVEL SECURITY; "
                    "ALTER TABLE gasha_physical_witness.retirement_observers FORCE ROW LEVEL SECURITY"
                )
                with admin.transaction():
                    admin.execute(sql.SQL("SET LOCAL ROLE {}").format(owner_name))
                    admin.execute("SET LOCAL row_security = on")
                    assert admin.execute(
                        "SELECT * FROM gasha_physical_witness.retirement_observers"
                    ).fetchall() == []
                    admin.execute("RESET ROLE")
                assert admin.execute(
                    "SELECT * FROM gasha_physical_witness.retirement_observers"
                ).fetchall() == prior
                with pytest.raises(psycopg.errors.InsufficientPrivilege), admin.transaction():
                    admin.execute(sql.SQL("SET LOCAL ROLE {}").format(owner_name))
                    admin.execute(migration)
                assert admin.execute(
                    "SELECT to_regclass('gasha_physical_witness.registration_receipt_v2')"
                ).fetchone() == (None,)
            # Base + v1 has the named trigger, but no transactional v2 receipt.
            with pytest.raises(psycopg.errors.InsufficientPrivilege), admin.transaction():
                admin.execute(sql.SQL("SET LOCAL ROLE {}").format(owner_name))
                admin.execute(inventory_migration)
            assert admin.execute(
                "SELECT to_regclass('gasha_physical_witness.legacy_observer_inventory_v3')"
            ).fetchone() == (None,)
            # A failed/aborted migration cannot partially change registration policy.
            with admin.transaction(force_rollback=True):
                admin.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(owner)))
                admin.execute(migration)
                assert admin.execute(definition).fetchone() != old_definition
            assert admin.execute(definition).fetchone() == old_definition
            assert admin.execute(
                "SELECT to_regclass('gasha_physical_witness.registration_receipt_v2')"
            ).fetchone() == (None,)
            with admin.transaction():
                admin.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(owner)))
                admin.execute(migration)
            assert admin.execute(
                "SELECT has_table_privilege(%s, 'pg_catalog.pg_authid', 'SELECT')",
                (owner,),
            ).fetchone() == (False,)
            assert admin.execute(
                "SELECT * FROM gasha_physical_witness.retirement_observers"
            ).fetchall() == prior
            # Explicit containment of a legacy registration with no quarantine.
            # Failure after committed credential disable must never restore LOGIN.
            legacy_oid = admin.execute(
                "SELECT oid FROM pg_roles WHERE rolname = %s", (legacy,),
            ).fetchone()[0]
            with pytest.raises(psycopg.errors.UndefinedTable):
                discover_legacy_containment(admin, old_identity[0])
            receipt_query = (
                "SELECT catalog FROM gasha_physical_witness.registration_receipt_v2"
            )
            receipt = admin.execute(receipt_query).fetchone()
            # Two stale snapshots predate a valid disabled registration committed
            # on the independent admin connection. Neither may attest inventory.
            registered = (
                "SELECT login_oid FROM gasha_physical_witness.retirement_observers "
                "WHERE installation = %s AND generation = %s"
            )
            with (
                psycopg.connect(DSN, autocommit=True) as stale,
                psycopg.connect(DSN, autocommit=True) as serial,
                stale.transaction(), serial.transaction(),
            ):
                stale.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                serial.execute("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
                for db in (stale, serial):
                    assert db.execute(registered, concurrent_identity).fetchone() is None
                concurrent_oid = provision_disabled_observer(
                    admin, *concurrent_identity, concurrent_observer,
                )
                created.append(concurrent_observer)
                assert admin.execute(registered, concurrent_identity).fetchone() == (concurrent_oid,)
                for db in (stale, serial):
                    assert db.execute(registered, concurrent_identity).fetchone() is None
                    with pytest.raises(
                        psycopg.errors.InvalidParameterValue,
                        match="legacy inventory requires read committed",
                    ), db.transaction():
                        db.execute(sql.SQL("SET LOCAL ROLE {}").format(owner_name))
                        db.execute(inventory_migration)
                assert admin.execute(receipt_query).fetchone() == receipt
                assert admin.execute(
                    "SELECT to_regclass('gasha_physical_witness.legacy_observer_inventory_v3'), "
                    "to_regclass('gasha_physical_witness.inventory_receipt_v3')"
                ).fetchone() == (None, None)
            prior = admin.execute(
                "SELECT * FROM gasha_physical_witness.retirement_observers"
            ).fetchall()
            # Both inputs must be unfiltered, including quarantine, which was
            # not part of the v2 registration catalog receipt.
            for relation in ("retirement_observers", "attempt_quarantine_v1"):
                for clause in ("ENABLE ROW LEVEL SECURITY", "FORCE ROW LEVEL SECURITY"):
                    with admin.transaction(force_rollback=True):
                        admin.execute(sql.SQL("ALTER TABLE {} " + clause).format(
                            sql.Identifier(SCHEMA, relation),
                        ))
                        with pytest.raises(psycopg.errors.InsufficientPrivilege), admin.transaction():
                            admin.execute(sql.SQL("SET LOCAL ROLE {}").format(owner_name))
                            admin.execute(inventory_migration)
                        assert admin.execute(receipt_query).fetchone() == receipt
                        assert admin.execute(
                            "SELECT to_regclass('gasha_physical_witness.legacy_observer_inventory_v3'), "
                            "to_regclass('gasha_physical_witness.inventory_receipt_v3')"
                        ).fetchone() == (None, None)
            for drift in (
                *registration_drifts,
                (
                    "ALTER TABLE gasha_physical_witness.registration_receipt_v2 "
                    "ALTER COLUMN recorded_at DROP NOT NULL"
                ),
                (
                    "ALTER TABLE gasha_physical_witness.registration_receipt_v2 "
                    "ALTER COLUMN recorded_at SET DEFAULT 'infinity'::timestamptz"
                ),
                (
                    "ALTER TABLE gasha_physical_witness.registration_receipt_v2 "
                    "DROP CONSTRAINT registration_receipt_v2_pkey"
                ),
                (
                    "CREATE INDEX drifted_provenance_index ON "
                    "gasha_physical_witness.registration_receipt_v2 (recorded_at)"
                ),
                "GRANT SELECT ON gasha_physical_witness.registration_receipt_v2 TO PUBLIC",
                (
                    "GRANT UPDATE (catalog) ON "
                    "gasha_physical_witness.registration_receipt_v2 TO PUBLIC"
                ),
                (
                    "ALTER TABLE gasha_physical_witness.registration_receipt_v2 "
                    "DISABLE TRIGGER immutable_registration_receipt"
                ),
                (
                    "ALTER TABLE gasha_physical_witness.registration_receipt_v2 "
                    "ENABLE REPLICA TRIGGER immutable_registration_receipt"
                ),
                (
                    "ALTER TABLE gasha_physical_witness.retirement_observers "
                    "DISABLE TRIGGER validate_disabled_observer_credentials"
                ),
                (
                    "ALTER TABLE gasha_physical_witness.retirement_observers "
                    "DISABLE TRIGGER validate_retirement_observer"
                ),
                (
                    "ALTER FUNCTION gasha_physical_witness.validate_observer_binding() "
                    "SET search_path = public"
                ),
                (
                    "GRANT EXECUTE ON FUNCTION "
                    "gasha_physical_witness.validate_observer_binding() TO PUBLIC"
                ),
                "GRANT SELECT ON gasha_physical_witness.retirement_observers TO PUBLIC",
            ):
                with admin.transaction(force_rollback=True):
                    admin.execute(drift)
                    with pytest.raises(psycopg.errors.InsufficientPrivilege), admin.transaction():
                        admin.execute(sql.SQL("SET LOCAL ROLE {}").format(owner_name))
                        admin.execute(inventory_migration)
                    assert admin.execute(receipt_query).fetchone() == receipt
                    assert admin.execute(
                        "SELECT to_regclass('gasha_physical_witness.legacy_observer_inventory_v3'), "
                        "to_regclass('gasha_physical_witness.inventory_receipt_v3')"
                    ).fetchone() == (None, None)
                    assert admin.execute(
                        "SELECT * FROM gasha_physical_witness.retirement_observers"
                    ).fetchall() == prior
            with admin.transaction(force_rollback=True):
                admin.execute(sql.SQL(
                    "ALTER DEFAULT PRIVILEGES FOR ROLE {} GRANT SELECT ON TABLES TO {}"
                ).format(owner_name, provisioner_name))
                with pytest.raises(psycopg.errors.InsufficientPrivilege), admin.transaction():
                    admin.execute(sql.SQL("SET LOCAL ROLE {}").format(owner_name))
                    admin.execute(inventory_migration)
                assert admin.execute(
                    "SELECT to_regclass('gasha_physical_witness.inventory_receipt_v3')"
                ).fetchone() == (None,)
                assert admin.execute(receipt_query).fetchone() == receipt
            with admin.transaction(force_rollback=True):
                admin.execute(sql.SQL("SET LOCAL ROLE {}").format(owner_name))
                admin.execute(inventory_migration)
            assert admin.execute(
                "SELECT to_regclass('gasha_physical_witness.inventory_receipt_v3')"
            ).fetchone() == (None,)
            with admin.transaction():
                admin.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(owner)))
                admin.execute(inventory_migration)
            target = [(old_identity[1], legacy, legacy_oid)]
            assert discover_legacy_containment(admin, old_identity[0]) == target
            assert discover_legacy_containment(admin, concurrent_identity[0]) == [
                (concurrent_identity[1], concurrent_observer, concurrent_oid),
            ]
            # Simulate an older, incomplete immutable v3 and its original
            # three-element receipt. Only the disposable fixture is mutated.
            inventory_row = admin.execute(
                "SELECT * FROM gasha_physical_witness.legacy_observer_inventory_v3 "
                "WHERE installation = %s AND generation = %s", old_identity,
            ).fetchone()
            with admin.transaction():
                admin.execute(
                    "ALTER TABLE gasha_physical_witness.legacy_observer_inventory_v3 "
                    "DISABLE TRIGGER immutable_legacy_inventory"
                )
                admin.execute(
                    "DELETE FROM gasha_physical_witness.legacy_observer_inventory_v3 "
                    "WHERE installation = %s AND generation = %s", old_identity,
                )
                admin.execute(
                    "ALTER TABLE gasha_physical_witness.legacy_observer_inventory_v3 "
                    "ENABLE TRIGGER immutable_legacy_inventory"
                )
                admin.execute(
                    "ALTER TABLE gasha_physical_witness.inventory_receipt_v3 "
                    "DISABLE TRIGGER immutable_inventory_receipt"
                )
                admin.execute(
                    "UPDATE gasha_physical_witness.inventory_receipt_v3 "
                    "SET provenance_shape = provenance_shape - 3"
                )
                admin.execute(
                    "ALTER TABLE gasha_physical_witness.inventory_receipt_v3 "
                    "ENABLE TRIGGER immutable_inventory_receipt"
                )
            try:
                with pytest.raises(PermissionError, match="unverified legacy inventory"):
                    discover_legacy_containment(admin, old_identity[0])
                with pytest.raises(PermissionError, match="unverified legacy inventory"):
                    contain_unquarantined_legacy_observer(admin, *old_identity, legacy, legacy_oid)
                assert admin.execute(
                    "SELECT rolcanlogin FROM pg_roles WHERE oid = %s", (legacy_oid,),
                ).fetchone() == (True,)
            finally:
                with admin.transaction():
                    admin.execute(
                        "ALTER TABLE gasha_physical_witness.legacy_observer_inventory_v3 "
                        "DISABLE TRIGGER immutable_legacy_inventory"
                    )
                    admin.execute(
                        "INSERT INTO gasha_physical_witness.legacy_observer_inventory_v3 "
                        "VALUES (%s,%s,%s,%s,%s)", inventory_row,
                    )
                    admin.execute(
                        "ALTER TABLE gasha_physical_witness.legacy_observer_inventory_v3 "
                        "ENABLE TRIGGER immutable_legacy_inventory"
                    )
                    admin.execute(
                        "ALTER TABLE gasha_physical_witness.inventory_receipt_v3 "
                        "DISABLE TRIGGER immutable_inventory_receipt"
                    )
                    admin.execute(
                        "UPDATE gasha_physical_witness.inventory_receipt_v3 SET provenance_shape = "
                        "provenance_shape || "
                        "jsonb_build_array('complete_unfiltered_read_committed_inventory_v1'::text)"
                    )
                    admin.execute(
                        "ALTER TABLE gasha_physical_witness.inventory_receipt_v3 "
                        "ENABLE TRIGGER immutable_inventory_receipt"
                    )
            assert discover_legacy_containment(admin, old_identity[0]) == target
            # Emulate an already-installed v3 with no provenance receipt.
            # Use committed DDL so idle-admin runtime entry points are exercised.
            admin.execute(
                "ALTER TABLE gasha_physical_witness.inventory_receipt_v3 "
                "RENAME TO unattested_inventory_receipt"
            )
            try:
                with pytest.raises(psycopg.errors.UndefinedTable):
                    discover_legacy_containment(admin, old_identity[0])
                with pytest.raises(psycopg.errors.UndefinedTable):
                    contain_unquarantined_legacy_observer(admin, *old_identity, legacy, legacy_oid)
                with pytest.raises(psycopg.errors.InsufficientPrivilege), admin.transaction():
                    admin.execute(sql.SQL("SET LOCAL ROLE {}").format(owner_name))
                    admin.execute(migration)
                assert admin.execute(
                    "SELECT rolcanlogin FROM pg_roles WHERE oid = %s", (legacy_oid,),
                ).fetchone() == (True,)
            finally:
                admin.execute(
                    "ALTER TABLE gasha_physical_witness.unattested_inventory_receipt "
                    "RENAME TO inventory_receipt_v3"
                )
            # Committed drift must fail both idle-admin entry points before
            # credentials or containment observations are changed.
            for relation, trigger in (
                ("registration_receipt_v2", "immutable_registration_receipt"),
                ("inventory_receipt_v3", "immutable_inventory_receipt"),
                ("legacy_observer_inventory_v3", "immutable_legacy_inventory"),
                ("legacy_observer_containment_v3", "immutable_legacy_containment"),
            ):
                table = sql.Identifier(SCHEMA, relation)
                guard_name = sql.Identifier(trigger)
                time_column = sql.Identifier(
                    "inventoried_at" if relation == "legacy_observer_inventory_v3" else "recorded_at"
                )
                primary_key = sql.Identifier(relation + "_pkey")
                drift_key = sql.Identifier("drifted_provenance_pkey")
                drift_index = sql.Identifier("drifted_provenance_index")
                for drift, restore in (
                    (
                        sql.SQL("ALTER TABLE {} RENAME CONSTRAINT {} TO {}").format(
                            table, primary_key, drift_key,
                        ),
                        sql.SQL("ALTER TABLE {} RENAME CONSTRAINT {} TO {}").format(
                            table, drift_key, primary_key,
                        ),
                    ),
                    (
                        sql.SQL("CREATE INDEX {} ON {} ({})").format(
                            drift_index, table, time_column,
                        ),
                        sql.SQL("DROP INDEX {}").format(
                            sql.Identifier(SCHEMA, "drifted_provenance_index"),
                        ),
                    ),
                    (
                        sql.SQL("ALTER TABLE {} ALTER COLUMN {} DROP NOT NULL").format(
                            table, time_column,
                        ),
                        sql.SQL("ALTER TABLE {} ALTER COLUMN {} SET NOT NULL").format(
                            table, time_column,
                        ),
                    ),
                    (
                        sql.SQL(
                            "ALTER TABLE {} ALTER COLUMN {} SET DEFAULT 'infinity'::timestamptz"
                        ).format(table, time_column),
                        sql.SQL(
                            "ALTER TABLE {} ALTER COLUMN {} SET DEFAULT clock_timestamp()"
                        ).format(table, time_column),
                    ),
                    (
                        sql.SQL("GRANT SELECT ON {} TO PUBLIC").format(table),
                        sql.SQL("REVOKE SELECT ON {} FROM PUBLIC").format(table),
                    ),
                    (
                        sql.SQL("ALTER TABLE {} DISABLE TRIGGER {}").format(table, guard_name),
                        sql.SQL("ALTER TABLE {} ENABLE TRIGGER {}").format(table, guard_name),
                    ),
                ):
                    admin.execute(drift)
                    try:
                        with pytest.raises(PermissionError, match="unverified"):
                            discover_legacy_containment(admin, old_identity[0])
                        with pytest.raises(PermissionError, match="unverified"):
                            contain_unquarantined_legacy_observer(
                                admin, *old_identity, legacy, legacy_oid,
                            )
                        assert admin.execute(
                            "SELECT rolcanlogin FROM pg_roles WHERE oid = %s", (legacy_oid,),
                        ).fetchone() == (True,)
                        assert admin.execute(
                            "SELECT count(*) FROM "
                            "gasha_physical_witness.legacy_observer_containment_v3"
                        ).fetchone() == (0,)
                    finally:
                        admin.execute(restore)
            # An unexpected unique index could suppress the second phase under
            # an untargeted conflict handler. Attestation must reject it up front.
            unique_drift = (
                "CREATE UNIQUE INDEX drifted_legacy_phase ON "
                "gasha_physical_witness.legacy_observer_containment_v3 "
                "(installation, generation, witness_started)"
            )
            admin.execute(unique_drift)
            try:
                with pytest.raises(PermissionError, match="unverified"):
                    discover_legacy_containment(admin, old_identity[0])
                with pytest.raises(PermissionError, match="unverified"):
                    contain_unquarantined_legacy_observer(
                        admin, *old_identity, legacy, legacy_oid,
                    )
                assert admin.execute(
                    "SELECT rolcanlogin FROM pg_roles WHERE oid = %s", (legacy_oid,),
                ).fetchone() == (True,)
                assert admin.execute(
                    "SELECT count(*) FROM gasha_physical_witness.legacy_observer_containment_v3"
                ).fetchone() == (0,)
            finally:
                admin.execute("DROP INDEX gasha_physical_witness.drifted_legacy_phase")
            assert discover_legacy_containment(admin, old_identity[0]) == target
            assert discover_legacy_containment(admin, identity[0]) == []
            with connect(provisioner) as db, pytest.raises(PermissionError):
                discover_legacy_containment(db, old_identity[0])
            with connect(provisioner) as db, pytest.raises(PermissionError):
                contain_unquarantined_legacy_observer(db, *old_identity, legacy, legacy_oid)
            with pytest.raises(PermissionError, match="unbound"):
                contain_unquarantined_legacy_observer(
                    admin, *old_identity, legacy, 1 if legacy_oid != 1 else 2,
                )
            phases = (
                "SELECT phase FROM gasha_physical_witness.legacy_observer_containment_v3 "
                "ORDER BY phase"
            )
            assert admin.execute(phases).fetchall() == []
            with pytest.raises(PermissionError, match="unbound"):
                contain_unquarantined_legacy_observer(admin, *identity, legacy, legacy_oid)
            with pytest.raises(PermissionError, match="unbound"):
                contain_unquarantined_legacy_observer(admin, *old_identity, active, legacy_oid)
            legacy_db = connect(legacy)
            try:
                assert legacy_db.execute("SELECT 1").fetchone() == (1,)

                def interrupted(*_args):
                    raise RuntimeError("injected retirement interruption")

                with monkeypatch.context() as patch:
                    patch.setattr(retirement, "_retire_matching_sessions", interrupted)
                    with pytest.raises(RuntimeError, match="injected retirement interruption"):
                        contain_unquarantined_legacy_observer(
                            admin, *old_identity, legacy, legacy_oid,
                        )
                assert admin.execute(
                    "SELECT rolcanlogin, rolpassword IS NULL FROM pg_authid WHERE oid = %s",
                    (legacy_oid,),
                ).fetchone() == (False, True)
                with pytest.raises(psycopg.OperationalError):
                    connect(legacy).close()
                # The independently connected recovery process can rediscover the
                # durable inventory and the committed disable observation.
                assert admin.execute(phases).fetchall() == [("credentials_disabled",)]
                # The established session survived the injected interruption.
                assert legacy_db.execute("SELECT 1").fetchone() == (1,)
                # Inject actual PostgreSQL write failures inside the final
                # transaction, after the runtime catalog check. This is a test
                # seam, not a claim of independently concurrent DDL.
                original_record = retirement._record_legacy_phase

                def conflicting_phase(db, installation, generation, started, phase):
                    if phase == "absence_sampled":
                        db.execute(unique_drift)
                    original_record(db, installation, generation, started, phase)

                def suppressed_phase(db, installation, generation, started, phase):
                    if phase == "absence_sampled":
                        db.execute("""
                            CREATE FUNCTION gasha_physical_witness.suppress_phase()
                            RETURNS trigger LANGUAGE plpgsql AS $fn$
                            BEGIN RETURN NULL; END;
                            $fn$
                        """)
                        db.execute("""
                            CREATE TRIGGER suppress_phase
                            BEFORE INSERT ON gasha_physical_witness.legacy_observer_containment_v3
                            FOR EACH ROW EXECUTE FUNCTION gasha_physical_witness.suppress_phase()
                        """)
                    original_record(db, installation, generation, started, phase)

                with psycopg.connect(DSN, autocommit=True) as recovery:
                    assert discover_legacy_containment(recovery, old_identity[0]) == target
                    generation, login, pinned_oid = target[0]
                    for injected, error, message in (
                        (conflicting_phase, psycopg.errors.UniqueViolation, "drifted_legacy_phase"),
                        (suppressed_phase, PermissionError, "missing durable"),
                    ):
                        with monkeypatch.context() as patch:
                            patch.setattr(retirement, "_record_legacy_phase", injected)
                            with pytest.raises(error, match=message):
                                contain_unquarantined_legacy_observer(
                                    recovery, old_identity[0], generation, login, pinned_oid,
                                )
                        assert admin.execute(phases).fetchall() == [("credentials_disabled",)]
                        assert admin.execute(
                            "SELECT rolcanlogin, rolpassword IS NULL FROM pg_authid WHERE oid = %s",
                            (legacy_oid,),
                        ).fetchone() == (False, True)
                        assert discover_legacy_containment(recovery, old_identity[0]) == target
                        with pytest.raises(psycopg.OperationalError):
                            connect(legacy).close()
                    contain_unquarantined_legacy_observer(
                        recovery, old_identity[0], generation, login, pinned_oid,
                    )
                with pytest.raises(psycopg.OperationalError):
                    legacy_db.execute("SELECT 1")
                contain_unquarantined_legacy_observer(admin, *old_identity, legacy, legacy_oid)
                assert admin.execute(phases).fetchall() == [
                    ("absence_sampled",), ("credentials_disabled",),
                ]
                assert discover_legacy_containment(admin, old_identity[0]) == target
            finally:
                legacy_db.close()
            assert admin.execute(
                "SELECT * FROM gasha_physical_witness.retirement_observers"
            ).fetchall() == prior
            for relation in ("attempt_quarantine_v1", "observer_cutoff_seals_v1", "observer_deadlines_v1"):
                assert admin.execute(sql.SQL("SELECT count(*) FROM gasha_physical_witness.{}").format(
                    sql.Identifier(relation),
                )).fetchone() == (0,)
            with connect(old_gateway) as db:
                assert db.execute("SELECT 1").fetchone() == (1,)
            # Neither direct active registration nor foreign installation is eligible.
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                admin.execute(binding, (*identity, active))
            with pytest.raises(PermissionError, match="missing observer generation"):
                provision_disabled_observer(admin, str(uuid4()), identity[1], observer)
            with connect(provisioner) as db, pytest.raises(PermissionError):
                provision_disabled_observer(db, *identity, observer)
            # Even the protected owner, when assumed by an admin, is not a
            # directly authenticated superuser for the credential check.
            with admin.transaction(force_rollback=True):
                admin.execute(sql.SQL("CREATE ROLE {} NOLOGIN NOINHERIT").format(
                    sql.Identifier(observer),
                ))
                admin.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(owner)))
                with pytest.raises(psycopg.errors.InsufficientPrivilege), admin.transaction():
                    admin.execute(binding, (*identity, observer))
            oid = provision_disabled_observer(admin, *identity, observer)
            created.append(observer)
            assert admin.execute(
                "SELECT rolcanlogin, rolpassword IS NULL FROM pg_authid WHERE oid = %s", (oid,),
            ).fetchone() == (False, True)
            with pytest.raises(psycopg.OperationalError):
                connect(observer).close()
            assert admin.execute(
                "SELECT login_oid FROM gasha_physical_witness.retirement_observers "
                "WHERE installation = %s AND generation = %s", identity,
            ).fetchone() == (oid,)
            assert admin.execute(
                "SELECT count(*) FROM gasha_physical_witness.observer_deadlines_v1"
            ).fetchone() == (0,)
            with connect(gateway) as db:
                assert db.execute("SELECT 1").fetchone() == (1,)
        finally:
            if installed:
                admin.execute("DROP SCHEMA gasha_physical_witness CASCADE")
            if owner in created:
                admin.execute(sql.SQL("REVOKE CREATE ON DATABASE {} FROM {}").format(
                    sql.Identifier(database), sql.Identifier(owner),
                ))
            for login in reversed(created):
                admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(login)))

