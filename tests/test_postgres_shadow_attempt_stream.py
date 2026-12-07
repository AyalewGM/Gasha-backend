"""Disposable PostgreSQL tests for the additive v1 witness stream migration."""
import os
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import pytest

DSN = os.environ.get("GASHA_TEST_POSTGRES_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="GASHA_TEST_POSTGRES_DSN not set")
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "gasha_physical_witness"
APPEND = f"SELECT {SCHEMA}.append_attempt_v1(" + ",".join(["%s"] * 11) + ")"


def test_attempt_stream_v1_authenticated_append_and_restart(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    import psycopg
    from psycopg import sql
    from psycopg.conninfo import conninfo_to_dict
    from shadow_attempt_writer import AttemptStreamWriter

    names = ["attempt_" + uuid4().hex[:16] for _ in range(3)]
    writer, foreign, provisioner = names
    password = uuid4().hex
    identity = (str(uuid4()), str(uuid4()))
    stream = str(uuid4())
    header = f"v3 {identity[0]} {identity[1]} 127.0.0.1 5432 127.0.0.1 2\n".encode()

    def connect(login):
        params = conninfo_to_dict(DSN)
        params.update(user=login, password=password)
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
            for login in names:
                admin.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(login), sql.Literal(password),
                ))
                created.append(login)
            admin.execute((ROOT / "db/shadow_physical_admission_witness.sql").read_text())
            installed = True
            admin.execute((ROOT / "db/witness-migrations/001_attempt_stream_v1.sql").read_text())
            for login in names:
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
                "GRANT EXECUTE ON FUNCTION gasha_physical_witness.append(uuid,uuid,integer,text,text) TO {}"
            ).format(sql.Identifier(writer)))
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION gasha_physical_witness.latest(uuid,uuid) TO {}"
            ).format(sql.Identifier(writer)))

            def reserve(db, next_port=12345):
                return db.execute(
                    "SELECT gasha_physical_witness.append(%s,%s,0,%s,%s)",
                    (*identity, sha256(header).hexdigest(),
                     sha256(header + f"{next_port}\n".encode()).hexdigest()),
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
            with connect(foreign) as db:
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    append(db, 1, 1, "accepted")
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
                AttemptStreamWriter(db, *identity, stream).claim_pristine()
                assert admin.execute(
                    "SELECT writer_backend_pid FROM gasha_physical_witness.attempt_claims_v1"
                ).fetchone() == (db.info.backend_pid,)
                with connect(writer) as rival, pytest.raises(
                    psycopg.errors.InvalidParameterValue, match="not pristine or already claimed",
                ):
                    AttemptStreamWriter(rival, *identity, stream).claim_pristine()
            # A committed claim survives owner disconnect even with no attempts.
            with connect(writer) as db, pytest.raises(
                psycopg.errors.InvalidParameterValue, match="not pristine or already claimed",
            ):
                AttemptStreamWriter(db, *identity, stream).claim_pristine()
            with connect(writer) as db:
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
            # New authenticated witness session; no caller-side ordinal reset.
            with connect(writer) as db:
                with pytest.raises(psycopg.errors.InvalidParameterValue):
                    append(db, 1, 1, "accepted")
                with pytest.raises(psycopg.errors.InvalidParameterValue):
                    append(db, 5, 2, "reserved", 1, 12346)
                assert append(db, 5, 2, "reserved", 1, 12345) == (5,)
                assert append(db, 6, 2, "reserved-then-terminated", 1, 12345) == (6,)
                second_backend = db.info.backend_pid
            rows = admin.execute(
                "SELECT sequence, writer_oid, writer_backend_pid FROM "
                "gasha_physical_witness.attempt_events_v1 ORDER BY sequence"
            ).fetchall()
            oid = admin.execute("SELECT oid FROM pg_roles WHERE rolname = %s", (writer,)).fetchone()[0]
            assert rows == [(i, oid, first_backend if i <= 4 else second_backend) for i in range(1, 7)]
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                admin.execute("DELETE FROM gasha_physical_witness.attempt_events_v1")
        finally:
            if installed:
                admin.execute("DROP SCHEMA gasha_physical_witness CASCADE")
            for login in created:
                admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(login)))
