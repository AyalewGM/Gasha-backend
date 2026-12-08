"""Optional owner-only PostgreSQL witness for the synthetic admission journal.

The separately provisioned witness must be durable and outside the gateway's
journal rollback domain. The gateway login receives only scoped function execution, never
ownership or direct table access. Materializer/scorer logins receive none.
This is append-only reservation accounting, not retirement or release authority.
An ambiguous commit or mismatch requires owner investigation; never auto-repair.
"""
from hashlib import sha256


class ReservationWitness:
    def __init__(self, db, installation: str, generation: str):
        if not db.autocommit:
            raise ValueError("witness requires committed autocommit snapshots")
        options = db.info.get_parameters()
        if options.get("sslmode") != "verify-full" or not options.get("sslrootcert"):
            raise PermissionError("witness requires hostname-verified TLS")
        tls = db.execute(
            "SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()"
        ).fetchone()
        if tls != (True,):
            raise PermissionError("witness TLS unavailable")
        db.execute("SET synchronous_commit = on")
        self._db = db
        self._identity = (installation, generation)

    def check(self, state: bytes, count: int) -> None:
        rows = self._db.execute(
            """
            SELECT reservation_count, journal_sha256
              FROM gasha_physical_witness.latest(%s, %s)
            """,
            self._identity,
        ).fetchall()
        if rows != [(count, sha256(state).hexdigest())]:
            raise ValueError("physical admission witness mismatch")

    def append(self, state: bytes, record: bytes, count: int) -> None:
        # The database serializes and authorizes the scoped transition.
        self.check(state, count)
        row = self._db.execute(
            "SELECT gasha_physical_witness.append(%s, %s, %s, %s, %s)",
            (*self._identity, count, sha256(state).hexdigest(),
             sha256(state + record).hexdigest()),
        ).fetchone()
        if (
            type(row) is not tuple or len(row) != 1
            or type(row[0]) is not int or row[0] != count + 1
        ):
            raise ValueError("physical admission witness append rejected")
        self.check(state + record, count + 1)

    def match_quarantine_journal(self, stream: str, state: bytes) -> None:
        """Scoped observer consistency check, never release or restart authority."""
        if not self._db.autocommit or self._db.info.transaction_status != 0:
            raise ValueError("quarantine observer requires idle autocommit")
        # Keep the protected observer's server session bounded while idle or
        # abandoned in a transaction. Gateway writer sessions are unchanged.
        self._db.execute("SET idle_in_transaction_session_timeout = 3000")
        self._db.execute("SET idle_session_timeout = 3000")
        row = self._db.execute(
            "SELECT gasha_physical_witness.match_attempt_quarantine_journal_v1(%s,%s,%s,%s)",
            (*self._identity, stream, state),
        ).fetchone()
        if (
            type(row) is not tuple or len(row) != 1 or row[0] is not True
            or self._db.info.transaction_status != 0
        ):
            raise ValueError("quarantine journal match not confirmed")
