"""Optional owner-only PostgreSQL witness for the synthetic admission journal.

The separately provisioned witness must be durable and outside the gateway's
journal rollback domain. The gateway login receives SELECT/INSERT only, never
ownership or DELETE/UPDATE/TRUNCATE. Materializer/scorer logins receive none.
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
              FROM gasha_physical_witness.reservations
             WHERE installation = %s AND generation = %s
             ORDER BY reservation_count DESC LIMIT 1
            """,
            self._identity,
        ).fetchall()
        if rows != [(count, sha256(state).hexdigest())]:
            raise ValueError("physical admission witness mismatch")

    def append(self, state: bytes, record: bytes, count: int) -> None:
        # The unique next sequence makes competing append attempts fail closed.
        # The prior digest and latest-sequence predicate must both match.
        self.check(state, count)
        row = self._db.execute(
            """
            INSERT INTO gasha_physical_witness.reservations
                   (installation, generation, reservation_count, journal_sha256)
            SELECT %s, %s, %s, %s
             WHERE EXISTS (
                SELECT 1 FROM gasha_physical_witness.reservations
                 WHERE installation = %s AND generation = %s
                   AND reservation_count = %s AND journal_sha256 = %s
             ) AND NOT EXISTS (
                SELECT 1 FROM gasha_physical_witness.reservations
                 WHERE installation = %s AND generation = %s
                   AND reservation_count > %s
             )
            RETURNING reservation_count
            """,
            (*self._identity, count + 1, sha256(state + record).hexdigest(),
             *self._identity, count, sha256(state).hexdigest(), *self._identity, count),
        ).fetchone()
        if row != (count + 1,):
            raise ValueError("physical admission witness append rejected")
        self.check(state + record, count + 1)
