"""Dedicated autocommit boundary for the synthetic v1 attempt witness.

The protected launcher must exclusively own the connection and its pinned TLS
identity. This primitive is not a restart authorizer or physical event source.
"""
from threading import current_thread


class AttemptStreamWriter:
    def __init__(self, db, installation: str, generation: str, stream: str):
        self._db = db
        self._identity = (installation, generation, stream)
        self._thread = current_thread()
        self._failed = False
        self._require_idle()

    def _require_idle(self) -> None:
        # libpq PQTRANS_IDLE is zero. Autocommit alone is insufficient: an
        # explicit BEGIN on an autocommit connection still opens a transaction.
        if (
            current_thread() is not self._thread or not self._db.autocommit
            or self._db.info.transaction_status != 0
        ):
            raise RuntimeError("attempt witness requires an exclusive idle autocommit session")

    def claim_pristine(self) -> None:
        if self._failed:
            raise RuntimeError("attempt witness quarantined after failed acknowledgement")
        try:
            self._require_idle()
            row = self._db.execute(
                "SELECT gasha_physical_witness.claim_attempt_stream_v1(%s,%s,%s)",
                self._identity,
            ).fetchone()
            self._require_idle()
            if type(row) is not tuple or len(row) != 1 or row[0] is not True:
                raise RuntimeError("attempt stream claim acknowledgement mismatch")
        except BaseException:
            self._failed = True
            raise

    def check_owner(self) -> None:
        """Verify the original session without creating attempt evidence."""
        if self._failed:
            raise RuntimeError("attempt witness quarantined after failed acknowledgement")
        try:
            self._require_idle()
            row = self._db.execute(
                "SELECT gasha_physical_witness.check_attempt_owner_v1(%s,%s,%s)",
                self._identity,
            ).fetchone()
            self._require_idle()
            if type(row) is not tuple or len(row) != 1 or row[0] is not True:
                raise RuntimeError("attempt owner acknowledgement mismatch")
        except BaseException:
            self._failed = True
            raise

    def append_event(
        self, sequence: int, attempt: int, pid: int, uid: int, gid: int,
        phase: str, reservation: int | None = None, port: int | None = None,
    ) -> None:
        if self._failed:
            raise RuntimeError("attempt witness quarantined after failed acknowledgement")
        try:
            self._require_idle()
            # Fixed statement only. The v1 function checks the authenticated
            # binding, ordinal, durability settings and state transition.
            row = self._db.execute(
                "SELECT gasha_physical_witness.append_attempt_v1("
                "%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (*self._identity, sequence, attempt, pid, uid, gid, phase, reservation, port),
            ).fetchone()
            # Require the completed autocommit response, not merely a returned
            # value inside an open transaction. Never retry an ambiguous write.
            self._require_idle()
            if (
                type(row) is not tuple or len(row) != 1
                or type(row[0]) is not int or row[0] != sequence
            ):
                raise RuntimeError("attempt witness acknowledgement mismatch")
        except BaseException:
            self._failed = True
            raise
