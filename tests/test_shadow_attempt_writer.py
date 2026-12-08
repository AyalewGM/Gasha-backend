"""Fault injection for the protected attempt-witness transaction boundary."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import current_thread
from types import SimpleNamespace

import pytest


@pytest.fixture
def writer_type(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from shadow_attempt_writer import AttemptStreamWriter

    return AttemptStreamWriter


class Connection:
    def __init__(self):
        self.autocommit = True
        self.info = SimpleNamespace(transaction_status=0)
        self.calls = []
        self.row = (1,)
        self.error = None
        self.after_status = 0

    def execute(self, statement, parameters):
        self.calls.append((statement, parameters))
        return self

    def fetchone(self):
        self.info.transaction_status = self.after_status
        if self.error is not None:
            raise self.error
        return self.row


def append(writer):
    writer.append_event(1, 1, 123, 1000, 1000, "accepted")


def test_fixed_statement_and_exact_acknowledgement(writer_type):
    db = Connection()
    append(writer_type(db, "installation", "generation", "stream"))
    assert db.calls == [(
        "SELECT gasha_physical_witness.append_attempt_v1(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        ("installation", "generation", "stream", 1, 1, 123, 1000, 1000, "accepted", None, None),
    )]


@pytest.mark.parametrize("autocommit,status", [(False, 0), (True, 2), (True, 3), (True, 4)])
def test_transaction_state_rejected_and_latched(writer_type, autocommit, status):
    db = Connection()
    writer = writer_type(db, "i", "g", "s")
    db.autocommit = autocommit
    db.info.transaction_status = status
    with pytest.raises(RuntimeError, match="idle autocommit"):
        append(writer)
    db.autocommit = True
    db.info.transaction_status = 0
    with pytest.raises(RuntimeError, match="quarantined"):
        append(writer)
    assert db.calls == []


@pytest.mark.parametrize("row", [None, (True,), (2,), (1, 2), [1]])
def test_invalid_acknowledgement_never_retried(writer_type, row):
    db = Connection()
    db.row = row
    writer = writer_type(db, "i", "g", "s")
    with pytest.raises(RuntimeError, match="acknowledgement mismatch"):
        append(writer)
    db.row = (1,)
    with pytest.raises(RuntimeError, match="quarantined"):
        append(writer)
    assert len(db.calls) == 1


@pytest.mark.parametrize("lost_response", [False, True])
def test_ambiguous_response_or_open_transaction_latches(writer_type, lost_response):
    db = Connection()
    writer = writer_type(db, "i", "g", "s")
    if lost_response:
        db.error = OSError("response lost after write")
        expected = OSError
    else:
        db.after_status = 2
        expected = RuntimeError
    with pytest.raises(expected):
        append(writer)
    db.error = None
    db.after_status = db.info.transaction_status = 0
    with pytest.raises(RuntimeError, match="quarantined"):
        append(writer)
    assert len(db.calls) == 1


def test_live_foreign_thread_rejected_and_latched(writer_type):
    db = Connection()
    writer = writer_type(db, "i", "g", "s")
    with (
        ThreadPoolExecutor(max_workers=1) as pool,
        pytest.raises(RuntimeError, match="idle autocommit"),
    ):
        pool.submit(append, writer).result(timeout=5)
    with pytest.raises(RuntimeError, match="quarantined"):
        append(writer)
    assert db.calls == []


def test_recycled_numeric_thread_id_cannot_inherit_writer(writer_type, monkeypatch):
    import shadow_attempt_writer

    # Model ID recycling deterministically without relying on OS scheduling.
    monkeypatch.setattr(shadow_attempt_writer, "get_ident", lambda: 17, raising=False)
    db = Connection()

    def create():
        writer = writer_type(db, "i", "g", "s")
        append(writer)
        return writer, current_thread()

    with ThreadPoolExecutor(max_workers=1) as pool:
        writer, owner = pool.submit(create).result(timeout=5)
    assert not owner.is_alive()
    with ThreadPoolExecutor(max_workers=1) as pool:
        successor = pool.submit(current_thread).result(timeout=5)
        assert successor is not owner
        with pytest.raises(RuntimeError, match="idle autocommit"):
            pool.submit(append, writer).result(timeout=5)
        with pytest.raises(RuntimeError, match="quarantined"):
            pool.submit(append, writer).result(timeout=5)
    assert len(db.calls) == 1


def test_pristine_claim_exact_acknowledgement(writer_type):
    db = Connection()
    db.row = (True,)
    writer_type(db, "i", "g", "s").claim_pristine()
    assert db.calls == [(
        "SELECT gasha_physical_witness.claim_attempt_stream_v1(%s,%s,%s)",
        ("i", "g", "s"),
    )]


@pytest.mark.parametrize("row", [None, (1,), (False,), (True, True), [True]])
def test_pristine_claim_invalid_acknowledgement_latches(writer_type, row):
    db = Connection()
    db.row = row
    writer = writer_type(db, "i", "g", "s")
    with pytest.raises(RuntimeError, match="claim acknowledgement mismatch"):
        writer.claim_pristine()
    db.row = (True,)
    with pytest.raises(RuntimeError, match="quarantined"):
        writer.claim_pristine()
    assert len(db.calls) == 1

def test_owner_probe_exact_acknowledgement(writer_type):
    db = Connection()
    db.row = (True,)
    writer_type(db, "i", "g", "s").check_owner()
    assert db.calls == [(
        "SELECT gasha_physical_witness.check_attempt_owner_v1(%s,%s,%s)",
        ("i", "g", "s"),
    )]


@pytest.mark.parametrize("row", [None, (1,), (False,), (True, True), [True]])
def test_owner_probe_invalid_acknowledgement_latches_all_writes(writer_type, row):
    db = Connection()
    db.row = row
    writer = writer_type(db, "i", "g", "s")
    with pytest.raises(RuntimeError, match="owner acknowledgement mismatch"):
        writer.check_owner()
    db.row = (True,)
    with pytest.raises(RuntimeError, match="quarantined"):
        writer.check_owner()
    with pytest.raises(RuntimeError, match="quarantined"):
        append(writer)
    assert len(db.calls) == 1


def test_owner_probe_transport_failure_latches(writer_type):
    db = Connection()
    db.error = OSError("lost owner")
    writer = writer_type(db, "i", "g", "s")
    with pytest.raises(OSError, match="lost owner"):
        writer.check_owner()
    db.error = None
    with pytest.raises(RuntimeError, match="quarantined"):
        append(writer)
    assert len(db.calls) == 1
