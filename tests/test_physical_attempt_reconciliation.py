from dataclasses import replace
from hashlib import sha256

import pytest

from gasha.cases.physical_attempt_reconciliation import (
    AttemptEvent,
    Phase,
    ReconciledAttempts,
    reconcile_attempts,
)

HEADER = b"v3 synthetic test header\n"
PORT = 23456
JOURNAL = HEADER + b"23456\n"
PREFIXES = tuple(sha256(p).hexdigest() for p in (HEADER, JOURNAL))


def event(sequence, attempt, phase, reservation=None, port=None):
    return AttemptEvent(1, sequence, attempt, 100 + attempt, 200, 300, phase, reservation, port)


TRACE = (
    event(1, 1, Phase.ACCEPTED),
    event(2, 1, Phase.RESERVE_STARTED, 1, PORT),
    event(3, 1, Phase.RESERVED, 1, PORT),
    event(4, 2, Phase.ACCEPTED),
    event(5, 2, Phase.CANCELLED),
    event(6, 3, Phase.ACCEPTED),
    event(7, 3, Phase.DENIED),
    event(8, 1, Phase.TERMINATED, 1, PORT),
)


def test_interleaved_terminal_attempts_keep_capacity_consumed():
    assert reconcile_attempts(TRACE, HEADER, JOURNAL, PREFIXES, 2) == ReconciledAttempts(
        3, 1, 1, (PORT,),
    )


@pytest.mark.parametrize("index", range(len(TRACE)))
def test_missing_event_fails_closed(index):
    remaining = TRACE[:index] + TRACE[index + 1:]
    # Even if an untrusted input renumbers events, the missing transition must fail.
    remaining = tuple(replace(e, sequence=i) for i, e in enumerate(remaining, 1))
    with pytest.raises(ValueError):
        reconcile_attempts(remaining, HEADER, JOURNAL, PREFIXES, 2)


@pytest.mark.parametrize("index,changes", [
    (0, {"version": 2}), (0, {"version": True}), (0, {"attempt": 2}),
    (1, {"reservation": 2}), (2, {"port": PORT + 1}), (4, {"pid": 999}),
    (4, {"reservation": 1}), (7, {"phase": Phase.CANCELLED}),
    (7, {"gid": 999}), (7, {"sequence": 7}),
])
def test_invalid_transition(index, changes):
    trace = TRACE[:index] + (replace(TRACE[index], **changes),) + TRACE[index + 1:]
    with pytest.raises(ValueError):
        reconcile_attempts(trace, HEADER, JOURNAL, PREFIXES, 2)


@pytest.mark.parametrize("journal,prefixes", [
    (HEADER, PREFIXES), (JOURNAL, PREFIXES[:1]), (JOURNAL, ("0" * 64, PREFIXES[1])),
    (JOURNAL, (PREFIXES[0], "0" * 64)), (JOURNAL, PREFIXES + ("0" * 64,)),
])
def test_witness_and_local_journal_disagreement(journal, prefixes):
    with pytest.raises(ValueError):
        reconcile_attempts(TRACE, HEADER, journal, prefixes, 2)


def test_legacy_reservation_cannot_be_backfilled_from_port_only():
    with pytest.raises(ValueError):
        reconcile_attempts((), HEADER, JOURNAL, PREFIXES, 2)
    assert reconcile_attempts((), HEADER, HEADER, PREFIXES[:1], 2).consumed_ports == ()


def test_terminal_transport_does_not_allow_port_reuse():
    trace = TRACE + (event(9, 4, Phase.ACCEPTED), event(10, 4, Phase.RESERVE_STARTED, 2, PORT))
    with pytest.raises(ValueError, match="invalid reservation start"):
        reconcile_attempts(trace, HEADER, JOURNAL, PREFIXES, 2)


class PhaseImpostor:
    def __init__(self, target):
        self.target = target

    @property
    def __class__(self):
        return Phase

    def __eq__(self, other):
        return other is self.target


@pytest.mark.parametrize("index", range(len(TRACE)))
def test_phase_impostor_is_rejected(index):
    original = TRACE[index]
    impostor = PhaseImpostor(original.phase)
    assert isinstance(impostor, Phase)
    trace = TRACE[:index] + (replace(original, phase=impostor),) + TRACE[index + 1:]
    with pytest.raises(ValueError, match="invalid attempt event"):
        reconcile_attempts(trace, HEADER, JOURNAL, PREFIXES, 2)


class EventImpostor:
    @property
    def __class__(self):
        return AttemptEvent

    def __getattr__(self, name):
        return getattr(TRACE[0], name)


def test_record_impostor_is_rejected():
    impostor = EventImpostor()
    assert isinstance(impostor, AttemptEvent)
    with pytest.raises(ValueError, match="invalid attempt event"):
        reconcile_attempts((impostor,) + TRACE[1:], HEADER, JOURNAL, PREFIXES, 2)


@pytest.mark.parametrize("phase", ["accepted", "cancelled-before-reservation", None, True])
def test_noncanonical_phase_is_rejected(phase):
    with pytest.raises(ValueError, match="invalid attempt event"):
        reconcile_attempts((replace(TRACE[0], phase=phase),), HEADER, HEADER, PREFIXES[:1], 2)


@pytest.mark.parametrize("terminal", [Phase.DENIED, Phase.CANCELLED])
def test_unreserved_terminal_conserves_accepted_count(terminal):
    trace = (event(1, 1, Phase.ACCEPTED), event(2, 1, terminal))
    result = reconcile_attempts(trace, HEADER, HEADER, PREFIXES[:1], 2)
    assert result == ReconciledAttempts(1, int(terminal is Phase.DENIED), int(terminal is Phase.CANCELLED), ())


@pytest.mark.parametrize("events,header,journal,prefixes", [
    (list(TRACE), HEADER, JOURNAL, PREFIXES),
    (TRACE, bytearray(HEADER), JOURNAL, PREFIXES),
    (TRACE, HEADER, bytearray(JOURNAL), PREFIXES),
    (TRACE, HEADER, JOURNAL, list(PREFIXES)),
])
def test_noncanonical_evidence_container_is_rejected(events, header, journal, prefixes):
    with pytest.raises(ValueError, match="invalid evidence types"):
        reconcile_attempts(events, header, journal, prefixes, 2)


class DigestImpostor(str):
    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False


def test_digest_impostor_is_rejected():
    prefixes = (DigestImpostor("0" * 64), PREFIXES[1])
    with pytest.raises(ValueError, match="invalid evidence types"):
        reconcile_attempts(TRACE, HEADER, JOURNAL, prefixes, 2)
