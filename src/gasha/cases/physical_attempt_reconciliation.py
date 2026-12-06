"""Strict reconciliation of v1 physical-attempt evidence, never release authority.

The caller must obtain events and reservation prefixes from independently
trusted durable storage. This module does not attest their origin or make an
incomplete history safe to resume. It never reconstructs missing legacy events.
"""
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256


class Phase(Enum):
    ACCEPTED = "accepted"
    DENIED = "denied-before-admission"
    CANCELLED = "cancelled-before-reservation"
    RESERVE_STARTED = "reserve-started"
    RESERVED = "reserved"
    TERMINATED = "reserved-then-terminated"


@dataclass(frozen=True)
class AttemptEvent:
    version: int
    sequence: int
    attempt: int
    pid: int
    uid: int
    gid: int
    phase: Phase
    reservation: int | None = None
    port: int | None = None


@dataclass(frozen=True)
class ReconciledAttempts:
    accepted: int
    denied: int
    cancelled: int
    consumed_ports: tuple[int, ...]


def reconcile_attempts(
    events: tuple[AttemptEvent, ...],
    header: bytes,
    journal: bytes,
    witnessed_prefixes: tuple[str, ...],
    capacity: int,
) -> ReconciledAttempts:
    """Reconcile one complete, already authenticated installation/generation trace.

    Require contiguous event and acceptance ordinals; preserve all consumed
    reservations even when transport terminates. Any ambiguity raises ValueError.
    A return value is accounting evidence, not PostgreSQL session retirement.
    """
    if type(capacity) is not int or not 1 <= capacity <= 32:
        raise ValueError("invalid capacity")
    if not header or not header.endswith(b"\n") or not journal.startswith(header):
        raise ValueError("invalid journal header")
    prefix = header
    if not witnessed_prefixes or witnessed_prefixes[0] != sha256(prefix).hexdigest():
        raise ValueError("invalid witness seed")
    latest: dict[int, AttemptEvent] = {}
    ports: list[int] = []
    denied = cancelled = 0
    pending: int | None = None
    for sequence, event in enumerate(events, 1):
        if (
            type(event.version) is not int or event.version != 1
            or type(event.sequence) is not int or event.sequence != sequence
            or type(event.attempt) is not int or event.attempt < 1
            or type(event.pid) is not int or event.pid < 1
            or type(event.uid) is not int or not 0 <= event.uid < 2**32 - 1
            or type(event.gid) is not int or not 0 <= event.gid < 2**32 - 1
            or not isinstance(event.phase, Phase)
        ):
            raise ValueError("invalid attempt event")
        previous = latest.get(event.attempt)
        if event.phase in (Phase.ACCEPTED, Phase.DENIED, Phase.CANCELLED):
            if event.reservation is not None or event.port is not None:
                raise ValueError("unexpected reservation")
        else:
            if (
                type(event.reservation) is not int or not 1 <= event.reservation <= capacity
                or type(event.port) is not int or not 1 <= event.port <= 65535
            ):
                raise ValueError("invalid reservation")
        if event.phase is Phase.ACCEPTED:
            if previous is not None or event.attempt != len(latest) + 1:
                raise ValueError("invalid acceptance ordinal")
        else:
            if previous is None or (event.pid, event.uid, event.gid) != (
                previous.pid, previous.uid, previous.gid,
            ):
                raise ValueError("unbound physical peer")
            if event.phase in (Phase.DENIED, Phase.CANCELLED):
                if previous.phase is not Phase.ACCEPTED:
                    raise ValueError("invalid pre-reservation terminal")
                denied += int(event.phase is Phase.DENIED)
                cancelled += int(event.phase is Phase.CANCELLED)
            elif event.phase is Phase.RESERVE_STARTED:
                if (
                    previous.phase is not Phase.ACCEPTED or pending is not None
                    or event.reservation != len(ports) + 1 or event.port in ports
                ):
                    raise ValueError("invalid reservation start")
                pending = event.attempt
            else:
                if (event.reservation, event.port) != (previous.reservation, previous.port):
                    raise ValueError("reservation identity changed")
                if event.phase is Phase.RESERVED:
                    if previous.phase is not Phase.RESERVE_STARTED or pending != event.attempt:
                        raise ValueError("invalid reservation commit")
                    assert event.port is not None
                    ports.append(event.port)
                    prefix += f"{event.port}\n".encode("ascii")
                    ordinal = len(ports)
                    if (
                        ordinal >= len(witnessed_prefixes)
                        or witnessed_prefixes[ordinal] != sha256(prefix).hexdigest()
                    ):
                        raise ValueError("witness prefix mismatch")
                    pending = None
                elif previous.phase is not Phase.RESERVED:
                    raise ValueError("invalid reserved terminal")
        latest[event.attempt] = event
    terminal = (Phase.DENIED, Phase.CANCELLED, Phase.TERMINATED)
    if any(e.phase not in terminal for e in latest.values()):
        raise ValueError("unresolved physical attempt")
    if prefix != journal or len(witnessed_prefixes) != len(ports) + 1:
        raise ValueError("unattributed reservation history")
    return ReconciledAttempts(len(latest), denied, cancelled, tuple(ports))
