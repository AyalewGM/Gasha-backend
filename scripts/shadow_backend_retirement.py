"""Owner-side PostgreSQL observation candidate; never authorizes slot reuse.

The observer must use an independently authenticated, hostname-verified TLS
connection to the pinned server with bounded query/connection timeouts and
protected credentials. Its route input must come from the protected gateway/
server authority, not the materializer or a caller-supplied backend PID.
A pg_stat_activity absence is evidence only, not a physical socket/process
retirement attestation. Raw pre-authentication sockets and unknown attempts
remain quarantined. No gateway or bank runtime integration is provided.
"""
from __future__ import annotations

from datetime import datetime
from ipaddress import IPv4Address
from typing import NamedTuple


class BackendObservation(NamedTuple):
    system_id: str
    postmaster_started: datetime
    pid: int
    backend_started: datetime
    address: str
    port: int
    login: str
    database: str


def _authority(db):
    if not db.autocommit:
        raise ValueError("retirement observer requires fresh autocommit snapshots")
    # Encryption alone is not authenticated server identity. Inspect the actual
    # libpq connection options, not an assertion supplied by the materializer.
    params = db.info.get_parameters()
    if params.get("sslmode") != "verify-full" or not params.get("sslrootcert"):
        raise PermissionError("retirement observer requires hostname-verified TLS")
    allowed, tls = db.execute(
        """
        SELECT pg_catalog.pg_has_role(current_user, 'pg_read_all_stats', 'USAGE'),
               COALESCE((SELECT ssl FROM pg_catalog.pg_stat_ssl
                         WHERE pid = pg_catalog.pg_backend_pid()), false)
        """
    ).fetchone()
    if allowed is not True or tls is not True:
        raise PermissionError("retirement observer authority unavailable")
    system_id, started = db.execute(
        """
        SELECT system_identifier::text, pg_catalog.pg_postmaster_start_time()
        FROM pg_catalog.pg_control_system()
        """
    ).fetchone()
    return system_id, started


def observe_backend(db, address: str, port: int, login: str, database: str):
    """Pin exactly one independently observed authenticated route/backend."""
    if str(IPv4Address(address)) != address or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid retirement observation route")
    if not login or not database:
        raise ValueError("invalid retirement observation identity")
    system_id, started = _authority(db)
    rows = db.execute(
        """
        SELECT a.pid, a.backend_start, a.usename, a.datname, s.ssl, a.backend_type
        FROM pg_catalog.pg_stat_activity a LEFT JOIN pg_catalog.pg_stat_ssl s USING (pid)
        WHERE a.client_addr = %s::pg_catalog.inet AND a.client_port = %s
          AND a.pid <> pg_catalog.pg_backend_pid()
        """,
        (address, port),
    ).fetchall()
    if len(rows) != 1:
        raise ValueError("exact authenticated backend not observed")
    pid, backend_started, observed_login, observed_database, tls, backend_type = rows[0]
    if (
        not backend_started
        or observed_login != login
        or observed_database != database
        or tls is not True
        or backend_type != "client backend"
    ):
        raise ValueError("exact authenticated backend not observed")
    return BackendObservation(
        system_id, started, pid, backend_started, address, port, login, database,
    )


def observed_backend_absent(db, observation: BackendObservation) -> bool:
    """Return conservative stats absence on the same server incarnation.

    A surviving PID (even with another start time) or occupied route denies
    absence. A failed verifier or server restart raises; neither implies
    retirement. The caller must not use this result to release a slot.
    """
    if not isinstance(observation, BackendObservation):
        raise TypeError("invalid backend observation")
    if _authority(db) != (observation.system_id, observation.postmaster_started):
        raise ValueError("retirement observer server incarnation changed")
    return db.execute(
        """
        SELECT NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_stat_activity
            WHERE pid = %s OR (client_addr = %s::pg_catalog.inet AND client_port = %s)
        )
        """,
        (observation.pid, observation.address, observation.port),
    ).fetchone()[0] is True
