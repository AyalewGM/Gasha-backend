"""Default-off composition for a separate, fictional shadow delivery process.

Only protected deployment configuration may construct the endpoint and supply
the credential verifier. The network endpoint must authenticate with TLS.
No environment-driven activation, general pool, or SQL grants are added.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast
from uuid import UUID

from gasha.cases.shadow_materializer_checkout import (
    DedicatedConnection,
    DedicatedMaterializerCheckout,
)
from gasha.cases.shadow_worker_transport import WorkerGatewayRoute, open_worker_route
from gasha.postgres_evaluations import AlertIntentPolicy
from gasha.security.access import TrustedPrincipal


@dataclass(frozen=True, slots=True)
class MaterializerEndpoint:
    """One explicitly provisioned TLS server, database and restricted login.

    The owner must protect the CA file and password, provision a direct server
    (not a pool/proxy), and control DNS and credential issuance. TLS authenticates
    the configured hostname, not the absence of an authorized TLS proxy.
    """

    host: str
    port: int
    database: str
    login: str
    ca_file: str
    ca_sha256: str
    password: str = field(repr=False)

    def __post_init__(self) -> None:
        if (
            type(self.host) is not str
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", self.host) is None
            or type(self.port) is not int or not 1 <= self.port <= 65535
            or type(self.database) is not str
            or re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", self.database) is None
            or type(self.login) is not str
            or re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", self.login) is None
            or type(self.ca_file) is not str or not Path(self.ca_file).is_absolute()
            or type(self.ca_sha256) is not str
            or re.fullmatch(r"[0-9a-f]{64}", self.ca_sha256) is None
            or type(self.password) is not str or not self.password
            or "\x00" in self.password
        ):
            raise ValueError("invalid protected materializer endpoint")

        self.read_pinned_ca()

    def read_pinned_ca(self) -> bytes:
        """Read a bounded regular file from an owner-controlled trust anchor.

        Pin the digest in protected configuration. Use the verified bytes, not
        the original pathname, when opening TLS to avoid a replacement race.
        """
        try:
            fd = os.open(self.ca_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as ca:
                metadata = os.fstat(ca.fileno())
                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_uid not in {0, os.geteuid()}
                    or metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                    or not 0 < metadata.st_size <= 1024 * 1024
                ):
                    raise ValueError("unsafe materializer trust anchor ownership or mode")
                content = ca.read(1024 * 1024 + 1)
        except OSError:
            raise ValueError("unavailable protected materializer trust anchor") from None
        if len(content) > 1024 * 1024 or sha256(content).hexdigest() != self.ca_sha256:
            raise ValueError("materializer trust anchor digest mismatch")
        return content


def _reject_libpq_environment() -> None:
    # libpq can fill unspecified connection properties from service files or
    # environment defaults (e.g. PGHOSTADDR or PGSSLCERT). A dedicated process
    # must not have ambient libpq connection configuration.
    allowed_nonconnection = {"PGDATA", "PG_MAJOR", "PG_VERSION", "PG_SHA256"}
    if any(key.startswith("PG") and key not in allowed_nonconnection for key in os.environ):
        raise ValueError("ambient PostgreSQL connection configuration forbidden")


def build_shadow_delivery_runtime(
    configuration: AlertIntentPolicy,
    credential: Callable[[], TrustedPrincipal],
    *,
    endpoint: MaterializerEndpoint | None = None,
    dsn: str | None = None,
    login: str,
    schema: str,
    binding_id: UUID,
    enabled: bool = False,
    capacity: int = 1,
    gateway_route: WorkerGatewayRoute | None = None,
) -> DedicatedMaterializerCheckout | None:
    """Create a poller with an explicit authenticated endpoint; off by default.

    The existing direct route (gateway_route=None) is diagnostic only. The
    protected factory below always supplies a gateway route. No arbitrary DSN,
    service file, request-selected host, shared pool or TLS downgrade is allowed.
    """
    if type(enabled) is not bool:
        raise ValueError("shadow delivery enable flag must be boolean")
    if not enabled:
        return None
    if dsn is not None or type(endpoint) is not MaterializerEndpoint:
        raise ValueError("protected materializer endpoint required; DSN forbidden")
    if gateway_route is not None and type(gateway_route) is not WorkerGatewayRoute:
        raise ValueError("invalid protected worker gateway route")
    if endpoint.login != login:
        raise ValueError("protected materializer endpoint login mismatch")
    if type(schema) is not str or re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", schema) is None:
        raise ValueError("invalid materializer schema")
    _reject_libpq_environment()
    endpoint.read_pinned_ca()

    def connect() -> DedicatedConnection:
        import psycopg
        from psycopg.rows import dict_row

        _reject_libpq_environment()
        if psycopg.pq.version() < 160000:
            raise ValueError("materializer requires libpq 16 or later")
        # The verified snapshot is private to this connection attempt. Never
        # mutate global HOME or accept ambient client certificates, even if the
        # server requests one. Authentication must complete SCRAM over TLS.
        content = endpoint.read_pinned_ca()
        connection: DedicatedConnection | None = None
        try:
            with TemporaryDirectory(prefix="gasha-materializer-ca-", dir="/tmp") as directory:
                snapshot = Path(directory) / "root.crt"
                snapshot.write_bytes(content)
                snapshot.chmod(0o600)
                route = (
                    open_worker_route(gateway_route)
                    if gateway_route is not None else nullcontext(None)
                )
                with route as relay_port:
                    connection = cast(
                        DedicatedConnection,
                        psycopg.connect(
                            host=endpoint.host, hostaddr="127.0.0.1" if relay_port else None,
                            port=relay_port if relay_port is not None else endpoint.port,
                            dbname=endpoint.database,
                            user=endpoint.login, password=endpoint.password,
                            sslmode="verify-full", sslrootcert=str(snapshot),
                            sslcertmode="disable", require_auth="scram-sha-256",
                            channel_binding="require", gssencmode="disable",
                            target_session_attrs="read-write",
                            autocommit=False, row_factory=dict_row, connect_timeout=5,
                            options=(
                                f"-csearch_path={schema} -cstatement_timeout=15000 "
                                "-clock_timeout=5000 -cidle_in_transaction_session_timeout=20000"
                            ),
                        ),
                    )
        except BaseException as failure:
            # The caller owns the connection only after snapshot cleanup
            # succeeds. Until then, close it here on any exceptional exit.
            if connection is not None:
                try:
                    connection.close()
                except BaseException:  # noqa: BLE001 - preserve primary failure on any close exit
                    # Preserve the original error without attaching potentially
                    # sensitive driver diagnostics from the secondary failure.
                    failure.add_note("materializer connection close failed")
            raise
        assert connection is not None
        return connection

    return DedicatedMaterializerCheckout(
        connect, configuration, credential, login=login, schema=schema,
        binding_id=binding_id, capacity=capacity,
    )



def build_protected_shadow_delivery_runtime(
    configuration: AlertIntentPolicy,
    credential: Callable[[], TrustedPrincipal],
    *,
    endpoint: MaterializerEndpoint,
    gateway_route: WorkerGatewayRoute,
    login: str,
    schema: str,
    binding_id: UUID,
    enabled: bool = False,
    capacity: int = 1,
) -> DedicatedMaterializerCheckout | None:
    """Protected candidate; no direct fallback when the gateway is unavailable."""
    if type(gateway_route) is not WorkerGatewayRoute:
        raise ValueError("protected worker gateway route required")
    return build_shadow_delivery_runtime(
        configuration, credential, endpoint=endpoint, login=login, schema=schema,
        binding_id=binding_id, enabled=enabled, capacity=capacity, gateway_route=gateway_route,
    )
