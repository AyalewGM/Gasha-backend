"""Default-off composition for a separate, fictional shadow delivery process.

Only protected deployment configuration may construct the endpoint and supply
the credential verifier. The network endpoint must authenticate with TLS.
No environment-driven activation, general pool, or SQL grants are added.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast
from uuid import UUID

from gasha.cases.shadow_materializer_checkout import (
    DedicatedConnection,
    DedicatedMaterializerCheckout,
)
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
            or not Path(self.ca_file).is_file()
            or type(self.password) is not str or not self.password
            or "\x00" in self.password
        ):
            raise ValueError("invalid protected materializer endpoint")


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
) -> DedicatedMaterializerCheckout | None:
    """Create a poller with an explicit authenticated endpoint; off by default.

    No arbitrary DSN, service file, request-selected host, shared pool or TLS
    downgrade is allowed. External credential issuance and installed privilege
    ownership remain separate activation gates.
    """
    if type(enabled) is not bool:
        raise ValueError("shadow delivery enable flag must be boolean")
    if not enabled:
        return None
    if dsn is not None or type(endpoint) is not MaterializerEndpoint:
        raise ValueError("protected materializer endpoint required; DSN forbidden")
    if endpoint.login != login:
        raise ValueError("protected materializer endpoint login mismatch")
    if type(schema) is not str or re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", schema) is None:
        raise ValueError("invalid materializer schema")
    _reject_libpq_environment()

    def connect() -> DedicatedConnection:
        import psycopg
        from psycopg.rows import dict_row

        _reject_libpq_environment()
        return cast(
            DedicatedConnection,
            psycopg.connect(
                host=endpoint.host, port=endpoint.port, dbname=endpoint.database,
                user=endpoint.login, password=endpoint.password,
                sslmode="verify-full", sslrootcert=endpoint.ca_file,
                gssencmode="disable", target_session_attrs="read-write",
                autocommit=False, row_factory=dict_row, connect_timeout=5,
                options=(
                    f"-csearch_path={schema} -cstatement_timeout=15000 "
                    "-clock_timeout=5000 -cidle_in_transaction_session_timeout=20000"
                ),
            ),
        )

    return DedicatedMaterializerCheckout(
        connect, configuration, credential, login=login, schema=schema,
        binding_id=binding_id, capacity=capacity,
    )
