"""Default-off composition for a separate, fictional shadow delivery process.

Never imported by ingestion/scoring. Installation and credential issuance
remain owner-controlled; the caller must supply the trusted verifier and a
direct, dedicated materializer DSN from protected deployment configuration.
No environment-driven activation, general pool, or SQL grants are added.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import cast
from uuid import UUID

from gasha.cases.shadow_materializer_checkout import (
    DedicatedConnection,
    DedicatedMaterializerCheckout,
)
from gasha.postgres_evaluations import AlertIntentPolicy
from gasha.security.access import TrustedPrincipal


def build_shadow_delivery_runtime(
    configuration: AlertIntentPolicy,
    credential: Callable[[], TrustedPrincipal],
    *,
    dsn: str | None = None,
    login: str,
    schema: str,
    binding_id: UUID,
    enabled: bool = False,
    capacity: int = 1,
) -> DedicatedMaterializerCheckout | None:
    """Return a bounded poller only for explicitly enabled synthetic composition.

    Each poll establishes a fresh physical psycopg connection; no request,
    scorer configuration or shared connection factory is accepted. The DSN
    must be provisioned for a direct server connection, not a pool proxy.
    This is not a deployed process, external verifier, or revocation guarantee.
    """
    if type(enabled) is not bool:
        raise ValueError("shadow delivery enable flag must be boolean")
    if not enabled:
        return None
    if type(dsn) is not str or not dsn.strip():
        raise ValueError("dedicated materializer DSN required")
    if type(schema) is not str or re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", schema) is None:
        raise ValueError("invalid materializer schema")

    def connect() -> DedicatedConnection:
        import psycopg
        from psycopg.rows import dict_row

        return cast(
            DedicatedConnection,
            psycopg.connect(
                dsn, autocommit=False, row_factory=dict_row, connect_timeout=5,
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
