"""Bounded, dedicated synthetic materializer checkout; not runtime wiring.

The trusted composition root must supply a fresh physical connection factory
for exactly one tenant/role/epoch. No shared scoring pool, request-selected DSN,
runtime grants, or reusable session is introduced by this adapter.
"""

from __future__ import annotations

from collections.abc import Callable
from threading import BoundedSemaphore
from typing import Protocol
from uuid import UUID

from gasha.cases.evaluation_alerts import PostgresEvaluationAlertWriter
from gasha.cases.shadow_alert_worker import AlertClaim, PostgresShadowAlertWorker
from gasha.postgres import Connection
from gasha.postgres_evaluations import AlertIntentPolicy
from gasha.security.access import TrustedPrincipal


class DedicatedConnection(Connection, Protocol):
    def close(self) -> None: ...


class MaterializerCheckoutBusy(RuntimeError):
    """All dedicated connection slots are occupied; leave the lease recoverable."""


class DedicatedMaterializerCheckout:
    """Bounded fresh connections, registered before the separate effect transaction.

    No raw connection is returned to the caller. Sessions are closed, never
    recycled, after each attempt (including failures). This is a prerequisite
    for isolated runtime pools, not an installed worker or a revocation SLA.
    """

    def __init__(
        self,
        connect: Callable[[], DedicatedConnection],
        configuration: AlertIntentPolicy,
        credential: Callable[[], TrustedPrincipal],
        *,
        login: str,
        schema: str,
        binding_id: UUID,
        capacity: int = 1,
    ) -> None:
        if (
            type(configuration) is not AlertIntentPolicy
            or type(binding_id) is not UUID
            or type(login) is not str or not login.strip()
            or type(schema) is not str or not schema.strip()
            or type(capacity) is not int or not 1 <= capacity <= 32
        ):
            raise ValueError("invalid dedicated materializer checkout configuration")
        self._connect = connect
        self._configuration = configuration
        self._credential = credential
        self._login = login
        self._schema = schema
        self._binding_id = binding_id
        self._slots = BoundedSemaphore(capacity)

    def _verified_principal(self) -> TrustedPrincipal:
        principal = self._credential()
        PostgresEvaluationAlertWriter(
            self._configuration.tenant_id, self._configuration.policy, principal,
        ).require_current_principal()
        return principal

    @staticmethod
    def _require_idle(connection: DedicatedConnection) -> None:
        info = getattr(connection, "info", None)
        status = getattr(getattr(info, "transaction_status", None), "name", None)
        if (
            getattr(connection, "autocommit", None) is not False
            or getattr(connection, "closed", None) is not False
            or status != "IDLE"
        ):
            raise ValueError("dedicated checkout requires a clean idle transaction connection")

    def materialize(self, claim: AlertClaim) -> UUID:
        if type(claim) is not AlertClaim or claim.tenant_id != self._configuration.tenant_id:
            raise ValueError("alert claim outside dedicated materializer tenant")
        if not self._slots.acquire(blocking=False):
            raise MaterializerCheckoutBusy("dedicated materializer capacity exhausted")
        try:
            principal = self._verified_principal()

            def pinned_credential() -> TrustedPrincipal:
                current = self._verified_principal()
                if current != principal:
                    raise ValueError("dedicated materializer credential changed")
                return current

            connection = self._connect()
            try:
                self._require_idle(connection)
                with connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT session_user::text AS login, current_user::text AS effective, "
                        "current_setting('role') AS role_setting, "
                        "current_schemas(false) AS schemas",
                        (),
                    )
                    identity = cursor.fetchone()
                    if (
                        identity is None or identity["login"] != self._login
                        or identity["effective"] != self._login
                        or identity["role_setting"] != "none"
                        or identity["schemas"] != [self._schema]
                    ):
                        raise ValueError("dedicated materializer database identity mismatch")
                    cursor.execute(
                        "SELECT shadow_register_materializer_session(%s) AS epoch",
                        (str(self._binding_id),),
                    )
                    registration = cursor.fetchone()
                    if registration is None or registration["epoch"] != self._binding_id:
                        raise ValueError("dedicated materializer registration mismatch")
                pinned_credential()
                connection.commit()
                self._require_idle(connection)
                return PostgresShadowAlertWorker(
                    connection, self._configuration, pinned_credential,
                ).materialize_restricted(claim)
            finally:
                # Never return a possibly contaminated or failed connection to
                # a shared pool. Closing also discards any uncommitted work.
                connection.close()
        finally:
            self._slots.release()
