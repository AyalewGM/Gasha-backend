"""Bounded, dedicated synthetic materializer checkout; not runtime wiring.

The trusted composition root must supply a fresh physical connection factory
for exactly one tenant/role/epoch. No shared scoring pool, request-selected DSN,
runtime grants, or reusable session is introduced by this adapter.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from hashlib import sha256
from threading import BoundedSemaphore
from typing import Protocol
from uuid import UUID

from gasha.cases.evaluation_alerts import PostgresEvaluationAlertWriter, alert_policy_digest
from gasha.cases.shadow_alert_worker import AlertClaim, PostgresShadowAlertWorker
from gasha.postgres import Connection, Cursor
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
        case_id = self._run(claim, lease_seconds=30)
        if case_id is None:
            raise RuntimeError("claimed materialization returned no case")
        return case_id

    def poll_once(self, *, lease_seconds: int = 30) -> UUID | None:
        """Claim and commit before delivery, on an isolated registered session.

        Recovery of expired final leases is a separate scheduling operation
        (reap_once). Record live failures only with freshly verified authority
        after rollback.
        Uncertain or unauthorized recovery leaves the durable lease intact.
        """
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 300:
            raise ValueError("invalid materializer lease")
        return self._run(None, lease_seconds=lease_seconds)

    def _recover(
        self, cursor: Cursor, claim: AlertClaim | None, principal: TrustedPrincipal,
    ) -> bool:
        policy = self._configuration.policy
        cursor.execute(
            "SELECT shadow_recover_delivery(%s,%s,%s,%s,%s,%s,%s) AS recovered",
            (str(claim.event_id) if claim else None,
             str(claim.token) if claim else None,
             policy.policy_id, policy.version, alert_policy_digest(policy),
             principal.audit_actor, sha256(principal.credential_ref.encode()).hexdigest()),
        )
        row = cursor.fetchone()
        if row is None or type(row["recovered"]) is not bool:
            raise ValueError("invalid restricted recovery result")
        return bool(row["recovered"])

    def reap_once(self) -> bool:
        """Recover at most one expired final lease in its own physical session.

        Schedule separately from poll_once; failures propagate to the recovery
        caller, never roll back a new claim, and never bypass terminal auditing.
        Both entry points share the bounded connection capacity.
        """
        with self._registered_session() as (connection, pinned_credential):
            principal = pinned_credential()
            with connection.cursor() as cursor:
                self._set_timeouts(cursor)
                recovered = self._recover(cursor, None, principal)
            pinned_credential()
            connection.commit()
            return recovered

    @staticmethod
    def _set_timeouts(cursor: Cursor) -> None:
        cursor.execute("SET LOCAL statement_timeout = '15000ms'", ())
        cursor.execute("SET LOCAL lock_timeout = '5000ms'", ())
        cursor.execute("SET LOCAL idle_in_transaction_session_timeout = '20000ms'", ())

    @contextmanager
    def _registered_session(
        self,
    ) -> Iterator[tuple[DedicatedConnection, Callable[[], TrustedPrincipal]]]:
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
                        "pg_catalog.current_setting('role') AS role_setting, "
                        "pg_catalog.current_schemas(false) AS schemas, "
                        "pg_catalog.pg_my_temp_schema() AS temp_schema, "
                        "pg_catalog.has_schema_privilege(session_user, %s, 'CREATE') "
                        "AS can_create, "
                        "EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n "
                        "CROSS JOIN LATERAL pg_catalog.aclexplode("
                        "COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) a "
                        "WHERE n.nspname = %s AND a.privilege_type = 'CREATE' "
                        "AND a.grantee <> n.nspowner) AS untrusted_create",
                        (self._schema, self._schema),
                    )
                    identity = cursor.fetchone()
                    if (
                        identity is None or identity["login"] != self._login
                        or identity["effective"] != self._login
                        or identity["role_setting"] != "none"
                        or identity["schemas"] != [self._schema]
                    ):
                        raise ValueError("dedicated materializer database identity mismatch")
                    if (
                        identity["temp_schema"] != 0
                        or identity["can_create"] is not False
                        or identity["untrusted_create"] is not False
                    ):
                        raise ValueError(
                            "dedicated materializer unsafe schema privileges or temporary objects"
                        )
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
                yield connection, pinned_credential
            finally:
                # Never return a possibly contaminated or failed connection to
                # a shared pool. Closing also discards any uncommitted work.
                connection.close()
        finally:
            self._slots.release()

    def _run(self, claim: AlertClaim | None, *, lease_seconds: int) -> UUID | None:
        with self._registered_session() as (connection, pinned_credential):
            polling = claim is None
            if claim is None:
                policy = self._configuration.policy
                with connection.cursor() as cursor:
                    self._set_timeouts(cursor)
                    cursor.execute(
                        "SELECT * FROM shadow_claim_alert(%s,%s,%s,%s)",
                        (policy.policy_id, policy.version, alert_policy_digest(policy),
                         lease_seconds),
                    )
                    row = cursor.fetchone()
                pinned_credential()
                connection.commit()
                self._require_idle(connection)
                if row is None:
                    return None
                claim = AlertClaim(
                    self._configuration.tenant_id,
                    UUID(str(row["event_id"])), UUID(str(row["lease_token"])),
                )
            try:
                return PostgresShadowAlertWorker(
                    connection, self._configuration, pinned_credential,
                ).materialize_restricted(claim)
            except Exception:
                if polling:
                    # Never change the ledger on an uncertain/dirty connection
                    # or under lost authority. The SQL dispatcher independently
                    # requires the live owner fence and absence of alert effects.
                    self._require_idle(connection)
                    recovery_principal = pinned_credential()
                    with connection.cursor() as cursor:
                        self._set_timeouts(cursor)
                        if not self._recover(cursor, claim, recovery_principal):
                            raise ValueError("live failure recovery did not transition")
                    pinned_credential()
                    connection.commit()
                raise
