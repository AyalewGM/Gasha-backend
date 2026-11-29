"""Opt-in synthetic materializer. Never called by the scoring transaction."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID, uuid4

from gasha.cases.evaluation_alerts import (
    PostgresEvaluationAlertWriter,
    alert_evidence,
    alert_policy_digest,
)
from gasha.decision.audit import audit_record
from gasha.domain.models import FraudDecision
from gasha.orchestration import ShadowEvaluationRecord
from gasha.postgres import Connection
from gasha.postgres_evaluations import (
    AlertIntentPolicy,
    _persist_alert_intent,
    _verify_alert_policy_provenance,
)
from gasha.security.access import TrustedPrincipal


@dataclass(frozen=True, slots=True)
class AlertClaim:
    tenant_id: str
    event_id: UUID
    token: UUID


class AlertLeaseLost(RuntimeError):
    """No effect may commit under a stale delivery fence."""


class PostgresShadowAlertWorker:
    """One tenant, one dedicated transaction connection, fresh verified authority.

    The injected credential provider must perform verification, including
    revocation; a request-supplied principal is not a provider. This class is
    an offline synthetic primitive, not an activated service or Bank IdP.
    """

    def __init__(
        self,
        connection: Connection,
        configuration: AlertIntentPolicy,
        credential: Callable[[], TrustedPrincipal],
        *,
        lease_seconds: int = 30,
    ) -> None:
        if (
            getattr(connection, "autocommit", None) is not False
            or type(configuration) is not AlertIntentPolicy
            or type(lease_seconds) is not int
            or not 1 <= lease_seconds <= 300
        ):
            raise ValueError("invalid synthetic materializer configuration")
        self._connection = connection
        self._configuration = configuration
        self._credential = credential
        self._lease_seconds = lease_seconds

    def _writer(self) -> PostgresEvaluationAlertWriter:
        writer = PostgresEvaluationAlertWriter(
            self._configuration.tenant_id, self._configuration.policy, self._credential(),
        )
        writer.require_current_principal()
        return writer

    def claim(self) -> AlertClaim | None:
        """Claim only committed qualified intents; expired claims may be reclaimed."""
        writer = self._writer()
        tenant = writer.tenant_id
        token = uuid4()
        policy = writer.policy
        try:
            with self._connection.cursor() as cursor:
                cursor.execute("SHOW transaction_isolation", ())
                if cursor.fetchone() != {"transaction_isolation": "read committed"}:
                    raise ValueError("alert worker requires read committed isolation")
                cursor.execute(
                    """WITH candidate AS (
                         SELECT d.tenant_id, d.event_id
                         FROM shadow_alert_delivery d
                         JOIN shadow_alert_intents i USING (tenant_id, event_id)
                         WHERE d.tenant_id = %s AND i.qualified AND d.state = 'pending'
                           AND i.intent_json->>'policy_id' = %s
                           AND i.intent_json->>'policy_version' = %s
                           AND i.intent_json->>'policy_digest' = %s
                           AND d.available_at <= clock_timestamp()
                           AND (d.leased_until IS NULL OR d.leased_until <= clock_timestamp())
                         ORDER BY d.available_at, d.event_id
                         LIMIT 1 FOR UPDATE OF d SKIP LOCKED
                       )
                       UPDATE shadow_alert_delivery d
                       SET lease_token = %s,
                           leased_until = clock_timestamp() + %s * interval '1 second',
                           attempts = d.attempts + 1
                       FROM candidate c
                       WHERE d.tenant_id = c.tenant_id AND d.event_id = c.event_id
                       RETURNING d.event_id""",
                    (tenant, policy.policy_id, policy.version, alert_policy_digest(policy),
                     str(token), self._lease_seconds),
                )
                row = cursor.fetchone()
            # Reverify after SQL, immediately before commit. The external
            # verifier and database are not a distributed atomic transaction.
            if self._writer().principal != writer.principal:
                raise ValueError("worker credential changed during claim")
            self._connection.commit()
        except Exception:
            self._connection.rollback()
            raise
        if row is None:
            return None
        return AlertClaim(tenant, UUID(str(row["event_id"])), token)

    def materialize(self, claim: AlertClaim) -> None:
        """Atomically commit alert, case, audit and delivery acknowledgement.

        Crashing before commit leaves no partial effect. Crashing after commit
        leaves a delivered row that can no longer be claimed. The scoring
        evidence is read, not modified or explicitly row-locked here.
        """
        writer = self._writer()
        tenant = writer.tenant_id
        if type(claim) is not AlertClaim or claim.tenant_id != tenant:
            raise ValueError("alert claim outside worker tenant")
        identity = (tenant, str(claim.event_id))
        try:
            with self._connection.cursor() as cursor:
                cursor.execute("SHOW transaction_isolation", ())
                if cursor.fetchone() != {"transaction_isolation": "read committed"}:
                    raise ValueError("alert worker requires read committed isolation")
                cursor.execute(
                    """SELECT state FROM shadow_alert_delivery
                       WHERE tenant_id = %s AND event_id = %s AND lease_token = %s
                         AND state = 'pending' AND leased_until > clock_timestamp()
                       FOR UPDATE""",
                    (*identity, str(claim.token)),
                )
                if cursor.fetchone() is None:
                    raise AlertLeaseLost("delivery lease expired or replaced")
                cursor.execute(
                    """SELECT e.record_json, a.decision_json,
                              a.signal_policy_versions_json, a.evidence_json
                       FROM shadow_evaluations e
                       JOIN fraud_decision_audit a USING (tenant_id, event_id)
                       WHERE e.tenant_id = %s AND e.event_id = %s""",
                    identity,
                )
                row = cursor.fetchone()
                if row is None:
                    raise ValueError("missing canonical scoring evidence")
                record = ShadowEvaluationRecord.model_validate_json(str(row["record_json"]))
                decision = FraudDecision.model_validate_json(str(row["decision_json"]))
                expected = audit_record(
                    record.evaluation.decision,
                    signal_policy_versions=record.event.signal_policy_versions,
                )
                if (
                    (record.event.tenant_id, record.event.event_id)
                    != (tenant, claim.event_id)
                    or expected.decision != decision
                    or list(expected.signal_policy_versions)
                    != json.loads(str(row["signal_policy_versions_json"]))
                    or [item.model_dump(mode="json") for item in expected.evidence]
                    != json.loads(str(row["evidence_json"]))
                    or alert_evidence(tenant, record, writer.policy) is None
                ):
                    raise ValueError("invalid canonical scoring evidence")
                _verify_alert_policy_provenance(
                    cursor, record, alerts=self._configuration, inserted=False,
                )
                _persist_alert_intent(cursor, record, self._configuration, inserted=False)
            writer.append(self._connection, record)
            with self._connection.cursor() as cursor:
                cursor.execute(
                    """UPDATE shadow_alert_delivery
                       SET state = 'delivered', delivered_at = clock_timestamp(),
                           lease_token = NULL, leased_until = NULL, failure_category = NULL
                       WHERE tenant_id = %s AND event_id = %s AND lease_token = %s
                         AND state = 'pending' AND leased_until > clock_timestamp()""",
                    (*identity, str(claim.token)),
                )
                if cursor.rowcount != 1:
                    raise AlertLeaseLost("delivery fence lost before commit")
            # Reverify after all SQL, including any blocking case/group lock.
            # Roll back the effect and acknowledgement on verifier failure.
            if self._writer().principal != writer.principal:
                raise ValueError("worker credential changed during materialization")
            self._connection.commit()
        except Exception:
            self._connection.rollback()
            raise
