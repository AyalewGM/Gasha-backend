"""Opt-in synthetic materializer. Never called by the scoring transaction."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from hashlib import sha256
from uuid import UUID, uuid4

from gasha.cases.evaluation_alerts import (
    ALERT_POLICY_DIGEST_SCHEMA,
    PostgresEvaluationAlertWriter,
    _EvaluationSource,
    alert_evidence,
    alert_policy_content,
    alert_policy_digest,
    evaluation_context_ref,
)
from gasha.cases.postgres_timeline import _deserialize, _verified_history
from gasha.cases.timeline import (
    CaseCommand,
    CaseEvent,
    CaseOperation,
    CaseReason,
    VerifiedEvaluation,
    advance_case,
)
from gasha.decision.audit import audit_record
from gasha.domain.models import FraudDecision
from gasha.orchestration import ShadowEvaluationRecord
from gasha.postgres import Connection, Cursor
from gasha.postgres_evaluations import (
    AlertIntentPolicy,
    _persist_alert_intent,
    _verify_alert_policy_provenance,
    canonical_alert_intent,
)
from gasha.security.access import TrustedPrincipal, tenant_audit_ref

# Fixed, versioned synthetic retry policy; changing it requires a ledger migration.
MAX_ATTEMPTS = 3


@dataclass(frozen=True, slots=True)
class AlertClaim:
    tenant_id: str
    event_id: UUID
    token: UUID


class AlertLeaseLost(RuntimeError):
    """No effect may commit under a stale delivery fence."""


def _validated_scoring_record(
    row: Mapping[str, object], claim: AlertClaim, configuration: AlertIntentPolicy,
) -> ShadowEvaluationRecord:
    """Same typed canonical validation for legacy and restricted delivery reads."""
    tenant = configuration.tenant_id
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
        or alert_evidence(tenant, record, configuration.policy) is None
    ):
        raise ValueError("invalid canonical scoring evidence")
    return record


def validate_claimed_evidence(
    row: Mapping[str, object], claim: AlertClaim, configuration: AlertIntentPolicy,
) -> ShadowEvaluationRecord:
    """Verify the fenced SQL result, not a caller assertion of validation."""
    record = _validated_scoring_record(row, claim, configuration)
    intent, qualified = canonical_alert_intent(record, configuration)
    installation_ref = row["installation_ref"]
    if (
        claim.tenant_id != configuration.tenant_id
        or not qualified
        or row["intent_json"] != intent
        or row["digest_schema"] != ALERT_POLICY_DIGEST_SCHEMA
        or row["policy_content"] != alert_policy_content(configuration.policy)
        or not isinstance(installation_ref, str)
        or len(installation_ref) != 64
        or any(char not in "0123456789abcdef" for char in installation_ref)
    ):
        raise ValueError("invalid claimed alert intent or installed policy")
    return record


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
        # Pool checkout/reset can change a connection after construction.
        # In autocommit, restricted SQL effects would commit before the final
        # external verifier check, making the promised rollback impossible.
        if getattr(self._connection, "autocommit", None) is not False:
            raise ValueError("alert worker requires non-autocommit connection")
        principal = self._credential()
        if getattr(self._connection, "autocommit", None) is not False:
            raise ValueError("alert worker requires non-autocommit connection")
        writer = PostgresEvaluationAlertWriter(
            self._configuration.tenant_id, self._configuration.policy, principal,
        )
        writer.require_current_principal()
        return writer

    def read_claimed_evidence(self, claim: AlertClaim) -> ShadowEvaluationRecord:
        """Restricted input adapter for a future atomic writer, not delivery authority.

        Holds the fenced row lock in the caller-owned transaction. No commit,
        effect writes or runtime activation; on error roll back the connection.
        """
        try:
            writer = self._writer()
            if type(claim) is not AlertClaim or claim.tenant_id != writer.tenant_id:
                raise ValueError("alert claim outside worker tenant")
            policy = writer.policy
            with self._connection.cursor() as cursor:
                cursor.execute(
                    "SELECT * FROM shadow_read_claimed_alert(%s,%s,%s,%s,%s)",
                    (str(claim.event_id), str(claim.token), policy.policy_id,
                     policy.version, alert_policy_digest(policy)),
                )
                row = cursor.fetchone()
                if row is None:
                    raise AlertLeaseLost("missing claimed evidence")
                record = validate_claimed_evidence(row, claim, self._configuration)
            if self._writer().principal != writer.principal:
                raise ValueError("worker credential changed during evidence read")
            return record
        except Exception:
            self._connection.rollback()
            raise

    def read_claimed_delivery(
        self, claim: AlertClaim,
    ) -> tuple[ShadowEvaluationRecord, tuple[CaseEvent, ...]]:
        """Read canonical inputs and verified selected history on one transaction.

        The group, case, and delivery locks remain held. This is not permission
        to acknowledge delivery, and the result must never be reused after
        ending this transaction.
        """
        try:
            writer = self._writer()
            record = self.read_claimed_evidence(claim)
            if self._writer().principal != writer.principal:
                raise ValueError("worker credential changed before case selection")
            policy = writer.policy
            with self._connection.cursor() as cursor:
                cursor.execute(
                    "SELECT * FROM shadow_read_claimed_case_history(%s,%s,%s,%s,%s)",
                    (str(claim.event_id), str(claim.token), policy.policy_id,
                     policy.version, alert_policy_digest(policy)),
                )
                rows = cursor.fetchall()
            history: tuple[CaseEvent, ...] = ()
            if rows:
                case_id = UUID(str(rows[0]["case_id"]))
                history = _verified_history(
                    rows, tenant_id=writer.tenant_id, case_id=case_id,
                )
                if history[-1].operation not in {
                    CaseOperation.CREATE, CaseOperation.TRIAGE, CaseOperation.ASSIGN,
                }:
                    raise ValueError("selected case is not open")
            if self._writer().principal != writer.principal:
                raise ValueError("worker credential changed during case selection")
            return record, history
        except Exception:
            self._connection.rollback()
            raise

    def materialize_restricted(self, claim: AlertClaim) -> UUID:
        """Atomic restricted effect adapter; no runtime wiring or grants.

        The installed SQL operation derives the case and effects from the
        live fence and protected actor binding. Typed validation and external
        credential rechecks run on this same dedicated connection. The
        verifier and database are not a distributed atomic transaction.
        """
        try:
            # PG16 has no transaction_timeout. This dedicated worker applies
            # bounded lock, statement and idle-in-transaction limits before
            # entering the restricted case/alert effect path. These ceilings
            # do not make an external verifier and DB commit atomic.
            # Verify the external principal BEFORE opening a transaction;
            # callbacks that change a pooled connection's mode must fail
            # before any SQL effects or transaction-local settings.
            writer = self._writer()
            with self._connection.cursor() as cursor:
                cursor.execute("SET LOCAL statement_timeout = '15000ms'", ())
                cursor.execute("SET LOCAL lock_timeout = '5000ms'", ())
                cursor.execute(
                    "SET LOCAL idle_in_transaction_session_timeout = '20000ms'", (),
                )
            record, history = self.read_claimed_delivery(claim)
            if self._writer().principal != writer.principal:
                raise ValueError("worker credential changed before delivery")
            policy = writer.policy
            with self._connection.cursor() as cursor:
                cursor.execute(
                    "SELECT * FROM shadow_complete_claimed_alert(%s,%s,%s,%s,%s,%s,%s)",
                    (str(claim.event_id), str(claim.token), policy.policy_id,
                     policy.version, alert_policy_digest(policy),
                     writer.principal.audit_actor,
                     sha256(writer.principal.credential_ref.encode()).hexdigest()),
                )
                row = cursor.fetchone()
                if row is None:
                    raise AlertLeaseLost("missing restricted delivery result")
                case_id = UUID(str(row["selected_case_id"]))
                if history:
                    if case_id != history[0].case_id or row["created_case"] is not None:
                        raise ValueError("restricted case selection changed")
                else:
                    root = _deserialize(row["created_case"])
                    _, expected = advance_case(
                        (),
                        CaseCommand(
                            tenant_id=writer.tenant_id, case_id=case_id,
                            source_event_id=claim.event_id,
                            operation=CaseOperation.CREATE, expected_revision=0,
                            idempotency_key=claim.event_id.hex,
                            reason_code=CaseReason.SOURCE_EVALUATION,
                        ),
                        principal=writer.principal,
                        source=_EvaluationSource(VerifiedEvaluation(
                            writer.tenant_id, claim.event_id, evaluation_context_ref(record),
                        )),
                        at=root.recorded_at,
                    )
                    if root != expected:
                        raise ValueError("restricted case creation differs from canonical kernel")
                # Force the deferred effect check before the final external
                # verifier check; absent guard installation also fails closed.
                cursor.execute("SET CONSTRAINTS shadow_delivery_commit_evidence IMMEDIATE", ())
            if self._writer().principal != writer.principal:
                raise ValueError("worker credential changed during restricted delivery")
            self._connection.commit()
            return case_id
        except Exception:
            self._connection.rollback()
            raise

    @staticmethod
    def _audit_terminal(
        cursor: Cursor, writer: PostgresEvaluationAlertWriter, event_id: str, category: str,
    ) -> None:
        # Correlate to the intent identity without trusting a potentially poison
        # payload or retaining exception text. Context identifies the pinned policy.
        event_ref = sha256(json.dumps(
            ["gasha-alert-v1", writer.tenant_id, event_id], separators=(",", ":"),
        ).encode()).hexdigest()
        cursor.execute(
            """INSERT INTO security_audit_events (
                   occurred_at, action, result, actor_ref, tenant_ref,
                   reason, attempt_ref, event_ref, context_ref
               ) VALUES (clock_timestamp(), %s, %s, %s, %s, %s, %s, %s, %s)""",
            ("alert.dead_letter", "allowed", writer.principal.audit_actor,
             tenant_audit_ref(writer.tenant_id), category, uuid4().hex,
             event_ref, alert_policy_digest(writer.policy)),
        )

    def _reap_final_lease(
        self, cursor: Cursor, writer: PostgresEvaluationAlertWriter,
    ) -> None:
        """Retire at most one expired final lease per poll; never re-claim it."""
        policy = writer.policy
        cursor.execute(
            """WITH candidate AS (
                 SELECT d.tenant_id, d.event_id FROM shadow_alert_delivery d
                 JOIN shadow_alert_intents i USING (tenant_id, event_id)
                 WHERE d.tenant_id = %s AND i.qualified AND d.state = 'pending'
                   AND i.intent_json->>'policy_id' = %s
                   AND i.intent_json->>'policy_version' = %s
                   AND i.intent_json->>'policy_digest' = %s
                   AND d.attempts = %s AND d.leased_until <= clock_timestamp()
                 ORDER BY d.leased_until, d.event_id
                 LIMIT 1 FOR UPDATE OF d SKIP LOCKED
               )
               UPDATE shadow_alert_delivery d
               SET state = 'dead_letter', failure_category = 'lease_expired',
                   lease_token = NULL, leased_until = NULL
               FROM candidate c
               WHERE d.tenant_id = c.tenant_id AND d.event_id = c.event_id
               RETURNING d.event_id""",
            (writer.tenant_id, policy.policy_id, policy.version,
             alert_policy_digest(policy), MAX_ATTEMPTS),
        )
        row = cursor.fetchone()
        if row is not None:
            self._audit_terminal(cursor, writer, str(row["event_id"]), "lease_expired")

    def record_failure(self, claim: AlertClaim) -> None:
        """After a rolled-back effect, release a live fence with bounded backoff.

        The final failed attempt commits its redacted audit and DLQ state together.
        A caller must never pass exception messages or mark a stale claim failed.
        If the verifier/database is unavailable the lease remains recoverable.
        """
        writer = self._writer()
        if type(claim) is not AlertClaim or claim.tenant_id != writer.tenant_id:
            raise ValueError("alert claim outside worker tenant")
        policy = writer.policy
        try:
            with self._connection.cursor() as cursor:
                cursor.execute("SHOW transaction_isolation", ())
                if cursor.fetchone() != {"transaction_isolation": "read committed"}:
                    raise ValueError("alert worker requires read committed isolation")
                cursor.execute(
                    """UPDATE shadow_alert_delivery d
                       SET state = CASE WHEN d.attempts = %s THEN 'dead_letter'
                                        ELSE 'pending' END,
                           failure_category = 'materialization_failed',
                           available_at = clock_timestamp() +
                               power(2, d.attempts) * interval '1 second',
                           lease_token = NULL, leased_until = NULL
                       FROM shadow_alert_intents i
                       WHERE d.tenant_id = i.tenant_id AND d.event_id = i.event_id
                         AND d.tenant_id = %s AND d.event_id = %s AND d.lease_token = %s
                         AND d.state = 'pending' AND d.leased_until > clock_timestamp()
                         AND d.attempts BETWEEN 1 AND %s AND i.qualified
                         AND i.intent_json->>'policy_id' = %s
                         AND i.intent_json->>'policy_version' = %s
                         AND i.intent_json->>'policy_digest' = %s
                       RETURNING d.state""",
                    (MAX_ATTEMPTS, writer.tenant_id, str(claim.event_id), str(claim.token),
                     MAX_ATTEMPTS, policy.policy_id, policy.version, alert_policy_digest(policy)),
                )
                row = cursor.fetchone()
                if row is None:
                    raise AlertLeaseLost("delivery fence lost before failure recording")
                if row["state"] == "dead_letter":
                    self._audit_terminal(
                        cursor, writer, str(claim.event_id), "materialization_failed",
                    )
            if self._writer().principal != writer.principal:
                raise ValueError("worker credential changed during failure recording")
            self._connection.commit()
        except Exception:
            self._connection.rollback()
            raise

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
                self._reap_final_lease(cursor, writer)
                cursor.execute(
                    """WITH candidate AS (
                         SELECT d.tenant_id, d.event_id
                         FROM shadow_alert_delivery d
                         JOIN shadow_alert_intents i USING (tenant_id, event_id)
                         WHERE d.tenant_id = %s AND i.qualified AND d.state = 'pending'
                           AND i.intent_json->>'policy_id' = %s
                           AND i.intent_json->>'policy_version' = %s
                           AND i.intent_json->>'policy_digest' = %s
                           AND d.attempts < %s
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
                     MAX_ATTEMPTS, str(token), self._lease_seconds),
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
                record = _validated_scoring_record(row, claim, self._configuration)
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
