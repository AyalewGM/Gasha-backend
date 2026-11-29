"""#47 first implementation slice: real PostgreSQL scoring/intent boundary.

Disposable fictional data only. No worker activation, Bank KPI or payment action.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier
from time import monotonic

import pytest
import test_postgres_evaluation_alerts as alerts

from gasha.cases.evaluation_alerts import alert_group_ref
from gasha.cases.shadow_alert_worker import AlertLeaseLost, PostgresShadowAlertWorker
from gasha.domain.models import DecisionAction
from gasha.orchestration import ShadowOrchestrator
from gasha.postgres_evaluations import AlertIntentPolicy, PostgresEvaluationPersistence

pytestmark = pytest.mark.skipif(not alerts.DSN, reason="GASHA_TEST_POSTGRES_DSN not set")
schema = alerts.schema
installation = alerts.installation


@pytest.fixture
def outbox(installation):
    with alerts.connect(installation) as db:
        db.execute((alerts.MIGRATIONS / "020_shadow_alert_intents.sql").read_text())
        db.execute((alerts.MIGRATIONS / "021_shadow_alert_leases.sql").read_text())
    return installation


def score(outbox, sample, tenant="tenant-a", policy=alerts.ALERT_POLICY):
    with alerts.connect(outbox) as db:
        db.execute("SET statement_timeout = '5s'")
        db.commit()
        return ShadowOrchestrator(
            {sample.tenant_id: alerts.POLICY},
            persistence=PostgresEvaluationPersistence(
                db, tenant_ids=(tenant,),
                intent_policy=AlertIntentPolicy(tenant, policy),
            ),
        ).evaluate(sample)


def count(db, table):
    return db.execute(f"SELECT count(*) AS n FROM {table}").fetchone()["n"]


def test_committed_score_and_pending_replay_during_real_case_group_lock(outbox):
    sample = alerts.event()
    reference = ShadowOrchestrator({sample.tenant_id: alerts.POLICY})
    reference.evaluate(sample)
    record = reference.evaluations.get(sample.tenant_id, sample.event_id)
    assert record is not None
    group = alert_group_ref(record, alerts.ALERT_POLICY.version)
    with alerts.connect(outbox) as blocker:
        blocker.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (group,))
        with ThreadPoolExecutor(max_workers=2) as pool:
            start = monotonic()
            first = pool.submit(score, outbox, sample).result(timeout=8)
            elapsed = (monotonic() - start) * 1000
            replay = pool.submit(score, outbox, sample).result(timeout=8)
            assert first == replay
            assert first.effective_action is DecisionAction.NO_ACTION_SHADOW
        with alerts.connect(outbox) as check:
            for table in (
                "fraud_decision_audit", "shadow_evaluations",
                "evaluation_alert_policy_provenance", "shadow_alert_intents",
                "shadow_alert_delivery",
            ):
                assert count(check, table) == 1
            assert count(check, "evaluation_alerts") == 0
            assert count(check, "analyst_case_events") == 0
            intent = check.execute("SELECT intent_json, qualified FROM shadow_alert_intents").fetchone()
            assert intent["qualified"] is True
            assert intent["intent_json"]["group_ref"] == group
            assert intent["intent_json"]["enforcement_activated"] is False
            assert check.execute(
                "SELECT state FROM shadow_alert_delivery"
            ).fetchone()["state"] == "pending"
        print(f"synthetic_only=true committed_score_ms={elapsed:.3f} bank_kpi_approved=false")


def test_downstream_audit_failure_does_not_block_scoring_but_scoring_audit_does(outbox):
    from psycopg.errors import CheckViolation

    with alerts.connect(outbox) as db:
        db.execute("ALTER TABLE security_audit_events ADD CHECK (action <> 'alert.generate') NOT VALID")
    result = score(outbox, alerts.event())
    assert result.effective_action is DecisionAction.NO_ACTION_SHADOW
    with alerts.connect(outbox) as db:
        db.execute("ALTER TABLE fraud_decision_audit ADD CHECK (false) NOT VALID")
    with pytest.raises(CheckViolation):
        score(outbox, alerts.event())
    with alerts.connect(outbox) as check:
        for table in ("fraud_decision_audit", "shadow_evaluations", "shadow_alert_intents",
                      "shadow_alert_delivery"):
            assert count(check, table) == 1
        assert count(check, "evaluation_alerts") == 0


def test_no_alert_is_explicit_and_foreign_tenant_is_denied(outbox):
    sample = alerts.event(score=0.1)
    assert score(outbox, sample) == score(outbox, sample)
    with pytest.raises(PermissionError):
        score(outbox, alerts.event("tenant-b"))
    with alerts.connect(outbox) as check:
        assert count(check, "shadow_evaluations") == 1
        assert check.execute(
            "SELECT state FROM shadow_alert_delivery"
        ).fetchone()["state"] == "no_alert"
        assert check.execute(
            "SELECT qualified FROM shadow_alert_intents"
        ).fetchone()["qualified"] is False


def test_legacy_evaluation_is_not_backfilled_and_intent_is_immutable(outbox):
    from psycopg.errors import RaiseException

    legacy = alerts.event()
    alerts.evaluate(outbox, legacy)
    with pytest.raises(ValueError, match="invalid or missing alert intent"):
        score(outbox, legacy)
    sample = alerts.event()
    score(outbox, sample)
    with pytest.raises(RaiseException, match="immutable"), alerts.connect(outbox) as db:
        db.execute("UPDATE shadow_alert_intents SET qualified = false")
    with alerts.connect(outbox) as check:
        assert count(check, "shadow_alert_intents") == 1
        assert count(check, "shadow_evaluations") == 2


def worker(db, tenant="tenant-a", credential=None, policy=alerts.ALERT_POLICY):
    identity = alerts.principal(tenant=tenant)
    return PostgresShadowAlertWorker(
        db, AlertIntentPolicy(tenant, policy),
        credential or (lambda: identity),
    )


def test_independent_worker_claim_recover_and_deduplicate(outbox):
    first, second, no_alert = alerts.event(), alerts.event(), alerts.event(score=0.1)
    for sample in (first, second, no_alert):
        score(outbox, sample)

    with alerts.connect(outbox) as db:
        abandoned = worker(db).claim()
        assert abandoned is not None
    # Simulate a dead process whose committed claim outlived its connection.
    with alerts.connect(outbox) as db:
        db.execute(
            "UPDATE shadow_alert_delivery SET leased_until = clock_timestamp() - interval '1s'"
            " WHERE lease_token = %s", (abandoned.token,),
        )
    with alerts.connect(outbox) as db:
        materializer = worker(db)
        replacement = materializer.claim()
        assert replacement is not None
        with pytest.raises(AlertLeaseLost):
            materializer.materialize(abandoned)
        materializer.materialize(replacement)
        next_claim = materializer.claim()
        assert next_claim is not None
        materializer.materialize(next_claim)
        assert materializer.claim() is None
        with pytest.raises(AlertLeaseLost):
            materializer.materialize(replacement)
    with alerts.connect(outbox) as db:
        assert count(db, "evaluation_alerts") == 2
        assert count(db, "analyst_case_events") == 1
        assert count(db, "shadow_evaluations") == 3
        assert db.execute(
            "SELECT count(*) AS n FROM security_audit_events WHERE action = 'alert.generate'"
        ).fetchone()["n"] == 2
        assert db.execute(
            "SELECT count(*) AS n FROM shadow_alert_delivery WHERE state = 'delivered'"
        ).fetchone()["n"] == 2
    assert score(outbox, first).effective_action is DecisionAction.NO_ACTION_SHADOW


def test_worker_audit_failure_rolls_back_effect_but_preserves_score(outbox):
    from psycopg.errors import CheckViolation

    sample = alerts.event()
    score(outbox, sample)
    with alerts.connect(outbox) as db:
        db.execute("ALTER TABLE security_audit_events ADD CHECK (action <> 'alert.generate') NOT VALID")
    with alerts.connect(outbox) as db:
        materializer = worker(db)
        claim = materializer.claim()
        assert claim is not None
        with pytest.raises(CheckViolation):
            materializer.materialize(claim)
    with alerts.connect(outbox) as db:
        assert count(db, "shadow_evaluations") == 1
        assert count(db, "shadow_alert_intents") == 1
        assert count(db, "evaluation_alerts") == count(db, "analyst_case_events") == 0
        assert db.execute("SELECT state FROM shadow_alert_delivery").fetchone()["state"] == "pending"
    assert score(outbox, sample).effective_action is DecisionAction.NO_ACTION_SHADOW


def test_worker_foreign_credential_cannot_claim(outbox):
    from gasha.security.access import AuthorizationRejected

    score(outbox, alerts.event())
    with alerts.connect(outbox) as db, pytest.raises(AuthorizationRejected):
        worker(db, credential=lambda: alerts.principal(tenant="tenant-b")).claim()
    with alerts.connect(outbox) as db:
        assert db.execute("SELECT attempts FROM shadow_alert_delivery").fetchone()["attempts"] == 0
        assert count(db, "evaluation_alerts") == 0


def test_worker_rejects_repeatable_read_without_effect(outbox):
    from psycopg import IsolationLevel

    score(outbox, alerts.event())
    with alerts.connect(outbox) as db:
        baseline_audit = count(db, "security_audit_events")
        db.commit()
        db.isolation_level = IsolationLevel.REPEATABLE_READ
        with pytest.raises(ValueError, match="read committed"):
            worker(db).claim()
        db.isolation_level = IsolationLevel.READ_COMMITTED
        claim = worker(db).claim()
        assert claim is not None
        db.isolation_level = IsolationLevel.REPEATABLE_READ
        with pytest.raises(ValueError, match="read committed"):
            worker(db).materialize(claim)
    with alerts.connect(outbox) as check:
        row = check.execute("SELECT state, attempts FROM shadow_alert_delivery").fetchone()
        assert row == {"state": "pending", "attempts": 1}
        assert count(check, "evaluation_alerts") == count(check, "analyst_case_events") == 0
        assert count(check, "security_audit_events") == baseline_audit


@pytest.mark.parametrize("failure", ["revoked", "unavailable", "changed_identity"])
def test_claim_reverifies_after_update_and_rolls_back_on_authority_loss(outbox, failure):
    from gasha.security.access import CredentialRejected

    score(outbox, alerts.event())
    identity = alerts.principal()
    calls = 0
    with alerts.connect(outbox) as db:
        def credential():
            nonlocal calls
            calls += 1
            if calls == 1:
                return identity
            # Deterministically inject authority loss after the claim's SQL,
            # before commit; the same transaction sees its tentative lease.
            row = db.execute("SELECT attempts, lease_token FROM shadow_alert_delivery").fetchone()
            assert row["attempts"] == 1 and row["lease_token"] is not None
            if failure == "revoked":
                raise CredentialRejected("revoked synthetic credential")
            if failure == "unavailable":
                raise RuntimeError("synthetic verifier unavailable")
            return replace(identity, subject="changed-synthetic-subject")

        expected = {
            "revoked": CredentialRejected,
            "unavailable": RuntimeError,
            "changed_identity": ValueError,
        }[failure]
        with pytest.raises(expected):
            worker(db, credential=credential).claim()
        assert calls == 2
    with alerts.connect(outbox) as check:
        row = check.execute(
            "SELECT state, attempts, lease_token, leased_until FROM shadow_alert_delivery"
        ).fetchone()
        assert row == {
            "state": "pending", "attempts": 0, "lease_token": None, "leased_until": None,
        }
        assert count(check, "evaluation_alerts") == count(check, "analyst_case_events") == 0
        assert count(check, "shadow_evaluations") == 1


def test_concurrent_workers_materialize_same_group_once(outbox):
    for sample in (alerts.event(), alerts.event()):
        score(outbox, sample)
    both_claimed = Barrier(2, timeout=10)

    def drain_one():
        with alerts.connect(outbox) as db:
            db.execute("SET statement_timeout = '10s'")
            db.commit()
            materializer = worker(db)
            claim = materializer.claim()
            assert claim is not None
            both_claimed.wait()
            materializer.materialize(claim)
            return claim.event_id

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(drain_one) for _ in range(2)]
        assert len({future.result(timeout=20) for future in futures}) == 2
    # A subsequent alert in the same group must also attach successfully.
    score(outbox, alerts.event())
    with alerts.connect(outbox) as db:
        materializer = worker(db)
        claim = materializer.claim()
        assert claim is not None
        materializer.materialize(claim)
        assert materializer.claim() is None
        assert count(db, "evaluation_alerts") == 3
        assert count(db, "analyst_case_events") == 1
        assert db.execute(
            "SELECT count(DISTINCT case_id) AS n FROM evaluation_alerts"
        ).fetchone()["n"] == 1
        assert db.execute(
            "SELECT count(*) AS n FROM shadow_alert_delivery WHERE state = 'delivered'"
        ).fetchone()["n"] == 3


def test_worker_routes_mixed_installed_policy_versions_after_restart(outbox):
    next_policy = replace(alerts.ALERT_POLICY, version="synthetic-alerts-v2")
    alerts.install_policy(outbox, next_policy)
    older, newer = alerts.event(), alerts.event()
    score(outbox, older)
    score(outbox, newer, policy=next_policy)

    with alerts.connect(outbox) as db:
        new_worker = worker(db, policy=next_policy)
        claim = new_worker.claim()
        assert claim is not None and claim.event_id == newer.event_id
        new_worker.materialize(claim)
        assert new_worker.claim() is None
        old_row = db.execute(
            "SELECT state, attempts FROM shadow_alert_delivery WHERE event_id = %s",
            (older.event_id,),
        ).fetchone()
        assert old_row == {"state": "pending", "attempts": 0}
    # A separately authorized worker pinned to the old installation drains it.
    with alerts.connect(outbox) as db:
        old_worker = worker(db)
        claim = old_worker.claim()
        assert claim is not None and claim.event_id == older.event_id
        old_worker.materialize(claim)
        assert old_worker.claim() is None
        assert count(db, "evaluation_alerts") == 2
        assert db.execute(
            "SELECT count(*) AS n FROM shadow_alert_delivery WHERE state = 'delivered'"
        ).fetchone()["n"] == 2


def test_poison_intent_bounded_backoff_and_audited_dlq(outbox):
    from psycopg.errors import CheckViolation

    sample = alerts.event()
    score(outbox, sample)
    with alerts.connect(outbox) as db:
        db.execute("ALTER TABLE evaluation_alerts ADD CHECK (false) NOT VALID")
    for attempt in range(1, 4):
        with alerts.connect(outbox) as db:
            materializer = worker(db)
            claim = materializer.claim()
            assert claim is not None and claim.event_id == sample.event_id
            with pytest.raises(CheckViolation):
                materializer.materialize(claim)
            materializer.record_failure(claim)
            with pytest.raises(AlertLeaseLost):
                materializer.record_failure(claim)
            assert materializer.claim() is None
            row = db.execute(
                "SELECT state, attempts, failure_category, lease_token FROM shadow_alert_delivery"
            ).fetchone()
            assert row == {
                "state": "pending" if attempt < 3 else "dead_letter",
                "attempts": attempt, "failure_category": "materialization_failed",
                "lease_token": None,
            }
            if attempt < 3:
                # Deterministic virtual passage of the backoff deadline.
                db.execute("UPDATE shadow_alert_delivery SET available_at = clock_timestamp()")
    with alerts.connect(outbox) as db:
        assert count(db, "evaluation_alerts") == count(db, "analyst_case_events") == 0
        assert count(db, "shadow_evaluations") == count(db, "shadow_alert_intents") == 1
        assert db.execute(
            "SELECT action, reason FROM security_audit_events WHERE action = 'alert.dead_letter'"
        ).fetchall() == [{"action": "alert.dead_letter", "reason": "materialization_failed"}]
    assert score(outbox, sample).effective_action is DecisionAction.NO_ACTION_SHADOW
    # Another decision must still commit despite the poison terminal intent.
    assert score(outbox, alerts.event()).effective_action is DecisionAction.NO_ACTION_SHADOW


def test_expired_final_lease_is_not_reclaimed_and_dlq_audit_is_atomic(outbox):
    from psycopg.errors import CheckViolation

    sample = alerts.event()
    score(outbox, sample)
    for attempt in range(1, 4):
        with alerts.connect(outbox) as db:
            claim = worker(db).claim()
            assert claim is not None
            db.execute(
                "UPDATE shadow_alert_delivery SET leased_until = clock_timestamp() - interval '1s'"
                " WHERE lease_token = %s", (claim.token,),
            )
    with alerts.connect(outbox) as db:
        db.execute(
            "ALTER TABLE security_audit_events ADD CONSTRAINT deny_dlq"
            " CHECK (action <> 'alert.dead_letter') NOT VALID"
        )
    with alerts.connect(outbox) as db:
        materializer = worker(db)
        with pytest.raises(CheckViolation):
            materializer.claim()
        row = db.execute(
            "SELECT state, attempts, lease_token FROM shadow_alert_delivery"
        ).fetchone()
        assert row == {"state": "pending", "attempts": 3, "lease_token": claim.token}
        db.execute("ALTER TABLE security_audit_events DROP CONSTRAINT deny_dlq")
    assert score(outbox, sample).effective_action is DecisionAction.NO_ACTION_SHADOW
    with alerts.connect(outbox) as db:
        materializer = worker(db)
        assert materializer.claim() is None
        with pytest.raises(AlertLeaseLost):
            materializer.materialize(claim)
        with pytest.raises(AlertLeaseLost):
            materializer.record_failure(claim)
        assert materializer.claim() is None
        row = db.execute(
            "SELECT state, attempts, failure_category, lease_token FROM shadow_alert_delivery"
        ).fetchone()
        assert row == {
            "state": "dead_letter", "attempts": 3,
            "failure_category": "lease_expired", "lease_token": None,
        }
        assert db.execute(
            "SELECT reason FROM security_audit_events WHERE action = 'alert.dead_letter'"
        ).fetchall() == [{"reason": "lease_expired"}]
        assert count(db, "evaluation_alerts") == count(db, "analyst_case_events") == 0


@pytest.mark.parametrize("failure", ["revoked", "unavailable", "changed_identity"])
def test_materializer_final_authority_loss_rolls_back_effect_and_ack(outbox, failure):
    from gasha.security.access import CredentialRejected

    sample = alerts.event()
    score(outbox, sample)
    identity = alerts.principal()
    with alerts.connect(outbox) as db:
        claim = worker(db).claim()
        assert claim is not None
        before = count(db, "security_audit_events")
        db.commit()
        calls = 0

        def credential():
            nonlocal calls
            calls += 1
            if calls == 1:
                return identity
            assert count(db, "evaluation_alerts") == count(db, "analyst_case_events") == 1
            assert db.execute(
                "SELECT state FROM shadow_alert_delivery"
            ).fetchone()["state"] == "delivered"
            if failure == "revoked":
                raise CredentialRejected("revoked synthetic credential")
            if failure == "unavailable":
                raise RuntimeError("synthetic verifier unavailable")
            return replace(identity, subject="changed-synthetic-subject")

        expected = {
            "revoked": CredentialRejected,
            "unavailable": RuntimeError,
            "changed_identity": ValueError,
        }[failure]
        with pytest.raises(expected):
            worker(db, credential=credential).materialize(claim)
        assert calls == 2
        row = db.execute(
            "SELECT state, attempts, lease_token FROM shadow_alert_delivery"
        ).fetchone()
        assert row == {"state": "pending", "attempts": 1, "lease_token": claim.token}
        assert count(db, "evaluation_alerts") == count(db, "analyst_case_events") == 0
        assert count(db, "security_audit_events") == before
        for table in (
            "fraud_decision_audit", "shadow_evaluations",
            "evaluation_alert_policy_provenance", "shadow_alert_intents",
        ):
            assert count(db, table) == 1
        db.commit()
        worker(db).materialize(claim)
        assert worker(db).claim() is None
        assert count(db, "evaluation_alerts") == count(db, "analyst_case_events") == 1
        assert db.execute(
            "SELECT count(*) AS n FROM security_audit_events WHERE action = 'alert.generate'"
        ).fetchone()["n"] == 1


@pytest.mark.parametrize("failure", ["revoked", "unavailable", "changed_identity"])
@pytest.mark.parametrize("terminal_path", ["record_failure", "reap"])
def test_terminal_authority_loss_preserves_fence_and_scoring(outbox, failure, terminal_path):
    from gasha.security.access import CredentialRejected

    sample = alerts.event()
    score(outbox, sample)
    identity = alerts.principal()
    for attempt in range(1, 4):
        with alerts.connect(outbox) as db:
            claim = worker(db).claim()
            assert claim is not None and claim.event_id == sample.event_id
            if attempt < 3 or terminal_path == "reap":
                db.execute(
                    "UPDATE shadow_alert_delivery"
                    " SET leased_until = clock_timestamp() - interval '1s'"
                    " WHERE lease_token = %s", (claim.token,),
                )
    # Reap and next claim share a transaction. Both must roll back on
    # final authority loss, not just the dead-letter effect.
    second = alerts.event() if terminal_path == "reap" else None
    if second is not None:
        score(outbox, second)
    with alerts.connect(outbox) as db:
        query = (
            "SELECT * FROM shadow_alert_delivery ORDER BY event_id"
        )
        before = db.execute(query).fetchall()
        audit_before = count(db, "security_audit_events")
        db.commit()
        calls = 0

        def credential():
            nonlocal calls
            calls += 1
            if calls == 1:
                return identity
            terminal = db.execute(
                "SELECT state, attempts, lease_token FROM shadow_alert_delivery"
                " WHERE event_id = %s", (sample.event_id,),
            ).fetchone()
            assert terminal == {
                "state": "dead_letter", "attempts": 3, "lease_token": None,
            }
            assert count(db, "security_audit_events") == audit_before + 1
            if second is not None:
                candidate = db.execute(
                    "SELECT attempts, lease_token FROM shadow_alert_delivery"
                    " WHERE event_id = %s", (second.event_id,),
                ).fetchone()
                assert candidate["attempts"] == 1
                assert candidate["lease_token"] is not None
            if failure == "revoked":
                raise CredentialRejected("revoked synthetic credential")
            if failure == "unavailable":
                raise RuntimeError("synthetic verifier unavailable")
            return replace(identity, subject="changed-synthetic-subject")

        expected = {
            "revoked": CredentialRejected,
            "unavailable": RuntimeError,
            "changed_identity": ValueError,
        }[failure]
        with pytest.raises(expected):
            materializer = worker(db, credential=credential)
            if terminal_path == "reap":
                materializer.claim()
            else:
                materializer.record_failure(claim)
        assert calls == 2
        assert db.execute(query).fetchall() == before
        assert count(db, "security_audit_events") == audit_before
        expected_count = 2 if second is not None else 1
        for table in (
            "fraud_decision_audit", "shadow_evaluations",
            "evaluation_alert_policy_provenance", "shadow_alert_intents",
        ):
            assert count(db, table) == expected_count
        assert count(db, "evaluation_alerts") == count(db, "analyst_case_events") == 0
        db.commit()

        materializer = worker(db)
        if second is not None:
            next_claim = materializer.claim()
            assert next_claim is not None and next_claim.event_id == second.event_id
            materializer.materialize(next_claim)
        else:
            materializer.record_failure(claim)
        assert materializer.claim() is None
        with pytest.raises(AlertLeaseLost):
            materializer.record_failure(claim)
        assert db.execute(
            "SELECT state, failure_category FROM shadow_alert_delivery WHERE event_id = %s",
            (sample.event_id,),
        ).fetchone() == {
            "state": "dead_letter",
            "failure_category": (
                "lease_expired" if second is not None else "materialization_failed"
            ),
        }
        assert db.execute(
            "SELECT count(*) AS n FROM security_audit_events WHERE action = 'alert.dead_letter'"
        ).fetchone()["n"] == 1
        assert count(db, "evaluation_alerts") == (1 if second is not None else 0)
    assert score(outbox, sample).effective_action is DecisionAction.NO_ACTION_SHADOW
