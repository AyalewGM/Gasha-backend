"""#47 first implementation slice: real PostgreSQL scoring/intent boundary.

Disposable fictional data only. No worker activation, Bank KPI or payment action.
"""
from concurrent.futures import ThreadPoolExecutor
from time import monotonic

import pytest
import test_postgres_evaluation_alerts as alerts

from gasha.cases.evaluation_alerts import alert_group_ref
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
    return installation


def score(outbox, sample, tenant="tenant-a"):
    with alerts.connect(outbox) as db:
        db.execute("SET statement_timeout = '5s'")
        db.commit()
        return ShadowOrchestrator(
            {sample.tenant_id: alerts.POLICY},
            persistence=PostgresEvaluationPersistence(
                db, tenant_ids=(tenant,),
                intent_policy=AlertIntentPolicy(tenant, alerts.ALERT_POLICY),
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
    with pytest.raises(RaiseException, match="immutable"):
        with alerts.connect(outbox) as db:
            db.execute("UPDATE shadow_alert_intents SET qualified = false")
    with alerts.connect(outbox) as check:
        assert count(check, "shadow_alert_intents") == 1
        assert count(check, "shadow_evaluations") == 2
