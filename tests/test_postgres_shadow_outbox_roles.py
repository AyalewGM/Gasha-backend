"""Synthetic direct-SQL proof for the optional outbox-only role foundation."""
from uuid import uuid4

import pytest
import test_postgres_shadow_alert_intents as intents

pytestmark = pytest.mark.skipif(not intents.alerts.DSN, reason="GASHA_TEST_POSTGRES_DSN not set")
schema = intents.schema
installation = intents.installation
outbox = intents.outbox


@pytest.fixture
def restricted_outbox(outbox, request):
    import psycopg
    from psycopg import sql
    from psycopg.rows import dict_row

    a, b = intents.alerts.event(), intents.alerts.event(tenant="tenant-b")
    intents.score(outbox, a)
    intents.score(outbox, b, tenant="tenant-b")
    suffix = uuid4().hex[:12]
    roles = {
        "score_a": (f"gasha_score_a_{suffix}", "tenant-a", "scorer"),
        "work_a": (f"gasha_work_a_{suffix}", "tenant-a", "materializer"),
        "work_b": (f"gasha_work_b_{suffix}", "tenant-b", "materializer"),
        "peer_a": (f"gasha_peer_a_{suffix}", "tenant-a", "materializer"),
    }
    if getattr(request, "param", False):
        # PostgreSQL treats these as distinct logins, while a regrole text
        # cast reparses the uppercase name as the lowercase identifier.
        roles["work_a"] = (f"Gasha_Work_{suffix}", "tenant-a", "materializer")
        roles["work_b"] = (f"gasha_work_{suffix}", "tenant-b", "materializer")
        roles["score_a"] = (f"Gasha_Score_{suffix}", "tenant-a", "scorer")
        roles["score_b"] = (f"gasha_score_{suffix}", "tenant-b", "scorer")
    password = uuid4().hex
    created = []

    def connect(key):
        conn = psycopg.connect(
            intents.alerts.DSN, user=roles[key][0], password=password,
            autocommit=True, row_factory=dict_row,
        )
        try:
            conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(outbox)))
            return conn
        except BaseException:
            conn.close()
            raise

    with intents.alerts.connect(outbox) as admin:
        admin.execute(
            (intents.alerts.MIGRATIONS.parent / "shadow_outbox_roles.sql").read_text()
        )
        admin.commit()
    try:
        with psycopg.connect(intents.alerts.DSN, autocommit=True) as admin:
            for role, _, _ in roles.values():
                admin.execute(sql.SQL(
                    "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                    "NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD {}"
                ).format(sql.Identifier(role), sql.Literal(password)))
                created.append(role)
        with intents.alerts.connect(outbox) as admin:
            for role, tenant, lane in roles.values():
                ident = sql.Identifier(role)
                admin.execute(
                    """INSERT INTO shadow_outbox_role_bindings (role_oid, tenant_id, lane)
                       SELECT oid, %s, %s FROM pg_roles WHERE rolname = %s""",
                    (tenant, lane, role),
                )
                admin.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(
                    sql.Identifier(outbox), ident,
                ))
                admin.execute(sql.SQL(
                    "GRANT SELECT ON shadow_outbox_role_bindings, "
                    "shadow_alert_intents TO {}"
                ).format(ident))
                admin.execute(sql.SQL(
                    "GRANT SELECT (tenant_id, event_id, state, attempts, available_at, "
                    "leased_until, delivered_at, failure_category) "
                    "ON shadow_alert_delivery TO {}"
                ).format(ident))
                if lane == "scorer":
                    admin.execute(sql.SQL(
                        "GRANT INSERT ON shadow_alert_intents TO {}"
                    ).format(ident))
                    admin.execute(sql.SQL(
                        "GRANT INSERT (tenant_id, event_id, state) "
                        "ON shadow_alert_delivery TO {}"
                    ).format(ident))
            admin.commit()
        yield outbox, connect, roles
    finally:
        # Optional materializer lifecycle guard requires committed login
        # fencing before binding retirement. All test sessions are closed.
        with psycopg.connect(intents.alerts.DSN, autocommit=True) as admin:
            for role in created:
                admin.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(role)))
        with intents.alerts.connect(outbox) as admin:
            admin.execute("DELETE FROM shadow_outbox_role_bindings")
        with psycopg.connect(intents.alerts.DSN, autocommit=True) as admin:
            for role in created:
                ident = sql.Identifier(role)
                admin.execute(sql.SQL("DROP OWNED BY {}").format(ident))
                admin.execute(sql.SQL("DROP ROLE {}").format(ident))


@pytest.mark.parametrize(
    ("key", "tenant", "foreign"),
    [("score_a", "tenant-a", "tenant-b"), ("work_a", "tenant-a", "tenant-b"),
     ("work_b", "tenant-b", "tenant-a")],
)
def test_outbox_login_reads_only_bound_tenant(restricted_outbox, key, tenant, foreign):
    from psycopg import sql
    from psycopg.errors import InsufficientPrivilege

    _, connect, roles = restricted_outbox
    with connect(key) as db:
        assert db.execute("SELECT current_user AS role").fetchone()["role"] == roles[key][0]
        assert db.execute(
            "SELECT tenant_id FROM shadow_outbox_role_bindings"
        ).fetchall() == [{"tenant_id": tenant}]
        for table in ("shadow_alert_intents", "shadow_alert_delivery"):
            query = sql.SQL("SELECT tenant_id FROM {}").format(sql.Identifier(table))
            assert db.execute(query).fetchall() == [{"tenant_id": tenant}]
            db.execute("SELECT set_config('gasha.tenant_id', %s, false)", (foreign,))
            assert db.execute(query).fetchall() == [{"tenant_id": tenant}]
            db.execute("SET row_security = off")
            with pytest.raises(InsufficientPrivilege):
                db.execute(query)
            db.execute("RESET row_security")
        other_role = roles["work_b" if key != "work_b" else "work_a"][0]
        with pytest.raises(InsufficientPrivilege):
            db.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(other_role)))
        with pytest.raises(InsufficientPrivilege):
            db.execute("DELETE FROM shadow_outbox_role_bindings")


@pytest.mark.parametrize("restricted_outbox", [True], indirect=True)
def test_case_colliding_logins_read_insert_and_reuse(restricted_outbox):
    from psycopg import sql
    from psycopg.errors import InsufficientPrivilege

    schema_name, connect, roles = restricted_outbox
    with intents.alerts.connect(schema_name) as admin:
        parents = {
            row["tenant_id"]: row["event_id"]
            for row in admin.execute("SELECT tenant_id, event_id FROM shadow_alert_intents")
        }
        before = admin.execute(
            "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
        ).fetchall()
        audit_before = intents.count(admin, "security_audit_events")
    # Isolate the RLS insert policy from the earlier same-transaction
    # guard, using only the disposable schema owner (as in the existing
    # qualification-policy regression). Restore even on assertion failure.
    with intents.alerts.connect(schema_name) as admin:
        admin.execute(
            "ALTER TABLE shadow_alert_delivery DISABLE TRIGGER "
            "shadow_alert_delivery_initial_only"
        )
    try:
        for lane in ("score", "work"):
            for suffix, other in (("a", "b"), ("b", "a")):
                key, foreign_key = f"{lane}_{suffix}", f"{lane}_{other}"
                role, tenant, _ = roles[key]
                foreign_role, foreign, _ = roles[foreign_key]
                with connect(key) as db:
                    assert db.execute("SELECT session_user AS login").fetchone()["login"] == role
                    for table in (
                        "shadow_outbox_role_bindings", "shadow_alert_intents", "shadow_alert_delivery",
                    ):
                        query = sql.SQL("SELECT tenant_id FROM {}").format(sql.Identifier(table))
                        assert db.execute(query).fetchall() == [{"tenant_id": tenant}]
                        db.execute("SELECT set_config('gasha.tenant_id', %s, false)", (foreign,))
                        assert db.execute(query).fetchall() == [{"tenant_id": tenant}]
                    with pytest.raises(InsufficientPrivilege):
                        db.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(foreign_role)))
                    with pytest.raises(InsufficientPrivilege):
                        db.execute(
                            "INSERT INTO shadow_alert_delivery (tenant_id, event_id, state) "
                            "VALUES (%s, %s, 'pending')",
                            (foreign, parents[foreign]),
                        )
    finally:
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(
                "ALTER TABLE shadow_alert_delivery ENABLE TRIGGER "
                "shadow_alert_delivery_initial_only"
            )
    with connect("work_a") as worker:
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(
                "DELETE FROM shadow_outbox_role_bindings "
                "WHERE role_oid = (SELECT oid FROM pg_roles WHERE rolname = %s)",
                (roles["work_a"][0],),
            )
        assert worker.execute("SELECT tenant_id FROM shadow_alert_delivery").fetchall() == []
        assert worker.execute("SELECT tenant_id FROM shadow_outbox_role_bindings").fetchall() == []
    with intents.alerts.connect(schema_name) as admin:
        assert admin.execute(
            "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
        ).fetchall() == before
        assert intents.count(admin, "security_audit_events") == audit_before
        assert intents.count(admin, "evaluation_alerts") == 0
        assert intents.count(admin, "analyst_case_events") == 0


def test_outbox_lane_privileges_and_cross_tenant_mutation(restricted_outbox):
    from psycopg.errors import InsufficientPrivilege

    schema_name, connect, _ = restricted_outbox
    with connect("score_a") as scorer:
        with pytest.raises(InsufficientPrivilege):
            scorer.execute("UPDATE shadow_alert_delivery SET attempts = 1")
        with pytest.raises(InsufficientPrivilege):
            scorer.execute("DELETE FROM shadow_alert_intents")
    with connect("work_a") as worker:
        with pytest.raises(InsufficientPrivilege):
            worker.execute(
                "UPDATE shadow_alert_delivery SET available_at = available_at "
                "WHERE tenant_id = 'tenant-a'"
            )
        with pytest.raises(InsufficientPrivilege):
            worker.execute(
                "UPDATE shadow_alert_delivery SET attempts = 1 WHERE tenant_id = 'tenant-b'"
            )
        with pytest.raises(InsufficientPrivilege):
            worker.execute("UPDATE shadow_alert_delivery SET tenant_id = 'tenant-b'")
        with pytest.raises(InsufficientPrivilege):
            worker.execute("UPDATE shadow_alert_intents SET qualified = false")
        with pytest.raises(InsufficientPrivilege):
            worker.execute(
                "INSERT INTO shadow_alert_delivery (tenant_id, event_id, state) "
                "SELECT tenant_id, event_id, state FROM shadow_alert_delivery"
            )
        with pytest.raises(InsufficientPrivilege):
            worker.execute("DELETE FROM shadow_alert_delivery")
    with intents.alerts.connect(schema_name) as admin:
        assert admin.execute(
            "SELECT tenant_id, attempts FROM shadow_alert_delivery ORDER BY tenant_id"
        ).fetchall() == [
            {"tenant_id": "tenant-a", "attempts": 0},
            {"tenant_id": "tenant-b", "attempts": 0},
        ]


def test_outbox_binding_and_grant_revocation_on_reused_login(restricted_outbox):
    from psycopg import sql
    from psycopg.errors import InsufficientPrivilege

    schema_name, connect, roles = restricted_outbox
    with connect("work_a") as worker:
        assert worker.execute("SELECT tenant_id FROM shadow_alert_delivery").fetchall() == [
            {"tenant_id": "tenant-a"}
        ]
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(
                "DELETE FROM shadow_outbox_role_bindings "
                "WHERE role_oid = (SELECT oid FROM pg_roles WHERE rolname = %s)",
                (roles["work_a"][0],),
            )
        assert worker.execute("SELECT tenant_id FROM shadow_alert_delivery").fetchall() == []
        with pytest.raises(InsufficientPrivilege):
            worker.execute("UPDATE shadow_alert_delivery SET attempts = 1")
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(sql.SQL(
                "REVOKE SELECT (tenant_id) ON shadow_alert_delivery FROM {}"
            ).format(sql.Identifier(roles["work_a"][0])))
        with pytest.raises(InsufficientPrivilege):
            worker.execute("SELECT tenant_id FROM shadow_alert_delivery")


def test_no_raw_delivery_transition_even_if_column_grant_regresses(restricted_outbox):
    from psycopg import sql

    schema_name, connect, roles = restricted_outbox
    with intents.alerts.connect(schema_name) as admin:
        # Deliberately restore the former experimental grant: RLS must still
        # deny the transition, independently of the corrected grant recipe.
        admin.execute(sql.SQL(
            "GRANT UPDATE (state, delivered_at, attempts, lease_token, leased_until) "
            "ON shadow_alert_delivery TO {}"
        ).format(sql.Identifier(roles["work_a"][0])))
        before = admin.execute(
            "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
        ).fetchall()
    with connect("work_a") as worker:
        assert worker.execute(
            "UPDATE shadow_alert_delivery SET state = 'delivered', "
            "delivered_at = clock_timestamp(), lease_token = NULL, leased_until = NULL"
        ).rowcount == 0
        assert worker.execute(
            "UPDATE shadow_alert_delivery SET attempts = 1"
        ).rowcount == 0
    with intents.alerts.connect(schema_name) as admin:
        assert admin.execute(
            "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
        ).fetchall() == before
        assert intents.count(admin, "evaluation_alerts") == 0
        assert intents.count(admin, "analyst_case_events") == 0


def test_initial_delivery_policy_matches_immutable_qualification(restricted_outbox):
    from psycopg.errors import InsufficientPrivilege

    schema_name, connect, _ = restricted_outbox
    unqualified = intents.alerts.event(score=0.1)
    intents.score(schema_name, unqualified)
    with intents.alerts.connect(schema_name) as admin:
        # Isolate RLS from the independent same-transaction creation trigger.
        # Only the disposable schema owner disables it; runtime logins cannot.
        # Existing parent evidence remains intact and the trigger is restored.
        admin.execute(
            "ALTER TABLE shadow_alert_delivery DISABLE TRIGGER "
            "shadow_alert_delivery_initial_only"
        )
        admin.execute("DELETE FROM shadow_alert_delivery")
        parents = admin.execute(
            "SELECT tenant_id, event_id, qualified FROM shadow_alert_intents "
            "ORDER BY tenant_id, qualified"
        ).fetchall()
        before = admin.execute(
            "SELECT * FROM shadow_evaluations ORDER BY tenant_id, event_id"
        ).fetchall()
    qualified_a = next(
        p["event_id"] for p in parents if p["tenant_id"] == "tenant-a" and p["qualified"]
    )
    qualified_b = next(p["event_id"] for p in parents if p["tenant_id"] == "tenant-b")
    insert = (
        "INSERT INTO shadow_alert_delivery (tenant_id, event_id, state) VALUES (%s, %s, %s)"
    )
    try:
        with connect("score_a") as scorer:
            for state in ("delivered", "dead_letter", "no_alert"):
                with pytest.raises(InsufficientPrivilege):
                    scorer.execute(insert, ("tenant-a", qualified_a, state))
            with pytest.raises(InsufficientPrivilege):
                scorer.execute(insert, ("tenant-a", unqualified.event_id, "pending"))
            with pytest.raises(InsufficientPrivilege):
                scorer.execute(insert, ("tenant-b", qualified_b, "pending"))
            scorer.execute(insert, ("tenant-a", qualified_a, "pending"))
            scorer.execute(insert, ("tenant-a", unqualified.event_id, "no_alert"))
        with intents.alerts.connect(schema_name) as admin:
            assert admin.execute(
                "SELECT state, attempts FROM shadow_alert_delivery ORDER BY state"
            ).fetchall() == [
                {"state": "no_alert", "attempts": 0},
                {"state": "pending", "attempts": 0},
            ]
            assert admin.execute(
                "SELECT * FROM shadow_evaluations ORDER BY tenant_id, event_id"
            ).fetchall() == before
    finally:
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(
                "ALTER TABLE shadow_alert_delivery ENABLE TRIGGER "
                "shadow_alert_delivery_initial_only"
            )

@pytest.fixture
def claim_outbox(restricted_outbox):
    schema_name, connect, roles = restricted_outbox
    with intents.alerts.connect(schema_name) as admin:
        admin.execute(
            (intents.alerts.MIGRATIONS.parent / "shadow_outbox_claim.sql").read_text()
        )
        admin.commit()
    return schema_name, connect, roles


CLAIM_SQL = "SELECT * FROM shadow_claim_alert(%s, %s, %s, %s)"


def grant_claim(schema_name, role):
    from psycopg import sql

    with intents.alerts.connect(schema_name) as admin:
        admin.execute(sql.SQL(
            "GRANT EXECUTE ON FUNCTION shadow_claim_alert(text,text,text,integer) TO {}"
        ).format(sql.Identifier(role)))


def claim_args():
    from gasha.cases.evaluation_alerts import alert_policy_digest

    policy = intents.alerts.ALERT_POLICY
    return (policy.policy_id, policy.version, alert_policy_digest(policy), 30)


def test_claim_default_deny_and_misgranted_scorer(claim_outbox):
    from psycopg.errors import InsufficientPrivilege

    schema_name, connect, roles = claim_outbox
    with intents.alerts.connect(schema_name) as admin:
        before = admin.execute("SELECT * FROM shadow_alert_delivery ORDER BY tenant_id").fetchall()
    with connect("work_a") as worker, pytest.raises(InsufficientPrivilege):
        worker.execute(CLAIM_SQL, claim_args())
    grant_claim(schema_name, roles["score_a"][0])
    with connect("score_a") as scorer, pytest.raises(InsufficientPrivilege):
        scorer.execute(CLAIM_SQL, claim_args())
    with intents.alerts.connect(schema_name) as admin:
        assert admin.execute(
            "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
        ).fetchall() == before


@pytest.mark.parametrize("restricted_outbox", [False, True], indirect=True)
def test_claim_pinned_policy_and_session_tenant(claim_outbox):
    from psycopg.errors import InvalidParameterValue

    schema_name, connect, roles = claim_outbox
    grant_claim(schema_name, roles["work_a"][0])
    grant_claim(schema_name, roles["work_b"][0])
    with intents.alerts.connect(schema_name) as admin:
        evidence = {
            table: admin.execute(f"SELECT * FROM {table} ORDER BY tenant_id, event_id").fetchall()
            for table in (
                "shadow_evaluations", "fraud_decision_audit",
                "evaluation_alert_policy_provenance", "shadow_alert_intents",
            )
        }
        audit_before = intents.count(admin, "security_audit_events")
        a, b = admin.execute(
            "SELECT event_id FROM shadow_alert_delivery ORDER BY tenant_id"
        ).fetchall()
    args = claim_args()
    with connect("work_a") as worker:
        worker.execute("SELECT set_config('gasha.tenant_id', 'tenant-b', false)")
        assert worker.execute(CLAIM_SQL, (*args[:2], "0" * 64, 30)).fetchall() == []
        with pytest.raises(InvalidParameterValue):
            worker.execute(CLAIM_SQL, (*args[:3], 301))
        first = worker.execute(CLAIM_SQL, args).fetchone()
        assert first["event_id"] == a["event_id"]
        assert first["lease_token"] is not None
        assert worker.execute(CLAIM_SQL, args).fetchall() == []
    with connect("work_b") as worker:
        second = worker.execute(CLAIM_SQL, args).fetchone()
        assert second["event_id"] == b["event_id"]
        assert second["lease_token"] != first["lease_token"]
    with intents.alerts.connect(schema_name) as admin:
        assert admin.execute(
            "SELECT state, attempts FROM shadow_alert_delivery ORDER BY tenant_id"
        ).fetchall() == [{"state": "pending", "attempts": 1}] * 2
        for table, rows in evidence.items():
            assert admin.execute(
                f"SELECT * FROM {table} ORDER BY tenant_id, event_id"
            ).fetchall() == rows
        assert intents.count(admin, "security_audit_events") == audit_before
        assert intents.count(admin, "evaluation_alerts") == 0
        assert intents.count(admin, "analyst_case_events") == 0


def test_claim_recovery_cap_and_revocation(claim_outbox):
    from psycopg.errors import InsufficientPrivilege

    schema_name, connect, roles = claim_outbox
    grant_claim(schema_name, roles["work_a"][0])
    with connect("work_a") as worker:
        tokens = set()
        for attempt in range(1, 4):
            claim = worker.execute(CLAIM_SQL, claim_args()).fetchone()
            assert claim["lease_token"] not in tokens
            tokens.add(claim["lease_token"])
            with intents.alerts.connect(schema_name) as admin:
                assert admin.execute(
                    "SELECT attempts FROM shadow_alert_delivery WHERE tenant_id = 'tenant-a'"
                ).fetchone()["attempts"] == attempt
                admin.execute(
                    "UPDATE shadow_alert_delivery SET leased_until = clock_timestamp() - interval '1s'"
                    " WHERE tenant_id = 'tenant-a'"
                )
        assert worker.execute(CLAIM_SQL, claim_args()).fetchall() == []
        with intents.alerts.connect(schema_name) as admin:
            before = admin.execute("SELECT * FROM shadow_alert_delivery ORDER BY tenant_id").fetchall()
            admin.execute(
                "DELETE FROM shadow_outbox_role_bindings WHERE role_oid = %s::regrole::oid",
                (roles["work_a"][0],),
            )
        with pytest.raises(InsufficientPrivilege):
            worker.execute(CLAIM_SQL, claim_args())
    with intents.alerts.connect(schema_name) as admin:
        assert admin.execute(
            "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
        ).fetchall() == before
        assert intents.count(admin, "evaluation_alerts") == 0
        assert intents.count(admin, "analyst_case_events") == 0


RETRY_SQL = "SELECT shadow_retry_alert(%s, %s, %s, %s, %s)"


def grant_retry(schema_name, role):
    from psycopg import sql

    with intents.alerts.connect(schema_name) as admin:
        admin.execute(sql.SQL(
            "GRANT EXECUTE ON FUNCTION shadow_retry_alert(uuid,uuid,text,text,text) TO {}"
        ).format(sql.Identifier(role)))


def retry_args(claim):
    return (claim["event_id"], claim["lease_token"], *claim_args()[:3])


def test_retry_fence_backoff_and_final_attempt_denied(claim_outbox):
    from psycopg.errors import InsufficientPrivilege, ObjectNotInPrerequisiteState

    schema_name, connect, roles = claim_outbox
    for key in ("work_a", "work_b"):
        grant_claim(schema_name, roles[key][0])
    with connect("work_a") as worker:
        first = worker.execute(CLAIM_SQL, claim_args()).fetchone()
        with pytest.raises(InsufficientPrivilege):
            worker.execute(RETRY_SQL, retry_args(first))
    for key in ("work_a", "work_b", "score_a"):
        grant_retry(schema_name, roles[key][0])
    with connect("score_a") as scorer, pytest.raises(InsufficientPrivilege):
        scorer.execute(RETRY_SQL, retry_args(first))
    with connect("work_b") as foreign, pytest.raises(ObjectNotInPrerequisiteState):
        foreign.execute(RETRY_SQL, retry_args(first))
    with intents.alerts.connect(schema_name) as admin:
        evidence = {
            table: admin.execute(f"SELECT * FROM {table} ORDER BY tenant_id, event_id").fetchall()
            for table in (
                "shadow_evaluations", "fraud_decision_audit",
                "evaluation_alert_policy_provenance", "shadow_alert_intents",
            )
        }
        audit_before = intents.count(admin, "security_audit_events")
    with connect("work_a") as worker:
        with pytest.raises(ObjectNotInPrerequisiteState):
            worker.execute(RETRY_SQL, (first["event_id"], uuid4(), *claim_args()[:3]))
        worker.execute(RETRY_SQL, retry_args(first))
        with pytest.raises(ObjectNotInPrerequisiteState):
            worker.execute(RETRY_SQL, retry_args(first))
        assert worker.execute(CLAIM_SQL, claim_args()).fetchall() == []
        for expected_attempt in (1, 2):
            with intents.alerts.connect(schema_name) as admin:
                row = admin.execute(
                    "SELECT state, attempts, lease_token, failure_category,"
                    " available_at > clock_timestamp() AS delayed"
                    " FROM shadow_alert_delivery WHERE tenant_id = 'tenant-a'"
                ).fetchone()
                assert row == {
                    "state": "pending", "attempts": expected_attempt, "lease_token": None,
                    "failure_category": "materialization_failed", "delayed": True,
                }
                admin.execute(
                    "UPDATE shadow_alert_delivery SET available_at = clock_timestamp()"
                    " WHERE tenant_id = 'tenant-a'"
                )
            next_claim = worker.execute(CLAIM_SQL, claim_args()).fetchone()
            assert next_claim["lease_token"] != first["lease_token"]
            if expected_attempt == 1:
                worker.execute(RETRY_SQL, retry_args(next_claim))
            else:
                with pytest.raises(ObjectNotInPrerequisiteState):
                    worker.execute(RETRY_SQL, retry_args(next_claim))
        with intents.alerts.connect(schema_name) as admin:
            assert admin.execute(
                "SELECT state, attempts, lease_token FROM shadow_alert_delivery"
                " WHERE tenant_id = 'tenant-a'"
            ).fetchone() == {
                "state": "pending", "attempts": 3, "lease_token": next_claim["lease_token"],
            }
            assert admin.execute(
                "SELECT attempts FROM shadow_alert_delivery WHERE tenant_id = 'tenant-b'"
            ).fetchone()["attempts"] == 0
            for table, rows in evidence.items():
                assert admin.execute(
                    f"SELECT * FROM {table} ORDER BY tenant_id, event_id"
                ).fetchall() == rows
            assert intents.count(admin, "security_audit_events") == audit_before
            assert intents.count(admin, "evaluation_alerts") == 0
            assert intents.count(admin, "analyst_case_events") == 0


def test_retry_requires_current_claim_owner_even_with_disclosed_token(claim_outbox):
    from psycopg.errors import InsufficientPrivilege, ObjectNotInPrerequisiteState

    schema_name, connect, roles = claim_outbox
    for key in ("work_a", "peer_a"):
        grant_claim(schema_name, roles[key][0])
        grant_retry(schema_name, roles[key][0])
    with connect("work_a") as owner, connect("peer_a") as peer:
        first = owner.execute(CLAIM_SQL, claim_args()).fetchone()
        assert first is not None
        for connection in (owner, peer):
            for column in ("lease_token", "lease_owner_binding_id"):
                with pytest.raises(InsufficientPrivilege):
                    connection.execute(f"SELECT {column} FROM shadow_alert_delivery")
        tables = (
            "shadow_evaluations", "fraud_decision_audit",
            "evaluation_alert_policy_provenance", "shadow_alert_intents",
        )
        with intents.alerts.connect(schema_name) as admin:
            before = admin.execute(
                "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
            ).fetchall()
            evidence = {
                table: admin.execute(
                    f"SELECT * FROM {table} ORDER BY tenant_id, event_id"
                ).fetchall()
                for table in tables
            }
            audit = intents.count(admin, "security_audit_events")
        # Simulate a leaked fence: a same-tenant peer still has no authority.
        with pytest.raises(ObjectNotInPrerequisiteState):
            peer.execute(RETRY_SQL, retry_args(first))
        with intents.alerts.connect(schema_name) as admin:
            assert admin.execute(
                "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
            ).fetchall() == before
            admin.execute(
                "DELETE FROM shadow_outbox_role_bindings WHERE role_oid = %s::regrole::oid",
                (roles["work_a"][0],),
            )
        with pytest.raises(InsufficientPrivilege):
            owner.execute(RETRY_SQL, retry_args(first))
        # Rebinding the same login must not resurrect its revoked claim.
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(
                "INSERT INTO shadow_outbox_role_bindings (role_oid, tenant_id, lane)"
                " VALUES (%s::regrole::oid, 'tenant-a', 'materializer')",
                (roles["work_a"][0],),
            )
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(RETRY_SQL, retry_args(first))
        with intents.alerts.connect(schema_name) as admin:
            assert admin.execute(
                "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
            ).fetchall() == before
            admin.execute(
                "UPDATE shadow_alert_delivery SET leased_until = clock_timestamp() - interval '1s'"
                " WHERE tenant_id = 'tenant-a'"
            )
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(RETRY_SQL, retry_args(first))
        # Expiry recovery is a new claim, not permission to reuse the old fence.
        second = peer.execute(CLAIM_SQL, claim_args()).fetchone()
        assert second["event_id"] == first["event_id"]
        assert second["lease_token"] != first["lease_token"]
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(RETRY_SQL, retry_args(second))
        peer.execute(RETRY_SQL, retry_args(second))
        with intents.alerts.connect(schema_name) as admin:
            assert admin.execute(
                "SELECT attempts, lease_token, lease_owner_binding_id, state "
                "FROM shadow_alert_delivery WHERE tenant_id = 'tenant-a'"
            ).fetchone() == {
                "attempts": 2, "lease_token": None, "lease_owner_binding_id": None,
                "state": "pending",
            }
            for table, rows in evidence.items():
                assert admin.execute(
                    f"SELECT * FROM {table} ORDER BY tenant_id, event_id"
                ).fetchall() == rows
            assert intents.count(admin, "security_audit_events") == audit
            assert intents.count(admin, "evaluation_alerts") == 0
            assert intents.count(admin, "analyst_case_events") == 0


FINAL_SQL = "SELECT shadow_fail_final_alert(%s, %s, %s, %s, %s)"


def grant_final(schema_name, role):
    from psycopg import sql

    with intents.alerts.connect(schema_name) as admin:
        admin.execute(sql.SQL(
            "GRANT EXECUTE ON FUNCTION shadow_fail_final_alert(uuid,uuid,text,text,text) TO {}"
        ).format(sql.Identifier(role)))


def test_final_live_owner_failure_atomic_audit_and_immutable_evidence(claim_outbox):
    from hashlib import sha256

    from psycopg import Rollback
    from psycopg.errors import (
        CheckViolation,
        InsufficientPrivilege,
        ObjectNotInPrerequisiteState,
    )

    schema_name, connect, roles = claim_outbox
    grant_claim(schema_name, roles["work_a"][0])
    tables = (
        "shadow_evaluations", "fraud_decision_audit",
        "evaluation_alert_policy_provenance", "shadow_alert_intents",
    )
    with connect("work_a") as owner:
        first = owner.execute(CLAIM_SQL, claim_args()).fetchone()
        with pytest.raises(InsufficientPrivilege):
            owner.execute(FINAL_SQL, retry_args(first))
        for key in ("work_a", "peer_a", "work_b", "score_a"):
            grant_final(schema_name, roles[key][0])
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(FINAL_SQL, retry_args(first))
        for _ in range(2):
            with intents.alerts.connect(schema_name) as admin:
                admin.execute(
                    "UPDATE shadow_alert_delivery SET leased_until = clock_timestamp() - interval '1s'"
                    " WHERE tenant_id = 'tenant-a'"
                )
            final = owner.execute(CLAIM_SQL, claim_args()).fetchone()
        assert final["event_id"] == first["event_id"]
        with intents.alerts.connect(schema_name) as admin:
            before = admin.execute(
                "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
            ).fetchall()
            evidence = {
                table: admin.execute(
                    f"SELECT * FROM {table} ORDER BY tenant_id, event_id"
                ).fetchall()
                for table in tables
            }
            audit_before = intents.count(admin, "security_audit_events")
        for key in ("peer_a", "work_b"):
            with connect(key) as peer, pytest.raises(ObjectNotInPrerequisiteState):
                peer.execute(FINAL_SQL, retry_args(final))
        with connect("score_a") as scorer, pytest.raises(InsufficientPrivilege):
            scorer.execute(FINAL_SQL, retry_args(final))
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(FINAL_SQL, retry_args(first))
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(FINAL_SQL, (*retry_args(final)[:-1], "0" * 64))
        with intents.alerts.connect(schema_name) as admin:
            assert admin.execute(
                "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
            ).fetchall() == before
            admin.execute(
                "ALTER TABLE security_audit_events ADD CONSTRAINT fail_terminal_audit"
                " CHECK (action <> 'alert.dead_letter') NOT VALID"
            )
        with pytest.raises(CheckViolation):
            owner.execute(FINAL_SQL, retry_args(final))
        with intents.alerts.connect(schema_name) as admin:
            assert admin.execute(
                "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
            ).fetchall() == before
            assert intents.count(admin, "security_audit_events") == audit_before
            admin.execute(
                "ALTER TABLE security_audit_events DROP CONSTRAINT fail_terminal_audit"
            )
        with owner.transaction():
            owner.execute(FINAL_SQL, retry_args(final))
            raise Rollback
        with intents.alerts.connect(schema_name) as admin:
            assert admin.execute(
                "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
            ).fetchall() == before
            assert intents.count(admin, "security_audit_events") == audit_before
        owner.execute(FINAL_SQL, retry_args(final))
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(FINAL_SQL, retry_args(final))
        assert owner.execute(CLAIM_SQL, claim_args()).fetchall() == []
        with intents.alerts.connect(schema_name) as admin:
            rows = admin.execute(
                "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
            ).fetchall()
            assert rows[1] == before[1]
            assert rows[0] == {
                **before[0], "state": "dead_letter",
                "failure_category": "materialization_failed",
                "lease_token": None, "lease_owner_binding_id": None,
                "leased_until": None,
            }
            assert intents.count(admin, "security_audit_events") == audit_before + 1
            audit = admin.execute(
                "SELECT * FROM security_audit_events WHERE action = 'alert.dead_letter'"
            ).fetchone()
            assert audit["result"] == "allowed"
            assert audit["tenant_ref"] == sha256(b"tenant-a").hexdigest()
            assert audit["context_ref"] == claim_args()[2]
            assert audit["reason"] == "materialization_failed"
            binding_id = before[0]["lease_owner_binding_id"]
            actor_ref = sha256(
                f'["gasha-db-binding-v1", "{binding_id}"]'.encode()
            ).hexdigest()
            assert audit["actor_ref"] == actor_ref
            assert len(audit["event_ref"]) == 64
            issued = admin.execute(
                "SELECT * FROM shadow_outbox_binding_history WHERE binding_id = %s",
                (binding_id,),
            ).fetchone()
            assert issued["lifecycle"] == "issued"
            assert issued["service_login"] == roles["work_a"][0]
            assert issued["tenant_id"] == "tenant-a"
            assert issued["lane"] == "materializer"
            assert issued["actor_ref"] == actor_ref
            for table, old_rows in evidence.items():
                assert admin.execute(
                    f"SELECT * FROM {table} ORDER BY tenant_id, event_id"
                ).fetchall() == old_rows
            assert intents.count(admin, "evaluation_alerts") == 0
            assert intents.count(admin, "analyst_case_events") == 0

        # Audit attribution survives revoke/rebind; the successor must not
        # inherit the old actor reference or be able to relabel the history.
        with pytest.raises(InsufficientPrivilege):
            owner.execute("SELECT * FROM shadow_outbox_binding_history")
        with pytest.raises(InsufficientPrivilege):
            owner.execute("DELETE FROM shadow_outbox_binding_history")
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(
                "DELETE FROM shadow_outbox_role_bindings WHERE binding_id = %s",
                (binding_id,),
            )
            admin.execute(
                "INSERT INTO shadow_outbox_role_bindings (role_oid, tenant_id, lane)"
                " VALUES (%s::regrole::oid, 'tenant-a', 'materializer')",
                (roles["work_a"][0],),
            )
            history = admin.execute(
                "SELECT * FROM shadow_outbox_binding_history WHERE role_oid = %s"
                " ORDER BY recorded_at, lifecycle",
                (issued["role_oid"],),
            ).fetchall()
            assert len(history) == 3
            assert history[0] == issued
            assert history[1] == {
                **issued, "lifecycle": "retired", "recorded_at": history[1]["recorded_at"],
            }
            assert history[1]["recorded_at"] >= issued["recorded_at"]
            assert history[2]["lifecycle"] == "issued"
            assert history[2]["binding_id"] != binding_id
            assert history[2]["actor_ref"] != actor_ref
            assert admin.execute(
                "SELECT * FROM security_audit_events WHERE action = 'alert.dead_letter'"
            ).fetchone() == audit
        for statement in (
            "UPDATE shadow_outbox_binding_history SET service_login = 'forged'",
            "DELETE FROM shadow_outbox_binding_history",
            "TRUNCATE shadow_outbox_binding_history",
            "TRUNCATE shadow_outbox_role_bindings",
        ):
            with (
                intents.alerts.connect(schema_name) as admin,
                pytest.raises(InsufficientPrivilege),
            ):
                admin.execute(statement)
        # A rollback of revocation must also roll back its history event.
        with intents.alerts.connect(schema_name) as admin:
            with admin.transaction():
                admin.execute(
                    "DELETE FROM shadow_outbox_role_bindings WHERE binding_id = %s",
                    (history[2]["binding_id"],),
                )
                raise Rollback
            assert admin.execute(
                "SELECT * FROM shadow_outbox_binding_history WHERE role_oid = %s"
                " ORDER BY recorded_at, lifecycle",
                (issued["role_oid"],),
            ).fetchall() == history
            assert admin.execute(
                "SELECT binding_id FROM shadow_outbox_role_bindings WHERE role_oid = %s",
                (issued["role_oid"],),
            ).fetchone()["binding_id"] == history[2]["binding_id"]

REAP_SQL = "SELECT shadow_reap_final_alert(%s, %s, %s, %s)"


def test_expired_final_recovery_requires_separate_authority_and_audit(claim_outbox):
    from hashlib import sha256

    from psycopg import Rollback, sql
    from psycopg.errors import (
        CheckViolation,
        InsufficientPrivilege,
        ObjectNotInPrerequisiteState,
    )

    schema_name, connect, roles = claim_outbox
    grant_claim(schema_name, roles["work_a"][0])
    tables = (
        "shadow_evaluations", "fraud_decision_audit",
        "evaluation_alert_policy_provenance", "shadow_alert_intents",
    )
    with connect("work_a") as owner, connect("peer_a") as peer:
        first = owner.execute(CLAIM_SQL, claim_args()).fetchone()
        args = (first["event_id"], *claim_args()[:3])
        with pytest.raises(InsufficientPrivilege):
            peer.execute(REAP_SQL, args)
        # Even explicit accidental grant to a scorer does not confer authority.
        with intents.alerts.connect(schema_name) as admin:
            for key in ("peer_a", "work_b", "score_a"):
                admin.execute(sql.SQL(
                    "GRANT EXECUTE ON FUNCTION shadow_reap_final_alert(uuid,text,text,text) TO {}"
                ).format(sql.Identifier(roles[key][0])))
            admin.execute(
                "UPDATE shadow_alert_delivery SET leased_until = clock_timestamp() - interval '1s'"
                " WHERE tenant_id = 'tenant-a'"
            )
        with pytest.raises(ObjectNotInPrerequisiteState):
            peer.execute(REAP_SQL, args)
        for attempt in (2, 3):
            assert owner.execute(CLAIM_SQL, claim_args()).fetchone()["event_id"] == args[0]
            if attempt == 2:
                with intents.alerts.connect(schema_name) as admin:
                    admin.execute(
                        "UPDATE shadow_alert_delivery"
                        " SET leased_until = clock_timestamp() - interval '1s'"
                        " WHERE tenant_id = 'tenant-a'"
                    )
        with pytest.raises(ObjectNotInPrerequisiteState):
            peer.execute(REAP_SQL, args)
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(
                "UPDATE shadow_alert_delivery SET leased_until = clock_timestamp() - interval '1s'"
                " WHERE tenant_id = 'tenant-a'"
            )
            before = admin.execute(
                "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
            ).fetchall()
            evidence = {
                table: admin.execute(
                    f"SELECT * FROM {table} ORDER BY tenant_id, event_id"
                ).fetchall()
                for table in tables
            }
            audit_before = intents.count(admin, "security_audit_events")
            actor = admin.execute(
                "SELECT binding_id FROM shadow_outbox_role_bindings WHERE role_oid = %s::regrole::oid",
                (roles["peer_a"][0],),
            ).fetchone()["binding_id"]
            admin.execute(
                "DELETE FROM shadow_outbox_role_bindings WHERE role_oid = %s::regrole::oid",
                (roles["work_a"][0],),
            )
        with connect("work_b") as foreign, pytest.raises(ObjectNotInPrerequisiteState):
            foreign.execute(REAP_SQL, args)
        with connect("score_a") as scorer, pytest.raises(InsufficientPrivilege):
            scorer.execute(REAP_SQL, args)
        with pytest.raises(ObjectNotInPrerequisiteState):
            peer.execute(REAP_SQL, (*args[:-1], "0" * 64))
        with intents.alerts.connect(schema_name) as admin:
            assert admin.execute(
                "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
            ).fetchall() == before
            admin.execute(
                "ALTER TABLE security_audit_events ADD CONSTRAINT fail_reap_audit"
                " CHECK (action <> 'alert.dead_letter') NOT VALID"
            )
        with pytest.raises(CheckViolation):
            peer.execute(REAP_SQL, args)
        with intents.alerts.connect(schema_name) as admin:
            assert admin.execute(
                "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
            ).fetchall() == before
            assert intents.count(admin, "security_audit_events") == audit_before
            admin.execute("ALTER TABLE security_audit_events DROP CONSTRAINT fail_reap_audit")
        with peer.transaction():
            peer.execute(REAP_SQL, args)
            raise Rollback
        with intents.alerts.connect(schema_name) as admin:
            assert admin.execute(
                "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
            ).fetchall() == before
            assert intents.count(admin, "security_audit_events") == audit_before
        peer.execute(REAP_SQL, args)
        with pytest.raises(ObjectNotInPrerequisiteState):
            peer.execute(REAP_SQL, args)
        with intents.alerts.connect(schema_name) as admin:
            rows = admin.execute(
                "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id"
            ).fetchall()
            assert rows[1] == before[1]
            assert rows[0] == {
                **before[0], "state": "dead_letter", "failure_category": "lease_expired",
                "lease_token": None, "lease_owner_binding_id": None, "leased_until": None,
            }
            assert intents.count(admin, "security_audit_events") == audit_before + 1
            audit = admin.execute(
                "SELECT * FROM security_audit_events WHERE action = 'alert.dead_letter'"
            ).fetchone()
            assert audit["reason"] == "lease_expired"
            assert audit["result"] == "allowed"
            assert audit["context_ref"] == args[-1]
            assert audit["actor_ref"] == sha256(
                f'["gasha-db-binding-v1", "{actor}"]'.encode()
            ).hexdigest()
            for table, old_rows in evidence.items():
                assert admin.execute(
                    f"SELECT * FROM {table} ORDER BY tenant_id, event_id"
                ).fetchall() == old_rows
            assert intents.count(admin, "evaluation_alerts") == 0
            assert intents.count(admin, "analyst_case_events") == 0


@pytest.mark.parametrize("restricted_outbox", [True], indirect=True)
@pytest.mark.parametrize("victim, other", [("work_a", "work_b"), ("work_b", "work_a")])
@pytest.mark.parametrize("terminal", ["live", "expired"])
def test_case_colliding_logins_terminal_fences_and_audit(claim_outbox, victim, other, terminal):
    from hashlib import sha256

    from psycopg import sql
    from psycopg.errors import ObjectNotInPrerequisiteState

    schema_name, connect, roles = claim_outbox
    tenant = roles[victim][1]
    canonical = (
        "shadow_evaluations", "fraud_decision_audit",
        "evaluation_alert_policy_provenance", "shadow_alert_intents",
    )

    def snapshot(admin):
        return {
            table: admin.execute(sql.SQL(
                "SELECT to_jsonb(t) AS row FROM {} t ORDER BY to_jsonb(t)"
            ).format(sql.Identifier(table))).fetchall()
            for table in (*canonical, "shadow_alert_delivery", "security_audit_events",
                          "evaluation_alerts", "analyst_case_events")
        }

    for key in (victim, other):
        role = roles[key][0]
        grant_claim(schema_name, role)
        grant_retry(schema_name, role)
        grant_final(schema_name, role)
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION shadow_reap_final_alert(uuid,text,text,text) TO {}"
            ).format(sql.Identifier(role)))
    with connect(victim) as owner, connect(other) as foreign:
        for attempt in range(1, 4):
            claim = owner.execute(CLAIM_SQL, claim_args()).fetchone()
            assert claim is not None
            if attempt < 3 or terminal == "expired":
                with intents.alerts.connect(schema_name) as admin:
                    admin.execute(
                        "UPDATE shadow_alert_delivery"
                        " SET leased_until = clock_timestamp() - interval '1s'"
                        " WHERE tenant_id = %s",
                        (tenant,),
                    )
        args = retry_args(claim)
        reap_args = (claim["event_id"], *claim_args()[:3])
        with intents.alerts.connect(schema_name) as admin:
            before = snapshot(admin)
            binding = admin.execute(
                "SELECT binding_id FROM shadow_outbox_role_bindings "
                "WHERE role_oid = (SELECT oid FROM pg_roles WHERE rolname = %s)",
                (roles[victim][0],),
            ).fetchone()["binding_id"]
        for statement, params in ((RETRY_SQL, args), (FINAL_SQL, args), (REAP_SQL, reap_args)):
            with pytest.raises(ObjectNotInPrerequisiteState):
                foreign.execute(statement, params)
        with intents.alerts.connect(schema_name) as admin:
            assert snapshot(admin) == before
        statement, params = (FINAL_SQL, args) if terminal == "live" else (REAP_SQL, reap_args)
        owner.execute(statement, params)
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(statement, params)
        with intents.alerts.connect(schema_name) as admin:
            after = snapshot(admin)
            assert all(after[t] == before[t] for t in canonical)
            assert after["evaluation_alerts"] == before["evaluation_alerts"]
            assert after["analyst_case_events"] == before["analyst_case_events"]
            assert [
                r for r in after["shadow_alert_delivery"] if r["row"]["tenant_id"] != tenant
            ] == [
                r for r in before["shadow_alert_delivery"] if r["row"]["tenant_id"] != tenant
            ]
            row = admin.execute(
                "SELECT state, attempts, lease_token FROM shadow_alert_delivery WHERE tenant_id = %s",
                (tenant,),
            ).fetchone()
            assert row == {"state": "dead_letter", "attempts": 3, "lease_token": None}
            assert len(after["security_audit_events"]) == len(before["security_audit_events"]) + 1
            audit = admin.execute(
                "SELECT * FROM security_audit_events WHERE action = 'alert.dead_letter'"
            ).fetchone()
            assert audit["tenant_ref"] == sha256(tenant.encode()).hexdigest()
            assert audit["actor_ref"] == sha256(
                f'["gasha-db-binding-v1", "{binding}"]'.encode()
            ).hexdigest()
            assert audit["reason"] == (
                "materialization_failed" if terminal == "live" else "lease_expired"
            )


READ_CLAIM_SQL = "SELECT * FROM shadow_read_claimed_alert(%s, %s, %s, %s, %s)"


def test_claimed_canonical_input_is_owner_fenced_and_read_only(claim_outbox):
    from psycopg import sql
    from psycopg.errors import InsufficientPrivilege, ObjectNotInPrerequisiteState

    schema_name, connect, roles = claim_outbox
    grant_claim(schema_name, roles["work_a"][0])
    grant_claim(schema_name, roles["work_b"][0])
    tables = (
        "shadow_alert_delivery", "shadow_evaluations", "fraud_decision_audit",
        "evaluation_alert_policy_provenance", "shadow_alert_intents",
    )
    with connect("work_a") as owner, connect("work_b") as foreign:
        first = owner.execute(CLAIM_SQL, claim_args()).fetchone()
        other = foreign.execute(CLAIM_SQL, claim_args()).fetchone()
        args = (first["event_id"], first["lease_token"], *claim_args()[:3])
        other_args = (other["event_id"], other["lease_token"], *claim_args()[:3])
        with pytest.raises(InsufficientPrivilege):
            owner.execute(READ_CLAIM_SQL, args)
        with intents.alerts.connect(schema_name) as admin:
            for role, _, _ in roles.values():
                admin.execute(sql.SQL(
                    "GRANT EXECUTE ON FUNCTION "
                    "shadow_read_claimed_alert(uuid,uuid,text,text,text) TO {}"
                ).format(sql.Identifier(role)))
            expected = admin.execute(
                """SELECT e.record_json, a.decision_json, a.signal_policy_versions_json,
                          a.evidence_json, i.intent_json, t.content_json AS policy_content,
                          p.digest_schema, p.installation_ref
                   FROM shadow_evaluations e
                   JOIN fraud_decision_audit a USING (tenant_id, event_id)
                   JOIN shadow_alert_intents i USING (tenant_id, event_id)
                   JOIN evaluation_alert_policy_provenance p USING (tenant_id, event_id)
                   JOIN tenant_alert_policy_installations t
                     ON (t.tenant_id, t.policy_id, t.policy_version) =
                        (p.tenant_id, p.policy_id, p.policy_version)
                   WHERE e.tenant_id = 'tenant-a' AND e.event_id = %s""",
                (first["event_id"],),
            ).fetchone()
            before = {
                table: admin.execute(
                    f"SELECT * FROM {table} ORDER BY tenant_id, event_id"
                ).fetchall()
                for table in tables
            }
            audit_before = intents.count(admin, "security_audit_events")
        for table in ("shadow_evaluations", "fraud_decision_audit"):
            with pytest.raises(InsufficientPrivilege):
                owner.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(table)))
        assert owner.execute(READ_CLAIM_SQL, args).fetchall() == [expected]
        assert foreign.execute(READ_CLAIM_SQL, other_args).fetchone()["intent_json"][
            "tenant_id"
        ] == "tenant-b"
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(READ_CLAIM_SQL, other_args)
        with pytest.raises(ObjectNotInPrerequisiteState):
            foreign.execute(READ_CLAIM_SQL, args)
        with connect("peer_a") as peer, pytest.raises(ObjectNotInPrerequisiteState):
            peer.execute(READ_CLAIM_SQL, args)
        with connect("score_a") as scorer, pytest.raises(InsufficientPrivilege):
            scorer.execute(READ_CLAIM_SQL, args)
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(READ_CLAIM_SQL, (args[0], uuid4(), *args[2:]))
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(READ_CLAIM_SQL, (*args[:-1], "0" * 64))
        with intents.alerts.connect(schema_name) as admin:
            for table, rows in before.items():
                assert admin.execute(
                    f"SELECT * FROM {table} ORDER BY tenant_id, event_id"
                ).fetchall() == rows
            assert intents.count(admin, "security_audit_events") == audit_before
            assert intents.count(admin, "evaluation_alerts") == 0
            assert intents.count(admin, "analyst_case_events") == 0
            admin.execute(
                "UPDATE shadow_alert_delivery SET leased_until = clock_timestamp() - interval '1s'"
                " WHERE tenant_id = 'tenant-a'"
            )
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(READ_CLAIM_SQL, args)
        reclaimed = owner.execute(CLAIM_SQL, claim_args()).fetchone()
        new_args = (reclaimed["event_id"], reclaimed["lease_token"], *claim_args()[:3])
        assert owner.execute(READ_CLAIM_SQL, new_args).fetchall() == [expected]
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(READ_CLAIM_SQL, args)
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(
                "DELETE FROM shadow_outbox_role_bindings WHERE role_oid = %s::regrole::oid",
                (roles["work_a"][0],),
            )
        with pytest.raises(InsufficientPrivilege):
            owner.execute(READ_CLAIM_SQL, new_args)


@pytest.mark.parametrize("savepoint", [False, True])
def test_delivery_commit_requires_same_transaction_alert_case_and_audit(outbox, savepoint):
    """Optional DB guard rejects fabricated delivery and accepts canonical worker effects."""
    from psycopg.errors import CheckViolation

    schema_name = outbox
    sample = intents.alerts.event()
    intents.score(schema_name, sample)
    with intents.alerts.connect(schema_name) as admin:
        admin.execute(
            (intents.alerts.MIGRATIONS.parent / "shadow_outbox_delivery_guard.sql").read_text()
        )
        assert admin.execute(
            "SELECT count(*) AS n FROM shadow_alert_delivery WHERE tenant_id = %s",
            (sample.tenant_id,),
        ).fetchone()["n"] == 1
    with pytest.raises(CheckViolation), intents.alerts.connect(schema_name) as db:
        # The owner can mutate the ledger in this disposable test, but cannot
        # bypass the deferred consistency check at transaction commit.
        db.execute(
            "UPDATE shadow_alert_delivery "
            "SET state = 'delivered', delivered_at = clock_timestamp() "
            "WHERE tenant_id = 'tenant-a'"
        )
    with intents.alerts.connect(schema_name) as db:
        assert db.execute(
            "SELECT state FROM shadow_alert_delivery WHERE tenant_id = 'tenant-a'"
        ).fetchone()["state"] == "pending"
        assert intents.count(db, "evaluation_alerts") == 0
        assert intents.count(db, "analyst_case_events") == 0
        assert db.execute(
            "SELECT count(*) AS n FROM security_audit_events "
            "WHERE action = 'alert.generate'"
        ).fetchone()["n"] == 0
    # Existing canonical materializer emits all downstream effects and the
    # acknowledgment in one transaction; the new gate is not a replacement.
    with intents.alerts.connect(schema_name) as db:
        materializer = intents.worker(db)
        claim = materializer.claim()
        assert claim is not None
        top_xid = db.execute("SELECT pg_current_xact_id()::text AS xid").fetchone()["xid"]
        if savepoint:
            db.execute("SAVEPOINT downstream_effects")
        materializer.materialize(claim)
    with intents.alerts.connect(schema_name) as db:
        assert db.execute(
            "SELECT state FROM shadow_alert_delivery WHERE tenant_id = 'tenant-a'"
        ).fetchone()["state"] == "delivered"
        assert intents.count(db, "evaluation_alerts") == 1
        assert intents.count(db, "analyst_case_events") == 1
        assert db.execute(
            "SELECT count(*) AS n FROM security_audit_events "
            "WHERE action = 'alert.generate'"
        ).fetchone()["n"] == 1

    with intents.alerts.connect(schema_name) as db:
        for table in ("evaluation_alerts", "security_audit_events"):
            where = " WHERE action = 'alert.generate'" if table == "security_audit_events" else ""
            row = db.execute(
                f"SELECT delivery_effect_xid::text AS xid FROM {table}{where}"
            ).fetchone()
            assert row["xid"] == top_xid

    # Privileged test-only ledger reset simulates a pending row accompanied
    # by complete effects from a *previous* transaction. No restamping.
    with intents.alerts.connect(schema_name) as db:
        db.execute(
            "UPDATE shadow_alert_delivery SET state = 'pending', delivered_at = NULL "
            "WHERE event_id = %s", (sample.event_id,),
        )
    with pytest.raises(CheckViolation), intents.alerts.connect(schema_name) as db:
        db.execute(
            "UPDATE shadow_alert_delivery "
            "SET state = 'delivered', delivered_at = clock_timestamp() "
            "WHERE event_id = %s", (sample.event_id,),
        )
    with intents.alerts.connect(schema_name) as db:
        assert db.execute(
            "SELECT state FROM shadow_alert_delivery WHERE event_id = %s",
            (sample.event_id,),
        ).fetchone()["state"] == "pending"
        assert intents.count(db, "evaluation_alerts") == 1
        assert intents.count(db, "analyst_case_events") == 1


def test_delivery_guard_rejects_wrong_tenant_alert_audit(outbox):
    """Tampered audit tenant cannot acknowledge delivery or create a case."""
    from psycopg.errors import CheckViolation

    sample = intents.alerts.event()
    intents.score(outbox, sample)
    with intents.alerts.connect(outbox) as admin:
        admin.execute(
            (intents.alerts.MIGRATIONS.parent / "shadow_outbox_delivery_guard.sql").read_text()
        )
        admin.execute("""
            CREATE FUNCTION corrupt_synthetic_alert_audit_tenant()
            RETURNS trigger LANGUAGE plpgsql AS $body$
            BEGIN
                NEW.tenant_ref := repeat('0', 64);
                RETURN NEW;
            END;
            $body$;
            CREATE TRIGGER synthetic_wrong_tenant_audit
            BEFORE INSERT ON security_audit_events
            FOR EACH ROW WHEN (NEW.action = 'alert.generate')
            EXECUTE FUNCTION corrupt_synthetic_alert_audit_tenant();
        """)
    with intents.alerts.connect(outbox) as db:
        worker = intents.worker(db)
        claim = worker.claim()
        assert claim is not None and claim.event_id == sample.event_id
        with pytest.raises(CheckViolation):
            worker.materialize(claim)
    with intents.alerts.connect(outbox) as db:
        assert db.execute(
            "SELECT state FROM shadow_alert_delivery WHERE event_id = %s",
            (sample.event_id,),
        ).fetchone()["state"] == "pending"
        assert intents.count(db, "shadow_evaluations") == 1
        assert intents.count(db, "shadow_alert_intents") == 1
        assert intents.count(db, "evaluation_alerts") == 0
        assert intents.count(db, "analyst_case_events") == 0
        assert db.execute(
            "SELECT count(*) AS n FROM security_audit_events "
            "WHERE action = 'alert.generate'"
        ).fetchone()["n"] == 0


def test_delivery_guard_accepts_canonical_case_reuse(outbox):
    first, second = intents.alerts.event(), intents.alerts.event()
    for sample in (first, second):
        intents.score(outbox, sample)
    with intents.alerts.connect(outbox) as admin:
        admin.execute(
            (intents.alerts.MIGRATIONS.parent / "shadow_outbox_delivery_guard.sql").read_text()
        )
    with intents.alerts.connect(outbox) as db:
        worker = intents.worker(db)
        for _ in range(2):
            claim = worker.claim()
            assert claim is not None
            worker.materialize(claim)
        assert worker.claim() is None
    with intents.alerts.connect(outbox) as db:
        assert intents.count(db, "evaluation_alerts") == 2
        assert intents.count(db, "analyst_case_events") == 1
        assert db.execute(
            "SELECT count(DISTINCT case_id) AS n FROM evaluation_alerts"
        ).fetchone()["n"] == 1
        assert db.execute(
            "SELECT count(*) AS n FROM shadow_alert_delivery WHERE state = 'delivered'"
        ).fetchone()["n"] == 2


@pytest.mark.parametrize("fault", ["wrong_group_case", "duplicate_audit"])
def test_delivery_guard_rejects_case_or_audit_effect_mismatch(outbox, fault):
    """A same-tenant case alone or a duplicated audit is not delivery proof."""
    from psycopg.errors import CheckViolation

    alerts = intents.alerts
    if fault == "wrong_group_case":
        inbound = alerts.inbound_for(alerts.envelope())
        inbound.payload = {
            **inbound.payload,
            "device_id": "unrelated-synthetic-device",
            "intelligence": alerts.IntelligenceSnapshot(device_session_risk=0.91).model_dump(),
        }
        unrelated = alerts.IngestionService(
            {inbound.source_system: alerts.ReferenceJsonAdapter()}
        ).ingest(inbound).envelope
        assert unrelated is not None
        alerts.evaluate(outbox, unrelated)
    sample = alerts.event()
    intents.score(outbox, sample)
    with alerts.connect(outbox) as admin:
        admin.execute(
            (alerts.MIGRATIONS.parent / "shadow_outbox_delivery_guard.sql").read_text()
        )
        if fault == "wrong_group_case":
            admin.execute("""
                CREATE FUNCTION redirect_synthetic_case()
                RETURNS trigger LANGUAGE plpgsql AS $body$
                BEGIN
                    SELECT case_id INTO NEW.case_id FROM evaluation_alerts LIMIT 1;
                    RETURN NEW;
                END;
                $body$;
                CREATE TRIGGER redirect_alert
                BEFORE INSERT ON evaluation_alerts
                FOR EACH ROW EXECUTE FUNCTION redirect_synthetic_case();
            """)
        else:
            admin.execute("""
                CREATE FUNCTION duplicate_synthetic_alert_audit()
                RETURNS trigger LANGUAGE plpgsql AS $body$
                BEGIN
                    IF pg_trigger_depth() = 1 THEN
                        INSERT INTO security_audit_events (
                            occurred_at, action, result, actor_ref, tenant_ref,
                            reason, attempt_ref, event_ref, context_ref
                        ) VALUES (
                            NEW.occurred_at, NEW.action, NEW.result, NEW.actor_ref,
                            NEW.tenant_ref, NEW.reason, replace(gen_random_uuid()::text, '-', ''),
                            NEW.event_ref, NEW.context_ref
                        );
                    END IF;
                    RETURN NEW;
                END;
                $body$;
                CREATE TRIGGER duplicate_alert_audit
                AFTER INSERT ON security_audit_events
                FOR EACH ROW WHEN (NEW.action = 'alert.generate')
                EXECUTE FUNCTION duplicate_synthetic_alert_audit();
            """)
        tables = (
            "shadow_evaluations", "fraud_decision_audit", "shadow_alert_intents",
            "evaluation_alerts", "analyst_case_events", "security_audit_events",
        )
        before = {table: intents.count(admin, table) for table in tables}
    with alerts.connect(outbox) as db:
        worker = intents.worker(db)
        claim = worker.claim()
        assert claim is not None and claim.event_id == sample.event_id
        with pytest.raises(CheckViolation):
            worker.materialize(claim)
    with alerts.connect(outbox) as db:
        assert db.execute(
            "SELECT state FROM shadow_alert_delivery WHERE event_id = %s",
            (sample.event_id,),
        ).fetchone()["state"] == "pending"
        assert {table: intents.count(db, table) for table in tables} == before


def test_restricted_case_selection_locks_canonical_group_and_case(claim_outbox):
    from json import dumps

    from psycopg import sql
    from psycopg.errors import InsufficientPrivilege, ObjectNotInPrerequisiteState

    schema_name, connect, roles = claim_outbox
    grant_claim(schema_name, roles["work_a"][0])
    grant_claim(schema_name, roles["work_b"][0])
    select_case = "SELECT shadow_lock_claimed_case(%s,%s,%s,%s,%s) AS case_id"
    with connect("work_a") as owner, connect("work_b") as foreign:
        claim = owner.execute(CLAIM_SQL, claim_args()).fetchone()
        other = foreign.execute(CLAIM_SQL, claim_args()).fetchone()
        args = (claim["event_id"], claim["lease_token"], *claim_args()[:3])
        foreign_args = (other["event_id"], other["lease_token"], *claim_args()[:3])
        with pytest.raises(InsufficientPrivilege):
            owner.execute(select_case, args)
        with intents.alerts.connect(schema_name) as admin:
            for role, _, _ in roles.values():
                admin.execute(sql.SQL(
                    "GRANT EXECUTE ON FUNCTION "
                    "shadow_lock_claimed_case(uuid,uuid,text,text,text) TO {}"
                ).format(sql.Identifier(role)))
            group = admin.execute(
                "SELECT intent_json->>'group_ref' AS group_ref FROM shadow_alert_intents "
                "WHERE tenant_id = 'tenant-a'"
            ).fetchone()["group_ref"]

        # No case exists yet; the group lock still serializes competing creates.
        with owner.transaction():
            assert owner.execute(select_case, args).fetchone()["case_id"] is None
            with intents.alerts.connect(schema_name) as admin:
                assert admin.execute(
                    "SELECT pg_try_advisory_xact_lock(hashtextextended(%s,0)) AS locked",
                    (group,),
                ).fetchone()["locked"] is False

        # Seed a legitimate existing case via the canonical legacy writer,
        # only in this disposable schema. The restricted path cannot write it.
        intents.alerts.evaluate(schema_name, intents.alerts.event())
        with intents.alerts.connect(schema_name) as admin:
            root = admin.execute(
                "SELECT case_id, group_ref FROM evaluation_alerts WHERE tenant_id = 'tenant-a'"
            ).fetchone()
            assert root["group_ref"] == group
            tables = (
                "shadow_evaluations", "fraud_decision_audit",
                "evaluation_alert_policy_provenance", "shadow_alert_intents",
                "shadow_alert_delivery", "evaluation_alerts", "analyst_case_events",
                "security_audit_events",
            )
            before = {
                table: admin.execute(
                    sql.SQL("SELECT * FROM {}").format(sql.Identifier(table))
                ).fetchall()
                for table in tables
            }
        with owner.transaction():
            assert owner.execute(select_case, args).fetchone()["case_id"] == root["case_id"]
            case_key = dumps(
                ["gasha-case-v1", "tenant-a", str(root["case_id"])],
                separators=(",", ":"),
            )
            with intents.alerts.connect(schema_name) as admin:
                for key in (group, case_key):
                    assert admin.execute(
                        "SELECT pg_try_advisory_xact_lock(hashtextextended(%s,0)) AS locked",
                        (key,),
                    ).fetchone()["locked"] is False
        for table in ("evaluation_alerts", "analyst_case_events", "security_audit_events"):
            with pytest.raises(InsufficientPrivilege):
                owner.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(table)))
        assert foreign.execute(select_case, foreign_args).fetchone()["case_id"] is None
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(select_case, foreign_args)
        with pytest.raises(ObjectNotInPrerequisiteState):
            foreign.execute(select_case, args)
        with connect("peer_a") as peer, pytest.raises(ObjectNotInPrerequisiteState):
            peer.execute(select_case, args)
        with connect("score_a") as scorer, pytest.raises(InsufficientPrivilege):
            scorer.execute(select_case, args)
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(select_case, (args[0], uuid4(), *args[2:]))
        with intents.alerts.connect(schema_name) as admin:
            for table, rows in before.items():
                assert admin.execute(
                    sql.SQL("SELECT * FROM {}").format(sql.Identifier(table))
                ).fetchall() == rows
            admin.execute(
                "UPDATE shadow_alert_delivery SET leased_until = clock_timestamp() - interval '1s'"
                " WHERE tenant_id = 'tenant-a'"
            )
        with pytest.raises(ObjectNotInPrerequisiteState):
            owner.execute(select_case, args)


def test_restricted_worker_validates_canonical_input_without_raw_table_access(claim_outbox):
    from psycopg import sql
    from psycopg.errors import InsufficientPrivilege

    from gasha.cases.shadow_alert_worker import AlertClaim, validate_claimed_evidence
    from gasha.domain.models import DecisionAction
    from gasha.postgres_evaluations import AlertIntentPolicy

    schema_name, connect, roles = claim_outbox
    grant_claim(schema_name, roles["work_a"][0])
    with intents.alerts.connect(schema_name) as admin:
        admin.execute(sql.SQL(
            "GRANT EXECUTE ON FUNCTION "
            "shadow_read_claimed_alert(uuid,uuid,text,text,text) TO {}"
        ).format(sql.Identifier(roles["work_a"][0])))
        tables = (
            "shadow_evaluations", "fraud_decision_audit", "shadow_alert_intents",
            "evaluation_alerts", "analyst_case_events", "security_audit_events",
        )
        before = {table: intents.count(admin, table) for table in tables}
    with connect("work_a") as db:
        claimed = db.execute(CLAIM_SQL, claim_args()).fetchone()
        assert claimed is not None
        claim = AlertClaim("tenant-a", claimed["event_id"], claimed["lease_token"])
        db.autocommit = False
        materializer = intents.worker(db)
        record = materializer.read_claimed_evidence(claim)
        assert record.event.tenant_id == claim.tenant_id
        assert record.event.event_id == claim.event_id
        assert record.evaluation.effective_action is DecisionAction.NO_ACTION_SHADOW
        row = db.execute(
            "SELECT * FROM shadow_read_claimed_alert(%s,%s,%s,%s,%s)",
            (claim.event_id, claim.token, *claim_args()[:3]),
        ).fetchone()
        configuration = AlertIntentPolicy("tenant-a", intents.alerts.ALERT_POLICY)
        assert validate_claimed_evidence(row, claim, configuration) == record
        for changed in (
            {"intent_json": {**row["intent_json"], "risk_score": 0.1}},
            {"intent_json": {**row["intent_json"], "group_ref": "0" * 64}},
            {"policy_content": {**row["policy_content"], "minimum_score": 0.1}},
            {"signal_policy_versions_json": '["fabricated-policy-version"]'},
            {"digest_schema": "invalid"},
            {"installation_ref": "invalid"},
        ):
            with pytest.raises(ValueError):
                validate_claimed_evidence({**row, **changed}, claim, configuration)
        db.rollback()
        with pytest.raises(InsufficientPrivilege):
            db.execute("SELECT * FROM shadow_evaluations")
        db.rollback()
        with pytest.raises(ValueError, match="outside worker tenant"):
            materializer.read_claimed_evidence(
                AlertClaim("tenant-b", claim.event_id, claim.token)
            )
        # An unsuccessful verifier must not leave a row lock or effects.
        def revoked():
            raise ValueError("synthetic credential revoked")

        with pytest.raises(ValueError, match="synthetic credential revoked"):
            intents.worker(db, credential=revoked).read_claimed_evidence(claim)
        assert db.info.transaction_status.name == "IDLE"
    with intents.alerts.connect(schema_name) as admin:
        assert {table: intents.count(admin, table) for table in tables} == before
        assert admin.execute(
            "SELECT state, attempts FROM shadow_alert_delivery WHERE event_id = %s",
            (claim.event_id,),
        ).fetchone() == {"state": "pending", "attempts": 1}


def test_restricted_worker_reads_only_verified_locked_case_history(claim_outbox):
    from psycopg import sql
    from psycopg.errors import InsufficientPrivilege, ObjectNotInPrerequisiteState

    from gasha.cases.shadow_alert_worker import AlertClaim
    from gasha.cases.timeline import CaseOperation

    schema_name, connect, roles = claim_outbox
    grant_claim(schema_name, roles["work_a"][0])
    grant_claim(schema_name, roles["work_b"][0])
    read_history = "SELECT * FROM shadow_read_claimed_case_history(%s,%s,%s,%s,%s)"
    with connect("work_a") as db, connect("work_b") as foreign:
        claimed = db.execute(CLAIM_SQL, claim_args()).fetchone()
        other = foreign.execute(CLAIM_SQL, claim_args()).fetchone()
        args = (claimed["event_id"], claimed["lease_token"], *claim_args()[:3])
        claim = AlertClaim("tenant-a", claimed["event_id"], claimed["lease_token"])
        with pytest.raises(InsufficientPrivilege):
            db.execute(read_history, args)
        with intents.alerts.connect(schema_name) as admin:
            for role in ("work_a", "work_b"):
                for function in ("shadow_read_claimed_alert", "shadow_read_claimed_case_history"):
                    admin.execute(sql.SQL(
                        "GRANT EXECUTE ON FUNCTION {}(uuid,uuid,text,text,text) TO {}"
                    ).format(sql.Identifier(function), sql.Identifier(roles[role][0])))
        db.autocommit = False
        worker = intents.worker(db)
        record, history = worker.read_claimed_delivery(claim)
        assert record.event.event_id == claim.event_id and history == ()
        db.rollback()

        intents.alerts.evaluate(schema_name, intents.alerts.event())
        with intents.alerts.connect(schema_name) as admin:
            root = admin.execute(
                "SELECT case_id FROM evaluation_alerts WHERE tenant_id = 'tenant-a'"
            ).fetchone()["case_id"]
            tables = (
                "shadow_evaluations", "fraud_decision_audit", "shadow_alert_intents",
                "shadow_alert_delivery", "evaluation_alerts", "analyst_case_events",
                "security_audit_events",
            )
            before = {table: intents.count(admin, table) for table in tables}
        record, history = worker.read_claimed_delivery(claim)
        assert record.event.event_id == claim.event_id
        assert len(history) == 1 and history[0].case_id == root
        assert history[0].operation is CaseOperation.CREATE
        db.rollback()
        with pytest.raises(InsufficientPrivilege):
            db.execute("SELECT * FROM analyst_case_events")
        db.rollback()
        with pytest.raises(ObjectNotInPrerequisiteState):
            foreign.execute(read_history, args)
        assert foreign.execute(
            read_history, (other["event_id"], other["lease_token"], *claim_args()[:3]),
        ).fetchall() == []
        with pytest.raises(ObjectNotInPrerequisiteState):
            db.execute(read_history, (args[0], uuid4(), *args[2:]))
        db.rollback()
        # Simulate external revocation after the locked history read starts.
        original = intents.alerts.principal()
        calls = 0

        def credential():
            nonlocal calls
            calls += 1
            if calls >= 5:
                raise ValueError("synthetic credential revoked during history")
            return original

        with pytest.raises(ValueError, match="revoked during history"):
            intents.worker(db, credential=credential).read_claimed_delivery(claim)
        assert db.info.transaction_status.name == "IDLE"
        with intents.alerts.connect(schema_name) as admin:
            assert {table: intents.count(admin, table) for table in tables} == before


def _grant_session_registration(schema_name, role):
    from psycopg import sql

    with intents.alerts.connect(schema_name) as admin:
        admin.execute(sql.SQL(
            "GRANT EXECUTE ON FUNCTION shadow_register_materializer_session(uuid) TO {}"
        ).format(sql.Identifier(role)))
        return admin.execute(
            "SELECT binding_id FROM shadow_outbox_role_bindings "
            "WHERE role_oid = (SELECT oid FROM pg_roles WHERE rolname = %s)",
            (role,),
        ).fetchone()["binding_id"]


@pytest.mark.parametrize("restricted_outbox", [False, True], indirect=True)
def test_restricted_atomic_materialization_create_reuse_and_rollback(claim_outbox):
    from hashlib import sha256
    from time import monotonic, sleep

    from psycopg import sql
    from psycopg.errors import (
        CheckViolation,
        InsufficientPrivilege,
        ObjectNotInPrerequisiteState,
        TooManyConnections,
    )

    from gasha.cases.shadow_alert_worker import AlertClaim
    from gasha.domain.models import DecisionAction

    schema_name, connect, roles = claim_outbox
    principal = intents.alerts.principal()
    digest = sha256(principal.credential_ref.encode()).hexdigest()
    complete = "SELECT * FROM shadow_complete_claimed_alert(%s,%s,%s,%s,%s,%s,%s)"
    with intents.alerts.connect(schema_name) as admin:
        for script in ("shadow_outbox_delivery_guard.sql", "shadow_outbox_complete.sql"):
            admin.execute((intents.alerts.MIGRATIONS.parent / script).read_text())
    grant_claim(schema_name, roles["work_a"][0])
    grant_claim(schema_name, roles["work_b"][0])
    with connect("work_a") as db, connect("work_b") as foreign:
        long_lease = (*claim_args()[:3], 300)
        first = db.execute(CLAIM_SQL, long_lease).fetchone()
        other = foreign.execute(CLAIM_SQL, long_lease).fetchone()
        claim = AlertClaim("tenant-a", first["event_id"], first["lease_token"])
        args = (claim.event_id, claim.token, *claim_args()[:3], principal.audit_actor, digest)
        with pytest.raises(InsufficientPrivilege):
            db.execute(complete, args)
        with intents.alerts.connect(schema_name) as admin:
            for role in ("work_a", "work_b"):
                admin.execute(
                    """INSERT INTO shadow_materializer_authority
                       (binding_id, actor_ref, credential_digest, expires_at)
                       SELECT binding_id, %s, %s, %s
                       FROM shadow_outbox_role_bindings
                       WHERE role_oid = (SELECT oid FROM pg_roles WHERE rolname = %s)""",
                    (principal.audit_actor, digest, principal.expires_at, roles[role][0]),
                )
                for function in ("shadow_read_claimed_alert", "shadow_read_claimed_case_history"):
                    admin.execute(sql.SQL(
                        "GRANT EXECUTE ON FUNCTION {}(uuid,uuid,text,text,text) TO {}"
                    ).format(sql.Identifier(function), sql.Identifier(roles[role][0])))
                admin.execute(sql.SQL(
                    "GRANT EXECUTE ON FUNCTION shadow_complete_claimed_alert"
                    "(uuid,uuid,text,text,text,text,text) TO {}"
                ).format(sql.Identifier(roles[role][0])))
            admin.execute(
                "ALTER TABLE security_audit_events ADD CONSTRAINT synthetic_audit_outage "
                "CHECK (action <> 'alert.generate') NOT VALID"
            )
        binding_a = _grant_session_registration(schema_name, roles["work_a"][0])
        binding_b = _grant_session_registration(schema_name, roles["work_b"][0])
        register = "SELECT shadow_register_materializer_session(%s) AS epoch"
        with pytest.raises(InsufficientPrivilege, match="previously registered session"):
            db.execute(complete, args)
        with db.transaction(force_rollback=True):
            assert db.execute(register, (binding_a,)).fetchone()["epoch"] == binding_a
            with pytest.raises(InsufficientPrivilege, match="previously registered session"), db.transaction():
                db.execute(complete, args)
        with pytest.raises(InsufficientPrivilege, match="previously registered session"):
            db.execute(complete, args)
        assert db.execute(register, (binding_a,)).fetchone()["epoch"] == binding_a
        assert foreign.execute(register, (binding_b,)).fetchone()["epoch"] == binding_b
        with pytest.raises(InsufficientPrivilege):
            db.execute(complete, (*args[:-2], "0" * 64, digest))
        with pytest.raises(InsufficientPrivilege):
            db.execute(complete, (*args[:-1], "0" * 64))
        with pytest.raises(ObjectNotInPrerequisiteState):
            foreign.execute(complete, args)
        with pytest.raises(ObjectNotInPrerequisiteState):
            db.execute(complete, (args[0], uuid4(), *args[2:]))
        with pytest.raises(ObjectNotInPrerequisiteState):
            db.execute(complete, (other["event_id"], other["lease_token"], *args[2:]))
        for table in ("evaluation_alerts", "analyst_case_events", "security_audit_events",
                      "shadow_delivery_receipts", "shadow_materializer_authority"):
            with pytest.raises(InsufficientPrivilege):
                db.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(table)))
        db.autocommit = False
        worker = intents.worker(db, credential=lambda: principal)
        # A previously valid worker can be handed a connection reset by a
        # pool. Never execute effects outside the owned transaction.
        db.autocommit = True
        with pytest.raises(ValueError, match="non-autocommit"):
            worker.materialize_restricted(claim)
        db.autocommit = False

        def drifted_connection():
            db.autocommit = True
            return principal

        with pytest.raises(ValueError, match="non-autocommit"):
            intents.worker(db, credential=drifted_connection).materialize_restricted(claim)
        assert db.info.transaction_status.name == "IDLE"
        db.autocommit = False
        canonical = (
            "shadow_evaluations", "fraud_decision_audit",
            "evaluation_alert_policy_provenance", "shadow_alert_intents",
        )
        effects = (
            "evaluation_alerts", "analyst_case_events", "security_audit_events",
            "shadow_delivery_receipts",
        )
        with intents.alerts.connect(schema_name) as admin:
            before = {t: admin.execute(sql.SQL("SELECT * FROM {}").format(
                sql.Identifier(t))).fetchall() for t in canonical}
        # The restricted worker bounds blocking and idle SQL while retaining
        # full rollback when the independent audit writer fails.
        verifier_calls = 0

        def bounded_credential():
            nonlocal verifier_calls
            verifier_calls += 1
            if verifier_calls > 1:
                with db.cursor() as cursor:
                    assert cursor.execute(
                        "SELECT current_setting('statement_timeout') AS v"
                    ).fetchone()["v"] == "15s"
                    assert cursor.execute(
                        "SELECT current_setting('lock_timeout') AS v"
                    ).fetchone()["v"] == "5s"
                    assert cursor.execute(
                        "SELECT current_setting('idle_in_transaction_session_timeout') AS v"
                    ).fetchone()["v"] == "20s"
            return principal

        with pytest.raises(CheckViolation):
            intents.worker(db, credential=bounded_credential).materialize_restricted(claim)
        assert verifier_calls > 1
        assert db.info.transaction_status.name == "IDLE"
        with intents.alerts.connect(schema_name) as admin:
            assert all(intents.count(admin, t) == 0 for t in effects)
            assert all(admin.execute(sql.SQL("SELECT * FROM {}").format(
                sql.Identifier(t))).fetchall() == before[t] for t in canonical)
            assert admin.execute(
                "SELECT state FROM shadow_alert_delivery WHERE event_id = %s",
                (claim.event_id,),
            ).fetchone()["state"] == "pending"
        second = intents.alerts.event()
        assert intents.score(schema_name, second).effective_action is DecisionAction.NO_ACTION_SHADOW
        with intents.alerts.connect(schema_name) as admin:
            admin.execute("ALTER TABLE security_audit_events DROP CONSTRAINT synthetic_audit_outage")
        # Early constraint execution is not a way to bypass ownership or
        # make a tentative delivery durable. Restricted login cannot mutate
        # the effect/receipt records even after the consistency check fires.
        db.execute("SET CONSTRAINTS shadow_delivery_commit_evidence IMMEDIATE")
        db.execute(complete, args).fetchone()
        with pytest.raises(InsufficientPrivilege):
            db.execute("UPDATE shadow_delivery_receipts SET actor_ref = repeat('0', 64)")
        db.rollback()
        with intents.alerts.connect(schema_name) as admin:
            assert all(intents.count(admin, t) == 0 for t in effects)
        # Revoke the injected external credential at the final check, after
        # successful SQL effects and the immediate deferred constraint check.
        calls = 0

        def revoked_after_effects():
            nonlocal calls
            calls += 1
            if calls == 8:
                raise ValueError("synthetic verifier revoked after effects")
            return principal

        with pytest.raises(ValueError, match="revoked after effects"):
            intents.worker(db, credential=revoked_after_effects).materialize_restricted(claim)
        assert db.info.transaction_status.name == "IDLE"
        with intents.alerts.connect(schema_name) as admin:
            assert all(intents.count(admin, t) == 0 for t in effects)
            admin.execute("""
                CREATE FUNCTION synthetic_wrong_delivery_actor()
                RETURNS trigger LANGUAGE plpgsql AS $actor$
                BEGIN
                    NEW.actor_ref := repeat('0', 64);
                    RETURN NEW;
                END;
                $actor$;
                CREATE TRIGGER synthetic_wrong_delivery_actor
                BEFORE INSERT ON security_audit_events
                FOR EACH ROW WHEN (NEW.action = 'alert.generate')
                EXECUTE FUNCTION synthetic_wrong_delivery_actor();
            """)
        with pytest.raises(CheckViolation, match="audit/receipt mismatch"):
            worker.materialize_restricted(claim)
        with intents.alerts.connect(schema_name) as admin:
            assert all(intents.count(admin, t) == 0 for t in effects)
            admin.execute(
                "DROP TRIGGER synthetic_wrong_delivery_actor ON security_audit_events"
            )
            admin.execute(
                "UPDATE shadow_materializer_authority "
                "SET expires_at = clock_timestamp() - interval '1 second'"
            )
        with pytest.raises(InsufficientPrivilege):
            worker.materialize_restricted(claim)
        with intents.alerts.connect(schema_name) as admin:
            assert all(intents.count(admin, t) == 0 for t in effects)
            admin.execute(
                "UPDATE shadow_materializer_authority SET expires_at = %s",
                (principal.expires_at,),
            )
        case_id = worker.materialize_restricted(claim)
        with pytest.raises(ObjectNotInPrerequisiteState):
            worker.materialize_restricted(claim)
        db.autocommit = True
        next_row = db.execute(CLAIM_SQL, long_lease).fetchone()
        assert next_row["event_id"] == second.event_id
        next_claim = AlertClaim("tenant-a", next_row["event_id"], next_row["lease_token"])
        db.autocommit = False
        # Dedicated checkout owns and closes each physical connection.
        # A bad checkout must not mutate the existing committed claim.
        from gasha.cases.shadow_materializer_checkout import (
            DedicatedMaterializerCheckout,
            MaterializerCheckoutBusy,
        )
        from gasha.postgres_evaluations import AlertIntentPolicy

        opened = []

        def fresh(key="work_a", *, dirty=False):
            conn = connect(key)
            opened.append(conn)
            conn.autocommit = False
            if dirty:
                conn.execute("SELECT 1")
            return conn

        def checkout(factory, *, epoch=binding_a, credential=lambda: principal):
            return DedicatedMaterializerCheckout(
                factory, AlertIntentPolicy("tenant-a", intents.alerts.ALERT_POLICY),
                credential, login=roles["work_a"][0], schema=schema_name,
                binding_id=epoch,
            )

        with pytest.raises(ValueError, match="clean idle"):
            checkout(lambda: fresh(dirty=True)).materialize(next_claim)
        assert opened[-1].closed
        with pytest.raises(ValueError, match="database identity mismatch"):
            checkout(lambda: fresh("work_b")).materialize(next_claim)
        assert opened[-1].closed
        with pytest.raises(InsufficientPrivilege, match="identity or epoch"):
            checkout(fresh, epoch=binding_b).materialize(next_claim)
        assert opened[-1].closed

        # Even a clean idle login with a temporary namespace is not a fresh
        # mediator session. Reject it before registering or touching a claim.
        def temporary_objects():
            conn = connect("work_a")
            opened.append(conn)
            conn.execute("CREATE TEMP TABLE shadow_delivery_receipts (fake text)")
            conn.autocommit = False
            return conn

        with pytest.raises(ValueError, match="unsafe schema privileges or temporary objects"):
            checkout(temporary_objects).materialize(next_claim)
        assert opened[-1].closed

        # Object resolution is unsafe if either the worker or an unrelated
        # runtime identity can create overloads in the protected schema.
        for unsafe_role in (roles["work_a"][0], roles["work_b"][0]):
            with intents.alerts.connect(schema_name) as admin:
                admin.execute(sql.SQL("GRANT CREATE ON SCHEMA {} TO {}").format(
                    sql.Identifier(schema_name), sql.Identifier(unsafe_role),
                ))
            try:
                with pytest.raises(ValueError, match="unsafe schema privileges"):
                    checkout(fresh).materialize(next_claim)
                assert opened[-1].closed
                with intents.alerts.connect(schema_name) as admin:
                    assert intents.count(admin, "evaluation_alerts") == 1
                    assert intents.count(admin, "shadow_delivery_receipts") == 1
            finally:
                with intents.alerts.connect(schema_name) as admin:
                    admin.execute(sql.SQL("REVOKE CREATE ON SCHEMA {} FROM {}").format(
                        sql.Identifier(schema_name), sql.Identifier(unsafe_role),
                    ))

        def check_busy():
            with pytest.raises(MaterializerCheckoutBusy):
                dedicated.materialize(next_claim)
            return principal

        dedicated = checkout(fresh, credential=check_busy)
        with pytest.raises(ValueError, match="outside dedicated materializer tenant"):
            dedicated.materialize(AlertClaim("tenant-b", next_claim.event_id, next_claim.token))
        def live_registrations():
            with intents.alerts.connect(schema_name) as admin:
                return admin.execute(
                    """SELECT m.binding_id, m.session_pid, m.backend_started_at, m.role_oid
                       FROM shadow_materializer_sessions m
                       JOIN pg_stat_activity s ON s.pid = m.session_pid
                         AND s.backend_start = m.backend_started_at
                         AND s.usesysid = m.role_oid
                       WHERE s.datname = current_database()
                         AND s.backend_type = 'client backend'
                       ORDER BY m.session_pid"""
                ).fetchall()

        def delivery_evidence():
            with intents.alerts.connect(schema_name) as admin:
                return {
                    t: admin.execute(sql.SQL(
                        "SELECT to_jsonb(t) AS row FROM {} t ORDER BY to_jsonb(t)"
                    ).format(sql.Identifier(t))).fetchall()
                    for t in (*canonical, *effects, "shadow_alert_delivery")
                }

        live = live_registrations()
        assert len(live) == 2
        assert {(row["binding_id"], row["session_pid"]) for row in live} == {
            (binding_a, db.info.backend_pid), (binding_b, foreign.info.backend_pid),
        }
        before_capacity_denial = delivery_evidence()
        with pytest.raises(TooManyConnections, match="admission capacity exhausted"):
            dedicated.materialize(next_claim)
        assert opened[-1].closed
        assert live_registrations() == live
        assert delivery_evidence() == before_capacity_denial

        # Both raw sessions were intentionally retained by this test. Retire
        # the local one, not the foreign tenant, before requesting a new slot.
        surviving = [row for row in live if row["binding_id"] == binding_b]

        def await_retirement():
            deadline = monotonic() + 5
            while live_registrations() != surviving:
                assert monotonic() < deadline, "materializer backend did not retire"
                sleep(0.05)

        db.close()
        await_retirement()
        assert dedicated.materialize(next_claim) == case_id
        assert opened[-1].closed
        await_retirement()
        after_reuse = delivery_evidence()
        assert all(after_reuse[t] == before_capacity_denial[t] for t in canonical)
        assert [
            row for row in after_reuse["shadow_alert_delivery"]
            if row["row"]["tenant_id"] == "tenant-b"
        ] == [
            row for row in before_capacity_denial["shadow_alert_delivery"]
            if row["row"]["tenant_id"] == "tenant-b"
        ]
        with pytest.raises(ObjectNotInPrerequisiteState):
            dedicated.materialize(next_claim)
        assert opened[-1].closed
        with intents.alerts.connect(schema_name) as admin:
            assert intents.count(admin, "evaluation_alerts") == 2
            assert intents.count(admin, "analyst_case_events") == 1
            assert intents.count(admin, "shadow_delivery_receipts") == 2
            assert intents.count(admin, "security_audit_events") == 3
            assert intents.count(admin, "shadow_evaluations") == 3
            assert admin.execute(
                "SELECT DISTINCT case_id FROM evaluation_alerts"
            ).fetchall() == [{"case_id": case_id}]
            assert admin.execute(
                """SELECT count(*) AS n FROM shadow_delivery_receipts r
                   JOIN security_audit_events s ON
                   (r.actor_ref, r.event_ref, r.attempt_ref, r.effect_xid) =
                   (s.actor_ref, s.event_ref, s.attempt_ref, s.delivery_effect_xid)
                   JOIN shadow_outbox_binding_history b
                   ON b.binding_id = r.binding_id AND b.lifecycle = 'issued'
                   WHERE r.tenant_id = 'tenant-a' AND b.tenant_id = r.tenant_id
                   AND s.action = 'alert.generate' AND s.result = 'allowed'"""
            ).fetchone()["n"] == 2
            assert admin.execute(
                "SELECT state FROM shadow_alert_delivery WHERE tenant_id = 'tenant-b'"
            ).fetchone()["state"] == "pending"


@pytest.mark.parametrize("expiry", ["lease", "authority"])
def test_restricted_atomic_writer_rechecks_expiry_after_real_group_lock_wait(claim_outbox, expiry):
    """A blocked writer cannot deliver after its lease or installed authority expires."""
    from concurrent.futures import ThreadPoolExecutor
    from hashlib import sha256
    from time import monotonic, sleep

    from psycopg import sql
    from psycopg.errors import ObjectNotInPrerequisiteState

    from gasha.domain.models import DecisionAction

    schema_name, connect, roles = claim_outbox
    principal = intents.alerts.principal()
    digest = sha256(principal.credential_ref.encode()).hexdigest()
    complete = "SELECT * FROM shadow_complete_claimed_alert(%s,%s,%s,%s,%s,%s,%s)"
    role = roles["work_a"][0]
    with intents.alerts.connect(schema_name) as admin:
        for script in ("shadow_outbox_delivery_guard.sql", "shadow_outbox_complete.sql"):
            admin.execute((intents.alerts.MIGRATIONS.parent / script).read_text())
        admin.execute(
            """INSERT INTO shadow_materializer_authority
               (binding_id, actor_ref, credential_digest, expires_at)
               SELECT binding_id, %s, %s, %s
               FROM shadow_outbox_role_bindings WHERE role_oid = %s::regrole::oid""",
            (principal.audit_actor, digest, principal.expires_at, role),
        )
        admin.execute(sql.SQL(
            "GRANT EXECUTE ON FUNCTION shadow_complete_claimed_alert"
            "(uuid,uuid,text,text,text,text,text) TO {}"
        ).format(sql.Identifier(role)))
    grant_claim(schema_name, role)
    binding = _grant_session_registration(schema_name, role)
    with connect("work_a") as worker, intents.alerts.connect(schema_name) as blocker:
        assert worker.execute(
            "SELECT shadow_register_materializer_session(%s) AS epoch", (binding,),
        ).fetchone()["epoch"] == binding
        worker.execute("SET statement_timeout = '15s'")
        lease_seconds = 5 if expiry == "lease" else 60
        claim = worker.execute(CLAIM_SQL, (*claim_args()[:3], lease_seconds)).fetchone()
        assert claim is not None
        with intents.alerts.connect(schema_name) as admin:
            group = admin.execute(
                "SELECT intent_json->>'group_ref' AS group_ref FROM shadow_alert_intents "
                "WHERE tenant_id = 'tenant-a' AND event_id = %s", (claim["event_id"],),
            ).fetchone()["group_ref"]
            if expiry == "authority":
                deadline = admin.execute(
                    """UPDATE shadow_materializer_authority
                       SET expires_at = clock_timestamp() + interval '5 seconds'
                       RETURNING expires_at"""
                ).fetchone()["expires_at"]
            else:
                deadline = admin.execute(
                    "SELECT leased_until FROM shadow_alert_delivery "
                    "WHERE tenant_id = 'tenant-a' AND event_id = %s", (claim["event_id"],),
                ).fetchone()["leased_until"]
        blocker.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (group,))
        args = (claim["event_id"], claim["lease_token"], *claim_args()[:3],
                principal.audit_actor, digest)
        pid = worker.info.backend_pid
        with ThreadPoolExecutor(max_workers=2) as pool:
            delivery = pool.submit(lambda: worker.execute(complete, args).fetchone())
            try:
                limit = monotonic() + 3
                while not blocker.execute(
                    "SELECT cardinality(pg_blocking_pids(%s)) > 0 AS blocked", (pid,),
                ).fetchone()["blocked"]:
                    assert not delivery.done(), "writer completed before the lock was released"
                    assert monotonic() < limit, "writer never waited on the group lock"
                    sleep(0.02)
                # Scoring another event in this same group commits while the
                # downstream writer is genuinely blocked, before releasing it.
                later = intents.alerts.event()
                result = pool.submit(intents.score, schema_name, later).result(timeout=8)
                assert result.effective_action is DecisionAction.NO_ACTION_SHADOW
                assert not delivery.done()
                blocker.execute(
                    "SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM "
                    "(%s::timestamptz - clock_timestamp()))) + 0.05)", (deadline,),
                )
            finally:
                blocker.commit()
            with pytest.raises(ObjectNotInPrerequisiteState):
                delivery.result(timeout=8)
        assert worker.info.transaction_status.name == "IDLE"
    with intents.alerts.connect(schema_name) as admin:
        for table in ("shadow_evaluations", "fraud_decision_audit",
                      "shadow_alert_intents", "evaluation_alert_policy_provenance"):
            assert intents.count(admin, table) == 3
        for table in ("evaluation_alerts", "analyst_case_events",
                      "security_audit_events", "shadow_delivery_receipts"):
            assert intents.count(admin, table) == 0
        assert admin.execute(
            "SELECT state, attempts FROM shadow_alert_delivery "
            "WHERE tenant_id = 'tenant-a' AND event_id = %s", (claim["event_id"],),
        ).fetchone() == {"state": "pending", "attempts": 1}
        assert admin.execute(
            "SELECT state FROM shadow_alert_delivery WHERE event_id = %s", (later.event_id,),
        ).fetchone()["state"] == "pending"


@pytest.mark.parametrize("reason", ["transaction_age", "authority_expiry"])
def test_operator_watchdog_terminates_only_target_and_rolls_back_effects(claim_outbox, reason):
    """Actual PG16 sessions: an owner signal aborts uncommitted downstream effects."""
    from hashlib import sha256

    from psycopg import OperationalError, sql
    from psycopg.errors import InsufficientPrivilege

    from gasha.domain.models import DecisionAction

    schema_name, connect, roles = claim_outbox
    principal = intents.alerts.principal()
    digest = sha256(principal.credential_ref.encode()).hexdigest()
    role = roles["work_a"][0]
    watchdog = "SELECT * FROM shadow_terminate_overdue_materializer(%s,%s)"
    complete = "SELECT * FROM shadow_complete_claimed_alert(%s,%s,%s,%s,%s,%s,%s)"
    with intents.alerts.connect(schema_name) as operator:
        for script in ("shadow_outbox_delivery_guard.sql", "shadow_outbox_complete.sql"):
            operator.execute((intents.alerts.MIGRATIONS.parent / script).read_text())
        binding = operator.execute(
            """INSERT INTO shadow_materializer_authority
               (binding_id, actor_ref, credential_digest, expires_at)
               SELECT binding_id, %s, %s, %s
               FROM shadow_outbox_role_bindings WHERE role_oid = %s::regrole::oid
               RETURNING binding_id""",
            (principal.audit_actor, digest, principal.expires_at, role),
        ).fetchone()["binding_id"]
        operator.execute(sql.SQL(
            "GRANT EXECUTE ON FUNCTION shadow_complete_claimed_alert"
            "(uuid,uuid,text,text,text,text,text) TO {}"
        ).format(sql.Identifier(role)))
        if reason == "authority_expiry":
            deadline = operator.execute(
                """UPDATE shadow_materializer_authority
                   SET expires_at = clock_timestamp() + interval '5 seconds'
                   WHERE binding_id = %s RETURNING expires_at""", (binding,),
            ).fetchone()["expires_at"]
        else:
            deadline = None
    grant_claim(schema_name, role)
    canonical = (
        "shadow_evaluations", "fraud_decision_audit",
        "evaluation_alert_policy_provenance", "shadow_alert_intents",
    )
    effects = (
        "evaluation_alerts", "analyst_case_events",
        "security_audit_events", "shadow_delivery_receipts",
    )
    assert _grant_session_registration(schema_name, role) == binding
    worker = connect("work_a")
    try:
        assert worker.execute(
            "SELECT shadow_register_materializer_session(%s) AS epoch", (binding,),
        ).fetchone()["epoch"] == binding
        with pytest.raises(InsufficientPrivilege):
            worker.execute(watchdog, (binding, 1))
        claim = worker.execute(CLAIM_SQL, (*claim_args()[:3], 60)).fetchone()
        assert claim is not None
        args = (claim["event_id"], claim["lease_token"], *claim_args()[:3],
                principal.audit_actor, digest)
        pid = worker.info.backend_pid
        worker.autocommit = False
        worker.execute("SET LOCAL statement_timeout = '15s'")
        worker.execute("SET LOCAL idle_in_transaction_session_timeout = '20s'")
        tentative = worker.execute(complete, args).fetchone()
        assert tentative["selected_case_id"] is not None
        worker.execute("SET CONSTRAINTS shadow_delivery_commit_evidence IMMEDIATE")

        # Scoring must remain independent while the downstream transaction
        # holds its locks and is stalled before COMMIT.
        later = intents.alerts.event()
        assert intents.score(schema_name, later).effective_action is DecisionAction.NO_ACTION_SHADOW
        with intents.alerts.connect(schema_name) as operator:
            before = {
                table: operator.execute(sql.SQL("SELECT * FROM {}").format(
                    sql.Identifier(table))).fetchall() for table in canonical
            }
            assert all(intents.count(operator, table) == 0 for table in effects)
            assert operator.execute(
                "SELECT state, attempts FROM shadow_alert_delivery WHERE event_id = %s",
                (claim["event_id"],),
            ).fetchone() == {"state": "pending", "attempts": 1}

        # Repeated short statements do not reset xact_start. All sibling
        # connections use real, independent PostgreSQL login sessions.
        with connect("work_b") as foreign, connect("peer_a") as peer, connect("score_a") as scorer:
            for sibling in (foreign, peer, scorer):
                sibling.autocommit = False
                sibling.execute("SELECT 1")
            for _ in range(3):
                worker.execute("SELECT pg_sleep(0.4)")
            with intents.alerts.connect(schema_name) as operator:
                if deadline is not None:
                    operator.execute(
                        "SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM "
                        "(%s::timestamptz - clock_timestamp()))) + 0.05)", (deadline,),
                    )
                age_limit = 1 if deadline is None else 30
                if deadline is None:
                    # A freshly connected, idle session of the same identity
                    # is not an overdue transaction and must not be killed.
                    with connect("work_a") as fresh:
                        result = operator.execute(watchdog, (binding, age_limit)).fetchall()
                        assert fresh.execute("SELECT 1 AS n").fetchone()["n"] == 1
                else:
                    result = operator.execute(watchdog, (binding, age_limit)).fetchall()
                assert result == [{"terminated_pid": pid, "terminated": True}]
            with pytest.raises(OperationalError):
                worker.execute("SELECT 1")
            for sibling in (foreign, peer, scorer):
                assert sibling.execute("SELECT 1 AS n").fetchone()["n"] == 1
        with intents.alerts.connect(schema_name) as operator:
            assert all(intents.count(operator, table) == 0 for table in effects)
            assert all(operator.execute(sql.SQL("SELECT * FROM {}").format(
                sql.Identifier(table))).fetchall() == before[table] for table in canonical)
            assert operator.execute(
                "SELECT state, attempts FROM shadow_alert_delivery WHERE event_id = %s",
                (claim["event_id"],),
            ).fetchone() == {"state": "pending", "attempts": 1}
            assert operator.execute(
                "SELECT state FROM shadow_alert_delivery WHERE event_id = %s",
                (later.event_id,),
            ).fetchone()["state"] == "pending"

            # Retirement must not erase a live epoch from watchdog selection.
            from psycopg.errors import ObjectNotInPrerequisiteState

            with pytest.raises(ObjectNotInPrerequisiteState, match="fence materializer"), operator.transaction():
                operator.execute(
                    "DELETE FROM shadow_outbox_role_bindings WHERE binding_id = %s", (binding,),
                )
            with connect("work_a") as stale, connect("peer_a") as survivor:
                stale_pid = stale.info.backend_pid
                operator.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(role)))
                operator.commit()
                with pytest.raises(OperationalError):
                    connect("work_a")
                with pytest.raises(ObjectNotInPrerequisiteState, match="drain materializer"), operator.transaction():
                    operator.execute(
                        "DELETE FROM shadow_outbox_role_bindings WHERE binding_id = %s", (binding,),
                    )
                assert operator.execute(watchdog, (binding, 30)).fetchall() == [
                    {"terminated_pid": stale_pid, "terminated": True},
                ]
                with pytest.raises(OperationalError):
                    stale.execute("SELECT 1")
                assert survivor.execute("SELECT 1 AS n").fetchone()["n"] == 1
            operator.execute(
                "DELETE FROM shadow_outbox_role_bindings WHERE binding_id = %s", (binding,),
            )
            assert operator.execute(watchdog, (binding, 1)).fetchall() == []
            # Even a privileged attempt to recycle the old login under a
            # new binding ID or tenant is rejected by the lifecycle guard.
            operator.execute(sql.SQL("ALTER ROLE {} LOGIN").format(sql.Identifier(role)))
            try:
                with pytest.raises(ObjectNotInPrerequisiteState, match="fresh login identity"), operator.transaction():
                    operator.execute(
                        """INSERT INTO shadow_outbox_role_bindings (role_oid, tenant_id, lane)
                           VALUES (%s::regrole::oid, 'tenant-b', 'materializer')""", (role,),
                    )
            finally:
                operator.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(role)))
        with pytest.raises(OperationalError):
            connect("work_a")
    finally:
        worker.close()


def test_scoped_watchdog_operator_and_session_epoch(claim_outbox):
    """A real isolated operator login can signal only an owner-scoped binding."""
    from hashlib import sha256

    import psycopg
    from psycopg import sql
    from psycopg.errors import InsufficientPrivilege
    from psycopg.rows import dict_row

    schema_name, connect, roles = claim_outbox
    principal = intents.alerts.principal()
    digest = sha256(principal.credential_ref.encode()).hexdigest()
    operator_role = "gasha_watch_" + uuid4().hex[:12]
    password = uuid4().hex
    scoped = "SELECT * FROM shadow_run_scoped_watchdog(%s,%s)"
    register = "SELECT shadow_register_materializer_session(%s) AS epoch"

    with psycopg.connect(intents.alerts.DSN, autocommit=True) as admin:
        admin.execute(sql.SQL(
            "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD {}"
        ).format(sql.Identifier(operator_role), sql.Literal(password)))
    try:
        with intents.alerts.connect(schema_name) as admin:
            for script in ("shadow_outbox_delivery_guard.sql", "shadow_outbox_complete.sql"):
                admin.execute((intents.alerts.MIGRATIONS.parent / script).read_text())
            binding = admin.execute(
                """INSERT INTO shadow_materializer_authority
                   (binding_id, actor_ref, credential_digest, expires_at)
                   SELECT binding_id, %s, %s, %s FROM shadow_outbox_role_bindings
                   WHERE role_oid = %s::regrole::oid RETURNING binding_id""",
                (principal.audit_actor, digest, principal.expires_at, roles["work_a"][0]),
            ).fetchone()["binding_id"]
            foreign_binding = admin.execute(
                "SELECT binding_id FROM shadow_outbox_role_bindings WHERE role_oid = %s::regrole::oid",
                (roles["work_b"][0],),
            ).fetchone()["binding_id"]
            admin.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(
                sql.Identifier(schema_name), sql.Identifier(operator_role),
            ))
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION shadow_run_scoped_watchdog(uuid,integer) TO {}"
            ).format(sql.Identifier(operator_role)))
        with connect("work_a") as worker, connect("work_b") as foreign:
            with pytest.raises(InsufficientPrivilege):
                worker.execute(register, (binding,))
            with intents.alerts.connect(schema_name) as admin:
                for key in ("work_a", "work_b", "score_a", "peer_a"):
                    admin.execute(sql.SQL(
                        "GRANT EXECUTE ON FUNCTION shadow_register_materializer_session(uuid) TO {}"
                    ).format(sql.Identifier(roles[key][0])))
            with pytest.raises(InsufficientPrivilege):
                worker.execute(register, (foreign_binding,))
            with pytest.raises(InsufficientPrivilege):
                foreign.execute(register, (binding,))
            with connect("peer_a") as peer, connect("score_a") as scorer:
                for sibling in (peer, scorer):
                    with pytest.raises(InsufficientPrivilege):
                        sibling.execute(register, (binding,))
            with worker.transaction(force_rollback=True):
                assert worker.execute(register, (binding,)).fetchone()["epoch"] == binding
            with intents.alerts.connect(schema_name) as admin:
                assert intents.count(admin, "shadow_materializer_sessions") == 0
            assert worker.execute(register, (binding,)).fetchone()["epoch"] == binding
            assert worker.execute(register, (binding,)).fetchone()["epoch"] == binding
            pid = worker.info.backend_pid
            with intents.alerts.connect(schema_name) as admin:
                row = admin.execute(
                    """SELECT m.session_pid, m.binding_id, m.role_oid = s.usesysid AS role_matches,
                              m.backend_started_at = s.backend_start AS start_matches
                       FROM shadow_materializer_sessions m JOIN pg_stat_activity s
                         ON m.session_pid = s.pid"""
                ).fetchone()
                assert row == {"session_pid": pid, "binding_id": binding,
                               "role_matches": True, "start_matches": True}
                assert intents.count(admin, "shadow_materializer_sessions") == 1
            with pytest.raises(InsufficientPrivilege):
                worker.execute("SELECT * FROM shadow_materializer_sessions")
            with pytest.raises(InsufficientPrivilege):
                worker.execute("DELETE FROM shadow_materializer_sessions")
            with pytest.raises(InsufficientPrivilege):
                worker.execute(scoped, (binding, 1))

            with psycopg.connect(
                intents.alerts.DSN, user=operator_role, password=password,
                autocommit=True, row_factory=dict_row,
            ) as operator:
                operator.execute(sql.SQL("SET search_path TO {}").format(
                    sql.Identifier(schema_name),
                ))
                with pytest.raises(InsufficientPrivilege, match="operator scope or installed deadline denied"):
                    operator.execute(scoped, (binding, 1))
                with pytest.raises(InsufficientPrivilege):
                    operator.execute("SELECT pg_terminate_backend(%s)", (pid,))
                with pytest.raises(InsufficientPrivilege):
                    operator.execute(
                        "SELECT * FROM shadow_terminate_overdue_materializer(%s,%s)", (binding, 1),
                    )
                for table in ("shadow_materializer_sessions", "shadow_watchdog_operator_scope",
                              "shadow_materializer_authority", "evaluation_alerts"):
                    with pytest.raises(InsufficientPrivilege):
                        operator.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(table)))
                with intents.alerts.connect(schema_name) as admin:
                    admin.execute(
                        """INSERT INTO shadow_watchdog_operator_scope
                           (operator_oid, binding_id, max_age_seconds)
                           VALUES (%s::regrole::oid, %s, 30)""", (operator_role, binding),
                    )
                with pytest.raises(InsufficientPrivilege, match="operator scope or installed deadline denied"):
                    operator.execute(scoped, (foreign_binding, 1))
                with pytest.raises(InsufficientPrivilege):
                    operator.execute(register, (binding,))
                # Even a correctly scoped operator cannot choose a different
                # or missing deadline. The installed policy is owner-controlled.
                for requested in (1, 29, 31, None):
                    with pytest.raises(
                        InsufficientPrivilege, match="operator scope or installed deadline denied",
                    ):
                        operator.execute(scoped, (binding, requested))
                # A current scope cannot terminate a healthy idle session.
                assert operator.execute(scoped, (binding, 30)).fetchall() == []
                assert worker.execute("SELECT 1 AS n").fetchone()["n"] == 1
                # Fence new logins first. The scoped operator drains this
                # binding, never the unrelated tenant's live connection.
                with intents.alerts.connect(schema_name) as admin:
                    admin.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(
                        sql.Identifier(roles["work_a"][0]),
                    ))
                assert operator.execute(scoped, (binding, 30)).fetchall() == [
                    {"terminated_pid": pid, "terminated": True},
                ]
                with pytest.raises(psycopg.OperationalError):
                    worker.execute("SELECT 1")
                assert foreign.execute("SELECT 1 AS n").fetchone()["n"] == 1
                assert operator.execute(scoped, (binding, 30)).fetchall() == []
                with intents.alerts.connect(schema_name) as admin:
                    admin.execute(
                        "DELETE FROM shadow_watchdog_operator_scope WHERE binding_id = %s", (binding,),
                    )
                with pytest.raises(InsufficientPrivilege, match="operator scope or installed deadline denied"):
                    operator.execute(scoped, (binding, 30))
    finally:
        with psycopg.connect(intents.alerts.DSN, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(operator_role)))
            admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(operator_role)))


def test_database_wide_materializer_admission_capacity(claim_outbox):
    """Independent restricted sessions share one committed owner budget."""
    from hashlib import sha256
    from time import monotonic, sleep

    from psycopg.errors import InsufficientPrivilege, LockNotAvailable, TooManyConnections

    schema_name, connect, roles = claim_outbox
    principal = intents.alerts.principal()
    digest = sha256(principal.credential_ref.encode()).hexdigest()
    register = "SELECT shadow_register_materializer_session(%s) AS epoch"
    with intents.alerts.connect(schema_name) as admin:
        for script in ("shadow_outbox_delivery_guard.sql", "shadow_outbox_complete.sql"):
            admin.execute((intents.alerts.MIGRATIONS.parent / script).read_text())
        admin.execute("UPDATE shadow_materializer_capacity SET max_sessions = 1")
        for key in ("work_a", "work_b"):
            admin.execute(
                """INSERT INTO shadow_materializer_authority
                   (binding_id, actor_ref, credential_digest, expires_at)
                   SELECT binding_id, %s, %s, %s FROM shadow_outbox_role_bindings
                   WHERE role_oid = %s::regrole::oid""",
                (principal.audit_actor, digest, principal.expires_at, roles[key][0]),
            )
    a = _grant_session_registration(schema_name, roles["work_a"][0])
    b = _grant_session_registration(schema_name, roles["work_b"][0])

    def evidence():
        with intents.alerts.connect(schema_name) as admin:
            return (
                admin.execute(
                    "SELECT * FROM shadow_alert_delivery ORDER BY tenant_id, event_id"
                ).fetchall(),
                admin.execute(
                    "SELECT * FROM shadow_evaluations ORDER BY tenant_id, event_id"
                ).fetchall(),
                tuple(intents.count(admin, table) for table in (
                    "evaluation_alerts", "analyst_case_events", "security_audit_events",
                    "shadow_delivery_receipts",
                )),
            )

    before = evidence()
    first = connect("work_a")
    try:
        with connect("work_a") as peer, connect("work_b") as foreign:
            with pytest.raises(InsufficientPrivilege):
                peer.execute("SELECT * FROM shadow_materializer_capacity")
            with pytest.raises(InsufficientPrivilege):
                peer.execute("UPDATE shadow_materializer_capacity SET max_sessions = 32")
            with first.transaction(force_rollback=True):
                assert first.execute(register, (a,)).fetchone()["epoch"] == a
                # Two physical connections overlap while the first admission
                # transaction is unresolved. No process semaphore is involved.
                with pytest.raises(LockNotAvailable):
                    peer.execute(register, (a,))
                with pytest.raises(LockNotAvailable):
                    foreign.execute(register, (b,))
            # A rolled-back reservation never consumes capacity.
            assert first.execute(register, (a,)).fetchone()["epoch"] == a
            assert first.execute(register, (a,)).fetchone()["epoch"] == a
            with pytest.raises(TooManyConnections, match="admission capacity exhausted"):
                peer.execute(register, (a,))
            with pytest.raises(TooManyConnections, match="admission capacity exhausted"):
                foreign.execute(register, (b,))
            with pytest.raises(InsufficientPrivilege):
                foreign.execute(register, (a,))
            with peer.transaction(force_rollback=True):
                peer.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                with (
                    pytest.raises(InsufficientPrivilege, match="visibility or isolation denied"),
                    peer.transaction(),
                ):
                    peer.execute(register, (a,))
            assert evidence() == before

            # A live backend retains capacity, even while idle. Release only
            # after the database sees that exact backend retire.
            pid = first.info.backend_pid
            first.close()
            deadline = monotonic() + 5
            while True:
                with intents.alerts.connect(schema_name) as admin:
                    live = admin.execute(
                        "SELECT 1 FROM pg_stat_activity WHERE pid = %s", (pid,),
                    ).fetchone()
                if live is None:
                    break
                assert monotonic() < deadline
                sleep(0.05)
            assert foreign.execute(register, (b,)).fetchone()["epoch"] == b
            with pytest.raises(TooManyConnections, match="admission capacity exhausted"):
                peer.execute(register, (a,))
            assert evidence() == before
            with intents.alerts.connect(schema_name) as admin:
                assert intents.count(admin, "shadow_materializer_sessions") == 2
    finally:
        first.close()


def test_default_off_direct_delivery_runtime_recovers_committed_claim(
    claim_outbox, monkeypatch, tmp_path,
):
    import os
    import shutil
    from contextlib import contextmanager
    from dataclasses import replace
    from hashlib import sha256
    from pathlib import Path
    from tempfile import TemporaryDirectory
    from time import monotonic, sleep

    from psycopg import OperationalError, sql
    from psycopg.errors import CheckViolation, InsufficientPrivilege

    from gasha.cases.shadow_delivery_runtime import (
        MaterializerEndpoint,
        build_shadow_delivery_runtime,
    )
    from gasha.domain.models import DecisionAction
    from gasha.postgres_evaluations import AlertIntentPolicy

    schema_name, connect, roles = claim_outbox
    role = roles["work_a"][0]
    principal = intents.alerts.principal()
    configuration = AlertIntentPolicy("tenant-a", intents.alerts.ALERT_POLICY)
    digest = sha256(principal.credential_ref.encode()).hexdigest()
    with intents.alerts.connect(schema_name) as admin:
        for script in ("shadow_outbox_delivery_guard.sql", "shadow_outbox_complete.sql"):
            admin.execute((intents.alerts.MIGRATIONS.parent / script).read_text())
        admin.execute(
            """INSERT INTO shadow_materializer_authority
               (binding_id, actor_ref, credential_digest, expires_at)
               SELECT binding_id, %s, %s, %s FROM shadow_outbox_role_bindings
               WHERE role_oid = %s::regrole::oid""",
            (principal.audit_actor, digest, principal.expires_at, role),
        )
        for function in ("shadow_read_claimed_alert", "shadow_read_claimed_case_history"):
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION {}(uuid,uuid,text,text,text) TO {}"
            ).format(sql.Identifier(function), sql.Identifier(role)))
        admin.execute(sql.SQL(
            "GRANT EXECUTE ON FUNCTION shadow_complete_claimed_alert"
            "(uuid,uuid,text,text,text,text,text) TO {}"
        ).format(sql.Identifier(role)))
        admin.execute(sql.SQL(
            "GRANT EXECUTE ON FUNCTION shadow_recover_delivery"
            "(uuid,uuid,text,text,text,text,text) TO {}"
        ).format(sql.Identifier(role)))
    grant_claim(schema_name, role)
    binding = _grant_session_registration(schema_name, role)
    with connect("work_a") as probe:
        endpoint = MaterializerEndpoint(
            host=probe.info.host, port=probe.info.port, database=probe.info.dbname,
            login=role, ca_file=os.environ["GASHA_TEST_POSTGRES_TLS_CA"],
            ca_sha256=sha256(Path(os.environ["GASHA_TEST_POSTGRES_TLS_CA"]).read_bytes()).hexdigest(),
            password=probe.info.password,
        )
        # Granting the dispatcher alone does not authorize an unregistered
        # direct login or expose the individual terminal SQL capabilities.
        with pytest.raises(InsufficientPrivilege):
            probe.execute(
                "SELECT shadow_recover_delivery(NULL,NULL,%s,%s,%s,%s,%s)",
                (*claim_args()[:3], principal.audit_actor, digest),
            )
        with pytest.raises(InsufficientPrivilege):
            probe.execute(
                "SELECT shadow_reap_final_alert(%s,%s,%s,%s)",
                (uuid4(), *claim_args()[:3]),
            )

    calls = 0

    def revoked_after_claim():
        nonlocal calls
        calls += 1
        if calls >= 4:
            raise ValueError("verifier revoked after durable claim")
        return principal

    def build(credential, **kwargs):
        return build_shadow_delivery_runtime(
            configuration, credential, endpoint=endpoint, login=role, schema=schema_name,
            binding_id=binding, **kwargs,
        )

    assert build(revoked_after_claim) is None
    assert calls == 0
    assert endpoint.password not in repr(endpoint)
    with pytest.raises(ValueError, match="DSN forbidden"):
        build(revoked_after_claim, enabled=True, dsn="host=untrusted")
    with pytest.raises(ValueError, match="invalid protected materializer endpoint"):
        replace(endpoint, host="localhost,untrusted")
    with pytest.raises(ValueError, match="login mismatch"):
        build_shadow_delivery_runtime(
            configuration, revoked_after_claim, endpoint=replace(endpoint, login="wrong_role"),
            login=role, schema=schema_name, binding_id=binding, enabled=True,
        )
    with monkeypatch.context() as env:
        env.setenv("PGHOSTADDR", "127.0.0.1")
        with pytest.raises(ValueError, match="ambient PostgreSQL"):
            build(revoked_after_claim, enabled=True)
    clean = build(lambda: principal, enabled=True)
    assert clean is not None
    with monkeypatch.context() as env:
        env.setenv("PGSERVICE", "untrusted")
        with pytest.raises(ValueError, match="ambient PostgreSQL"):
            clean.poll_once()
    # An actual disposable server requests client certificates. Demonstrate
    # that the ambient identity is usable by the ordinary libpq client, then
    # observe the restricted runtime's own live connection without a cert.
    import psycopg

    home = tmp_path / "home"
    client_dir = home / ".postgresql"
    client_dir.mkdir(parents=True)
    shutil.copyfile(os.environ["GASHA_TEST_POSTGRES_TLS_CLIENT_CERT"], client_dir / "postgresql.crt")
    shutil.copyfile(os.environ["GASHA_TEST_POSTGRES_TLS_CLIENT_KEY"], client_dir / "postgresql.key")
    (client_dir / "postgresql.key").chmod(0o600)
    ssl_query = "SELECT client_dn FROM pg_stat_ssl WHERE pid = pg_backend_pid()"
    actual_connect = psycopg.connect
    observed = []

    def inspect_runtime_connect(*args, **kwargs):
        connection = actual_connect(*args, **kwargs)
        try:
            observed.append(connection.execute(ssl_query).fetchone()["client_dn"])
            connection.rollback()
        except Exception:
            connection.close()
            raise
        return connection

    with monkeypatch.context() as env:
        env.setenv("HOME", str(home))
        with actual_connect(
            host=endpoint.host, port=endpoint.port, dbname=endpoint.database,
            user=endpoint.login, password=endpoint.password, sslmode="verify-full",
            sslrootcert=endpoint.ca_file, sslcertmode="allow",
        ) as ordinary:
            assert "ambient-test-client" in ordinary.execute(ssl_query).fetchone()[0]
        env.setattr(psycopg, "connect", inspect_runtime_connect)
        assert clean.reap_once() is False
        assert observed == [None]

    # Exercise the actual restricted runtime through a real Unix peer-gated
    # gateway and disposable PostgreSQL TLS. The recording witness and mocked
    # namespace inventory are bounded test seams, not installation evidence.
    import socket
    import sys

    from test_postgres_shadow_physical_admission import _line, _process, _provision, _reserved_ports

    from gasha.cases import shadow_worker_transport
    from gasha.cases.shadow_delivery_runtime import build_protected_shadow_delivery_runtime

    gate_dir = tmp_path / "worker-gate"
    gate_dir.mkdir()
    route = shadow_worker_transport.WorkerGatewayRoute(6543, os.getuid())
    socket_path = gate_dir / f".s.PGSQL.{route.listen_port}"
    journal = gate_dir / "journal"
    # Match the server-observed tuple on the pinned direct CI route; a
    # published Docker localhost port may translate the source address/port.
    target = os.environ.get("GASHA_TEST_PG_DIRECT_TARGET")
    source = os.environ.get("GASHA_TEST_PG_DIRECT_SOURCE")
    assert bool(target) == bool(source), "incomplete direct route configuration"
    upstream_port = 5432 if target else endpoint.port
    target = target or "127.0.0.1"
    source = source or "127.0.0.1"
    header, _ = _provision(journal, upstream_port, 2, target, source)
    identity = journal.stat()
    _, installation_id, generation_id, *_ = header.decode().split()
    scripts = Path(__file__).resolve().parents[1] / "scripts"
    evidence = gate_dir / "witness"
    script = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from shadow_physical_admission import run
class Witness:
    def __init__(self):
        self.header = Path(sys.argv[5]).read_bytes()
        self.evidence = Path(sys.argv[2])
    def check(self, state, count):
        history = self.evidence.read_bytes() if self.evidence.exists() else b""
        assert state == self.header + history
        assert count == len(history.splitlines())
    def append(self, state, record, count):
        self.check(state, count)
        with self.evidence.open("ab") as file:
            assert file.write(record) == len(record)
run(sys.argv[3], (sys.argv[11], int(sys.argv[4])), 2,
    Path(sys.argv[5]), sys.argv[6], sys.argv[7], int(sys.argv[8]),
    int(sys.argv[9]), sys.argv[12], 30, witness=Witness(), worker_uid=int(sys.argv[10]))
"""
    args = [
        sys.executable, "-u", "-c", script, str(scripts), str(evidence), str(socket_path),
        str(upstream_port), str(journal), installation_id, generation_id,
        str(identity.st_dev), str(identity.st_ino), str(route.worker_uid), target, source,
    ]

    def protected_build(server=endpoint):
        return build_protected_shadow_delivery_runtime(
            configuration, lambda: principal, endpoint=server, login=role,
            schema=schema_name, binding_id=binding, gateway_route=route, enabled=True,
        )

    upstream_ports = []

    def inspect_protected_connect(*args, **kwargs):
        assert kwargs["hostaddr"] == "127.0.0.1"
        assert kwargs["host"] == endpoint.host
        assert kwargs["port"] != endpoint.port
        assert kwargs["sslmode"] == "verify-full"
        assert kwargs["require_auth"] == "scram-sha-256"
        assert kwargs["channel_binding"] == "require"
        connection = actual_connect(*args, **kwargs)
        try:
            assert connection.execute(
                "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()"
            ).fetchone()["ssl"] is True
            server_route = connection.execute(
                "SELECT host(inet_client_addr()) AS address, inet_client_port() AS port"
            ).fetchone()
            assert server_route["address"] == source
            upstream_ports.append(server_route["port"])
            connection.rollback()
        except BaseException:
            connection.close()
            raise
        return connection

    with monkeypatch.context() as env:
        env.setattr(shadow_worker_transport, "_GATEWAY_DIR", gate_dir)
        # Deliberately fail namespace verification before any reservation.
        env.setattr(socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")])
        protected = protected_build()
        assert protected is not None
        with pytest.raises(PermissionError, match="network namespace"):
            protected.reap_once()
        assert journal.read_bytes() == header
        env.setattr(socket, "if_nameindex", lambda: [(1, "lo")])
        with _process(args) as gate:
            assert _line(gate) == str(socket_path)
            with monkeypatch.context() as tls:
                tls.setattr(psycopg, "connect", inspect_protected_connect)
                assert protected.reap_once() is False
            assert len(upstream_ports) == 1
            assert _reserved_ports(journal, header) == upstream_ports
            assert journal.read_bytes() == header + evidence.read_bytes()
            assert gate.poll() is None, "gateway exited after successful TLS checkout"
            wrong_host = protected_build(replace(endpoint, host="wrong.invalid"))
            assert wrong_host is not None
            # A generic transport failure (including a dead gateway) cannot
            # satisfy this negative. libpq must reach the server certificate.
            with pytest.raises(
                OperationalError,
                match=r'server certificate .* does not match host name "wrong\.invalid"',
            ):
                wrong_host.reap_once()
            assert gate.poll() is None, f"gateway exited with status {gate.returncode}"
            ports = _reserved_ports(journal, header)
            assert len(ports) == 2 and ports[0] == upstream_ports[0]
            retained = journal.read_bytes()
            assert retained == header + evidence.read_bytes()
        # No gateway available: fail rather than use the still-live direct DB.
        assert clean.reap_once() is False
        with pytest.raises(OperationalError):
            protected.reap_once()
        assert journal.read_bytes() == retained == header + evidence.read_bytes()

    # Fail the snapshot context's exit after a real authenticated restricted
    # connection has been created, before checkout owns or registers it.
    from gasha.cases import shadow_delivery_runtime

    snapshot_failure = OSError("injected CA snapshot cleanup failure")
    acquired = []
    snapshot_paths = []

    @contextmanager
    def fail_snapshot_exit(*args, **kwargs):
        with TemporaryDirectory(*args, **kwargs) as directory:
            snapshot_paths.append(Path(directory))
            yield directory
        raise snapshot_failure

    def record_connection(*args, **kwargs):
        connection = actual_connect(*args, **kwargs)
        acquired.append(connection)
        return connection

    def evidence():
        with intents.alerts.connect(schema_name) as admin:
            return (
                admin.execute(
                    "SELECT tenant_id, event_id, state, attempts, leased_until "
                    "FROM shadow_alert_delivery ORDER BY tenant_id, event_id"
                ).fetchall(),
                tuple(intents.count(admin, table) for table in (
                    "shadow_evaluations", "evaluation_alerts", "analyst_case_events",
                    "shadow_delivery_receipts",
                )),
            )

    before_cleanup_failure = evidence()
    with monkeypatch.context() as injected:
        injected.setattr(shadow_delivery_runtime, "TemporaryDirectory", fail_snapshot_exit)
        injected.setattr(psycopg, "connect", record_connection)
        with pytest.raises(OSError, match="injected CA snapshot cleanup failure") as caught:
            clean.poll_once()
        assert caught.value is snapshot_failure
        assert len(acquired) == 1 and acquired[0].closed
        assert len(snapshot_paths) == 1 and not snapshot_paths[0].exists()

    # Inject a secondary close error after closing the real connection. The
    # primary failure must survive unchanged, with only a redacted note.
    snapshot_failure = OSError("second injected CA snapshot cleanup failure")
    secondary_failure = RuntimeError("sensitive-secondary-driver-diagnostic")

    class CloseThenFail:
        def __init__(self, connection):
            self.connection = connection

        def close(self):
            self.connection.close()
            raise secondary_failure

    def record_failing_close(*args, **kwargs):
        return CloseThenFail(record_connection(*args, **kwargs))

    with monkeypatch.context() as injected:
        injected.setattr(shadow_delivery_runtime, "TemporaryDirectory", fail_snapshot_exit)
        injected.setattr(psycopg, "connect", record_failing_close)
        with pytest.raises(OSError, match="second injected CA snapshot cleanup failure") as caught:
            clean.poll_once()
        assert caught.value is snapshot_failure
        assert caught.value.__notes__ == ["materializer connection close failed"]
        assert caught.value.__context__ is None
        assert caught.value.__cause__ is None
        assert len(acquired) == 2 and all(connection.closed for connection in acquired)
        assert len(snapshot_paths) == 2 and not snapshot_paths[1].exists()

    # Server-side session disappearance can lag client close. Bound the wait
    # and refresh the activity snapshot rather than relying on garbage collection.
    deadline = monotonic() + 5
    with intents.alerts.connect(schema_name) as admin:
        while True:
            admin.execute("SELECT pg_stat_clear_snapshot()")
            remaining = admin.execute(
                "SELECT count(*) AS n FROM pg_stat_activity WHERE usename = %s", (role,),
            ).fetchone()["n"]
            if remaining == 0:
                break
            assert monotonic() < deadline, "restricted materializer session retained"
            sleep(0.02)

    assert evidence() == before_cleanup_failure
    assert clean.reap_once() is False  # slot released; normal authenticated cleanup
    assert evidence() == before_cleanup_failure

    # Prove the server really accepts an unapproved authentication mode,
    # then require the runtime to reject it before any registration or effect.
    with actual_connect(
        host=endpoint.host, port=endpoint.port, dbname=endpoint.database,
        user="gasha_tls_unapproved", sslmode="verify-full",
        sslrootcert=endpoint.ca_file, sslcertmode="disable",
    ) as unapproved:
        assert unapproved.execute("SELECT current_user").fetchone()[0] == "gasha_tls_unapproved"
    unapproved_runtime = build_shadow_delivery_runtime(
        configuration, lambda: principal,
        endpoint=replace(endpoint, login="gasha_tls_unapproved"),
        login="gasha_tls_unapproved", schema=schema_name, binding_id=binding, enabled=True,
    )
    assert unapproved_runtime is not None
    with pytest.raises(OperationalError, match="(?i)auth|channel binding"):
        unapproved_runtime.poll_once()

    ca_copy = tmp_path / "pinned.crt"
    ca_copy.write_bytes(Path(endpoint.ca_file).read_bytes())
    ca_copy.chmod(0o600)
    copied_endpoint = replace(endpoint, ca_file=str(ca_copy))
    copied_runtime = build_shadow_delivery_runtime(
        configuration, lambda: principal, endpoint=copied_endpoint,
        login=role, schema=schema_name, binding_id=binding, enabled=True,
    )
    assert copied_runtime is not None
    ca_copy.chmod(0o666)
    with pytest.raises(ValueError, match="ownership or mode"):
        copied_runtime.poll_once()
    ca_copy.chmod(0o600)
    ca_copy.write_bytes(b"replaced trust anchor")
    with pytest.raises(ValueError, match="digest mismatch"):
        copied_runtime.poll_once()
    ca_copy.unlink()
    ca_copy.symlink_to(endpoint.ca_file)
    with pytest.raises(ValueError, match="unavailable protected"):
        copied_runtime.poll_once()
    # A validly pinned but unrelated certificate must still fail server TLS.
    wrong_ca = Path(os.environ["GASHA_TEST_POSTGRES_TLS_CLIENT_CERT"])
    wrong_ca_runtime = build_shadow_delivery_runtime(
        configuration, lambda: principal,
        endpoint=replace(endpoint, ca_file=str(wrong_ca),
                         ca_sha256=sha256(wrong_ca.read_bytes()).hexdigest()),
        login=role, schema=schema_name, binding_id=binding, enabled=True,
    )
    assert wrong_ca_runtime is not None
    with pytest.raises(OperationalError):
        wrong_ca_runtime.poll_once()
    wrong_password_runtime = build_shadow_delivery_runtime(
        configuration, lambda: principal, endpoint=replace(endpoint, password="wrong-test-password"),
        login=role, schema=schema_name, binding_id=binding, enabled=True,
    )
    assert wrong_password_runtime is not None
    with pytest.raises(OperationalError):
        wrong_password_runtime.poll_once()

    # The CI certificate has only DNS:localhost, not an IP SAN. Connecting
    # to the same server by IP must fail before any ledger mutation.
    wrong_name = build_shadow_delivery_runtime(
        configuration, lambda: principal, endpoint=replace(endpoint, host="127.0.0.1"),
        login=role, schema=schema_name, binding_id=binding, enabled=True,
    )
    assert wrong_name is not None
    with pytest.raises(OperationalError):
        wrong_name.poll_once()
    with intents.alerts.connect(schema_name) as admin:
        assert admin.execute(
            "SELECT state, attempts FROM shadow_alert_delivery WHERE tenant_id = 'tenant-a'"
        ).fetchone() == {"state": "pending", "attempts": 0}
        assert intents.count(admin, "evaluation_alerts") == 0
    with pytest.raises(ValueError, match="enable flag"):
        build(revoked_after_claim, enabled="true")
    failing = build(revoked_after_claim, enabled=True)
    assert failing is not None
    with pytest.raises(ValueError, match="revoked after durable claim"):
        failing.poll_once()
    with intents.alerts.connect(schema_name) as admin:
        first = admin.execute(
            "SELECT event_id, state, attempts FROM shadow_alert_delivery WHERE tenant_id = 'tenant-a'"
        ).fetchone()
        assert first["state"] == "pending" and first["attempts"] == 1
        for table in ("evaluation_alerts", "analyst_case_events", "shadow_delivery_receipts"):
            assert intents.count(admin, table) == 0
        assert admin.execute(
            "SELECT count(*) AS n FROM pg_stat_activity WHERE usename = %s", (role,),
        ).fetchone()["n"] == 0
    later = intents.alerts.event()
    assert intents.score(schema_name, later).effective_action is DecisionAction.NO_ACTION_SHADOW
    with intents.alerts.connect(schema_name) as admin:
        admin.execute(
            "UPDATE shadow_alert_delivery SET leased_until = clock_timestamp() - interval '1 second'"
            " WHERE event_id = %s", (first["event_id"],),
        )
    running = build(lambda: principal, enabled=True)
    assert running is not None
    first_case = running.poll_once()
    assert first_case is not None and running.poll_once() == first_case
    assert running.poll_once() is None
    with intents.alerts.connect(schema_name) as admin:
        assert intents.count(admin, "evaluation_alerts") == 2
        assert intents.count(admin, "analyst_case_events") == 1
        assert intents.count(admin, "shadow_delivery_receipts") == 2
        assert intents.count(admin, "shadow_evaluations") == 3
        assert admin.execute(
            "SELECT state, attempts FROM shadow_alert_delivery WHERE event_id = %s",
            (first["event_id"],),
        ).fetchone() == {"state": "delivered", "attempts": 2}
        assert admin.execute(
            "SELECT state, attempts FROM shadow_alert_delivery WHERE tenant_id = 'tenant-b'"
        ).fetchone() == {"state": "pending", "attempts": 0}

    # The first failed event exercises normal retry/backoff and live final
    # failure. The second exercises terminal audit outage, then expired-final
    # recovery. No bank action or case side effect may result from either.
    for fail_terminal_audit in (False, True):
        event = intents.alerts.event()
        assert intents.score(schema_name, event).effective_action is DecisionAction.NO_ACTION_SHADOW
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(
                "ALTER TABLE security_audit_events ADD CONSTRAINT runtime_alert_outage "
                "CHECK (action <> 'alert.generate') NOT VALID"
            )
            pending = admin.execute(
                "SELECT event_id FROM shadow_alert_delivery "
                "WHERE tenant_id = 'tenant-a' AND state = 'pending'"
            ).fetchone()
            event_id = pending["event_id"]
            if fail_terminal_audit:
                admin.execute(
                    "ALTER TABLE security_audit_events ADD CONSTRAINT runtime_terminal_outage "
                    "CHECK (action <> 'alert.dead_letter') NOT VALID"
                )
        for attempt in (1, 2, 3):
            with pytest.raises(CheckViolation):
                running.poll_once()
            with intents.alerts.connect(schema_name) as admin:
                row = admin.execute(
                    "SELECT state, attempts, failure_category, lease_token, "
                    "available_at > clock_timestamp() AS backoff "
                    "FROM shadow_alert_delivery WHERE event_id = %s", (event_id,),
                ).fetchone()
                assert row["attempts"] == attempt
                if attempt < 3:
                    assert row["state"] == "pending" and row["lease_token"] is None
                    assert row["failure_category"] == "materialization_failed"
                    assert row["backoff"]
                    admin.execute(
                        "UPDATE shadow_alert_delivery SET available_at = clock_timestamp() "
                        "WHERE event_id = %s", (event_id,),
                    )
                elif fail_terminal_audit:
                    assert row["state"] == "pending" and row["lease_token"] is not None
                    admin.execute(
                        "UPDATE shadow_alert_delivery "
                        "SET leased_until = clock_timestamp() - interval '1 second' "
                        "WHERE event_id = %s", (event_id,),
                    )
                else:
                    assert row["state"] == "dead_letter" and row["lease_token"] is None
                    assert row["failure_category"] == "materialization_failed"
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(
                "ALTER TABLE security_audit_events DROP CONSTRAINT runtime_alert_outage"
            )
        if fail_terminal_audit:
            # Restore ordinary alert auditing but leave terminal audit persistently
            # unavailable. Recovery must fail closed while an unrelated intent
            # can be scored and delivered on its own registered connection.
            from threading import Event, Thread
            from time import monotonic, sleep

            from gasha.cases.shadow_delivery_supervisor import build_shadow_delivery_supervisor

            def supervisor(enabled=False):
                return build_shadow_delivery_supervisor(
                    configuration, lambda: principal, endpoint=endpoint, login=role,
                    schema=schema_name, binding_id=binding, enabled=enabled,
                )

            assert supervisor() is None
            service = supervisor(enabled=True)
            assert service is not None
            with intents.alerts.connect(schema_name) as admin:
                failed_before = admin.execute(
                    "SELECT * FROM shadow_alert_delivery WHERE event_id = %s",
                    (event_id,),
                ).fetchone()
                terminal_before = admin.execute(
                    "SELECT count(*) AS n FROM security_audit_events "
                    "WHERE action = 'alert.dead_letter'"
                ).fetchone()["n"]
            for _ in range(2):
                with pytest.raises(CheckViolation):
                    running.reap_once()
            # Block only the terminal audit insert using a session advisory lock.
            # A real restricted reaper is now waiting inside PostgreSQL while
            # new scoring and alert materialization continue on distinct sessions.
            with intents.alerts.connect(schema_name) as admin:
                admin.execute("""
                    CREATE FUNCTION runtime_pause_terminal() RETURNS trigger
                    LANGUAGE plpgsql AS $pause$
                    BEGIN
                        IF NEW.action = 'alert.dead_letter' THEN
                            PERFORM pg_catalog.pg_advisory_xact_lock(714739);
                        END IF;
                        RETURN NEW;
                    END;
                    $pause$;
                    CREATE TRIGGER runtime_pause_terminal
                    BEFORE INSERT ON security_audit_events FOR EACH ROW
                    EXECUTE FUNCTION runtime_pause_terminal();
                """)
            stop = Event()
            thread = Thread(target=service.run, args=(stop,), name="shadow-poll")
            def wait_for(predicate, timeout=15):
                deadline = monotonic() + timeout
                while monotonic() < deadline:
                    if predicate():
                        return
                    sleep(0.02)
                pytest.fail("supervised delivery progress deadline exceeded")

            def waiting_in_database():
                with intents.alerts.connect(schema_name) as admin:
                    return admin.execute(
                        "SELECT count(*) AS n FROM pg_stat_activity "
                        "WHERE usename = %s AND wait_event = 'advisory'", (role,),
                    ).fetchone()["n"] == 1

            with intents.alerts.connect(schema_name) as blocker:
                blocker.execute("SELECT pg_advisory_lock(714739)")
                thread.start()
                try:
                    wait_for(waiting_in_database, timeout=5)
                    # A second supervisor cannot compete for process slots.
                    duplicate = supervisor(enabled=True)
                    with pytest.raises(RuntimeError, match="already active"):
                        duplicate.run(Event())
                    another = intents.alerts.event()
                    assert intents.score(
                        schema_name, another,
                    ).effective_action is DecisionAction.NO_ACTION_SHADOW
                    wait_for(lambda service=service: service.progress()[0].effects == 1, timeout=5)
                    assert waiting_in_database()
                    with intents.alerts.connect(schema_name) as admin:
                        assert admin.execute(
                            "SELECT count(*) AS n FROM pg_stat_activity WHERE usename = %s",
                            (role,),
                        ).fetchone()["n"] <= 2
                        evaluations_before = admin.execute(
                            "SELECT row_to_json(e)::text AS evidence FROM shadow_evaluations e "
                            "ORDER BY row_to_json(e)::text"
                        ).fetchall()
                    blocker.execute("SELECT pg_advisory_unlock(714739)")
                    wait_for(lambda service=service: service.progress()[1].failures >= 2)
                    poll, reap = service.progress()
                    assert poll.effects == 1 and reap.effects == 0
                    assert reap.consecutive_failures >= 2
                    with intents.alerts.connect(schema_name) as admin:
                        assert admin.execute(
                            "SELECT * FROM shadow_alert_delivery WHERE event_id = %s",
                            (event_id,),
                        ).fetchone() == failed_before
                        assert intents.count(admin, "evaluation_alerts") == 3
                        assert intents.count(admin, "shadow_delivery_receipts") == 3
                        assert intents.count(admin, "analyst_case_events") == 1
                        assert admin.execute(
                            "SELECT count(*) AS n FROM security_audit_events "
                            "WHERE action = 'alert.dead_letter'"
                        ).fetchone()["n"] == terminal_before
                        assert admin.execute(
                            "SELECT row_to_json(e)::text AS evidence FROM shadow_evaluations e "
                            "ORDER BY row_to_json(e)::text"
                        ).fetchall() == evaluations_before
                        admin.execute(
                            "ALTER TABLE security_audit_events "
                            "DROP CONSTRAINT runtime_terminal_outage"
                        )
                    wait_for(lambda service=service: service.progress()[1].effects == 1)
                finally:
                    stop.set()
                    # The lock might already have been released; closing the
                    # session also releases it if an assertion failed earlier.
                    blocker.execute("SELECT pg_advisory_unlock_all()")
                    thread.join(timeout=45)
                assert not thread.is_alive()
                assert service.fatal_lanes() == ()
            with intents.alerts.connect(schema_name) as admin:
                assert admin.execute(
                    "SELECT count(*) AS n FROM pg_stat_activity WHERE usename = %s", (role,),
                ).fetchone()["n"] == 0
                admin.execute("DROP TRIGGER runtime_pause_terminal ON security_audit_events")
                admin.execute("DROP FUNCTION runtime_pause_terminal()")
            assert running.reap_once() is False
            with intents.alerts.connect(schema_name) as admin:
                assert admin.execute(
                    "SELECT state, failure_category FROM shadow_alert_delivery WHERE event_id = %s",
                    (event_id,),
                ).fetchone() == {"state": "dead_letter", "failure_category": "lease_expired"}
    assert running.poll_once() is None
    with intents.alerts.connect(schema_name) as admin:
        assert intents.count(admin, "evaluation_alerts") == 3
        assert intents.count(admin, "analyst_case_events") == 1
        assert intents.count(admin, "shadow_delivery_receipts") == 3
        assert intents.count(admin, "shadow_evaluations") == 6
        assert admin.execute(
            "SELECT count(*) AS n FROM security_audit_events "
            "WHERE action = 'alert.dead_letter'"
        ).fetchone()["n"] == 2
        assert admin.execute(
            "SELECT state, attempts FROM shadow_alert_delivery WHERE tenant_id = 'tenant-b'"
        ).fetchone() == {"state": "pending", "attempts": 0}

    # A fatal verifier exit after physical login/session registration must
    # unwind the real restricted connection, stop the healthy peer, and
    # reach the supervisor caller as a redacted failure, not a normal exit.
    from threading import Event, Timer, current_thread, local

    from gasha.cases.shadow_delivery_supervisor import build_shadow_delivery_supervisor
    from gasha.cases.shadow_materializer_checkout import DedicatedMaterializerCheckout

    def exercise_fatal_lane(fatal_reap):
        peer_completed = Event()
        calls = local()
        stop = Event()
        original_poll = DedicatedMaterializerCheckout.poll_once
        original_reap = DedicatedMaterializerCheckout.reap_once

        def credential():
            calls.count = getattr(calls, "count", 0) + 1
            is_reap = current_thread().name == "shadow-reap"
            # Inject after the registration commit, not while holding the
            # database-wide admission row lock. The healthy peer can then
            # independently acquire its own slot.
            if is_reap == fatal_reap and calls.count == 3:
                peer_completed.wait(timeout=8)
                raise SystemExit("synthetic-sensitive-fatal-payload")
            return principal

        def observe_poll(checkout, **kwargs):
            calls.count = 0
            result = original_poll(checkout, **kwargs)
            if fatal_reap:
                peer_completed.set()
            return result

        def observe_reap(checkout):
            calls.count = 0
            result = original_reap(checkout)
            if not fatal_reap:
                peer_completed.set()
            return result

        with monkeypatch.context() as patch:
            patch.setattr(DedicatedMaterializerCheckout, "poll_once", observe_poll)
            patch.setattr(DedicatedMaterializerCheckout, "reap_once", observe_reap)
            fatal_service = build_shadow_delivery_supervisor(
                configuration, credential, endpoint=endpoint, login=role,
                schema=schema_name, binding_id=binding, enabled=True,
            )
            assert fatal_service is not None
            watchdog = Timer(15, stop.set)
            watchdog.start()
            try:
                with pytest.raises(
                    RuntimeError, match="^shadow delivery supervisor fatal lane$",
                ):
                    fatal_service.run(stop)
            finally:
                stop.set()
                watchdog.cancel()
                watchdog.join()
            assert peer_completed.is_set()
            assert fatal_service.fatal_lanes() == (("reap" if fatal_reap else "poll"),)
            assert stop.is_set()
            # A failed supervisor cannot be reused as a healthy service.
            with pytest.raises(RuntimeError, match="fatal lane"):
                fatal_service.run(Event())
        with intents.alerts.connect(schema_name) as admin:
            assert admin.execute(
                "SELECT count(*) AS n FROM pg_stat_activity WHERE usename = %s", (role,),
            ).fetchone()["n"] == 0
            assert intents.count(admin, "evaluation_alerts") == 3
            assert intents.count(admin, "analyst_case_events") == 1
            assert intents.count(admin, "shadow_delivery_receipts") == 3
            assert intents.count(admin, "shadow_evaluations") == 6
            assert admin.execute(
                "SELECT count(*) AS n FROM security_audit_events "
                "WHERE action = 'alert.dead_letter'"
            ).fetchone()["n"] == 2
            assert admin.execute(
                "SELECT state, attempts FROM shadow_alert_delivery WHERE tenant_id = 'tenant-b'"
            ).fetchone() == {"state": "pending", "attempts": 0}

    exercise_fatal_lane(True)
    exercise_fatal_lane(False)
    # A new supervisor can acquire the process guard after fatal shutdown.
    clean = build_shadow_delivery_supervisor(
        configuration, lambda: principal, endpoint=endpoint, login=role,
        schema=schema_name, binding_id=binding, enabled=True,
    )
    assert clean is not None
    stopped = Event()
    stopped.set()
    clean.run(stopped)
    assert clean.fatal_lanes() == ()


@pytest.mark.parametrize("restricted_outbox", [True], indirect=True)
def test_colliding_registered_logins_recover_complete_and_retire(claim_outbox):
    """Both exact identities must retain their own epoch through recovery and commit."""
    from dataclasses import replace
    from hashlib import sha256
    from time import monotonic, sleep

    from psycopg import sql
    from psycopg.errors import InsufficientPrivilege, ObjectNotInPrerequisiteState

    schema_name, connect, roles = claim_outbox
    keys = ("work_a", "work_b")
    principals = {
        key: replace(
            intents.alerts.principal(tenant=roles[key][1]),
            subject=f"synthetic-{key}", credential_ref=f"synthetic-{key}",
        )
        for key in keys
    }
    auth = {
        key: (p.audit_actor, sha256(p.credential_ref.encode()).hexdigest())
        for key, p in principals.items()
    }
    complete = "SELECT * FROM shadow_complete_claimed_alert(%s,%s,%s,%s,%s,%s,%s)"
    recover = "SELECT shadow_recover_delivery(%s,%s,%s,%s,%s,%s,%s) AS recovered"
    register = "SELECT shadow_register_materializer_session(%s) AS epoch"
    with intents.alerts.connect(schema_name) as admin:
        for script in ("shadow_outbox_delivery_guard.sql", "shadow_outbox_complete.sql"):
            admin.execute((intents.alerts.MIGRATIONS.parent / script).read_text())
        for key in keys:
            admin.execute(
                """INSERT INTO shadow_materializer_authority
                   (binding_id, actor_ref, credential_digest, expires_at)
                   SELECT binding_id, %s, %s, %s FROM shadow_outbox_role_bindings
                   WHERE role_oid = (SELECT oid FROM pg_roles WHERE rolname = %s)""",
                (*auth[key], principals[key].expires_at, roles[key][0]),
            )
            for function in ("shadow_complete_claimed_alert", "shadow_recover_delivery"):
                admin.execute(sql.SQL(
                    "GRANT EXECUTE ON FUNCTION {}(uuid,uuid,text,text,text,text,text) TO {}"
                ).format(sql.Identifier(function), sql.Identifier(roles[key][0])))
    bindings = {key: _grant_session_registration(schema_name, roles[key][0]) for key in keys}
    for key in keys:
        grant_claim(schema_name, roles[key][0])

    canonical = (
        "shadow_evaluations", "fraud_decision_audit",
        "evaluation_alert_policy_provenance", "shadow_alert_intents",
    )
    effects = (
        "shadow_alert_delivery", "evaluation_alerts", "analyst_case_events",
        "shadow_delivery_receipts", "security_audit_events",
    )

    def snapshot():
        with intents.alerts.connect(schema_name) as admin:
            return {
                table: admin.execute(sql.SQL(
                    "SELECT to_jsonb(t) AS row FROM {} t ORDER BY to_jsonb(t)"
                ).format(sql.Identifier(table))).fetchall()
                for table in (*canonical, *effects)
            }

    def registered_sessions():
        with intents.alerts.connect(schema_name) as admin:
            return admin.execute(
                "SELECT to_jsonb(m) AS row FROM shadow_materializer_sessions m ORDER BY to_jsonb(m)"
            ).fetchall()

    def args(key, claim):
        return (*retry_args(claim), *auth[key])

    with connect("work_a") as a, connect("work_b") as b:
        sessions = {"work_a": a, "work_b": b}
        claims = {
            key: sessions[key].execute(CLAIM_SQL, (*claim_args()[:3], 300)).fetchone()
            for key in keys
        }
        assert all(claims.values())
        before = snapshot()
        for key, foreign in (("work_a", "work_b"), ("work_b", "work_a")):
            db = sessions[key]
            for statement in (complete, recover):
                with pytest.raises(InsufficientPrivilege, match="previously registered"):
                    db.execute(statement, args(key, claims[key]))
            registry_before = registered_sessions()
            with pytest.raises(InsufficientPrivilege):
                db.execute(register, (bindings[foreign],))
            assert registered_sessions() == registry_before
            assert db.execute(register, (bindings[key],)).fetchone()["epoch"] == bindings[key]
            assert len(registered_sessions()) == len(registry_before) + 1
        for key, foreign in (("work_a", "work_b"), ("work_b", "work_a")):
            db = sessions[key]
            for statement in (complete, recover):
                with pytest.raises(ObjectNotInPrerequisiteState):
                    db.execute(statement, args(key, claims[foreign]))
                with pytest.raises(InsufficientPrivilege):
                    db.execute(statement, args(foreign, claims[key]))
            db.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(roles[key][0])))
            try:
                for statement in (complete, recover):
                    with pytest.raises(InsufficientPrivilege):
                        db.execute(statement, args(key, claims[key]))
            finally:
                db.execute("RESET ROLE")
        assert snapshot() == before

        for key in keys:
            db = sessions[key]
            original = claims[key]
            assert db.execute(recover, args(key, original)).fetchone()["recovered"] is True
            with pytest.raises(ObjectNotInPrerequisiteState):
                db.execute(recover, args(key, original))
            with intents.alerts.connect(schema_name) as admin:
                row = admin.execute(
                    "SELECT state, attempts, lease_token FROM shadow_alert_delivery "
                    "WHERE tenant_id = %s AND event_id = %s",
                    (roles[key][1], original["event_id"]),
                ).fetchone()
                assert row == {"state": "pending", "attempts": 1, "lease_token": None}
                admin.execute(
                    "UPDATE shadow_alert_delivery SET available_at = clock_timestamp() "
                    "WHERE tenant_id = %s AND event_id = %s",
                    (roles[key][1], original["event_id"]),
                )
            next_claim = db.execute(CLAIM_SQL, (*claim_args()[:3], 300)).fetchone()
            assert next_claim["event_id"] == original["event_id"]
            assert next_claim["lease_token"] != original["lease_token"]
            with pytest.raises(ObjectNotInPrerequisiteState):
                db.execute(complete, args(key, original))
            assert db.execute(complete, args(key, next_claim)).fetchone()["selected_case_id"]
            with pytest.raises(ObjectNotInPrerequisiteState):
                db.execute(complete, args(key, next_claim))

    delivered = snapshot()
    assert all(delivered[t] == before[t] for t in canonical)
    with intents.alerts.connect(schema_name) as admin:
        assert admin.execute(
            "SELECT state, attempts, lease_token FROM shadow_alert_delivery ORDER BY tenant_id"
        ).fetchall() == [{"state": "delivered", "attempts": 2, "lease_token": None}] * 2
        assert intents.count(admin, "evaluation_alerts") == 2
        assert intents.count(admin, "analyst_case_events") == 2
        assert intents.count(admin, "shadow_delivery_receipts") == 2
        assert intents.count(admin, "security_audit_events") == 4
        for key in keys:
            tenant = roles[key][1]
            assert admin.execute(
                """SELECT count(*) AS n FROM shadow_delivery_receipts r
                   JOIN security_audit_events s ON
                   (r.actor_ref, r.event_ref, r.attempt_ref, r.effect_xid) =
                   (s.actor_ref, s.event_ref, s.attempt_ref, s.delivery_effect_xid)
                   WHERE r.tenant_id = %s AND r.binding_id = %s AND r.actor_ref = %s
                   AND s.tenant_ref = %s AND s.action = 'alert.generate'
                   AND s.result = 'allowed'""",
                (tenant, bindings[key], auth[key][0], sha256(tenant.encode()).hexdigest()),
            ).fetchone()["n"] == 1
            with (
                pytest.raises(ObjectNotInPrerequisiteState, match="fence materializer login"),
                admin.transaction(),
            ):
                admin.execute(
                    "DELETE FROM shadow_outbox_role_bindings WHERE binding_id = %s",
                    (bindings[key],),
                )
            admin.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(roles[key][0])))
            admin.commit()
            deadline = monotonic() + 5
            while True:
                admin.execute("SELECT pg_stat_clear_snapshot()")
                active = admin.execute(
                    "SELECT count(*) AS n FROM pg_stat_activity WHERE usename = %s",
                    (roles[key][0],),
                ).fetchone()["n"]
                if active == 0:
                    break
                assert monotonic() < deadline, "restricted login did not drain"
                sleep(0.05)
            admin.execute(
                "DELETE FROM shadow_outbox_role_bindings WHERE binding_id = %s",
                (bindings[key],),
            )
            admin.commit()
            with (
                pytest.raises(ObjectNotInPrerequisiteState, match="fresh login identity"),
                admin.transaction(),
            ):
                admin.execute(
                    """INSERT INTO shadow_outbox_role_bindings (role_oid, tenant_id, lane)
                       SELECT oid, %s, 'materializer' FROM pg_roles WHERE rolname = %s""",
                    (tenant, roles[key][0]),
                )
    assert snapshot() == delivered


@pytest.mark.parametrize("restricted_outbox", [True], indirect=True)
@pytest.mark.parametrize("owner_key, foreign_key", [("work_a", "work_b"), ("work_b", "work_a")])
@pytest.mark.parametrize("terminal", ["expired", "live"])
def test_registered_collision_terminal_recovery(claim_outbox, owner_key, foreign_key, terminal):
    """Registered recovery may terminate only its own fenced final intent."""
    from dataclasses import replace
    from hashlib import sha256

    from psycopg import sql
    from psycopg.errors import CheckViolation, InsufficientPrivilege, ObjectNotInPrerequisiteState

    schema_name, connect, roles = claim_outbox
    tenant = roles[owner_key][1]
    principals = {
        key: replace(
            intents.alerts.principal(tenant=roles[key][1]),
            subject=f"reap-{key}", credential_ref=f"reap-{key}",
        )
        for key in (owner_key, foreign_key)
    }
    recover = "SELECT shadow_recover_delivery(%s,%s,%s,%s,%s,%s,%s) AS recovered"
    register = "SELECT shadow_register_materializer_session(%s) AS epoch"
    with intents.alerts.connect(schema_name) as admin:
        # Retire the spare fixture binding before installing the admission
        # guard, leaving a real unbound login with an accidental execute grant.
        admin.execute(
            "DELETE FROM shadow_outbox_role_bindings WHERE role_oid = "
            "(SELECT oid FROM pg_roles WHERE rolname = %s)",
            (roles["peer_a"][0],),
        )
        for script in ("shadow_outbox_delivery_guard.sql", "shadow_outbox_complete.sql"):
            admin.execute((intents.alerts.MIGRATIONS.parent / script).read_text())
        for key, principal in principals.items():
            admin.execute(
                """INSERT INTO shadow_materializer_authority
                   (binding_id, actor_ref, credential_digest, expires_at)
                   SELECT binding_id, %s, %s, %s FROM shadow_outbox_role_bindings
                   WHERE role_oid = (SELECT oid FROM pg_roles WHERE rolname = %s)""",
                (principal.audit_actor, sha256(principal.credential_ref.encode()).hexdigest(),
                 principal.expires_at, roles[key][0]),
            )
        for key in (owner_key, foreign_key, "peer_a"):
            admin.execute(sql.SQL(
                "GRANT EXECUTE ON FUNCTION shadow_recover_delivery"
                "(uuid,uuid,text,text,text,text,text) TO {}"
            ).format(sql.Identifier(roles[key][0])))
    bindings = {
        key: _grant_session_registration(schema_name, roles[key][0])
        for key in (owner_key, foreign_key)
    }
    grant_claim(schema_name, roles[owner_key][0])
    immutable = (
        "shadow_evaluations", "fraud_decision_audit",
        "evaluation_alert_policy_provenance", "shadow_alert_intents",
        "evaluation_alerts", "analyst_case_events", "shadow_delivery_receipts",
    )

    def snapshot():
        with intents.alerts.connect(schema_name) as admin:
            return {
                table: admin.execute(sql.SQL(
                    "SELECT to_jsonb(t) AS row FROM {} t ORDER BY to_jsonb(t)"
                ).format(sql.Identifier(table))).fetchall()
                for table in (*immutable, "shadow_alert_delivery",
                              "security_audit_events", "shadow_materializer_sessions")
            }

    def args(key, claim):
        principal = principals[key]
        fence = (None, None) if terminal == "expired" else (claim["event_id"], claim["lease_token"])
        return (*fence, *claim_args()[:3], principal.audit_actor,
                sha256(principal.credential_ref.encode()).hexdigest())

    def no_eligible_recovery(db, key, claim):
        if terminal == "expired":
            assert db.execute(recover, args(key, claim)).fetchone()["recovered"] is False
        else:
            with pytest.raises(ObjectNotInPrerequisiteState, match="recovery fence lost"):
                db.execute(recover, args(key, claim))

    with connect(owner_key) as owner, connect(foreign_key) as foreign, connect("peer_a") as unbound:
        event_id = None
        for attempt in range(1, 4):
            claim = owner.execute(CLAIM_SQL, (*claim_args()[:3], 300)).fetchone()
            assert claim is not None
            if event_id is None:
                event_id = claim["event_id"]
            assert claim["event_id"] == event_id
            with intents.alerts.connect(schema_name) as admin:
                assert admin.execute(
                    "SELECT attempts FROM shadow_alert_delivery WHERE tenant_id = %s",
                    (tenant,),
                ).fetchone()["attempts"] == attempt
                if attempt < 3 or terminal == "expired":
                    admin.execute(
                        "UPDATE shadow_alert_delivery SET leased_until = clock_timestamp() - interval '1s'"
                        " WHERE tenant_id = %s",
                        (tenant,),
                    )

        before = snapshot()
        with pytest.raises(InsufficientPrivilege, match="bound materializer login"):
            unbound.execute(recover, args(owner_key, claim))
        with pytest.raises(InsufficientPrivilege, match="previously registered"):
            owner.execute(recover, args(owner_key, claim))
        assert snapshot() == before

        assert owner.execute(register, (bindings[owner_key],)).fetchone()["epoch"] == bindings[owner_key]
        assert foreign.execute(register, (bindings[foreign_key],)).fetchone()["epoch"] == bindings[foreign_key]
        before = snapshot()
        no_eligible_recovery(foreign, foreign_key, claim)
        with pytest.raises(InsufficientPrivilege, match="credential binding denied"):
            foreign.execute(recover, args(owner_key, claim))
        assert snapshot() == before
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(
                "UPDATE shadow_materializer_authority SET expires_at = clock_timestamp() - interval '1s'"
                " WHERE binding_id = %s",
                (bindings[owner_key],),
            )
        with pytest.raises(InsufficientPrivilege, match="credential binding denied"):
            owner.execute(recover, args(owner_key, claim))
        assert snapshot() == before
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(
                "UPDATE shadow_materializer_authority SET expires_at = %s WHERE binding_id = %s",
                (principals[owner_key].expires_at, bindings[owner_key]),
            )

        # A terminal audit outage must roll back the state transition in both modes.
        with intents.alerts.connect(schema_name) as admin:
            admin.execute(
                "ALTER TABLE security_audit_events ADD CONSTRAINT collision_terminal_audit_outage "
                "CHECK (action <> 'alert.dead_letter') NOT VALID"
            )
        try:
            with pytest.raises(CheckViolation):
                owner.execute(recover, args(owner_key, claim))
            assert snapshot() == before
        finally:
            with intents.alerts.connect(schema_name) as admin:
                admin.execute(
                    "ALTER TABLE security_audit_events DROP CONSTRAINT collision_terminal_audit_outage"
                )
        reason = "lease_expired" if terminal == "expired" else "materialization_failed"
        assert owner.execute(recover, args(owner_key, claim)).fetchone()["recovered"] is True
        after = snapshot()
        assert all(after[t] == before[t] for t in (*immutable, "shadow_materializer_sessions"))
        expected = []
        for record in before["shadow_alert_delivery"]:
            row = record["row"]
            if row["tenant_id"] == tenant:
                row = {
                    **row, "state": "dead_letter", "failure_category": reason,
                    "lease_token": None, "lease_owner_binding_id": None, "leased_until": None,
                }
            expected.append({"row": row})
        assert sorted(after["shadow_alert_delivery"], key=lambda r: r["row"]["tenant_id"]) == sorted(
            expected, key=lambda r: r["row"]["tenant_id"],
        )
        assert len(after["security_audit_events"]) == len(before["security_audit_events"]) + 1
        with intents.alerts.connect(schema_name) as admin:
            audit = admin.execute(
                "SELECT * FROM security_audit_events WHERE action = 'alert.dead_letter'"
            ).fetchone()
            assert audit["result"] == "allowed"
            assert audit["reason"] == reason
            assert audit["tenant_ref"] == sha256(tenant.encode()).hexdigest()
            assert audit["actor_ref"] == sha256(
                f'["gasha-db-binding-v1", "{bindings[owner_key]}"]'.encode()
            ).hexdigest()
            assert audit["event_ref"] == sha256(
                f'["gasha-db-terminal-event-v1", "{tenant}", "{event_id}"]'.encode()
            ).hexdigest()
            assert audit["context_ref"] == claim_args()[2]
        no_eligible_recovery(owner, owner_key, claim)
        no_eligible_recovery(foreign, foreign_key, claim)
        assert snapshot() == after
