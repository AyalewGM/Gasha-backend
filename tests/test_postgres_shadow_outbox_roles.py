"""Synthetic direct-SQL proof for the optional outbox-only role foundation."""
from uuid import uuid4

import pytest
import test_postgres_shadow_alert_intents as intents

pytestmark = pytest.mark.skipif(not intents.alerts.DSN, reason="GASHA_TEST_POSTGRES_DSN not set")
schema = intents.schema
installation = intents.installation
outbox = intents.outbox


@pytest.fixture
def restricted_outbox(outbox):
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
    }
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
                    "shadow_alert_intents, shadow_alert_delivery TO {}"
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
            admin.execute(sql.SQL("REVOKE SELECT ON shadow_alert_delivery FROM {}").format(
                sql.Identifier(roles["work_a"][0]),
            ))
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
