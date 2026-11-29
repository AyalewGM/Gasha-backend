-- #47: OPTIONAL owner-applied foundation for an isolated synthetic schema.
-- Not an automatic migration, a complete runtime grant set, or activation.
-- Apply once after 020/021, with a trusted schema on search_path.
-- Only the separately controlled schema owner may bind dedicated login roles
-- and grant their per-lane privileges. Never bind an owner, superuser,
-- BYPASSRLS, role administrator, or a role with inherited alternate grants.
-- Runtime identities must have no DDL, role memberships or owner credentials.
-- Tenant identity is the authenticated session role OID, not a mutable GUC,
-- a request header or an effective role selected with SET ROLE.

CREATE TABLE shadow_outbox_role_bindings (
    role_oid OID PRIMARY KEY,
    tenant_id TEXT NOT NULL CHECK (length(btrim(tenant_id)) > 0),
    lane TEXT NOT NULL CHECK (lane IN ('scorer', 'materializer'))
);
REVOKE ALL ON shadow_outbox_role_bindings FROM PUBLIC;
ALTER TABLE shadow_outbox_role_bindings ENABLE ROW LEVEL SECURITY;
CREATE POLICY outbox_binding_self ON shadow_outbox_role_bindings
    FOR SELECT USING (
        current_user = session_user AND role_oid = session_user::regrole::oid
    );

REVOKE ALL ON shadow_alert_intents, shadow_alert_delivery FROM PUBLIC;
ALTER TABLE shadow_alert_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE shadow_alert_delivery ENABLE ROW LEVEL SECURITY;

CREATE POLICY outbox_intent_read ON shadow_alert_intents
    FOR SELECT USING (
        EXISTS (
            SELECT 1 FROM shadow_outbox_role_bindings b
            WHERE b.role_oid = session_user::regrole::oid
              AND current_user = session_user AND b.tenant_id = shadow_alert_intents.tenant_id
        )
    );
CREATE POLICY outbox_intent_append ON shadow_alert_intents
    FOR INSERT WITH CHECK (
        EXISTS (
            SELECT 1 FROM shadow_outbox_role_bindings b
            WHERE b.role_oid = session_user::regrole::oid
              AND current_user = session_user AND b.tenant_id = shadow_alert_intents.tenant_id
              AND b.lane = 'scorer'
        )
    );

CREATE POLICY outbox_delivery_read ON shadow_alert_delivery
    FOR SELECT USING (
        EXISTS (
            SELECT 1 FROM shadow_outbox_role_bindings b
            WHERE b.role_oid = session_user::regrole::oid
              AND current_user = session_user AND b.tenant_id = shadow_alert_delivery.tenant_id
        )
    );
CREATE POLICY outbox_delivery_append ON shadow_alert_delivery
    FOR INSERT WITH CHECK (
        EXISTS (
            SELECT 1 FROM shadow_outbox_role_bindings b
            WHERE b.role_oid = session_user::regrole::oid
              AND current_user = session_user AND b.tenant_id = shadow_alert_delivery.tenant_id
              AND b.lane = 'scorer'
        )
    );
CREATE POLICY outbox_delivery_materialize ON shadow_alert_delivery
    FOR UPDATE USING (
        EXISTS (
            SELECT 1 FROM shadow_outbox_role_bindings b
            WHERE b.role_oid = session_user::regrole::oid
              AND current_user = session_user AND b.tenant_id = shadow_alert_delivery.tenant_id
              AND b.lane = 'materializer'
        )
    ) WITH CHECK (
        EXISTS (
            SELECT 1 FROM shadow_outbox_role_bindings b
            WHERE b.role_oid = session_user::regrole::oid
              AND current_user = session_user AND b.tenant_id = shadow_alert_delivery.tenant_id
              AND b.lane = 'materializer'
        )
    );

-- Owner intentionally retains maintenance access. Before activating any
-- runtime, verify distinct non-owner identities and all inherited grants.
-- Example grant shape (substitute an owner-provisioned role, not request data):
-- BOTH: schema USAGE; SELECT on bindings, intents and delivery.
-- SCORER: INSERT on intents and delivery; no UPDATE or DELETE.
-- MATERIALIZER: UPDATE (state, lease_token, leased_until, attempts,
-- available_at, delivered_at, failure_category) on delivery; no INSERT,
-- DELETE or intent mutation. Do not grant table-wide UPDATE.
-- Other scoring, provenance, case and audit relations need their own reviewed
-- privileges/RLS before a real worker can run. Do not apply to a shared legacy
-- installation or enable runtime using this foundation alone.
