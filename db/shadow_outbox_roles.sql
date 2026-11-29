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
        AND attempts = 0
        AND lease_token IS NULL AND leased_until IS NULL
        AND delivered_at IS NULL AND failure_category IS NULL
        AND EXISTS (
            SELECT 1 FROM shadow_alert_intents i
            WHERE i.tenant_id = shadow_alert_delivery.tenant_id
              AND i.event_id = shadow_alert_delivery.event_id
              AND shadow_alert_delivery.state =
                  CASE WHEN i.qualified THEN 'pending' ELSE 'no_alert' END
        )
    );

-- Deliberately no UPDATE policy. A tenant-bound login must not forge delivery
-- or reset a lease. The optional foundation is read-only for materializers
-- until separately reviewed, fenced transition operations are implemented.

-- Owner intentionally retains maintenance access. Before activating any
-- runtime, verify distinct non-owner identities and all inherited grants.
-- Example grant shape (substitute an owner-provisioned role, not request data):
-- BOTH: schema USAGE; SELECT on bindings, intents and delivery.
-- SCORER: INSERT on intents; INSERT (tenant_id, event_id, state) on delivery;
-- no UPDATE or DELETE. Ledger timing and attempts use database defaults.
-- MATERIALIZER: SELECT only; no raw INSERT, UPDATE or DELETE on either table.
-- Do not activate worker until fenced operations and atomic effect/audit
-- checks are installed and independently verified. Revoke any prior example
-- column-level UPDATE grants if replacing an experimental installation.
-- Other scoring, provenance, case and audit relations need their own reviewed
-- privileges/RLS before a real worker can run. Do not apply to a shared legacy
-- installation or enable runtime using this foundation alone.
