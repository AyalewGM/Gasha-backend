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
    binding_id UUID NOT NULL UNIQUE DEFAULT pg_catalog.gen_random_uuid(),
    tenant_id TEXT NOT NULL CHECK (length(btrim(tenant_id)) > 0),
    lane TEXT NOT NULL CHECK (lane IN ('scorer', 'materializer'))
);
-- Bindings are immutable; revoke by DELETE and provision a fresh binding ID.
-- Runtime roles never have mutation rights on this table.
CREATE FUNCTION reject_outbox_binding_update() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'replace binding by revoke and rebind' USING ERRCODE = '42501';
END;
$$;
CREATE TRIGGER shadow_outbox_binding_immutable BEFORE UPDATE
    ON shadow_outbox_role_bindings FOR EACH ROW
    EXECUTE FUNCTION reject_outbox_binding_update();
REVOKE ALL ON FUNCTION reject_outbox_binding_update() FROM PUBLIC;
REVOKE ALL ON shadow_outbox_role_bindings FROM PUBLIC;
ALTER TABLE shadow_outbox_role_bindings ENABLE ROW LEVEL SECURITY;
CREATE POLICY outbox_binding_self ON shadow_outbox_role_bindings
    FOR SELECT USING (
        current_user = session_user AND role_oid = session_user::regrole::oid
    );

-- Protected append-only lifecycle registry. DB binding attribution is distinct
-- from an externally verified actor. Retain this registry under audit custody,
-- including after login retirement; no runtime role may read or mutate it.
CREATE TABLE shadow_outbox_binding_history (
    binding_id UUID NOT NULL,
    lifecycle TEXT NOT NULL CHECK (lifecycle IN ('issued', 'retired')),
    role_oid OID NOT NULL,
    service_login TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    lane TEXT NOT NULL CHECK (lane IN ('scorer', 'materializer')),
    actor_ref TEXT NOT NULL CHECK (actor_ref ~ '^[0-9a-f]{64} The
-- pairing constraint rejects mixed-mode installation rather than adopting an
-- unowned legacy lease. No reference FK: revocation must not erase a fence.
ALTER TABLE shadow_alert_delivery
    ADD COLUMN lease_owner_binding_id UUID,
    ADD CONSTRAINT shadow_alert_delivery_owner_pair CHECK (
        (lease_token IS NULL) = (lease_owner_binding_id IS NULL)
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
        AND lease_owner_binding_id IS NULL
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
-- BOTH: schema USAGE; SELECT on bindings and intents; column-level SELECT
-- (tenant_id, event_id, state, attempts, available_at, leased_until,
-- delivered_at, failure_category) on delivery. Never grant table SELECT,
-- lease_token or lease_owner_binding_id SELECT to runtime logins. Reconcile
-- inherited/default/explicit grants before installation; the claim result
-- conveys the fence only to the claiming login. A readable fence alone is
-- never authorization; transitions also match the current binding epoch.
-- SCORER: INSERT on intents; INSERT (tenant_id, event_id, state) on delivery;
-- no UPDATE or DELETE. Ledger timing and attempts use database defaults.
-- MATERIALIZER: SELECT only; no raw INSERT, UPDATE or DELETE on either table.
-- Do not activate worker until fenced operations and atomic effect/audit
-- checks are installed and independently verified. Revoke any prior example
-- column-level UPDATE grants if replacing an experimental installation.
-- Other scoring, provenance, case and audit relations need their own reviewed
-- privileges/RLS before a real worker can run. Do not apply to a shared legacy
-- installation or enable runtime using this foundation alone.
),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (binding_id, lifecycle)
);
REVOKE ALL ON shadow_outbox_binding_history FROM PUBLIC;
ALTER TABLE shadow_outbox_binding_history ENABLE ROW LEVEL SECURITY;

-- Only the controlled owner can provision/revoke. The trigger runs with
-- invoker rights and records history in the same transaction as the binding.
-- Snapshot the actual service login at issuance; never resolve a retired
-- OID through a possibly reused or renamed catalog identity.
CREATE FUNCTION record_outbox_binding_lifecycle() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO shadow_outbox_binding_history (
            binding_id, lifecycle, role_oid, service_login, tenant_id, lane, actor_ref
        )
        SELECT NEW.binding_id, 'issued', NEW.role_oid, r.rolname::text,
            NEW.tenant_id, NEW.lane,
            encode(sha256(convert_to(
                jsonb_build_array('gasha-db-binding-v1', NEW.binding_id)::text,
                'UTF8')), 'hex')
        FROM pg_roles r WHERE r.oid = NEW.role_oid AND r.rolcanlogin;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'binding requires an existing login' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;

    INSERT INTO shadow_outbox_binding_history (
        binding_id, lifecycle, role_oid, service_login, tenant_id, lane, actor_ref
    )
    SELECT h.binding_id, 'retired', h.role_oid, h.service_login,
        h.tenant_id, h.lane, h.actor_ref
    FROM shadow_outbox_binding_history h
    WHERE h.binding_id = OLD.binding_id AND h.lifecycle = 'issued'
      AND (h.role_oid, h.tenant_id, h.lane) = (OLD.role_oid, OLD.tenant_id, OLD.lane);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'binding history missing' USING ERRCODE = '55000';
    END IF;
    RETURN OLD;
END;
$;
DO $
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.record_outbox_binding_lifecycle() '
        'SET search_path TO pg_catalog, %I, pg_temp',
        current_schema(), current_schema()
    );
END;
$;
REVOKE ALL ON FUNCTION record_outbox_binding_lifecycle() FROM PUBLIC;
CREATE TRIGGER shadow_outbox_binding_lifecycle AFTER INSERT OR DELETE
    ON shadow_outbox_role_bindings FOR EACH ROW
    EXECUTE FUNCTION record_outbox_binding_lifecycle();

CREATE FUNCTION reject_outbox_history_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $
BEGIN
    RAISE EXCEPTION 'binding history is append only' USING ERRCODE = '42501';
END;
$;
REVOKE ALL ON FUNCTION reject_outbox_history_mutation() FROM PUBLIC;
CREATE TRIGGER shadow_outbox_history_immutable BEFORE UPDATE OR DELETE
    ON shadow_outbox_binding_history FOR EACH ROW
    EXECUTE FUNCTION reject_outbox_history_mutation();
CREATE TRIGGER shadow_outbox_history_no_truncate BEFORE TRUNCATE
    ON shadow_outbox_binding_history FOR EACH STATEMENT
    EXECUTE FUNCTION reject_outbox_history_mutation();
CREATE TRIGGER shadow_outbox_binding_no_truncate BEFORE TRUNCATE
    ON shadow_outbox_role_bindings FOR EACH STATEMENT
    EXECUTE FUNCTION reject_outbox_history_mutation();

-- The schema owner remains the trusted registry administrator. Keep the
-- registry protected in backups and audit retention; do not grant runtime
-- access or drop it to retire a login. Reusing a retired binding UUID fails
-- the issuance primary key even when the active binding was deleted.

-- Optional installation must start without pre-existing active leases. The
-- pairing constraint rejects mixed-mode installation rather than adopting an
-- unowned legacy lease. No reference FK: revocation must not erase a fence.
ALTER TABLE shadow_alert_delivery
    ADD COLUMN lease_owner_binding_id UUID,
    ADD CONSTRAINT shadow_alert_delivery_owner_pair CHECK (
        (lease_token IS NULL) = (lease_owner_binding_id IS NULL)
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
        AND lease_owner_binding_id IS NULL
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
-- BOTH: schema USAGE; SELECT on bindings and intents; column-level SELECT
-- (tenant_id, event_id, state, attempts, available_at, leased_until,
-- delivered_at, failure_category) on delivery. Never grant table SELECT,
-- lease_token or lease_owner_binding_id SELECT to runtime logins. Reconcile
-- inherited/default/explicit grants before installation; the claim result
-- conveys the fence only to the claiming login. A readable fence alone is
-- never authorization; transitions also match the current binding epoch.
-- SCORER: INSERT on intents; INSERT (tenant_id, event_id, state) on delivery;
-- no UPDATE or DELETE. Ledger timing and attempts use database defaults.
-- MATERIALIZER: SELECT only; no raw INSERT, UPDATE or DELETE on either table.
-- Do not activate worker until fenced operations and atomic effect/audit
-- checks are installed and independently verified. Revoke any prior example
-- column-level UPDATE grants if replacing an experimental installation.
-- Other scoring, provenance, case and audit relations need their own reviewed
-- privileges/RLS before a real worker can run. Do not apply to a shared legacy
-- installation or enable runtime using this foundation alone.
