-- #47: bounded, owner-installed atomic effect operation; not a migration.
-- Install after shadow_outbox_roles, shadow_outbox_claim and delivery_guard.
-- No runtime grants. The owner provisions external actor/credential references
-- from a trusted verifier. Matching references are not cryptographic proof of
-- fresh external authorization; verifier mediation and bounded revocation
-- remain activation gates. Never grant this to a general database client.
CREATE TABLE shadow_materializer_authority (
    binding_id uuid PRIMARY KEY,
    actor_ref text NOT NULL CHECK (actor_ref ~ '^[0-9a-f]{64}$'),
    credential_digest text NOT NULL CHECK (credential_digest ~ '^[0-9a-f]{64}$'),
    expires_at timestamptz NOT NULL
);
REVOKE ALL ON shadow_materializer_authority FROM PUBLIC;
ALTER TABLE shadow_materializer_authority ENABLE ROW LEVEL SECURITY;

-- Preserve the actual binding epoch and the specific audit identity even
-- after lease fields are cleared and the binding is retired.
CREATE TABLE shadow_delivery_receipts (
    tenant_id text NOT NULL,
    event_id uuid NOT NULL,
    binding_id uuid NOT NULL,
    actor_ref text NOT NULL CHECK (actor_ref ~ '^[0-9a-f]{64}$'),
    event_ref text NOT NULL CHECK (event_ref ~ '^[0-9a-f]{64}$'),
    attempt_ref text NOT NULL,
    effect_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
    PRIMARY KEY (tenant_id, event_id),
    FOREIGN KEY (tenant_id, event_id) REFERENCES evaluation_alerts (tenant_id, event_id)
);
REVOKE ALL ON shadow_delivery_receipts FROM PUBLIC;
ALTER TABLE shadow_delivery_receipts ENABLE ROW LEVEL SECURITY;
CREATE TRIGGER shadow_delivery_receipts_immutable
    BEFORE UPDATE OR DELETE ON shadow_delivery_receipts
    FOR EACH ROW EXECUTE FUNCTION reject_alert_policy_provenance_mutation();
CREATE TRIGGER shadow_delivery_receipts_no_truncate
    BEFORE TRUNCATE ON shadow_delivery_receipts
    FOR EACH STATEMENT EXECUTE FUNCTION reject_outbox_history_mutation();

CREATE FUNCTION shadow_complete_claimed_alert(
    p_event_id uuid, p_lease_token uuid,
    p_policy_id text, p_policy_version text, p_policy_digest text,
    p_actor_ref text, p_credential_digest text
) RETURNS TABLE (selected_case_id uuid, created_case jsonb)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $complete$
DECLARE
    bound_tenant text;
    bound_id uuid;
    authority record;
    intent jsonb;
    selected uuid;
    root_payload jsonb;
    at_time timestamptz;
    tenant_json text;
    audit_tenant_ref text;
    source_context text;
    case_key_ref text;
    case_command_ref text;
    alert_event_ref text;
    alert_attempt_ref text;
    case_attempt_ref text;
    case_event_ref text;
BEGIN
    -- Select from the live authenticated binding, never caller tenant/actor.
    SELECT b.tenant_id, b.binding_id INTO bound_tenant, bound_id
    FROM shadow_outbox_role_bindings b
    WHERE b.role_oid = (SELECT login_role.oid FROM pg_catalog.pg_roles login_role
                WHERE login_role.rolname = session_user) AND b.lane = 'materializer'
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'delivery requires bound materializer login' USING ERRCODE = '42501';
    END IF;
    SELECT a.* INTO authority FROM shadow_materializer_authority a
    WHERE a.binding_id = bound_id FOR SHARE;
    IF NOT FOUND OR authority.actor_ref IS DISTINCT FROM p_actor_ref
       OR authority.credential_digest IS DISTINCT FROM p_credential_digest
       OR authority.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'delivery actor or credential binding denied' USING ERRCODE = '42501';
    END IF;

    -- A restricted delivery must originate on a server-identified session
    -- registered and committed before this effect transaction. A registration
    -- made inside this same transaction is not a completed checkout.
    PERFORM pg_stat_clear_snapshot();
    IF NOT EXISTS (
        SELECT 1 FROM shadow_materializer_sessions m
        JOIN pg_stat_activity s ON s.pid = m.session_pid
            AND s.backend_start = m.backend_started_at AND s.usesysid = m.role_oid
        JOIN pg_roles r ON r.oid = m.role_oid
        WHERE s.pid = pg_backend_pid() AND s.datname = current_database()
          AND s.backend_type = 'client backend'
          AND m.binding_id = bound_id AND m.role_oid = (SELECT login_role.oid FROM pg_catalog.pg_roles login_role
                WHERE login_role.rolname = session_user)
          AND m.registered_xid <> pg_current_xact_id()
          AND r.rolcanlogin
          AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole
              OR r.rolcreatedb OR r.rolreplication OR r.rolinherit)
          AND NOT EXISTS (SELECT 1 FROM pg_auth_members n WHERE n.member = m.role_oid)
    ) THEN
        RAISE EXCEPTION 'delivery requires previously registered session epoch'
            USING ERRCODE = '42501';
    END IF;

    -- Re-derive both the claim and case selection in this transaction.
    -- No caller-supplied case, risk score, policy result, or success assertion.
    selected := shadow_lock_claimed_case(
        p_event_id, p_lease_token, p_policy_id, p_policy_version, p_policy_digest);
    SELECT r.intent_json INTO STRICT intent FROM shadow_read_claimed_alert(
        p_event_id, p_lease_token, p_policy_id, p_policy_version, p_policy_digest) r;
    at_time := clock_timestamp();
    IF authority.expires_at <= at_time
       OR intent->>'schema' IS DISTINCT FROM 'gasha-shadow-alert-intent-v1'
       OR intent->'enforcement_activated' IS DISTINCT FROM 'false'::jsonb
       OR intent->>'context_ref' IS NULL
       OR intent->>'context_ref' !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'delivery authority or intent lost' USING ERRCODE = '55000';
    END IF;
    tenant_json := to_json(bound_tenant)::text;
    audit_tenant_ref := encode(sha256(convert_to(bound_tenant, 'UTF8')), 'hex');
    source_context := intent->>'context_ref';

    -- Root event fields and fingerprints match the shared Python CREATE
    -- kernel on the ASCII tenant domain admitted by shadow_lock_claimed_case.
    -- No user-supplied JSON or arbitrary transition is accepted.
    IF selected IS NULL THEN
        selected := gen_random_uuid();
        PERFORM pg_advisory_xact_lock(hashtextextended(
            format('["gasha-case-v1",%s,"%s"]', tenant_json, selected), 0));
        case_key_ref := encode(sha256(convert_to(format(
            '{"actor":"%s","domain":"gasha-case-key-v1","key":"%s","tenant":%s}',
            authority.actor_ref, replace(p_event_id::text, '-', ''), tenant_json), 'UTF8')), 'hex');
        case_command_ref := encode(sha256(convert_to(format(
            '{"actor":"%s","assignee":null,"case":"%s","disposition":null,"domain":"gasha-case-command-v1","expected_revision":0,"operation":"create","reason":"source_evaluation","source":"%s","tenant":%s}',
            authority.actor_ref, selected, p_event_id, tenant_json), 'UTF8')), 'hex');
        root_payload := jsonb_build_object(
            'tenant_id', bound_tenant, 'case_id', selected,
            'source_event_id', p_event_id, 'source_context_ref', source_context,
            'revision', 1, 'previous_revision', NULL, 'operation', 'create',
            'actor_ref', authority.actor_ref,
            'recorded_at', to_char(at_time AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') || '+00:00',
            'reason_code', 'source_evaluation', 'disposition', NULL,
            'assignee_ref', NULL, 'idempotency_ref', case_key_ref,
            'command_ref', case_command_ref, 'bank_execution', 'unknown');
        INSERT INTO analyst_case_events (
            tenant_id, case_id, revision, previous_revision, source_event_id,
            source_context_ref, actor_ref, occurred_at, idempotency_ref, command_ref,
            event_json, bank_execution
        ) VALUES (bound_tenant, selected, 1, NULL, p_event_id, source_context,
            authority.actor_ref, at_time, case_key_ref, case_command_ref, root_payload, 'unknown');
        case_attempt_ref := replace(gen_random_uuid()::text, '-', '');
        case_event_ref := encode(sha256(convert_to(format('["gasha-case-event-v1",%s,"%s",1]',
                tenant_json, selected), 'UTF8')), 'hex');
        INSERT INTO security_audit_events (
            occurred_at, action, result, actor_ref, tenant_ref, reason,
            attempt_ref, event_ref, context_ref
        ) VALUES (at_time, 'case.create', 'allowed', authority.actor_ref, audit_tenant_ref,
            'case_transition_committed', case_attempt_ref, case_event_ref, source_context);
        IF NOT EXISTS (
            SELECT 1 FROM analyst_case_events c
            WHERE c.tenant_id = bound_tenant AND c.case_id = selected AND c.revision = 1
              AND c.previous_revision IS NULL AND c.source_event_id = p_event_id
              AND c.source_context_ref = source_context AND c.actor_ref = authority.actor_ref
              AND c.occurred_at = at_time AND c.idempotency_ref = case_key_ref
              AND c.command_ref = case_command_ref AND c.event_json = root_payload
              AND c.bank_execution = 'unknown'
        ) OR 1 <> (
            SELECT count(*) FROM security_audit_events s
            WHERE s.action = 'case.create' AND s.result = 'allowed'
              AND s.actor_ref = authority.actor_ref AND s.tenant_ref = audit_tenant_ref
              AND s.event_ref = case_event_ref AND s.attempt_ref = case_attempt_ref
              AND s.context_ref = source_context AND s.reason = 'case_transition_committed'
              AND s.delivery_effect_xid = pg_current_xact_id()
        ) THEN
            RAISE EXCEPTION 'canonical case creation evidence mismatch' USING ERRCODE = '23514';
        END IF;
    END IF;

    INSERT INTO evaluation_alerts (
        tenant_id, event_id, case_id, group_ref, context_ref, policy_version,
        decision_action, risk_score, priority_seed, scenario_ids, generated_at
    ) VALUES (bound_tenant, p_event_id, selected, intent->>'group_ref',
        source_context, p_policy_version, intent->>'decision_action',
        (intent->>'risk_score')::double precision, (intent->>'priority_seed')::integer,
        intent->'scenario_ids', at_time);
    alert_event_ref := encode(sha256(convert_to(format('["gasha-alert-v1",%s,"%s"]',
        tenant_json, p_event_id), 'UTF8')), 'hex');
    alert_attempt_ref := replace(gen_random_uuid()::text, '-', '');
    INSERT INTO security_audit_events (
        occurred_at, action, result, actor_ref, tenant_ref, reason,
        attempt_ref, event_ref, context_ref
    ) VALUES (at_time, 'alert.generate', 'allowed', authority.actor_ref, audit_tenant_ref,
        'alert_committed', alert_attempt_ref, alert_event_ref, source_context);
    INSERT INTO shadow_delivery_receipts (
        tenant_id, event_id, binding_id, actor_ref, event_ref, attempt_ref
    ) VALUES (bound_tenant, p_event_id, bound_id, authority.actor_ref,
        alert_event_ref, alert_attempt_ref);

    IF 1 <> (
        SELECT count(*) FROM security_audit_events s
        JOIN shadow_delivery_receipts r ON r.tenant_id = bound_tenant
            AND r.event_id = p_event_id AND r.binding_id = bound_id
            AND r.actor_ref = s.actor_ref AND r.event_ref = s.event_ref
            AND r.attempt_ref = s.attempt_ref
        WHERE s.action = 'alert.generate' AND s.result = 'allowed'
          AND s.actor_ref = authority.actor_ref AND s.tenant_ref = audit_tenant_ref
          AND s.event_ref = alert_event_ref AND s.attempt_ref = alert_attempt_ref
          AND s.reason = 'alert_committed' AND s.context_ref = source_context
          AND s.delivery_effect_xid = pg_current_xact_id()
          AND r.effect_xid = pg_current_xact_id()
    ) THEN
        RAISE EXCEPTION 'canonical delivery audit/receipt mismatch' USING ERRCODE = '23514';
    END IF;

    -- Recheck the live lease and installed authority after all effect SQL.
    -- A failure here rolls back the case, alert, audit and receipt together.
    UPDATE shadow_alert_delivery d
    SET state = 'delivered', delivered_at = clock_timestamp(),
        lease_token = NULL, leased_until = NULL, lease_owner_binding_id = NULL,
        failure_category = NULL
    WHERE d.tenant_id = bound_tenant AND d.event_id = p_event_id
      AND d.state = 'pending' AND d.lease_token = p_lease_token
      AND d.lease_owner_binding_id = bound_id
      AND d.leased_until > clock_timestamp()
      AND authority.expires_at > clock_timestamp();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'delivery lease or authority expired before acknowledgement'
            USING ERRCODE = '55000';
    END IF;
    RETURN QUERY SELECT selected, root_payload;
END;
$complete$;
DO $complete$
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.shadow_complete_claimed_alert(uuid,uuid,text,text,text,text,text) '
        'SET search_path TO pg_catalog, %I, pg_temp',
        current_schema(), current_schema());
END;
$complete$;
REVOKE ALL ON FUNCTION shadow_complete_claimed_alert(uuid,uuid,text,text,text,text,text) FROM PUBLIC;
-- No application/runtime EXECUTE or table grants. The Python adapter must
-- validate the typed scoring record and locked case history and reverify the
-- external credential before commit. Direct EXECUTE is a synthetic test only.

-- Owner-only PG16 watchdog primitive. The caller must be an independently
-- controlled database operator with signal permission, never a worker.
-- No scheduling, runtime grants or total-revocation SLA is implied here.
-- A fresh snapshot and a dedicated binding constrain the signal target.
CREATE FUNCTION shadow_terminate_overdue_materializer(
    p_binding_id uuid, p_max_age_seconds integer
) RETURNS TABLE (terminated_pid integer, terminated boolean)
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $watchdog$
DECLARE
    candidate record;
BEGIN
    IF p_binding_id IS NULL OR p_max_age_seconds IS NULL
       OR p_max_age_seconds NOT BETWEEN 1 AND 30 THEN
        RAISE EXCEPTION 'invalid materializer deadline' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_stat_clear_snapshot();
    FOR candidate IN
        SELECT s.pid, s.backend_start, s.usesysid
        FROM pg_stat_activity s
        JOIN shadow_outbox_role_bindings b ON b.role_oid = s.usesysid
        LEFT JOIN shadow_materializer_authority a ON a.binding_id = b.binding_id
        JOIN pg_roles r ON r.oid = b.role_oid
        WHERE b.binding_id = p_binding_id AND b.lane = 'materializer'
          AND s.datname = current_database() AND s.backend_type = 'client backend'
          AND s.pid <> pg_backend_pid() AND s.backend_start IS NOT NULL
          AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole
              OR r.rolcreatedb OR r.rolreplication OR r.rolinherit)
          AND (
              NOT r.rolcanlogin
              OR a.expires_at <= clock_timestamp()
              OR s.xact_start <= clock_timestamp() - make_interval(secs => p_max_age_seconds)
          )
    LOOP
        -- Re-read the live backend identity and deadline immediately before
        -- signalling. The OS signal is still not atomic with this check.
        PERFORM pg_stat_clear_snapshot();
        IF EXISTS (
            SELECT 1 FROM pg_stat_activity s
            JOIN shadow_outbox_role_bindings b ON b.role_oid = s.usesysid
            LEFT JOIN shadow_materializer_authority a ON a.binding_id = b.binding_id
            JOIN pg_roles r ON r.oid = b.role_oid
            WHERE s.pid = candidate.pid AND s.backend_start = candidate.backend_start
              AND s.usesysid = candidate.usesysid AND s.datname = current_database()
              AND s.backend_type = 'client backend'
              AND b.binding_id = p_binding_id AND b.lane = 'materializer'
              AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole
                  OR r.rolcreatedb OR r.rolreplication OR r.rolinherit)
              AND (
                  NOT r.rolcanlogin
                  OR a.expires_at <= clock_timestamp()
                  OR s.xact_start <= clock_timestamp() - make_interval(secs => p_max_age_seconds)
              )
        ) THEN
            terminated_pid := candidate.pid;
            terminated := pg_terminate_backend(candidate.pid, 1000);
            RETURN NEXT;
        END IF;
    END LOOP;
END;
$watchdog$;
DO $watchdog$
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.shadow_terminate_overdue_materializer(uuid,integer) '
        'SET search_path TO pg_catalog, %I, pg_temp',
        current_schema(), current_schema());
END;
$watchdog$;
REVOKE ALL ON FUNCTION shadow_terminate_overdue_materializer(uuid,integer) FROM PUBLIC;
-- The operator must also fence new checkouts/logins and retire authority.
-- Signalling is not a commit barrier and can race a commit already underway.


-- Require the independently controlled operator to fence new logins,
-- drain every old session and confirm rollback before retiring an epoch.
-- A materializer role must never be reused: each new epoch gets a fresh
-- login identity. This deliberately rejects reuse across tenant/lane too.
-- No runtime or operator mutation privilege is conferred by this trigger.
CREATE FUNCTION shadow_guard_materializer_lifecycle() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $lifecycle$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF EXISTS (
            SELECT 1 FROM shadow_outbox_binding_history h
            WHERE h.lifecycle = 'issued' AND h.lane = 'materializer'
              AND (h.role_oid = NEW.role_oid OR h.service_login = (
                  SELECT r.rolname::text FROM pg_roles r WHERE r.oid = NEW.role_oid
              ))
        ) THEN
            RAISE EXCEPTION 'materializer epoch requires a fresh login identity'
                USING ERRCODE = '55000';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.lane = 'materializer' THEN
        IF EXISTS (SELECT 1 FROM pg_roles r WHERE r.oid = OLD.role_oid AND r.rolcanlogin) THEN
            RAISE EXCEPTION 'fence materializer login before retirement' USING ERRCODE = '55000';
        END IF;
        PERFORM pg_stat_clear_snapshot();
        IF EXISTS (
            SELECT 1 FROM pg_stat_activity s
            WHERE s.usesysid = OLD.role_oid AND s.backend_type = 'client backend'
        ) THEN
            RAISE EXCEPTION 'drain materializer sessions before retirement' USING ERRCODE = '55000';
        END IF;
    END IF;
    RETURN OLD;
END;
$lifecycle$;
DO $lifecycle$
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.shadow_guard_materializer_lifecycle() '
        'SET search_path TO pg_catalog, %I, pg_temp',
        current_schema(), current_schema());
END;
$lifecycle$;
REVOKE ALL ON FUNCTION shadow_guard_materializer_lifecycle() FROM PUBLIC;
CREATE TRIGGER shadow_materializer_lifecycle_guard
    BEFORE INSERT OR DELETE ON shadow_outbox_role_bindings
    FOR EACH ROW EXECUTE FUNCTION shadow_guard_materializer_lifecycle();

-- Operational order: stop pool checkout; commit ALTER ROLE NOLOGIN; invoke
-- watchdog for the still-current binding until all sessions have exited;
-- verify rollback, then retire the binding and provision a fresh login.
-- A signal can still race COMMIT, and an in-flight authentication can race
-- NOLOGIN. This guard is not a complete session registry or commit barrier.

-- Optional checkout evidence, separate from effect transactions. A pool
-- must commit registration on its dedicated idle connection before use.
-- The server derives PID, backend start and login; the caller can only
-- assert the expected epoch. No registry mutation or read grants to logins.
CREATE TABLE shadow_materializer_sessions (
    session_pid integer NOT NULL,
    backend_started_at timestamptz NOT NULL,
    role_oid oid NOT NULL,
    binding_id uuid NOT NULL,
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    registered_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
    PRIMARY KEY (session_pid, backend_started_at)
);
ALTER TABLE shadow_materializer_sessions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON shadow_materializer_sessions FROM PUBLIC;
CREATE TRIGGER shadow_materializer_sessions_immutable
    BEFORE UPDATE OR DELETE ON shadow_materializer_sessions
    FOR EACH ROW EXECUTE FUNCTION reject_outbox_history_mutation();
CREATE TRIGGER shadow_materializer_sessions_no_truncate
    BEFORE TRUNCATE ON shadow_materializer_sessions
    FOR EACH STATEMENT EXECUTE FUNCTION reject_outbox_history_mutation();

-- Single protected admission budget for all materializer logins/processes
-- in this installation (one dedicated schema per deployment database).
-- Provision the limit as owner before startup; change only after full drain.
-- This bounds admitted effect sessions, not pre-registration TLS handshakes
-- or arbitrary raw logins. Reserve physical server capacity separately.
CREATE TABLE shadow_materializer_capacity (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    max_sessions integer NOT NULL CHECK (max_sessions BETWEEN 1 AND 32)
);
INSERT INTO shadow_materializer_capacity (max_sessions) VALUES (2);
ALTER TABLE shadow_materializer_capacity ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON shadow_materializer_capacity FROM PUBLIC;

CREATE FUNCTION shadow_register_materializer_session(p_binding_id uuid)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $checkout$
DECLARE
    login_oid oid := (SELECT login_role.oid FROM pg_catalog.pg_roles login_role
                WHERE login_role.rolname = session_user);
    live_started_at timestamptz;
    actual_binding uuid;
    capacity_limit integer;
    occupied bigint;
BEGIN
    -- Fresh statement snapshots are required after serializing admission.
    -- The controlled definer needs complete visibility of backend identities;
    -- absence of catalog visibility must not be mistaken for free capacity.
    IF current_setting('transaction_isolation') <> 'read committed'
       OR NOT pg_has_role(current_user, 'pg_read_all_stats', 'USAGE') THEN
        RAISE EXCEPTION 'checkout capacity visibility or isolation denied'
            USING ERRCODE = '42501';
    END IF;
    SELECT b.binding_id INTO actual_binding
    FROM shadow_outbox_role_bindings b
    JOIN shadow_materializer_authority a USING (binding_id)
    JOIN pg_roles r ON r.oid = b.role_oid
    WHERE b.role_oid = login_oid AND b.lane = 'materializer'
      AND r.rolcanlogin
      AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole
          OR r.rolcreatedb OR r.rolreplication OR r.rolinherit)
      AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = login_oid)
      AND a.expires_at > clock_timestamp()
    FOR SHARE OF b, a;
    IF NOT FOUND OR actual_binding IS DISTINCT FROM p_binding_id THEN
        RAISE EXCEPTION 'checkout identity or epoch denied' USING ERRCODE = '42501';
    END IF;
    PERFORM pg_stat_clear_snapshot();
    SELECT s.backend_start INTO live_started_at
    FROM pg_stat_activity s
    WHERE s.pid = pg_backend_pid() AND s.usesysid = login_oid
      AND s.datname = current_database() AND s.backend_type = 'client backend';
    IF NOT FOUND OR live_started_at IS NULL THEN
        RAISE EXCEPTION 'checkout backend identity unavailable' USING ERRCODE = '55000';
    END IF;
    -- Serialize competing registrations on a protected singleton, not a
    -- caller-controlled lease or a process-local semaphore. A busy admission
    -- transaction fails closed instead of queuing behind an unbounded peer.
    SELECT max_sessions INTO capacity_limit
    FROM shadow_materializer_capacity WHERE singleton FOR UPDATE NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'checkout capacity not provisioned' USING ERRCODE = '55000';
    END IF;

    -- A registration is immutable and tied to the actual backend lifetime.
    -- Re-registration of the same live epoch does not consume a second slot.
    IF NOT EXISTS (
        SELECT 1 FROM shadow_materializer_sessions m
        WHERE m.session_pid = pg_backend_pid() AND m.backend_started_at = live_started_at
          AND m.role_oid = login_oid AND m.binding_id = actual_binding
    ) THEN
        PERFORM pg_stat_clear_snapshot();
        SELECT count(*) INTO occupied
        FROM shadow_materializer_sessions m
        JOIN pg_stat_activity s ON s.pid = m.session_pid
            AND s.usesysid = m.role_oid
            AND s.backend_start = m.backend_started_at
        WHERE s.datname = current_database() AND s.backend_type = 'client backend';
        -- Count even retired/expired epochs until their physical backend
        -- disappears. Neither a timer nor a local close report frees a slot.
        IF occupied >= capacity_limit THEN
            RAISE EXCEPTION 'materializer admission capacity exhausted'
                USING ERRCODE = '53300';
        END IF;
    END IF;

    INSERT INTO shadow_materializer_sessions (
        session_pid, backend_started_at, role_oid, binding_id
    ) VALUES (pg_backend_pid(), live_started_at, login_oid, actual_binding)
    ON CONFLICT (session_pid, backend_started_at) DO NOTHING;
    IF NOT EXISTS (
        SELECT 1 FROM shadow_materializer_sessions s
        WHERE s.session_pid = pg_backend_pid() AND s.backend_started_at = live_started_at
          AND s.role_oid = login_oid AND s.binding_id = actual_binding
    ) THEN
        RAISE EXCEPTION 'checkout session already pinned to another epoch' USING ERRCODE = '42501';
    END IF;
    RETURN actual_binding;
END;
$checkout$;
DO $checkout$
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.shadow_register_materializer_session(uuid) '
        'SET search_path TO pg_catalog, %I, pg_temp',
        current_schema(), current_schema());
END;
$checkout$;
REVOKE ALL ON FUNCTION shadow_register_materializer_session(uuid) FROM PUBLIC;

-- The operator receives only a narrow, binding-scoped entry point. Do not
-- give the login pg_signal_backend, direct table access, ownership, or
-- EXECUTE on the underlying invoker primitive. A separately controlled
-- definer must hold the required catalog visibility and signal permission.
-- Unregistered sessions still need draining (including in-flight auth);
-- checkout records are mandatory for restricted delivery; pool wiring is separate.
CREATE TABLE shadow_watchdog_operator_scope (
    operator_oid oid NOT NULL,
    binding_id uuid NOT NULL,
    max_age_seconds integer NOT NULL CHECK (max_age_seconds BETWEEN 1 AND 30),
    PRIMARY KEY (operator_oid, binding_id)
);
ALTER TABLE shadow_watchdog_operator_scope ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON shadow_watchdog_operator_scope FROM PUBLIC;

CREATE FUNCTION shadow_run_scoped_watchdog(p_binding_id uuid, p_max_age_seconds integer)
RETURNS TABLE (terminated_pid integer, terminated boolean)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $scope$
DECLARE
    login_oid oid := (SELECT login_role.oid FROM pg_catalog.pg_roles login_role
                WHERE login_role.rolname = session_user);
    installed_max_age integer;
BEGIN
    SELECT o.max_age_seconds INTO installed_max_age
        FROM shadow_watchdog_operator_scope o
        JOIN pg_roles r ON r.oid = o.operator_oid
        JOIN shadow_outbox_role_bindings b ON b.binding_id = o.binding_id
        WHERE o.operator_oid = login_oid AND o.binding_id = p_binding_id
          AND b.lane = 'materializer' AND r.rolcanlogin
          AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole
              OR r.rolcreatedb OR r.rolreplication OR r.rolinherit)
          AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = login_oid)
          AND NOT EXISTS (
              SELECT 1 FROM shadow_outbox_role_bindings w WHERE w.role_oid = login_oid
          );
    IF NOT FOUND OR p_max_age_seconds IS DISTINCT FROM installed_max_age THEN
        RAISE EXCEPTION 'watchdog operator scope or installed deadline denied'
            USING ERRCODE = '42501';
    END IF;
    -- The caller may assert the installed deadline but never select it.
    -- The check is not an atomic barrier against concurrent scope revocation.
    RETURN QUERY SELECT w.terminated_pid, w.terminated
    FROM shadow_terminate_overdue_materializer(p_binding_id, installed_max_age) w;
END;
$scope$;
DO $scope$
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.shadow_run_scoped_watchdog(uuid,integer) '
        'SET search_path TO pg_catalog, %I, pg_temp',
        current_schema(), current_schema());
END;
$scope$;
REVOKE ALL ON FUNCTION shadow_run_scoped_watchdog(uuid,integer) FROM PUBLIC;
-- Default denied; no login or definer-role provisioning, runtime wiring,
-- automatic scheduling, or signal-versus-commit guarantee in this script.

-- Restricted orchestration boundary. A NULL event/token pair reaps at most
-- one expired final lease; a non-NULL pair records failure of a live claim.
-- The database derives attempt and tenant; no caller failure text or actor
-- attribution is accepted. The existing terminal functions append the audit.
CREATE FUNCTION shadow_recover_delivery(
    p_event_id uuid, p_lease_token uuid,
    p_policy_id text, p_policy_version text, p_policy_digest text,
    p_actor_ref text, p_credential_digest text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $recover$
DECLARE
    bound_tenant text;
    bound_id uuid;
    authority record;
    target_event uuid;
    attempt integer;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
       OR current_setting('role') <> 'none'
       OR (p_event_id IS NULL) <> (p_lease_token IS NULL)
       OR p_policy_id IS NULL OR length(btrim(p_policy_id)) = 0
       OR p_policy_version IS NULL OR length(btrim(p_policy_version)) = 0
       OR p_policy_digest IS NULL OR p_policy_digest !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid recovery request' USING ERRCODE = '42501';
    END IF;
    SELECT b.tenant_id, b.binding_id INTO bound_tenant, bound_id
    FROM shadow_outbox_role_bindings b
    WHERE b.role_oid = (SELECT login_role.oid FROM pg_catalog.pg_roles login_role
                WHERE login_role.rolname = session_user) AND b.lane = 'materializer'
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'recovery requires bound materializer login' USING ERRCODE = '42501';
    END IF;
    SELECT a.* INTO authority FROM shadow_materializer_authority a
    WHERE a.binding_id = bound_id FOR SHARE;
    IF NOT FOUND OR authority.actor_ref IS DISTINCT FROM p_actor_ref
       OR authority.credential_digest IS DISTINCT FROM p_credential_digest
       OR authority.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'recovery credential binding denied' USING ERRCODE = '42501';
    END IF;
    PERFORM pg_stat_clear_snapshot();
    IF NOT EXISTS (
        SELECT 1 FROM shadow_materializer_sessions m
        JOIN pg_stat_activity s ON s.pid = m.session_pid
            AND s.backend_start = m.backend_started_at AND s.usesysid = m.role_oid
        JOIN pg_roles r ON r.oid = m.role_oid
        WHERE s.pid = pg_backend_pid() AND s.datname = current_database()
          AND s.backend_type = 'client backend'
          AND m.binding_id = bound_id AND m.role_oid = (SELECT login_role.oid FROM pg_catalog.pg_roles login_role
                WHERE login_role.rolname = session_user)
          AND m.registered_xid <> pg_current_xact_id()
          AND r.rolcanlogin
          AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole
              OR r.rolcreatedb OR r.rolreplication OR r.rolinherit)
          AND NOT EXISTS (SELECT 1 FROM pg_auth_members n WHERE n.member = m.role_oid)
    ) THEN
        RAISE EXCEPTION 'recovery requires previously registered session epoch'
            USING ERRCODE = '42501';
    END IF;

    IF p_event_id IS NULL THEN
        SELECT d.event_id INTO target_event
        FROM shadow_alert_delivery d
        JOIN shadow_alert_intents i USING (tenant_id, event_id)
        JOIN evaluation_alert_policy_provenance p USING (tenant_id, event_id)
        JOIN tenant_alert_policy_installations t
          ON (t.tenant_id, t.policy_id, t.policy_version) =
             (p.tenant_id, p.policy_id, p.policy_version)
        WHERE d.tenant_id = bound_tenant AND d.state = 'pending'
          AND d.attempts = 3 AND d.lease_token IS NOT NULL
          AND d.lease_owner_binding_id IS NOT NULL
          AND d.leased_until <= clock_timestamp() AND i.qualified
          AND p.policy_id = p_policy_id AND p.policy_version = p_policy_version
          AND p.content_digest = p_policy_digest
          AND (p.content_digest, p.digest_schema, p.installation_ref) =
              (t.content_digest, t.digest_schema, t.installation_ref)
          AND i.intent_json->>'policy_id' = p.policy_id
          AND i.intent_json->>'policy_version' = p.policy_version
          AND i.intent_json->>'policy_digest' = p.content_digest
          AND NOT EXISTS (
              SELECT 1 FROM evaluation_alerts a
              WHERE (a.tenant_id, a.event_id) = (d.tenant_id, d.event_id)
          )
        ORDER BY d.leased_until, d.event_id
        LIMIT 1 FOR UPDATE OF d SKIP LOCKED;
        IF NOT FOUND THEN
            RETURN false;
        END IF;
        PERFORM shadow_reap_final_alert(
            target_event, p_policy_id, p_policy_version, p_policy_digest);
    ELSE
        SELECT d.attempts INTO attempt FROM shadow_alert_delivery d
        WHERE d.tenant_id = bound_tenant AND d.event_id = p_event_id
          AND d.state = 'pending' AND d.lease_token = p_lease_token
          AND d.lease_owner_binding_id = bound_id
          AND d.leased_until > clock_timestamp()
        FOR UPDATE;
        IF NOT FOUND OR attempt NOT BETWEEN 1 AND 3 THEN
            RAISE EXCEPTION 'recovery fence lost' USING ERRCODE = '55000';
        END IF;
        IF attempt = 3 THEN
            PERFORM shadow_fail_final_alert(
                p_event_id, p_lease_token, p_policy_id, p_policy_version, p_policy_digest);
        ELSE
            PERFORM shadow_retry_alert(
                p_event_id, p_lease_token, p_policy_id, p_policy_version, p_policy_digest);
        END IF;
    END IF;
    IF authority.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'recovery authority expired' USING ERRCODE = '42501';
    END IF;
    RETURN true;
END;
$recover$;
DO $recover$
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.shadow_recover_delivery(uuid,uuid,text,text,text,text,text) '
        'SET search_path TO pg_catalog, %I, pg_temp',
        current_schema(), current_schema());
END;
$recover$;
REVOKE ALL ON FUNCTION shadow_recover_delivery(uuid,uuid,text,text,text,text,text) FROM PUBLIC;
-- No runtime grant; separate external-verifier check before commit required.
