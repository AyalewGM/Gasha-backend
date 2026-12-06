-- #47: optional claim primitive, not installed by runtime or migrations.
-- Apply atomically as the trusted schema owner AFTER shadow_outbox_roles.sql.
-- No grant to any runtime login here. Restricted-login fixtures may grant
-- EXECUTE explicitly. Claim is NOT delivery authority or external verifier
-- proof; expiry recovery and delivery operations remain outstanding.
CREATE FUNCTION shadow_claim_alert(
    p_policy_id text, p_policy_version text, p_policy_digest text,
    p_lease_seconds integer
) RETURNS TABLE (event_id uuid, lease_token uuid)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    bound_tenant text;
    bound_id uuid;
    new_token uuid := pg_catalog.gen_random_uuid();
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
       OR current_setting('role') <> 'none' THEN
        RAISE EXCEPTION 'invalid claim session' USING ERRCODE = '42501';
    END IF;
    IF p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 1 AND 300
       OR p_policy_id IS NULL OR length(btrim(p_policy_id)) = 0
       OR p_policy_version IS NULL OR length(btrim(p_policy_version)) = 0
       OR p_policy_digest IS NULL OR p_policy_digest !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid claim parameters' USING ERRCODE = '22023';
    END IF;

    -- Lock the binding until transaction end; removal cannot overtake a
    -- claim already admitted. Transaction lifetime and trusted termination
    -- remain separate activation gates; this is not instantaneous revocation.
    -- No tenant or token supplied by the caller.
    SELECT b.tenant_id, b.binding_id INTO bound_tenant, bound_id
    FROM shadow_outbox_role_bindings b
    WHERE b.role_oid = (SELECT login_role.oid FROM pg_catalog.pg_roles login_role
                WHERE login_role.rolname = session_user) AND b.lane = 'materializer'
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'claim requires bound materializer login' USING ERRCODE = '42501';
    END IF;

    RETURN QUERY
    WITH candidate AS (
        SELECT d.tenant_id, d.event_id
        FROM shadow_alert_delivery d
        JOIN shadow_alert_intents i
          ON (i.tenant_id, i.event_id) = (d.tenant_id, d.event_id)
        JOIN evaluation_alert_policy_provenance p
          ON (p.tenant_id, p.event_id) = (d.tenant_id, d.event_id)
        JOIN tenant_alert_policy_installations t
          ON (t.tenant_id, t.policy_id, t.policy_version) =
             (p.tenant_id, p.policy_id, p.policy_version)
        WHERE d.tenant_id = bound_tenant AND d.state = 'pending'
          AND i.qualified AND d.attempts < 3
          AND d.available_at <= clock_timestamp()
          AND (d.leased_until IS NULL OR d.leased_until <= clock_timestamp())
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
        ORDER BY d.available_at, d.event_id
        LIMIT 1 FOR UPDATE OF d SKIP LOCKED
    )
    UPDATE shadow_alert_delivery d
    SET lease_token = new_token, lease_owner_binding_id = bound_id,
        leased_until =
        clock_timestamp() + p_lease_seconds * interval '1 second',
        attempts = d.attempts + 1
    FROM candidate c
    WHERE (d.tenant_id, d.event_id) = (c.tenant_id, c.event_id)
    RETURNING d.event_id, d.lease_token;
END;
$$;

-- Capture only the trusted installation schema, not the caller's path.
-- Explicit pg_temp LAST prevents temporary relations shadowing real tables.
DO $$
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.shadow_claim_alert(text,text,text,integer) '
        'SET search_path TO pg_catalog, %I, pg_temp',
        current_schema(), current_schema()
    );
END;
$$;
REVOKE ALL ON FUNCTION shadow_claim_alert(text,text,text,integer) FROM PUBLIC;
-- No terminal transition, case effect, or audit write is available here.
-- Do not grant in a runtime installation until the complete state machine,
-- policy activation, external credential and effect/audit gates are reviewed.

-- Nonterminal failure only. A final attempt must remain fenced until a
-- separately authorized terminal operation can atomically persist its audit.
-- No raw table write grants or runtime EXECUTE grants are introduced.
CREATE FUNCTION shadow_retry_alert(
    p_event_id uuid, p_lease_token uuid,
    p_policy_id text, p_policy_version text, p_policy_digest text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    bound_tenant text;
    bound_id uuid;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
       OR current_setting('role') <> 'none' THEN
        RAISE EXCEPTION 'invalid retry session' USING ERRCODE = '42501';
    END IF;
    IF p_event_id IS NULL OR p_lease_token IS NULL
       OR p_policy_id IS NULL OR length(btrim(p_policy_id)) = 0
       OR p_policy_version IS NULL OR length(btrim(p_policy_version)) = 0
       OR p_policy_digest IS NULL OR p_policy_digest !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid retry parameters' USING ERRCODE = '22023';
    END IF;

    SELECT b.tenant_id, b.binding_id INTO bound_tenant, bound_id
    FROM shadow_outbox_role_bindings b
    WHERE b.role_oid = (SELECT login_role.oid FROM pg_catalog.pg_roles login_role
                WHERE login_role.rolname = session_user) AND b.lane = 'materializer'
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'retry requires bound materializer login' USING ERRCODE = '42501';
    END IF;

    UPDATE shadow_alert_delivery d
    SET lease_token = NULL, lease_owner_binding_id = NULL, leased_until = NULL,
        failure_category = 'materialization_failed',
        available_at = greatest(d.available_at,
            clock_timestamp() + power(2, d.attempts) * interval '1 second')
    FROM shadow_alert_intents i
    JOIN evaluation_alert_policy_provenance p
      ON (p.tenant_id, p.event_id) = (i.tenant_id, i.event_id)
    JOIN tenant_alert_policy_installations t
      ON (t.tenant_id, t.policy_id, t.policy_version) =
         (p.tenant_id, p.policy_id, p.policy_version)
    WHERE (d.tenant_id, d.event_id) = (i.tenant_id, i.event_id)
      AND d.tenant_id = bound_tenant AND d.event_id = p_event_id
      AND d.lease_token = p_lease_token AND d.lease_owner_binding_id = bound_id
      AND d.leased_until > clock_timestamp()
      AND d.state = 'pending' AND d.attempts BETWEEN 1 AND 2 AND i.qualified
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
      );
    IF NOT FOUND THEN
        RAISE EXCEPTION 'retry fence or eligibility lost' USING ERRCODE = '55000';
    END IF;
END;
$$;

DO $$
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.shadow_retry_alert(uuid,uuid,text,text,text) '
        'SET search_path TO pg_catalog, %I, pg_temp',
        current_schema(), current_schema()
    );
END;
$$;
REVOKE ALL ON FUNCTION shadow_retry_alert(uuid,uuid,text,text,text) FROM PUBLIC;

-- Final live-owner failure only. Expired final leases require a separate
-- recovery operation. This records database-binding attribution, NOT a
-- verified external actor; runtime execution remains disabled.
CREATE FUNCTION shadow_fail_final_alert(
    p_event_id uuid, p_lease_token uuid,
    p_policy_id text, p_policy_version text, p_policy_digest text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    bound_tenant text;
    bound_id uuid;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
       OR current_setting('role') <> 'none' THEN
        RAISE EXCEPTION 'invalid terminal session' USING ERRCODE = '42501';
    END IF;
    IF p_event_id IS NULL OR p_lease_token IS NULL
       OR p_policy_id IS NULL OR length(btrim(p_policy_id)) = 0
       OR p_policy_version IS NULL OR length(btrim(p_policy_version)) = 0
       OR p_policy_digest IS NULL OR p_policy_digest !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid terminal parameters' USING ERRCODE = '22023';
    END IF;

    SELECT b.tenant_id, b.binding_id INTO bound_tenant, bound_id
    FROM shadow_outbox_role_bindings b
    WHERE b.role_oid = (SELECT login_role.oid FROM pg_catalog.pg_roles login_role
                WHERE login_role.rolname = session_user) AND b.lane = 'materializer'
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'terminal failure requires bound materializer login'
            USING ERRCODE = '42501';
    END IF;

    UPDATE shadow_alert_delivery d
    SET state = 'dead_letter', failure_category = 'materialization_failed',
        lease_token = NULL, lease_owner_binding_id = NULL, leased_until = NULL
    FROM shadow_alert_intents i
    JOIN evaluation_alert_policy_provenance p
      ON (p.tenant_id, p.event_id) = (i.tenant_id, i.event_id)
    JOIN tenant_alert_policy_installations t
      ON (t.tenant_id, t.policy_id, t.policy_version) =
         (p.tenant_id, p.policy_id, p.policy_version)
    WHERE (d.tenant_id, d.event_id) = (i.tenant_id, i.event_id)
      AND d.tenant_id = bound_tenant AND d.event_id = p_event_id
      AND d.lease_token = p_lease_token AND d.lease_owner_binding_id = bound_id
      AND d.leased_until > clock_timestamp()
      AND d.state = 'pending' AND d.attempts = 3 AND i.qualified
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
      );
    IF NOT FOUND THEN
        RAISE EXCEPTION 'terminal fence or eligibility lost' USING ERRCODE = '55000';
    END IF;

    -- No caller-supplied actor, tenant, event reference, reason or audit
    -- result. Domain-separated DB binding/event references are intentionally
    -- distinct from external-verifier actor/event references. Tenant hash
    -- and policy context match the existing audit convention.
    -- Failure to append aborts the entire statement and its state change.
    INSERT INTO security_audit_events (
        occurred_at, action, result, actor_ref, tenant_ref,
        reason, attempt_ref, event_ref, context_ref
    ) VALUES (
        clock_timestamp(), 'alert.dead_letter', 'allowed',
        encode(sha256(convert_to(
            jsonb_build_array('gasha-db-binding-v1', bound_id)::text, 'UTF8')), 'hex'),
        encode(sha256(convert_to(bound_tenant, 'UTF8')), 'hex'),
        'materialization_failed', replace(gen_random_uuid()::text, '-', ''),
        encode(sha256(convert_to(
            jsonb_build_array('gasha-db-terminal-event-v1', bound_tenant, p_event_id)::text,
            'UTF8')), 'hex'),
        p_policy_digest
    );
END;
$$;

DO $$
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.shadow_fail_final_alert(uuid,uuid,text,text,text) '
        'SET search_path TO pg_catalog, %I, pg_temp',
        current_schema(), current_schema()
    );
END;
$$;
REVOKE ALL ON FUNCTION shadow_fail_final_alert(uuid,uuid,text,text,text) FROM PUBLIC;

-- Separate recovery capability: only an expired final lease in the caller's
-- tenant can be retired. No token or previous owner authority is assumed.
-- The recovery actor is the CURRENT authorized DB binding, not the retired
-- lease owner. Explicit EXECUTE grant is separate from claim/fail/retry.
-- Runtime remains disabled; external verifier and transaction lifetime gates
-- must be met before this operation is available to installed workers.
CREATE FUNCTION shadow_reap_final_alert(
    p_event_id uuid,
    p_policy_id text, p_policy_version text, p_policy_digest text
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    bound_tenant text;
    bound_id uuid;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
       OR current_setting('role') <> 'none' THEN
        RAISE EXCEPTION 'invalid recovery session' USING ERRCODE = '42501';
    END IF;
    IF p_event_id IS NULL
       OR p_policy_id IS NULL OR length(btrim(p_policy_id)) = 0
       OR p_policy_version IS NULL OR length(btrim(p_policy_version)) = 0
       OR p_policy_digest IS NULL OR p_policy_digest !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid recovery parameters' USING ERRCODE = '22023';
    END IF;

    SELECT b.tenant_id, b.binding_id INTO bound_tenant, bound_id
    FROM shadow_outbox_role_bindings b
    WHERE b.role_oid = (SELECT login_role.oid FROM pg_catalog.pg_roles login_role
                WHERE login_role.rolname = session_user) AND b.lane = 'materializer'
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'expiry recovery requires bound materializer login'
            USING ERRCODE = '42501';
    END IF;

    UPDATE shadow_alert_delivery d
    SET state = 'dead_letter', failure_category = 'lease_expired',
        lease_token = NULL, lease_owner_binding_id = NULL, leased_until = NULL
    FROM shadow_alert_intents i
    JOIN evaluation_alert_policy_provenance p
      ON (p.tenant_id, p.event_id) = (i.tenant_id, i.event_id)
    JOIN tenant_alert_policy_installations t
      ON (t.tenant_id, t.policy_id, t.policy_version) =
         (p.tenant_id, p.policy_id, p.policy_version)
    WHERE (d.tenant_id, d.event_id) = (i.tenant_id, i.event_id)
      AND d.tenant_id = bound_tenant AND d.event_id = p_event_id
      AND d.lease_token IS NOT NULL AND d.lease_owner_binding_id IS NOT NULL
      AND d.leased_until <= clock_timestamp()
      AND d.state = 'pending' AND d.attempts = 3 AND i.qualified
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
      );
    IF NOT FOUND THEN
        RAISE EXCEPTION 'expired final lease or eligibility lost' USING ERRCODE = '55000';
    END IF;

    -- No caller-supplied actor, tenant, event reference, reason or audit
    -- result. Domain-separated DB binding/event references are intentionally
    -- distinct from external-verifier actor/event references. Tenant hash
    -- and policy context match the existing audit convention.
    -- Failure to append aborts the entire statement and its state change.
    INSERT INTO security_audit_events (
        occurred_at, action, result, actor_ref, tenant_ref,
        reason, attempt_ref, event_ref, context_ref
    ) VALUES (
        clock_timestamp(), 'alert.dead_letter', 'allowed',
        encode(sha256(convert_to(
            jsonb_build_array('gasha-db-binding-v1', bound_id)::text, 'UTF8')), 'hex'),
        encode(sha256(convert_to(bound_tenant, 'UTF8')), 'hex'),
        'lease_expired', replace(gen_random_uuid()::text, '-', ''),
        encode(sha256(convert_to(
            jsonb_build_array('gasha-db-terminal-event-v1', bound_tenant, p_event_id)::text,
            'UTF8')), 'hex'),
        p_policy_digest
    );
END;
$$;

DO $$
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.shadow_reap_final_alert(uuid,text,text,text) '
        'SET search_path TO pg_catalog, %I, pg_temp',
        current_schema(), current_schema()
    );
END;
$$;
REVOKE ALL ON FUNCTION shadow_reap_final_alert(uuid,text,text,text) FROM PUBLIC;

-- Fenced canonical input for the eventual controlled delivery boundary.
-- This is a read only operation: no case, alert, audit or acknowledgement.
-- Return only the claimed event, never a caller-selected tenant or a scan.
-- The consumer must still verify canonical typed evidence and installed
-- policy content; returning bytes does not attest to their semantic validity.
CREATE FUNCTION shadow_read_claimed_alert(
    p_event_id uuid, p_lease_token uuid,
    p_policy_id text, p_policy_version text, p_policy_digest text
) RETURNS TABLE (
    record_json text, decision_json text, signal_policy_versions_json text,
    evidence_json text, intent_json jsonb, policy_content jsonb,
    digest_schema text, installation_ref text
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $claimed$
DECLARE
    bound_tenant text;
    bound_id uuid;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
       OR current_setting('role') <> 'none' THEN
        RAISE EXCEPTION 'invalid delivery input session' USING ERRCODE = '42501';
    END IF;
    IF p_event_id IS NULL OR p_lease_token IS NULL
       OR p_policy_id IS NULL OR length(btrim(p_policy_id)) = 0
       OR p_policy_version IS NULL OR length(btrim(p_policy_version)) = 0
       OR p_policy_digest IS NULL OR p_policy_digest !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid delivery input parameters' USING ERRCODE = '22023';
    END IF;

    SELECT b.tenant_id, b.binding_id INTO bound_tenant, bound_id
    FROM shadow_outbox_role_bindings b
    WHERE b.role_oid = (SELECT login_role.oid FROM pg_catalog.pg_roles login_role
                WHERE login_role.rolname = session_user) AND b.lane = 'materializer'
    FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'delivery input requires bound materializer login'
            USING ERRCODE = '42501';
    END IF;

    -- Lock only the delivery row, never canonical scoring rows. A future
    -- delivery operation must independently validate the live fence again.
    RETURN QUERY
    SELECT e.record_json, a.decision_json, a.signal_policy_versions_json,
           a.evidence_json, i.intent_json, t.content_json,
           p.digest_schema, p.installation_ref
    FROM shadow_alert_delivery d
    JOIN shadow_alert_intents i USING (tenant_id, event_id)
    JOIN shadow_evaluations e USING (tenant_id, event_id)
    JOIN fraud_decision_audit a USING (tenant_id, event_id)
    JOIN evaluation_alert_policy_provenance p USING (tenant_id, event_id)
    JOIN tenant_alert_policy_installations t
      ON (t.tenant_id, t.policy_id, t.policy_version) =
         (p.tenant_id, p.policy_id, p.policy_version)
    WHERE d.tenant_id = bound_tenant AND d.event_id = p_event_id
      AND d.lease_token = p_lease_token AND d.lease_owner_binding_id = bound_id
      AND d.leased_until > clock_timestamp()
      AND d.state = 'pending' AND d.attempts BETWEEN 1 AND 3 AND i.qualified
      AND p.policy_id = p_policy_id AND p.policy_version = p_policy_version
      AND p.content_digest = p_policy_digest
      AND (p.content_digest, p.digest_schema, p.installation_ref) =
          (t.content_digest, t.digest_schema, t.installation_ref)
      AND i.intent_json->>'policy_id' = p.policy_id
      AND i.intent_json->>'policy_version' = p.policy_version
      AND i.intent_json->>'policy_digest' = p.content_digest
      AND NOT EXISTS (
          SELECT 1 FROM evaluation_alerts existing
          WHERE (existing.tenant_id, existing.event_id) = (d.tenant_id, d.event_id)
      )
    FOR UPDATE OF d;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'delivery input fence or eligibility lost' USING ERRCODE = '55000';
    END IF;
END;
$claimed$;

DO $claimed$
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.shadow_read_claimed_alert(uuid,uuid,text,text,text) '
        'SET search_path TO pg_catalog, %I, pg_temp',
        current_schema(), current_schema()
    );
END;
$claimed$;
REVOKE ALL ON FUNCTION shadow_read_claimed_alert(uuid,uuid,text,text,text) FROM PUBLIC;
-- No runtime grant. The eventual effect operation must not accept caller
-- assertions that these bytes were validated or that a case/audit exists.


-- First controlled case-selection step for the restricted delivery writer.
-- No caller-provided group, case, tenant, or policy provenance. Locks are
-- transaction-scoped: the eventual effect writer must use this operation
-- inside its own transaction, not trust a prior selection from a caller.
-- The ASCII tenant restriction preserves the existing Python case-lock JSON
-- byte encoding; non-ASCII installation support requires shared encoding.
CREATE FUNCTION shadow_lock_claimed_case(
    p_event_id uuid, p_lease_token uuid,
    p_policy_id text, p_policy_version text, p_policy_digest text
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $case_selection$
DECLARE
    intent jsonb;
    bound_tenant text;
    group_key text;
    candidates uuid[];
    selected uuid;
    latest_operation text;
BEGIN
    SELECT r.intent_json INTO STRICT intent
    FROM shadow_read_claimed_alert(
        p_event_id, p_lease_token, p_policy_id, p_policy_version, p_policy_digest
    ) r;
    bound_tenant := intent->>'tenant_id';
    group_key := intent->>'group_ref';
    IF bound_tenant IS NULL OR bound_tenant COLLATE "C" !~ '^[ -~]+$'
       OR group_key IS NULL OR group_key !~ '^[0-9a-f]{64}$'
       OR intent->>'event_id' IS DISTINCT FROM p_event_id::text
       OR NOT EXISTS (
           SELECT 1 FROM shadow_outbox_role_bindings b
           WHERE b.role_oid = (SELECT login_role.oid FROM pg_catalog.pg_roles login_role
                WHERE login_role.rolname = session_user)
             AND b.lane = 'materializer' AND b.tenant_id = bound_tenant
       ) THEN
        RAISE EXCEPTION 'invalid canonical case lock identity' USING ERRCODE = '55000';
    END IF;

    -- Same group lock and candidate definition as the canonical Python
    -- writer. Do not silently choose one of multiple open cases.
    PERFORM pg_advisory_xact_lock(hashtextextended(group_key, 0));
    SELECT array_agg(candidate.case_id) INTO candidates FROM (
        SELECT DISTINCT a.case_id
        FROM evaluation_alerts a
        JOIN analyst_case_events initial
          ON initial.tenant_id = a.tenant_id AND initial.case_id = a.case_id
         AND initial.revision = 1 AND initial.source_event_id = a.event_id
         AND initial.source_context_ref = a.context_ref
        JOIN LATERAL (
            SELECT c.event_json->>'operation' AS operation
            FROM analyst_case_events c
            WHERE c.tenant_id = a.tenant_id AND c.case_id = a.case_id
            ORDER BY c.revision DESC LIMIT 1
        ) latest ON latest.operation IN ('create', 'triage', 'assign')
        WHERE a.tenant_id = bound_tenant AND a.group_ref = group_key
        LIMIT 2
    ) candidate;
    IF cardinality(candidates) > 1 THEN
        RAISE EXCEPTION 'multiple open cases for alert group' USING ERRCODE = '55000';
    END IF;
    selected := candidates[1];
    IF selected IS NOT NULL THEN
        -- Match lock_case_history's compact JSON on the supported tenant
        -- encoding; serialize with concurrent analyst transitions.
        PERFORM pg_advisory_xact_lock(hashtextextended(
            format('["gasha-case-v1",%s,"%s"]', to_json(bound_tenant)::text, selected), 0));
        SELECT c.event_json->>'operation' INTO latest_operation
        FROM analyst_case_events c
        WHERE c.tenant_id = bound_tenant AND c.case_id = selected
        ORDER BY c.revision DESC LIMIT 1;
        IF latest_operation IS NULL THEN
            RAISE EXCEPTION 'selected case history missing' USING ERRCODE = '55000';
        ELSIF latest_operation NOT IN ('create', 'triage', 'assign') THEN
            selected := NULL;
        ELSIF NOT EXISTS (
            SELECT 1 FROM analyst_case_events initial
            JOIN evaluation_alerts root
              ON (root.tenant_id, root.case_id, root.event_id, root.context_ref) =
                 (initial.tenant_id, initial.case_id, initial.source_event_id,
                  initial.source_context_ref)
            JOIN evaluation_alert_policy_provenance p
              ON (p.tenant_id, p.event_id) = (root.tenant_id, root.event_id)
            WHERE initial.tenant_id = bound_tenant AND initial.case_id = selected
              AND initial.revision = 1 AND initial.event_json->>'operation' = 'create'
              AND root.group_ref = group_key AND root.policy_version = p_policy_version
              AND p.policy_id = p_policy_id AND p.policy_version = p_policy_version
              AND p.content_digest = p_policy_digest
        ) THEN
            RAISE EXCEPTION 'selected case policy provenance mismatch' USING ERRCODE = '55000';
        END IF;
    END IF;
    -- Waiting on group/case locks can outlive the lease. Re-read the live
    -- owner fence after all waits; do not lock canonical scoring rows.
    PERFORM 1 FROM shadow_read_claimed_alert(
        p_event_id, p_lease_token, p_policy_id, p_policy_version, p_policy_digest);
    RETURN selected;
END;
$case_selection$;

DO $case_selection$
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.shadow_lock_claimed_case(uuid,uuid,text,text,text) '
        'SET search_path TO pg_catalog, %I, pg_temp',
        current_schema(), current_schema()
    );
END;
$case_selection$;
REVOKE ALL ON FUNCTION shadow_lock_claimed_case(uuid,uuid,text,text,text) FROM PUBLIC;
-- No runtime grant or effect mutation. Full typed history validation and
-- restricted atomic create/alert/audit/ack remain required before activation.


-- Return only the history of the case selected under the live claim, with
-- the canonical group/case locks retained until the caller ends its transaction.
-- No caller-supplied case ID, tenant, or arbitrary timeline scan.
CREATE FUNCTION shadow_read_claimed_case_history(
    p_event_id uuid, p_lease_token uuid,
    p_policy_id text, p_policy_version text, p_policy_digest text
) RETURNS SETOF analyst_case_events
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $case_history$
DECLARE
    selected uuid;
    bound_tenant text;
BEGIN
    selected := shadow_lock_claimed_case(
        p_event_id, p_lease_token, p_policy_id, p_policy_version, p_policy_digest);
    IF selected IS NOT NULL THEN
        SELECT b.tenant_id INTO STRICT bound_tenant
        FROM shadow_outbox_role_bindings b
        WHERE b.role_oid = (SELECT login_role.oid FROM pg_catalog.pg_roles login_role
                WHERE login_role.rolname = session_user) AND b.lane = 'materializer';
        RETURN QUERY
        SELECT c.* FROM analyst_case_events c
        WHERE c.tenant_id = bound_tenant AND c.case_id = selected
        ORDER BY c.revision;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'selected case history missing' USING ERRCODE = '55000';
        END IF;
    END IF;
    -- Recheck the claim even after history collection. Empty results mean
    -- no open case was selected, not an arbitrary missing case reference.
    PERFORM 1 FROM shadow_read_claimed_alert(
        p_event_id, p_lease_token, p_policy_id, p_policy_version, p_policy_digest);
END;
$case_history$;

DO $case_history$
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.shadow_read_claimed_case_history(uuid,uuid,text,text,text) '
        'SET search_path TO pg_catalog, %I, pg_temp',
        current_schema(), current_schema()
    );
END;
$case_history$;
REVOKE ALL ON FUNCTION shadow_read_claimed_case_history(uuid,uuid,text,text,text) FROM PUBLIC;
-- Typed history validation and the final restricted effect operation are
-- separate from this read. No runtime grant, writes or acknowledgement here.
