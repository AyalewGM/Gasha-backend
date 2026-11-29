-- #47: optional owner-installed delivery completeness gate.
-- This is NOT a delivery writer, permission grant, or runtime activation.
-- Install only in the isolated shadow-outbox test/installation schema.
-- A delivered row must have canonical alert, case and matching audit evidence
-- written in the SAME transaction as its delivery acknowledgement. A case
-- reused for deduplication may have been created in an earlier transaction.
-- Stamp new effects with the database's full top-level transaction ID.
-- Unlike tuple xmin this works inside SAVEPOINTs and does not truncate the
-- transaction epoch. Existing effects deliberately remain unstamped.
-- The optional installation owner must retain DDL/trigger ownership; this
-- does not grant the runtime any access to either evidence relation.
ALTER TABLE evaluation_alerts ADD COLUMN delivery_effect_xid xid8;
ALTER TABLE security_audit_events ADD COLUMN delivery_effect_xid xid8;

CREATE FUNCTION stamp_shadow_delivery_effect()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $stamp$
BEGIN
    IF TG_OP = 'INSERT' THEN
        -- Ignore any supplied stamp; never accept caller transaction claims.
        NEW.delivery_effect_xid := pg_current_xact_id();
    ELSIF NEW.delivery_effect_xid IS DISTINCT FROM OLD.delivery_effect_xid THEN
        RAISE EXCEPTION 'delivery effect transaction stamp is immutable'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$stamp$;

REVOKE ALL ON FUNCTION stamp_shadow_delivery_effect() FROM PUBLIC;
CREATE TRIGGER shadow_stamp_alert_effect
    BEFORE INSERT OR UPDATE ON evaluation_alerts
    FOR EACH ROW EXECUTE FUNCTION stamp_shadow_delivery_effect();
CREATE TRIGGER shadow_stamp_audit_effect
    BEFORE INSERT OR UPDATE ON security_audit_events
    FOR EACH ROW EXECUTE FUNCTION stamp_shadow_delivery_effect();

CREATE FUNCTION enforce_shadow_delivery_commit_evidence()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $guard$
DECLARE
    complete boolean;
BEGIN
    IF NEW.state <> 'delivered' THEN
        RETURN NEW;
    END IF;

    -- Schema is sourced from the installed trigger, never from a caller GUC.
    -- Event/tenant identity and the installed policy are independently joined.
    EXECUTE format(
        'SELECT EXISTS ('
        'SELECT 1 FROM %1$I.evaluation_alerts a '
        'JOIN %1$I.analyst_case_events c '
        '  ON (c.tenant_id, c.case_id, c.revision) = '
        '     (a.tenant_id, a.case_id, a.case_revision) '
        'JOIN %1$I.shadow_alert_intents i '
        '  ON (i.tenant_id, i.event_id) = (a.tenant_id, a.event_id) '
        'JOIN %1$I.evaluation_alert_policy_provenance p '
        '  ON (p.tenant_id, p.event_id) = (a.tenant_id, a.event_id) '
        'WHERE a.tenant_id = $1 AND a.event_id = $2 '
        '  AND i.qualified '
        '  AND a.policy_version = p.policy_version '
        '  AND a.group_ref = i.intent_json->>''group_ref'' '
        '  AND a.context_ref = i.intent_json->>''context_ref'' '
        '  AND a.decision_action = i.intent_json->>''decision_action'' '
        '  AND to_jsonb(a.risk_score) = i.intent_json->''risk_score'' '
        '  AND to_jsonb(a.priority_seed) = i.intent_json->''priority_seed'' '
        '  AND a.scenario_ids = i.intent_json->''scenario_ids'' '
        '  AND p.policy_id = i.intent_json->>''policy_id'' '
        '  AND p.policy_version = i.intent_json->>''policy_version'' '
        '  AND p.content_digest = i.intent_json->>''policy_digest'' '
        '  AND a.delivery_effect_xid = $3 '
        '  AND c.event_json->>''operation'' = ''create'' '
        '  AND EXISTS ('
        '     SELECT 1 FROM %1$I.evaluation_alerts root '
        '     WHERE (root.tenant_id, root.case_id, root.event_id, root.context_ref) = '
        '           (c.tenant_id, c.case_id, c.source_event_id, c.source_context_ref) '
        '       AND root.group_ref = a.group_ref '
        '       AND root.policy_version = a.policy_version'
        '  ) '
        '  AND ('
        '     SELECT latest.event_json->>''operation'' '
        '     FROM %1$I.analyst_case_events latest '
        '     WHERE (latest.tenant_id, latest.case_id) = (a.tenant_id, a.case_id) '
        '     ORDER BY latest.revision DESC LIMIT 1'
        '  ) IN (''create'', ''triage'', ''assign'') '
        '  AND 1 = ('
        '     SELECT count(*) FROM %1$I.security_audit_events s '
        '     WHERE s.action = ''alert.generate'' '
        '       AND s.result = ''allowed'' '
        '       AND s.context_ref = a.context_ref '
        '       AND s.tenant_ref = encode(pg_catalog.sha256('
        '           pg_catalog.convert_to(a.tenant_id, ''UTF8'')), ''hex'') '
        '       AND s.reason = ''alert_committed'' '
        '       AND s.delivery_effect_xid = $3'
        '  )'
        ')', TG_TABLE_SCHEMA
    ) INTO complete USING NEW.tenant_id, NEW.event_id, pg_current_xact_id();

    IF NOT complete THEN
        RAISE EXCEPTION 'delivered shadow alert lacks committed canonical effects'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$guard$;

REVOKE ALL ON FUNCTION enforce_shadow_delivery_commit_evidence() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER shadow_delivery_commit_evidence
    AFTER INSERT OR UPDATE ON shadow_alert_delivery
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION enforce_shadow_delivery_commit_evidence();
-- No runtime EXECUTE/UPDATE grants. Only a separately reviewed fenced writer
-- may eventually create effects and acknowledge delivery atomically.
