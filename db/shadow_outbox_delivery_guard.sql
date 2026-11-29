-- #47: optional owner-installed delivery completeness gate.
-- This is NOT a delivery writer, permission grant, or runtime activation.
-- Install only in the isolated shadow-outbox test/installation schema.
-- A delivered row must have canonical alert, case and matching audit evidence
-- written in the SAME transaction as its delivery acknowledgement. A case
-- reused for deduplication may have been created in an earlier transaction.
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
        '  AND a.xmin::text = ($3 %% 4294967296)::text '
        '  AND EXISTS ('
        '     SELECT 1 FROM %1$I.security_audit_events s '
        '     WHERE s.action = ''alert.generate'' '
        '       AND s.result = ''allowed'' '
        '       AND s.context_ref = a.context_ref '
        '       AND s.tenant_ref = encode(pg_catalog.sha256('
        '           pg_catalog.convert_to(a.tenant_id, ''UTF8'')), ''hex'') '
        '       AND s.xmin::text = ($3 %% 4294967296)::text'
        '  )'
        ')', TG_TABLE_SCHEMA
    ) INTO complete USING NEW.tenant_id, NEW.event_id, txid_current();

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
