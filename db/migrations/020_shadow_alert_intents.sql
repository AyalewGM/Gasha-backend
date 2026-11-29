-- #47: additive, default-off synthetic outbox foundation. No legacy backfill.
-- Apply after 019. Runtime must not own schema/tables/functions or have DDL.
-- Scoring: SELECT/INSERT only on these tables. Materializer grants and
-- tenant RLS will be provisioned separately before this draft is activated.
CREATE TABLE IF NOT EXISTS shadow_alert_intents (
    tenant_id TEXT NOT NULL,
    event_id UUID NOT NULL,
    intent_json JSONB NOT NULL CHECK (jsonb_typeof(intent_json) = 'object'),
    qualified BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, event_id),
    FOREIGN KEY (tenant_id, event_id)
        REFERENCES evaluation_alert_policy_provenance (tenant_id, event_id)
);

CREATE TABLE IF NOT EXISTS shadow_alert_delivery (
    tenant_id TEXT NOT NULL,
    event_id UUID NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'no_alert', 'delivered', 'dead_letter')),
    PRIMARY KEY (tenant_id, event_id),
    FOREIGN KEY (tenant_id, event_id)
        REFERENCES shadow_alert_intents (tenant_id, event_id)
);

-- Reuse the immutable evidence and same-transaction guards from 018/019.
-- A previously committed evaluation cannot acquire a synthetic intent.
DROP TRIGGER IF EXISTS shadow_alert_intents_immutable ON shadow_alert_intents;
CREATE TRIGGER shadow_alert_intents_immutable
    BEFORE UPDATE OR DELETE ON shadow_alert_intents
    FOR EACH ROW EXECUTE FUNCTION reject_alert_policy_provenance_mutation();

DROP TRIGGER IF EXISTS shadow_alert_intents_initial_only ON shadow_alert_intents;
CREATE TRIGGER shadow_alert_intents_initial_only
    BEFORE INSERT ON shadow_alert_intents
    FOR EACH ROW EXECUTE FUNCTION enforce_initial_alert_policy_provenance();

DROP TRIGGER IF EXISTS shadow_alert_delivery_initial_only ON shadow_alert_delivery;
CREATE TRIGGER shadow_alert_delivery_initial_only
    BEFORE INSERT ON shadow_alert_delivery
    FOR EACH ROW EXECUTE FUNCTION enforce_initial_alert_policy_provenance();
