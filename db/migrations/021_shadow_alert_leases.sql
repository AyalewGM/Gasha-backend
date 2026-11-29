-- #47 synthetic-only worker ledger, additive; no effect on legacy scoring.
ALTER TABLE shadow_alert_delivery
    ADD COLUMN IF NOT EXISTS lease_token UUID,
    ADD COLUMN IF NOT EXISTS leased_until TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    ADD COLUMN IF NOT EXISTS available_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS failure_category TEXT;

-- Test and installation bootstraps can apply the migration repeatedly.
-- Replace the checks atomically under the migration owner's DDL lock.
ALTER TABLE shadow_alert_delivery
    DROP CONSTRAINT IF EXISTS shadow_alert_delivery_lease_pair,
    DROP CONSTRAINT IF EXISTS shadow_alert_delivery_terminal_unleased,
    DROP CONSTRAINT IF EXISTS shadow_alert_delivery_clock,
    DROP CONSTRAINT IF EXISTS shadow_alert_delivery_failure_category,
    DROP CONSTRAINT IF EXISTS shadow_alert_delivery_attempt_limit,
    DROP CONSTRAINT IF EXISTS shadow_alert_delivery_final_attempt,
    ADD CONSTRAINT shadow_alert_delivery_lease_pair
        CHECK ((lease_token IS NULL) = (leased_until IS NULL)),
    ADD CONSTRAINT shadow_alert_delivery_terminal_unleased
        CHECK (state = 'pending' OR lease_token IS NULL),
    ADD CONSTRAINT shadow_alert_delivery_clock
        CHECK ((state = 'delivered') = (delivered_at IS NOT NULL)),
    ADD CONSTRAINT shadow_alert_delivery_attempt_limit CHECK (attempts <= 3),
    ADD CONSTRAINT shadow_alert_delivery_final_attempt CHECK (
        (state <> 'dead_letter' OR (attempts = 3 AND failure_category IS NOT NULL))
        AND (state <> 'pending' OR attempts < 3 OR lease_token IS NOT NULL)
    ),
    ADD CONSTRAINT shadow_alert_delivery_failure_category
        CHECK (failure_category IS NULL OR failure_category IN
               ('materialization_failed', 'lease_expired'));

CREATE INDEX IF NOT EXISTS shadow_alert_delivery_claim_idx
    ON shadow_alert_delivery (tenant_id, available_at, event_id)
    WHERE state = 'pending';
