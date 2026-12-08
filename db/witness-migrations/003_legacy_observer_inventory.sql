-- Candidate v3: immutable inventory and containment observations for existing
-- unquarantined observers. Apply explicitly as protected owner after v2.
-- No role changes, historical backfill, terminal outcomes or admission authority.
DO $guard$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace n
        JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner
        WHERE n.nspname = 'gasha_physical_witness'
          AND r.rolname = current_user AND NOT r.rolcanlogin
          AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb
                   OR r.rolreplication OR r.rolbypassrls)
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.pg_auth_members m
              WHERE m.member = r.oid OR m.roleid = r.oid
          )
          AND NOT pg_catalog.has_table_privilege(r.oid, 'pg_catalog.pg_authid', 'SELECT')
          AND NOT pg_catalog.has_any_column_privilege(r.oid, 'pg_catalog.pg_authid', 'SELECT')
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.pg_class c
              WHERE c.relnamespace = n.oid AND c.relowner <> r.oid
          )
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.pg_proc p
              WHERE p.pronamespace = n.oid AND p.proowner <> r.oid
          )
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = session_user AND r.rolsuper
    ) OR pg_catalog.to_regclass('gasha_physical_witness.observer_deadlines_v1') IS NULL THEN
        RAISE EXCEPTION 'protected witness owner and v1 required' USING ERRCODE = '42501';
    END IF;
END;
$guard$;
LOCK TABLE gasha_physical_witness.retirement_observers IN ACCESS EXCLUSIVE MODE;

DO $v3$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_trigger
        WHERE tgrelid = 'gasha_physical_witness.retirement_observers'::regclass
          AND tgname = 'validate_disabled_observer_credentials'
          AND tgenabled = 'O' AND NOT tgisinternal
    ) THEN
        RAISE EXCEPTION 'v2 disabled registration required' USING ERRCODE = '42501';
    END IF;
END;
$v3$;
LOCK TABLE gasha_physical_witness.attempt_quarantine_v1 IN SHARE MODE;

CREATE TABLE gasha_physical_witness.legacy_observer_inventory_v3 (
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    login_oid oid NOT NULL UNIQUE,
    login_name text NOT NULL CHECK (login_name <> ''),
    inventoried_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation, generation),
    FOREIGN KEY (installation, generation)
        REFERENCES gasha_physical_witness.retirement_observers
        ON DELETE RESTRICT ON UPDATE RESTRICT
);
-- LEFT JOIN intentionally fails the NOT NULL constraint for a missing role.
-- Include already disabled registrations: a surviving session may remain.
INSERT INTO gasha_physical_witness.legacy_observer_inventory_v3
    (installation, generation, login_oid, login_name)
SELECT o.installation, o.generation, o.login_oid, r.rolname::text
FROM gasha_physical_witness.retirement_observers o
LEFT JOIN pg_catalog.pg_roles r ON r.oid = o.login_oid
WHERE NOT EXISTS (
    SELECT 1 FROM gasha_physical_witness.attempt_quarantine_v1 q
    WHERE q.installation = o.installation AND q.generation = o.generation
);

CREATE TABLE gasha_physical_witness.legacy_observer_containment_v3 (
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    witness_started timestamptz NOT NULL CHECK (isfinite(witness_started)),
    phase text NOT NULL CHECK (phase IN ('credentials_disabled', 'absence_sampled')),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation, generation, witness_started, phase),
    FOREIGN KEY (installation, generation)
        REFERENCES gasha_physical_witness.legacy_observer_inventory_v3
        ON DELETE RESTRICT ON UPDATE RESTRICT
);
REVOKE ALL ON gasha_physical_witness.legacy_observer_inventory_v3,
    gasha_physical_witness.legacy_observer_containment_v3 FROM PUBLIC;
CREATE TRIGGER immutable_legacy_inventory
    BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
    ON gasha_physical_witness.legacy_observer_inventory_v3
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();
CREATE TRIGGER immutable_legacy_containment
    BEFORE UPDATE OR DELETE OR TRUNCATE
    ON gasha_physical_witness.legacy_observer_containment_v3
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();
