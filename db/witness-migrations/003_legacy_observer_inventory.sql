-- Candidate v3: immutable inventory and containment observations for existing
-- unquarantined observers. Apply explicitly as protected owner after v2.
-- No role changes, historical backfill, terminal outcomes or admission authority.
DO $guard$
BEGIN
    -- A transaction-wide snapshot can omit a registration committed before
    -- the inventory locks. Require fresh statement snapshots under the locks.
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'legacy inventory requires read committed' USING ERRCODE = '22023';
    END IF;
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
LOCK TABLE gasha_physical_witness.attempt_quarantine_v1 IN SHARE MODE;
-- The protected owner is intentionally not BYPASSRLS. Never permit a
-- filtered scan to become immutable evidence, even if catalog flags match.
SET LOCAL row_security = off;
DO $unfiltered$
BEGIN
    IF (SELECT count(*) FROM pg_catalog.pg_class c
        WHERE c.oid IN (
            'gasha_physical_witness.retirement_observers'::regclass,
            'gasha_physical_witness.attempt_quarantine_v1'::regclass
        ) AND c.relkind = 'r' AND c.relpersistence = 'p'
          AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity) <> 2 THEN
        RAISE EXCEPTION 'unfiltered legacy inventory sources required' USING ERRCODE = '42501';
    END IF;
END;
$unfiltered$;

DO $v3$
BEGIN
    IF pg_catalog.to_regclass('gasha_physical_witness.registration_receipt_v2') IS NULL
       OR pg_catalog.to_regprocedure('gasha_physical_witness.registration_catalog_v2()') IS NULL THEN
        RAISE EXCEPTION 'transactional v2 registration receipt required' USING ERRCODE = '42501';
    END IF;
    LOCK TABLE gasha_physical_witness.registration_receipt_v2 IN SHARE MODE;
    IF NOT gasha_physical_witness.protected_legacy_relation(
        'gasha_physical_witness.registration_receipt_v2'::regclass,
        'immutable_registration_receipt', 62
    ) THEN
        RAISE EXCEPTION 'unprotected v2 registration receipt' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM gasha_physical_witness.registration_receipt_v2
        WHERE version = 2 AND catalog = gasha_physical_witness.registration_catalog_v2()
    ) THEN
        RAISE EXCEPTION 'v2 registration catalog drift' USING ERRCODE = '42501';
    END IF;
END;
$v3$;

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

-- Commit the provenance receipt with the inventory, never backfill old v3.
CREATE TABLE gasha_physical_witness.inventory_receipt_v3 (
    version integer PRIMARY KEY CHECK (version = 3),
    registration_catalog jsonb NOT NULL,
    inventory_oid oid NOT NULL,
    containment_oid oid NOT NULL,
    provenance_shape jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON gasha_physical_witness.inventory_receipt_v3 FROM PUBLIC;
INSERT INTO gasha_physical_witness.inventory_receipt_v3
    (version, registration_catalog, inventory_oid, containment_oid, provenance_shape)
SELECT 3, catalog, 'gasha_physical_witness.legacy_observer_inventory_v3'::regclass::oid,
    'gasha_physical_witness.legacy_observer_containment_v3'::regclass::oid,
    jsonb_build_array(
        gasha_physical_witness.legacy_relation_shape(
            'gasha_physical_witness.inventory_receipt_v3'::regclass
        ),
        gasha_physical_witness.legacy_relation_shape(
            'gasha_physical_witness.legacy_observer_inventory_v3'::regclass
        ),
        gasha_physical_witness.legacy_relation_shape(
            'gasha_physical_witness.legacy_observer_containment_v3'::regclass
        ),
        -- This marker is written only at creation, never by upgrading an
        -- existing receipt whose inventory may already be incomplete.
        'complete_unfiltered_read_committed_inventory_v1'::text
    )
FROM gasha_physical_witness.registration_receipt_v2 WHERE version = 2;
CREATE TRIGGER immutable_inventory_receipt
    BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
    ON gasha_physical_witness.inventory_receipt_v3
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();

-- Default ACLs can contain explicit grants even after PUBLIC is revoked.
-- Refuse to commit an inventory with readable or writable foreign grants.
DO $protected$
BEGIN
    IF NOT (gasha_physical_witness.protected_legacy_relation(
        'gasha_physical_witness.inventory_receipt_v3'::regclass,
        'immutable_inventory_receipt', 62
    ) AND gasha_physical_witness.protected_legacy_relation(
        'gasha_physical_witness.legacy_observer_inventory_v3'::regclass,
        'immutable_legacy_inventory', 62
    ) AND gasha_physical_witness.protected_legacy_relation(
        'gasha_physical_witness.legacy_observer_containment_v3'::regclass,
        'immutable_legacy_containment', 58
    )) THEN
        RAISE EXCEPTION 'unprotected v3 provenance relation' USING ERRCODE = '42501';
    END IF;
END;
$protected$;
