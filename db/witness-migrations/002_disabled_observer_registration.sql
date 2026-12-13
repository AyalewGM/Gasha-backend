-- Candidate v2 admission prerequisite: new observer bindings are NOLOGIN only.
-- Apply only in an explicitly authorized transaction, as the protected
-- non-login witness schema owner, after v1. Never auto-apply or enable login.
-- Existing bindings, deadlines, seals and quarantine records are not rewritten.
-- Existing legacy active identities remain an unresolved containment obligation.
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
DO $provenance$
BEGIN
    IF pg_catalog.to_regclass('gasha_physical_witness.legacy_observer_inventory_v3') IS NOT NULL
       OR pg_catalog.to_regclass('gasha_physical_witness.registration_receipt_v2') IS NOT NULL THEN
        RAISE EXCEPTION 'existing inventory or receipt requires separate reconciliation'
            USING ERRCODE = '42501';
    END IF;
END;
$provenance$;

-- Attest the original registration key and referential semantics before
-- capturing a receipt. A self-consistent snapshot of broken constraints is
-- not evidence of a valid installation. The registration lock is held above.
DO $registration_shape$
DECLARE
    registration oid := 'gasha_physical_witness.retirement_observers'::regclass;
    bindings oid := 'gasha_physical_witness.bindings'::regclass;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_class c
        WHERE c.oid = registration AND c.relkind = 'r' AND c.relpersistence = 'p'
          AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
    ) OR (SELECT count(*) FROM pg_catalog.pg_attribute a
          WHERE a.attrelid = registration AND a.attnum > 0 AND NOT a.attisdropped) <> 3
       OR (SELECT count(*) FROM pg_catalog.pg_attribute a
           WHERE a.attrelid = registration AND a.attnum > 0 AND NOT a.attisdropped
             AND a.attnotnull AND a.atttypmod = -1 AND NOT a.atthasdef
             AND a.attidentity = '' AND a.attgenerated = ''
             AND ((a.attnum = 1 AND a.attname = 'installation'
                   AND a.atttypid = 'pg_catalog.uuid'::regtype)
                  OR (a.attnum = 2 AND a.attname = 'generation'
                      AND a.atttypid = 'pg_catalog.uuid'::regtype)
                  OR (a.attnum = 3 AND a.attname = 'login_oid'
                      AND a.atttypid = 'pg_catalog.oid'::regtype))) <> 3
       OR (SELECT count(*) FROM pg_catalog.pg_constraint c
           WHERE c.conrelid = registration AND c.contype IN ('p', 'u', 'f')) <> 3
       OR (SELECT count(DISTINCT c.contype) FROM pg_catalog.pg_constraint c
           JOIN pg_catalog.pg_index i ON i.indexrelid = c.conindid
           JOIN pg_catalog.pg_class x ON x.oid = i.indexrelid
           JOIN pg_catalog.pg_am am ON am.oid = x.relam
           WHERE c.conrelid = registration AND c.convalidated
             AND NOT c.condeferrable AND NOT c.condeferred
             AND i.indisvalid AND i.indisready AND i.indislive
             AND i.indisunique AND i.indimmediate
             AND i.indpred IS NULL AND i.indexprs IS NULL AND am.amname = 'btree'
             AND NOT EXISTS (
                 SELECT 1 FROM pg_catalog.unnest(i.indclass) AS op(opclass)
                 JOIN pg_catalog.pg_opclass oc ON oc.oid = op.opclass
                 WHERE NOT oc.opcdefault
             )
             AND (
                 (c.contype = 'p' AND c.conkey = ARRAY[1, 2]::smallint[]
                  AND i.indrelid = registration AND i.indisprimary
                  AND i.indnkeyatts = 2 AND i.indnatts = 2 AND i.indkey::text = '1 2')
                 OR (c.contype = 'u' AND c.conkey = ARRAY[3]::smallint[]
                     AND i.indrelid = registration AND NOT i.indisprimary
                     AND i.indnkeyatts = 1 AND i.indnatts = 1 AND i.indkey::text = '3')
                 OR (c.contype = 'f' AND c.conkey = ARRAY[1, 2]::smallint[]
                     AND c.confrelid = bindings AND c.confkey = ARRAY[2, 3]::smallint[]
                     AND c.confupdtype = 'r' AND c.confdeltype = 'r' AND c.confmatchtype = 's'
                     AND i.indrelid = bindings
                     AND i.indnkeyatts = 2 AND i.indnatts = 2 AND i.indkey::text = '2 3'
                     AND (SELECT count(*) FROM pg_catalog.pg_trigger t
                          WHERE t.tgconstraint = c.oid AND t.tgisinternal
                            AND t.tgenabled = 'O'
                            AND NOT t.tgdeferrable AND NOT t.tginitdeferred) = 4)
             )) <> 3 THEN
        RAISE EXCEPTION 'noncanonical registration columns, constraints or indexes'
            USING ERRCODE = '42501';
    END IF;
END;
$registration_shape$;

-- A captured baseline must be canonical, not merely self-consistent. The
-- inherited base mutation guard must reject every operation it handles.
-- Reject drift rather than silently repairing potentially altered history.
DO $canonical$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_language l ON l.oid = p.prolang
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        WHERE p.oid = pg_catalog.to_regprocedure('gasha_physical_witness.reject_mutation()')
          AND p.proowner = n.nspowner AND l.lanname = 'plpgsql'
          AND p.prokind = 'f' AND p.pronargs = 0
          AND p.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype
          AND p.provolatile = 'v' AND NOT p.prosecdef AND NOT p.proisstrict
          AND NOT p.proleakproof
          AND p.proconfig = ARRAY['search_path=pg_catalog, pg_temp']::text[]
          AND p.prosrc = $expected$
BEGIN
    RAISE EXCEPTION 'immutable physical admission witness' USING ERRCODE = '42501';
END;
$expected$
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_trigger t
        WHERE t.tgrelid = 'gasha_physical_witness.retirement_observers'::regclass
          AND t.tgname = 'immutable_retirement_observer'
          AND t.tgfoid = pg_catalog.to_regprocedure('gasha_physical_witness.reject_mutation()')
          AND NOT t.tgisinternal AND t.tgenabled = 'O'
          -- BEFORE STATEMENT UPDATE (16), DELETE (8), TRUNCATE (32).
          AND t.tgtype = 58 AND t.tgnargs = 0 AND t.tgqual IS NULL
          AND t.tgattr::text = '' AND t.tgconstraint = 0
          AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace n
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            coalesce(n.nspacl, pg_catalog.acldefault('n', n.nspowner))
        ) a
        WHERE n.nspname = 'gasha_physical_witness'
          AND a.grantee <> n.nspowner AND a.privilege_type = 'CREATE'
    ) THEN
        RAISE EXCEPTION 'noncanonical registration mutation guard or schema grants'
            USING ERRCODE = '42501';
    END IF;
END;
$canonical$;

CREATE OR REPLACE FUNCTION gasha_physical_witness.restricted_disabled_observer(p_oid oid)
RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $witness$
    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles r
        WHERE r.oid = p_oid AND NOT r.rolcanlogin
          AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb
                   OR r.rolreplication OR r.rolbypassrls OR r.rolinherit)
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.pg_auth_members m
              WHERE m.member = r.oid OR m.roleid = r.oid
          )
          AND NOT pg_catalog.has_schema_privilege(r.oid, 'gasha_physical_witness', 'USAGE,CREATE')
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.pg_class c
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'gasha_physical_witness'
                AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
                AND (pg_catalog.has_table_privilege(
                         r.oid, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
                     ) OR pg_catalog.has_any_column_privilege(
                         r.oid, c.oid, 'SELECT,INSERT,UPDATE,REFERENCES'
                     ))
          )
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.pg_class c
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'gasha_physical_witness' AND c.relkind = 'S'
                AND pg_catalog.has_sequence_privilege(r.oid, c.oid, 'USAGE,SELECT,UPDATE')
          )
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.pg_proc p
              JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
              WHERE n.nspname = 'gasha_physical_witness'
                AND pg_catalog.has_function_privilege(r.oid, p.oid, 'EXECUTE')
          )
    );
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.restricted_disabled_observer(oid) FROM PUBLIC;

-- Do not grant the protected non-login schema owner access to pg_authid.
-- The invoker must itself be the directly authenticated trusted superuser
-- for registration. Active registrations are deliberately denied.
CREATE OR REPLACE FUNCTION gasha_physical_witness.validate_disabled_observer_credentials()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $witness$
BEGIN
    IF current_user <> session_user OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = session_user AND r.rolsuper
    ) THEN
        RAISE EXCEPTION 'disabled observer requires direct administrator' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_authid r
        WHERE r.oid = NEW.login_oid AND NOT r.rolcanlogin AND r.rolpassword IS NULL
    ) THEN
        RAISE EXCEPTION 'invalid disabled observer credentials' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.validate_disabled_observer_credentials() FROM PUBLIC;
DROP TRIGGER IF EXISTS validate_disabled_observer_credentials ON gasha_physical_witness.retirement_observers;
CREATE TRIGGER validate_disabled_observer_credentials
    BEFORE INSERT ON gasha_physical_witness.retirement_observers
    FOR EACH ROW EXECUTE FUNCTION gasha_physical_witness.validate_disabled_observer_credentials();

-- Owner provisioning must not bind a gateway or provisioner as observer.
-- Recheck on each observation as well: later accidental grants fail closed.
CREATE OR REPLACE FUNCTION gasha_physical_witness.validate_observer_binding()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
BEGIN
    IF NOT gasha_physical_witness.restricted_disabled_observer(NEW.login_oid)
       OR EXISTS (
           SELECT 1 FROM gasha_physical_witness.bindings b WHERE b.login_oid = NEW.login_oid
       )
       OR pg_catalog.has_function_privilege(
           NEW.login_oid, 'gasha_physical_witness.provision(name,uuid,uuid,integer,inet,integer,inet)', 'EXECUTE'
       )
       OR pg_catalog.has_function_privilege(
           NEW.login_oid, 'gasha_physical_witness.latest(uuid,uuid)', 'EXECUTE'
       )
       OR pg_catalog.has_function_privilege(
           NEW.login_oid, 'gasha_physical_witness.append(uuid,uuid,integer,text,text)', 'EXECUTE'
       ) THEN
        RAISE EXCEPTION 'invalid retirement observer login' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.validate_observer_binding() FROM PUBLIC;
DROP TRIGGER IF EXISTS validate_retirement_observer ON gasha_physical_witness.retirement_observers;
CREATE TRIGGER validate_retirement_observer
    BEFORE INSERT ON gasha_physical_witness.retirement_observers
    FOR EACH ROW EXECUTE FUNCTION gasha_physical_witness.validate_observer_binding();


-- Check current protection of each provenance relation, not just its OID.
-- This helper is included in the v2 catalog receipt and has no public grant.
CREATE FUNCTION gasha_physical_witness.protected_legacy_relation(
    p_relation oid, p_trigger name, p_type integer
)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $witness$
    SELECT EXISTS (
        SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.oid = p_relation AND n.nspname = 'gasha_physical_witness'
          AND c.relowner = n.nspowner AND c.relkind = 'r' AND c.relpersistence = 'p'
          AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity
          AND NOT EXISTS (
              SELECT 1 FROM aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a
              WHERE a.grantee <> c.relowner
          )
          AND NOT EXISTS (
              SELECT 1 FROM pg_attribute a
              WHERE a.attrelid = c.oid AND a.attacl IS NOT NULL
          )
          AND NOT EXISTS (
              SELECT 1 FROM pg_inherits i WHERE i.inhrelid = c.oid OR i.inhparent = c.oid
          )
          AND NOT EXISTS (SELECT 1 FROM pg_rewrite w WHERE w.ev_class = c.oid)
          AND (SELECT count(*) FROM pg_trigger t
               WHERE t.tgrelid = c.oid AND NOT t.tgisinternal) = 1
          AND EXISTS (
              SELECT 1 FROM pg_trigger t
              WHERE t.tgrelid = c.oid AND t.tgname = p_trigger
                AND t.tgfoid = to_regprocedure('gasha_physical_witness.reject_mutation()')
                AND NOT t.tgisinternal AND t.tgenabled = 'O' AND t.tgtype = p_type
                AND t.tgnargs = 0 AND t.tgqual IS NULL AND t.tgattr::text = ''
                AND t.tgconstraint = 0 AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
          )
    );
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.protected_legacy_relation(oid,name,integer)
    FROM PUBLIC;

-- Capture only structural catalog state, never provenance row contents.
-- Outgoing FK triggers include both referencing and referenced-side triggers;
-- incoming FKs introduced by later migrations are intentionally excluded.
CREATE FUNCTION gasha_physical_witness.legacy_relation_shape(p_relation oid)
RETURNS jsonb LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $witness$
    SELECT jsonb_build_object(
        'relation', p_relation,
        'columns', (SELECT jsonb_agg(jsonb_build_array(
                         a.attnum, a.attname, a.atttypid, a.atttypmod, a.attnotnull,
                         a.attcollation, a.attidentity, a.attgenerated, a.atthasdef,
                         pg_get_expr(d.adbin, d.adrelid))
                         ORDER BY a.attnum)
                    FROM pg_attribute a
                    LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
                    WHERE a.attrelid = p_relation AND a.attnum > 0 AND NOT a.attisdropped),
        'constraints', (SELECT jsonb_agg(jsonb_build_array(
                             c.oid, c.conname, c.contype, c.conkey, c.confrelid, c.confkey,
                             c.conindid, c.convalidated, c.condeferrable, c.condeferred,
                             c.confupdtype, c.confdeltype, c.confmatchtype,
                             pg_get_constraintdef(c.oid),
                             i.indrelid, i.indisvalid, i.indisready, i.indislive,
                             i.indisunique, i.indimmediate, pg_get_indexdef(i.indexrelid))
                             ORDER BY c.oid)
                        FROM pg_constraint c LEFT JOIN pg_index i ON i.indexrelid = c.conindid
                        WHERE c.conrelid = p_relation),
        'indexes', (SELECT jsonb_agg(jsonb_build_array(
                         i.indexrelid, x.relowner, x.relam, i.indisvalid, i.indisready,
                         i.indislive, i.indisunique, i.indisprimary, i.indimmediate,
                         i.indnkeyatts, i.indnatts, i.indkey::text, i.indclass::text,
                         i.indcollation::text, i.indoption::text, pg_get_indexdef(i.indexrelid))
                         ORDER BY i.indexrelid)
                    FROM pg_index i JOIN pg_class x ON x.oid = i.indexrelid
                    WHERE i.indrelid = p_relation),
        'foreign_key_triggers', (SELECT jsonb_agg(jsonb_build_array(
                                      t.oid, t.tgrelid, t.tgconstraint, t.tgfoid, t.tgenabled,
                                      t.tgdeferrable, t.tginitdeferred, pg_get_triggerdef(t.oid))
                                      ORDER BY t.oid)
                                  FROM pg_trigger t JOIN pg_constraint c ON c.oid = t.tgconstraint
                                  WHERE c.conrelid = p_relation AND c.contype = 'f'
                                    AND t.tgisinternal)
    );
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.legacy_relation_shape(oid) FROM PUBLIC;

-- Capture exact installed catalog state in the same transaction as v2 DDL.
-- OIDs pin identity within this installation; definitions detect replacement.
CREATE FUNCTION gasha_physical_witness.registration_catalog_v2()
RETURNS jsonb LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $witness$
    SELECT jsonb_build_object(
        'receipt_shape', gasha_physical_witness.legacy_relation_shape(
            to_regclass('gasha_physical_witness.registration_receipt_v2')
        ),
        'schema', (SELECT jsonb_build_array(n.oid, n.nspowner, n.nspacl::text)
                   FROM pg_namespace n WHERE n.nspname = 'gasha_physical_witness'),
        'owner', (SELECT jsonb_build_array(r.oid, r.rolcanlogin, r.rolsuper,
                         r.rolcreaterole, r.rolcreatedb, r.rolreplication, r.rolbypassrls,
                         has_table_privilege(r.oid, 'pg_catalog.pg_authid', 'SELECT'),
                         has_any_column_privilege(r.oid, 'pg_catalog.pg_authid', 'SELECT'),
                         EXISTS (SELECT 1 FROM pg_auth_members m
                                 WHERE m.member = r.oid OR m.roleid = r.oid))
                  FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner
                  WHERE n.nspname = 'gasha_physical_witness'),
        'registration', (SELECT jsonb_build_array(c.oid, c.relowner, c.relacl::text,
                                  c.relrowsecurity, c.relforcerowsecurity,
                                  c.relkind, c.relpersistence)
                         FROM pg_class c
                         WHERE c.oid = 'gasha_physical_witness.retirement_observers'::regclass),
        'columns', (SELECT jsonb_agg(jsonb_build_array(a.attnum, a.attname, a.attacl::text,
                                     a.atttypid, a.atttypmod, a.attnotnull, a.attcollation,
                                     a.atthasdef, a.attidentity, a.attgenerated)
                                     ORDER BY a.attnum)
                    FROM pg_attribute a
                    WHERE a.attrelid = 'gasha_physical_witness.retirement_observers'::regclass
                      AND a.attnum > 0 AND NOT a.attisdropped),
        'constraints', (SELECT jsonb_agg(jsonb_build_array(c.oid, c.conname,
                                     c.contype, c.conkey, c.confrelid, c.confkey, c.conindid,
                                     c.convalidated, c.condeferrable, c.condeferred,
                                     pg_get_constraintdef(c.oid),
                                     i.indrelid, i.indisvalid, i.indisready, i.indislive,
                                     i.indisunique, i.indisprimary, i.indimmediate,
                                     i.indkey::text, i.indclass::text, i.indcollation::text,
                                     i.indoption::text, pg_get_indexdef(i.indexrelid))
                                     ORDER BY c.conname)
                        FROM pg_constraint c LEFT JOIN pg_index i ON i.indexrelid = c.conindid
                        WHERE c.conrelid = 'gasha_physical_witness.retirement_observers'::regclass),
        'foreign_key_triggers', (SELECT jsonb_agg(jsonb_build_array(t.oid, t.tgrelid,
                                     t.tgconstraint, t.tgfoid, t.tgenabled,
                                     pg_get_triggerdef(t.oid)) ORDER BY t.oid)
                                 FROM pg_trigger t JOIN pg_constraint c ON c.oid = t.tgconstraint
                                 WHERE c.conrelid = 'gasha_physical_witness.retirement_observers'::regclass
                                   AND c.contype = 'f' AND t.tgisinternal),
        'triggers', (SELECT jsonb_agg(jsonb_build_array(t.oid, t.tgname, t.tgfoid,
                                     t.tgenabled, pg_get_triggerdef(t.oid)) ORDER BY t.tgname)
                     FROM pg_trigger t
                     WHERE t.tgrelid = 'gasha_physical_witness.retirement_observers'::regclass
                       AND NOT t.tgisinternal),
        'functions', (SELECT jsonb_agg(jsonb_build_array(p.oid, p.proowner, p.proacl::text,
                                      pg_get_functiondef(p.oid)) ORDER BY p.proname)
                      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                      WHERE n.nspname = 'gasha_physical_witness'
                        AND p.proname IN ('restricted_disabled_observer',
                            'validate_disabled_observer_credentials', 'validate_observer_binding',
                            'reject_mutation', 'protected_legacy_relation', 'legacy_relation_shape',
                            'registration_catalog_v2'))
    );
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.registration_catalog_v2() FROM PUBLIC;

-- Reject preexisting grants retained by CREATE OR REPLACE.
DO $acl$
BEGIN
    IF (SELECT count(*) FROM pg_catalog.pg_trigger t
        WHERE t.tgrelid = 'gasha_physical_witness.retirement_observers'::regclass
          AND NOT t.tgisinternal) <> 3 OR EXISTS (
        SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
        WHERE n.nspname = 'gasha_physical_witness'
          AND p.proname IN ('restricted_disabled_observer',
              'validate_disabled_observer_credentials', 'validate_observer_binding',
              'reject_mutation', 'protected_legacy_relation', 'legacy_relation_shape',
                            'registration_catalog_v2')
          AND a.grantee <> p.proowner
    ) OR EXISTS (
        SELECT 1 FROM pg_class c
        CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a
        WHERE c.oid = 'gasha_physical_witness.retirement_observers'::regclass
          AND a.grantee <> c.relowner
    ) OR EXISTS (
        SELECT 1 FROM pg_attribute a
        WHERE a.attrelid = 'gasha_physical_witness.retirement_observers'::regclass
          AND a.attacl IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'registration catalog grants require reconciliation' USING ERRCODE = '42501';
    END IF;
END;
$acl$;

CREATE TABLE gasha_physical_witness.registration_receipt_v2 (
    version integer PRIMARY KEY CHECK (version = 2),
    catalog jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON gasha_physical_witness.registration_receipt_v2 FROM PUBLIC;
-- PUBLIC revocation does not remove explicit role default privileges.
DO $receipt_acl$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            coalesce(c.relacl, pg_catalog.acldefault('r', c.relowner))
        ) a
        WHERE c.oid = 'gasha_physical_witness.registration_receipt_v2'::regclass
          AND a.grantee <> c.relowner
    ) THEN
        RAISE EXCEPTION 'registration receipt grants require reconciliation'
            USING ERRCODE = '42501';
    END IF;
END;
$receipt_acl$;
INSERT INTO gasha_physical_witness.registration_receipt_v2 (version, catalog)
VALUES (2, gasha_physical_witness.registration_catalog_v2());
CREATE TRIGGER immutable_registration_receipt
    BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
    ON gasha_physical_witness.registration_receipt_v2
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();
