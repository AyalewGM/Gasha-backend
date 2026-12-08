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

