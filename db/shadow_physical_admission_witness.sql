-- Optional owner-provisioned synthetic admission witness; not an activation.
-- Install as a distinct protected non-login owner in an independent durable DB.
CREATE SCHEMA gasha_physical_witness;
REVOKE ALL ON SCHEMA gasha_physical_witness FROM PUBLIC;
CREATE TABLE gasha_physical_witness.reservations (
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    reservation_count integer NOT NULL CHECK (reservation_count BETWEEN 0 AND 32),
    journal_sha256 text NOT NULL CHECK (journal_sha256 ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (installation, generation, reservation_count)
);
CREATE TABLE gasha_physical_witness.bindings (
    login_oid oid PRIMARY KEY,
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    capacity integer NOT NULL CHECK (capacity BETWEEN 1 AND 32),
    upstream_ip inet NOT NULL CHECK (
        family(upstream_ip) = 4 AND masklen(upstream_ip) = 32
        AND upstream_ip <> '0.0.0.0'::inet
    ),
    upstream_port integer NOT NULL CHECK (upstream_port BETWEEN 1 AND 65535),
    source_ip inet NOT NULL CHECK (
        family(source_ip) = 4 AND masklen(source_ip) = 32
        AND source_ip <> '0.0.0.0'::inet
    ),
    -- Conservatively allow one installation per numeric upstream endpoint,
    -- even if a different source address is proposed.
    UNIQUE (upstream_ip, upstream_port),
    -- No parallel generation, even with a different authenticated gateway.
    -- Rotation is deliberately unsupported until physical drainage is proven.
    UNIQUE (installation),
    UNIQUE (installation, generation)
);
-- Once the initial witness is committed, neither deletion nor re-keying of
-- its binding is allowed by ordinary provisioning DML. Retain history.
ALTER TABLE gasha_physical_witness.reservations
    ADD FOREIGN KEY (installation, generation)
    REFERENCES gasha_physical_witness.bindings (installation, generation)
    ON DELETE RESTRICT ON UPDATE RESTRICT;
REVOKE ALL ON ALL TABLES IN SCHEMA gasha_physical_witness FROM PUBLIC;

-- Ordinary provisioning DML cannot change a pinned binding or erase witness
-- history. The protected database owner remains a trusted DDL authority.
CREATE FUNCTION gasha_physical_witness.reject_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $witness$
BEGIN
    RAISE EXCEPTION 'immutable physical admission witness' USING ERRCODE = '42501';
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.reject_mutation() FROM PUBLIC;
CREATE TRIGGER immutable_binding
    BEFORE UPDATE OR DELETE OR TRUNCATE ON gasha_physical_witness.bindings
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();
CREATE TRIGGER immutable_history
    BEFORE UPDATE OR DELETE OR TRUNCATE ON gasha_physical_witness.reservations
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();

-- The first committed digest must encode the actual owner-pinned numeric
-- route and capacity, not just an arbitrary caller-supplied hash.
CREATE FUNCTION gasha_physical_witness.validate_seed()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $witness$
DECLARE
    v_digest text;
BEGIN
    IF NEW.reservation_count = 0 THEN
        SELECT encode(sha256(convert_to(format(
            'v3 %s %s %s %s %s %s%s',
            b.installation, b.generation, host(b.upstream_ip), b.upstream_port,
            host(b.source_ip), b.capacity, chr(10)
        ), 'UTF8')), 'hex') INTO v_digest
        FROM gasha_physical_witness.bindings b
        WHERE b.installation = NEW.installation AND b.generation = NEW.generation;
        IF NOT FOUND OR NEW.journal_sha256 IS DISTINCT FROM v_digest THEN
            RAISE EXCEPTION 'invalid witness route seed' USING ERRCODE = '22023';
        END IF;
    END IF;
    RETURN NEW;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.validate_seed() FROM PUBLIC;
CREATE TRIGGER validate_route_seed
    BEFORE INSERT ON gasha_physical_witness.reservations
    FOR EACH ROW EXECUTE FUNCTION gasha_physical_witness.validate_seed();

-- Dedicated witness logins have no role memberships or raw witness object
-- privileges. Deny even NOINHERIT memberships: SET ROLE may still be possible.
-- This is a point-in-time database check, not a deployment-wide grant manifest
-- or a substitute for fencing concurrent administrator changes.
CREATE FUNCTION gasha_physical_witness.restricted_login(p_oid oid)
RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $witness$
    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles r
        WHERE r.oid = p_oid AND r.rolcanlogin
          AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb
                   OR r.rolreplication OR r.rolbypassrls)
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member = r.oid
          )
          AND NOT pg_catalog.has_schema_privilege(r.oid, 'gasha_physical_witness', 'CREATE')
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.bindings',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.reservations',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.bindings', 'SELECT,INSERT,UPDATE,REFERENCES'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.reservations', 'SELECT,INSERT,UPDATE,REFERENCES'
          )
    );
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.restricted_login(oid) FROM PUBLIC;

-- A separately authorized provisioning login receives only this function, not
-- raw INSERT or owner membership. Binding and canonical seed commit together.
-- External protected provisioning must first prove physical route drainage.
CREATE FUNCTION gasha_physical_witness.provision(
    p_login name, p_installation uuid, p_generation uuid, p_capacity integer,
    p_upstream_ip inet, p_upstream_port integer, p_source_ip inet
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
DECLARE
    v_oid oid;
    v_digest text;
BEGIN
    SELECT r.oid INTO v_oid
    FROM pg_catalog.pg_roles r
    WHERE r.rolname = p_login AND r.rolname <> session_user
      AND gasha_physical_witness.restricted_login(r.oid)
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.provision(name,uuid,uuid,integer,inet,integer,inet)',
          'EXECUTE'
      )
      AND EXISTS (
          SELECT 1 FROM pg_catalog.pg_roles caller
          WHERE caller.rolname = session_user
            AND gasha_physical_witness.restricted_login(caller.oid)
            AND NOT pg_catalog.has_function_privilege(
                caller.oid, 'gasha_physical_witness.latest(uuid,uuid)', 'EXECUTE'
            )
            AND NOT pg_catalog.has_function_privilege(
                caller.oid, 'gasha_physical_witness.append(uuid,uuid,integer,text,text)', 'EXECUTE'
            )
      );
    IF NOT FOUND THEN
        RAISE EXCEPTION 'invalid witness gateway login' USING ERRCODE = '42501';
    END IF;
    INSERT INTO gasha_physical_witness.bindings
        (login_oid, installation, generation, capacity, upstream_ip, upstream_port, source_ip)
    VALUES (v_oid, p_installation, p_generation, p_capacity,
            p_upstream_ip, p_upstream_port, p_source_ip);
    v_digest := encode(sha256(convert_to(format(
        'v3 %s %s %s %s %s %s%s',
        p_installation, p_generation, host(p_upstream_ip), p_upstream_port,
        host(p_source_ip), p_capacity, chr(10)
    ), 'UTF8')), 'hex');
    INSERT INTO gasha_physical_witness.reservations
        (installation, generation, reservation_count, journal_sha256)
    VALUES (p_installation, p_generation, 0, v_digest);
    RETURN v_digest;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.provision(
    name, uuid, uuid, integer, inet, integer, inet
) FROM PUBLIC;


CREATE FUNCTION gasha_physical_witness.latest(p_installation uuid, p_generation uuid)
RETURNS TABLE (reservation_count integer, journal_sha256 text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM gasha_physical_witness.bindings b
        JOIN pg_catalog.pg_roles r ON r.oid = b.login_oid
        WHERE r.rolname = session_user
      AND gasha_physical_witness.restricted_login(r.oid)
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.provision(name,uuid,uuid,integer,inet,integer,inet)',
          'EXECUTE'
      )
          AND b.installation = p_installation AND b.generation = p_generation
    ) THEN
        RAISE EXCEPTION 'unbound witness login' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
        SELECT s.reservation_count, s.journal_sha256
        FROM gasha_physical_witness.reservations s
        WHERE s.installation = p_installation AND s.generation = p_generation
        ORDER BY s.reservation_count DESC LIMIT 1;
END;
$witness$;

-- Serialize transitions on the owner-provisioned binding. No direct table
-- access is granted. The caller provides the prior digest and the next digest,
-- but cannot skip a sequence, exceed capacity or select a different identity.
CREATE FUNCTION gasha_physical_witness.append(
    p_installation uuid, p_generation uuid, p_count integer,
    p_parent text, p_next text
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
DECLARE
    v_capacity integer;
    v_count integer;
    v_digest text;
BEGIN
    SELECT b.capacity INTO v_capacity
    FROM gasha_physical_witness.bindings b
    JOIN pg_catalog.pg_roles r ON r.oid = b.login_oid
    WHERE r.rolname = session_user
      AND gasha_physical_witness.restricted_login(r.oid)
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.provision(name,uuid,uuid,integer,inet,integer,inet)',
          'EXECUTE'
      )
      AND b.installation = p_installation AND b.generation = p_generation
    FOR UPDATE OF b;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unbound witness login' USING ERRCODE = '42501';
    END IF;
    SELECT s.reservation_count, s.journal_sha256 INTO v_count, v_digest
    FROM gasha_physical_witness.reservations s
    WHERE s.installation = p_installation AND s.generation = p_generation
    ORDER BY s.reservation_count DESC LIMIT 1;
    IF NOT FOUND OR p_count IS DISTINCT FROM v_count
        OR p_parent IS DISTINCT FROM v_digest OR v_count >= v_capacity
        OR p_next IS NULL OR p_next !~ '^[0-9a-f]{64}$'
        OR p_next = v_digest THEN
        RAISE EXCEPTION 'invalid witness transition' USING ERRCODE = '22023';
    END IF;
    INSERT INTO gasha_physical_witness.reservations
        (installation, generation, reservation_count, journal_sha256)
    VALUES (p_installation, p_generation, v_count + 1, p_next);
    RETURN v_count + 1;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.latest(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION gasha_physical_witness.append(uuid, uuid, integer, text, text) FROM PUBLIC;
-- Grant schema USAGE and EXECUTE on provision only to the restricted trusted
-- provisioning login, never raw table writes or membership in the non-login
-- owner role. The atomic operation creates binding and count-zero seed together.
-- The owner must independently verify drainage before allowing provisioning.
-- Numeric endpoint uniqueness is not installed network isolation: aliases,
-- alternate witness databases, or owner DDL must be prevented externally.
-- Never delete witness history or replace a generation to reclaim capacity.
-- Grant only schema USAGE and EXECUTE on the two functions to that login.
-- Never grant table access, ownership, mutation, reset, or materializer access.
-- The gateway remains trusted to compute the next journal digest; this is not
-- retirement authority or proof of independent storage or installed fencing.
