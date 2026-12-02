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

-- Independent retirement observation journal. This is quarantine evidence,
-- NOT a release certificate. Existing v3 admission count never decreases.
-- The protected owner must separately provision a dedicated observer login
-- and enforce the actual route fence before any future reusable protocol.
CREATE TABLE gasha_physical_witness.retirement_observers (
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    login_oid oid NOT NULL UNIQUE,
    PRIMARY KEY (installation, generation),
    FOREIGN KEY (installation, generation)
        REFERENCES gasha_physical_witness.bindings (installation, generation)
        ON DELETE RESTRICT ON UPDATE RESTRICT
);
CREATE TABLE gasha_physical_witness.retirement_observations (
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    observation_sequence integer NOT NULL CHECK (observation_sequence BETWEEN 1 AND 32),
    reservation_count integer NOT NULL CHECK (reservation_count BETWEEN 1 AND 32),
    source_port integer NOT NULL CHECK (source_port BETWEEN 1 AND 65535),
    reservation_sha256 text NOT NULL CHECK (reservation_sha256 ~ '^[0-9a-f]{64}$'),
    observer_oid oid NOT NULL,
    server_system_id text NOT NULL CHECK (server_system_id ~ '^[0-9]{1,20}$'),
    postmaster_started timestamptz NOT NULL CHECK (isfinite(postmaster_started)),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation, generation, observation_sequence),
    UNIQUE (installation, generation, reservation_count),
    FOREIGN KEY (installation, generation, reservation_count)
        REFERENCES gasha_physical_witness.reservations
            (installation, generation, reservation_count)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    FOREIGN KEY (installation, generation)
        REFERENCES gasha_physical_witness.retirement_observers (installation, generation)
        ON DELETE RESTRICT ON UPDATE RESTRICT
);
REVOKE ALL ON gasha_physical_witness.retirement_observers,
    gasha_physical_witness.retirement_observations FROM PUBLIC;
CREATE TRIGGER immutable_retirement_observer
    BEFORE UPDATE OR DELETE OR TRUNCATE ON gasha_physical_witness.retirement_observers
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();
CREATE TRIGGER immutable_retirement_observations
    BEFORE UPDATE OR DELETE OR TRUNCATE ON gasha_physical_witness.retirement_observations
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();


-- Independently provisioned server incarnation. The protected witness owner
-- binds this once, outside gateway and observer credentials. This is metadata
-- for a quarantine attempt, not proof of physical route exclusivity.
CREATE TABLE gasha_physical_witness.route_fence_bindings (
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    server_system_id text NOT NULL CHECK (server_system_id ~ '^[0-9]{1,20} have no role memberships or raw witness object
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
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.retirement_observers',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.retirement_observations',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.retirement_observers', 'SELECT,INSERT,UPDATE,REFERENCES'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.retirement_observations', 'SELECT,INSERT,UPDATE,REFERENCES'
          )
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.route_fence_bindings',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.route_fence_bindings', 'SELECT,INSERT,UPDATE,REFERENCES'
          )
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.route_quarantine_intents',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.route_quarantine_intents', 'SELECT,INSERT,UPDATE,REFERENCES'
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
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = r.oid
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
          'EXECUTE'
      )
      AND EXISTS (
          SELECT 1 FROM pg_catalog.pg_roles caller
          WHERE caller.rolname = session_user
            AND gasha_physical_witness.restricted_login(caller.oid)
            AND NOT EXISTS (
                SELECT 1 FROM gasha_physical_witness.bindings b WHERE b.login_oid = caller.oid
            )
            AND NOT EXISTS (
                SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = caller.oid
            )
            AND NOT pg_catalog.has_function_privilege(
                caller.oid,
                'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
                'EXECUTE'
            )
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
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = r.oid
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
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
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = r.oid
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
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

-- Accept an observation only from the independently bound login and only
-- against the exact current witnessed journal. Reconstruct the historical
-- reservation prefix and check its committed digest, rather than trusting
-- caller-supplied port, sequence or digest. A duplicate is not a new event.
-- Observed server identity is evidence metadata, not independently attested
-- fencing; this function intentionally has no effect on admission capacity.
CREATE FUNCTION gasha_physical_witness.record_retirement_observation(
    p_installation uuid, p_generation uuid, p_ordinal integer,
    p_journal text, p_system_id text, p_started timestamptz
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
DECLARE
    v_binding gasha_physical_witness.bindings%ROWTYPE;
    v_caller oid;
    v_count integer;
    v_digest text;
    v_header text;
    v_records text[];
    v_record text;
    v_port integer;
    v_ports integer[] := ARRAY[]::integer[];
    v_prefix text;
    v_prefix_digest text;
    v_sequence integer;
BEGIN
    SELECT b.* INTO v_binding
    FROM gasha_physical_witness.bindings b
    JOIN gasha_physical_witness.retirement_observers o
        USING (installation, generation)
    JOIN pg_catalog.pg_roles r ON r.oid = o.login_oid
    WHERE b.installation = p_installation AND b.generation = p_generation
      AND r.rolname = session_user
      AND gasha_physical_witness.restricted_login(r.oid)
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.bindings other WHERE other.login_oid = r.oid
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.provision(name,uuid,uuid,integer,inet,integer,inet)',
          'EXECUTE'
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.latest(uuid,uuid)', 'EXECUTE'
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.append(uuid,uuid,integer,text,text)', 'EXECUTE'
      )
    FOR UPDATE OF b;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unbound retirement observer' USING ERRCODE = '42501';
    END IF;
    SELECT oid INTO STRICT v_caller FROM pg_catalog.pg_roles WHERE rolname = session_user;
    SELECT reservation_count, journal_sha256 INTO STRICT v_count, v_digest
    FROM gasha_physical_witness.reservations
    WHERE installation = p_installation AND generation = p_generation
    ORDER BY reservation_count DESC LIMIT 1;
    IF p_journal IS NULL OR octet_length(p_journal) > 512
        OR p_ordinal IS NULL OR p_ordinal NOT BETWEEN 1 AND v_count
        OR p_system_id IS NULL OR p_system_id !~ '^[0-9]{1,20}$'
        OR p_started IS NULL OR NOT isfinite(p_started)
        OR encode(sha256(convert_to(p_journal, 'UTF8')), 'hex') <> v_digest THEN
        RAISE EXCEPTION 'invalid retirement observation' USING ERRCODE = '22023';
    END IF;
    v_header := format('v3 %s %s %s %s %s %s%s',
        v_binding.installation, v_binding.generation,
        host(v_binding.upstream_ip), v_binding.upstream_port,
        host(v_binding.source_ip), v_binding.capacity, chr(10));
    IF left(p_journal, length(v_header)) <> v_header OR right(p_journal, 1) <> chr(10) THEN
        RAISE EXCEPTION 'invalid retirement journal header' USING ERRCODE = '22023';
    END IF;
    v_records := string_to_array(
        substr(p_journal, length(v_header) + 1, length(p_journal) - length(v_header) - 1),
        chr(10));
    IF cardinality(v_records) <> v_count THEN
        RAISE EXCEPTION 'invalid retirement journal count' USING ERRCODE = '22023';
    END IF;
    v_prefix := v_header;
    FOR i IN 1..v_count LOOP
        v_record := v_records[i];
        IF v_record !~ '^[1-9][0-9]{0,4}$' THEN
            RAISE EXCEPTION 'invalid retirement journal port' USING ERRCODE = '22023';
        END IF;
        v_port := v_record::integer;
        IF v_port > 65535 OR v_port = ANY(v_ports) THEN
            RAISE EXCEPTION 'invalid retirement journal port' USING ERRCODE = '22023';
        END IF;
        v_ports := array_append(v_ports, v_port);
        v_prefix := v_prefix || v_record || chr(10);
        SELECT journal_sha256 INTO STRICT v_prefix_digest
        FROM gasha_physical_witness.reservations
        WHERE installation = p_installation AND generation = p_generation
          AND reservation_count = i;
        IF encode(sha256(convert_to(v_prefix, 'UTF8')), 'hex') <> v_prefix_digest THEN
            RAISE EXCEPTION 'invalid retirement journal prefix' USING ERRCODE = '22023';
        END IF;
    END LOOP;
    SELECT journal_sha256 INTO STRICT v_prefix_digest
    FROM gasha_physical_witness.reservations
    WHERE installation = p_installation AND generation = p_generation
      AND reservation_count = p_ordinal;
    SELECT coalesce(max(observation_sequence), 0) + 1 INTO v_sequence
    FROM gasha_physical_witness.retirement_observations
    WHERE installation = p_installation AND generation = p_generation;
    INSERT INTO gasha_physical_witness.retirement_observations
        (installation, generation, observation_sequence, reservation_count, source_port,
         reservation_sha256, observer_oid, server_system_id, postmaster_started)
    VALUES (p_installation, p_generation, v_sequence, p_ordinal, v_ports[p_ordinal],
            v_prefix_digest, v_caller, p_system_id, p_started);
    RETURN v_sequence;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.record_retirement_observation(
    uuid, uuid, integer, text, text, timestamptz
) FROM PUBLIC;

-- Owner provisioning must not bind a gateway or provisioner as observer.
-- Recheck on each observation as well: later accidental grants fail closed.
CREATE FUNCTION gasha_physical_witness.validate_observer_binding()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
BEGIN
    IF NOT gasha_physical_witness.restricted_login(NEW.login_oid)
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
CREATE TRIGGER validate_retirement_observer
    BEFORE INSERT ON gasha_physical_witness.retirement_observers
    FOR EACH ROW EXECUTE FUNCTION gasha_physical_witness.validate_observer_binding();
),
    postmaster_started timestamptz NOT NULL CHECK (isfinite(postmaster_started)),
    boot_id uuid NOT NULL,
    namespace_device bigint NOT NULL CHECK (namespace_device > 0),
    namespace_inode bigint NOT NULL CHECK (namespace_inode > 0),
    PRIMARY KEY (installation, generation),
    FOREIGN KEY (installation, generation)
        REFERENCES gasha_physical_witness.bindings (installation, generation)
        ON DELETE RESTRICT ON UPDATE RESTRICT
);
-- Persist intent BEFORE attempting packet filtering. There is deliberately no
-- completion, release, reset or rotation API. A crash leaves the slot consumed.
CREATE TABLE gasha_physical_witness.route_quarantine_intents (
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    reservation_count integer NOT NULL CHECK (reservation_count BETWEEN 1 AND 32),
    source_port integer NOT NULL CHECK (source_port BETWEEN 1 AND 65535),
    reservation_sha256 text NOT NULL CHECK (reservation_sha256 ~ '^[0-9a-f]{64} have no role memberships or raw witness object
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
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.retirement_observers',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.retirement_observations',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.retirement_observers', 'SELECT,INSERT,UPDATE,REFERENCES'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.retirement_observations', 'SELECT,INSERT,UPDATE,REFERENCES'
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
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = r.oid
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
          'EXECUTE'
      )
      AND EXISTS (
          SELECT 1 FROM pg_catalog.pg_roles caller
          WHERE caller.rolname = session_user
            AND gasha_physical_witness.restricted_login(caller.oid)
            AND NOT EXISTS (
                SELECT 1 FROM gasha_physical_witness.bindings b WHERE b.login_oid = caller.oid
            )
            AND NOT EXISTS (
                SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = caller.oid
            )
            AND NOT pg_catalog.has_function_privilege(
                caller.oid,
                'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
                'EXECUTE'
            )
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
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = r.oid
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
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
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = r.oid
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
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

-- Accept an observation only from the independently bound login and only
-- against the exact current witnessed journal. Reconstruct the historical
-- reservation prefix and check its committed digest, rather than trusting
-- caller-supplied port, sequence or digest. A duplicate is not a new event.
-- Observed server identity is evidence metadata, not independently attested
-- fencing; this function intentionally has no effect on admission capacity.
CREATE FUNCTION gasha_physical_witness.record_retirement_observation(
    p_installation uuid, p_generation uuid, p_ordinal integer,
    p_journal text, p_system_id text, p_started timestamptz
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
DECLARE
    v_binding gasha_physical_witness.bindings%ROWTYPE;
    v_caller oid;
    v_count integer;
    v_digest text;
    v_header text;
    v_records text[];
    v_record text;
    v_port integer;
    v_ports integer[] := ARRAY[]::integer[];
    v_prefix text;
    v_prefix_digest text;
    v_sequence integer;
BEGIN
    SELECT b.* INTO v_binding
    FROM gasha_physical_witness.bindings b
    JOIN gasha_physical_witness.retirement_observers o
        USING (installation, generation)
    JOIN pg_catalog.pg_roles r ON r.oid = o.login_oid
    WHERE b.installation = p_installation AND b.generation = p_generation
      AND r.rolname = session_user
      AND gasha_physical_witness.restricted_login(r.oid)
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.bindings other WHERE other.login_oid = r.oid
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.provision(name,uuid,uuid,integer,inet,integer,inet)',
          'EXECUTE'
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.latest(uuid,uuid)', 'EXECUTE'
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.append(uuid,uuid,integer,text,text)', 'EXECUTE'
      )
    FOR UPDATE OF b;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unbound retirement observer' USING ERRCODE = '42501';
    END IF;
    SELECT oid INTO STRICT v_caller FROM pg_catalog.pg_roles WHERE rolname = session_user;
    SELECT reservation_count, journal_sha256 INTO STRICT v_count, v_digest
    FROM gasha_physical_witness.reservations
    WHERE installation = p_installation AND generation = p_generation
    ORDER BY reservation_count DESC LIMIT 1;
    IF p_journal IS NULL OR octet_length(p_journal) > 512
        OR p_ordinal IS NULL OR p_ordinal NOT BETWEEN 1 AND v_count
        OR p_system_id IS NULL OR p_system_id !~ '^[0-9]{1,20}$'
        OR p_started IS NULL OR NOT isfinite(p_started)
        OR encode(sha256(convert_to(p_journal, 'UTF8')), 'hex') <> v_digest THEN
        RAISE EXCEPTION 'invalid retirement observation' USING ERRCODE = '22023';
    END IF;
    v_header := format('v3 %s %s %s %s %s %s%s',
        v_binding.installation, v_binding.generation,
        host(v_binding.upstream_ip), v_binding.upstream_port,
        host(v_binding.source_ip), v_binding.capacity, chr(10));
    IF left(p_journal, length(v_header)) <> v_header OR right(p_journal, 1) <> chr(10) THEN
        RAISE EXCEPTION 'invalid retirement journal header' USING ERRCODE = '22023';
    END IF;
    v_records := string_to_array(
        substr(p_journal, length(v_header) + 1, length(p_journal) - length(v_header) - 1),
        chr(10));
    IF cardinality(v_records) <> v_count THEN
        RAISE EXCEPTION 'invalid retirement journal count' USING ERRCODE = '22023';
    END IF;
    v_prefix := v_header;
    FOR i IN 1..v_count LOOP
        v_record := v_records[i];
        IF v_record !~ '^[1-9][0-9]{0,4}$' THEN
            RAISE EXCEPTION 'invalid retirement journal port' USING ERRCODE = '22023';
        END IF;
        v_port := v_record::integer;
        IF v_port > 65535 OR v_port = ANY(v_ports) THEN
            RAISE EXCEPTION 'invalid retirement journal port' USING ERRCODE = '22023';
        END IF;
        v_ports := array_append(v_ports, v_port);
        v_prefix := v_prefix || v_record || chr(10);
        SELECT journal_sha256 INTO STRICT v_prefix_digest
        FROM gasha_physical_witness.reservations
        WHERE installation = p_installation AND generation = p_generation
          AND reservation_count = i;
        IF encode(sha256(convert_to(v_prefix, 'UTF8')), 'hex') <> v_prefix_digest THEN
            RAISE EXCEPTION 'invalid retirement journal prefix' USING ERRCODE = '22023';
        END IF;
    END LOOP;
    SELECT journal_sha256 INTO STRICT v_prefix_digest
    FROM gasha_physical_witness.reservations
    WHERE installation = p_installation AND generation = p_generation
      AND reservation_count = p_ordinal;
    SELECT coalesce(max(observation_sequence), 0) + 1 INTO v_sequence
    FROM gasha_physical_witness.retirement_observations
    WHERE installation = p_installation AND generation = p_generation;
    INSERT INTO gasha_physical_witness.retirement_observations
        (installation, generation, observation_sequence, reservation_count, source_port,
         reservation_sha256, observer_oid, server_system_id, postmaster_started)
    VALUES (p_installation, p_generation, v_sequence, p_ordinal, v_ports[p_ordinal],
            v_prefix_digest, v_caller, p_system_id, p_started);
    RETURN v_sequence;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.record_retirement_observation(
    uuid, uuid, integer, text, text, timestamptz
) FROM PUBLIC;

-- Owner provisioning must not bind a gateway or provisioner as observer.
-- Recheck on each observation as well: later accidental grants fail closed.
CREATE FUNCTION gasha_physical_witness.validate_observer_binding()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
BEGIN
    IF NOT gasha_physical_witness.restricted_login(NEW.login_oid)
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
CREATE TRIGGER validate_retirement_observer
    BEFORE INSERT ON gasha_physical_witness.retirement_observers
    FOR EACH ROW EXECUTE FUNCTION gasha_physical_witness.validate_observer_binding();
),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation, generation, reservation_count),
    UNIQUE (installation, generation, source_port),
    FOREIGN KEY (installation, generation)
        REFERENCES gasha_physical_witness.route_fence_bindings (installation, generation)
        ON DELETE RESTRICT ON UPDATE RESTRICT,
    FOREIGN KEY (installation, generation, reservation_count)
        REFERENCES gasha_physical_witness.reservations
            (installation, generation, reservation_count)
        ON DELETE RESTRICT ON UPDATE RESTRICT
);
REVOKE ALL ON gasha_physical_witness.route_fence_bindings,
    gasha_physical_witness.route_quarantine_intents FROM PUBLIC;
CREATE TRIGGER immutable_route_fence_binding
    BEFORE UPDATE OR DELETE OR TRUNCATE ON gasha_physical_witness.route_fence_bindings
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();
CREATE TRIGGER immutable_route_quarantine_intent
    BEFORE UPDATE OR DELETE OR TRUNCATE ON gasha_physical_witness.route_quarantine_intents
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();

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
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.retirement_observers',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.retirement_observations',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.retirement_observers', 'SELECT,INSERT,UPDATE,REFERENCES'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.retirement_observations', 'SELECT,INSERT,UPDATE,REFERENCES'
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
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = r.oid
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
          'EXECUTE'
      )
      AND EXISTS (
          SELECT 1 FROM pg_catalog.pg_roles caller
          WHERE caller.rolname = session_user
            AND gasha_physical_witness.restricted_login(caller.oid)
            AND NOT EXISTS (
                SELECT 1 FROM gasha_physical_witness.bindings b WHERE b.login_oid = caller.oid
            )
            AND NOT EXISTS (
                SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = caller.oid
            )
            AND NOT pg_catalog.has_function_privilege(
                caller.oid,
                'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
                'EXECUTE'
            )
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
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = r.oid
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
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
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = r.oid
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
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

-- Accept an observation only from the independently bound login and only
-- against the exact current witnessed journal. Reconstruct the historical
-- reservation prefix and check its committed digest, rather than trusting
-- caller-supplied port, sequence or digest. A duplicate is not a new event.
-- Observed server identity is evidence metadata, not independently attested
-- fencing; this function intentionally has no effect on admission capacity.
CREATE FUNCTION gasha_physical_witness.record_retirement_observation(
    p_installation uuid, p_generation uuid, p_ordinal integer,
    p_journal text, p_system_id text, p_started timestamptz
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
DECLARE
    v_binding gasha_physical_witness.bindings%ROWTYPE;
    v_caller oid;
    v_count integer;
    v_digest text;
    v_header text;
    v_records text[];
    v_record text;
    v_port integer;
    v_ports integer[] := ARRAY[]::integer[];
    v_prefix text;
    v_prefix_digest text;
    v_sequence integer;
BEGIN
    SELECT b.* INTO v_binding
    FROM gasha_physical_witness.bindings b
    JOIN gasha_physical_witness.retirement_observers o
        USING (installation, generation)
    JOIN pg_catalog.pg_roles r ON r.oid = o.login_oid
    WHERE b.installation = p_installation AND b.generation = p_generation
      AND r.rolname = session_user
      AND gasha_physical_witness.restricted_login(r.oid)
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.bindings other WHERE other.login_oid = r.oid
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.provision(name,uuid,uuid,integer,inet,integer,inet)',
          'EXECUTE'
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.latest(uuid,uuid)', 'EXECUTE'
      )
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.append(uuid,uuid,integer,text,text)', 'EXECUTE'
      )
    FOR UPDATE OF b;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unbound retirement observer' USING ERRCODE = '42501';
    END IF;
    SELECT oid INTO STRICT v_caller FROM pg_catalog.pg_roles WHERE rolname = session_user;
    SELECT reservation_count, journal_sha256 INTO STRICT v_count, v_digest
    FROM gasha_physical_witness.reservations
    WHERE installation = p_installation AND generation = p_generation
    ORDER BY reservation_count DESC LIMIT 1;
    IF p_journal IS NULL OR octet_length(p_journal) > 512
        OR p_ordinal IS NULL OR p_ordinal NOT BETWEEN 1 AND v_count
        OR p_system_id IS NULL OR p_system_id !~ '^[0-9]{1,20}$'
        OR p_started IS NULL OR NOT isfinite(p_started)
        OR encode(sha256(convert_to(p_journal, 'UTF8')), 'hex') <> v_digest THEN
        RAISE EXCEPTION 'invalid retirement observation' USING ERRCODE = '22023';
    END IF;
    v_header := format('v3 %s %s %s %s %s %s%s',
        v_binding.installation, v_binding.generation,
        host(v_binding.upstream_ip), v_binding.upstream_port,
        host(v_binding.source_ip), v_binding.capacity, chr(10));
    IF left(p_journal, length(v_header)) <> v_header OR right(p_journal, 1) <> chr(10) THEN
        RAISE EXCEPTION 'invalid retirement journal header' USING ERRCODE = '22023';
    END IF;
    v_records := string_to_array(
        substr(p_journal, length(v_header) + 1, length(p_journal) - length(v_header) - 1),
        chr(10));
    IF cardinality(v_records) <> v_count THEN
        RAISE EXCEPTION 'invalid retirement journal count' USING ERRCODE = '22023';
    END IF;
    v_prefix := v_header;
    FOR i IN 1..v_count LOOP
        v_record := v_records[i];
        IF v_record !~ '^[1-9][0-9]{0,4}$' THEN
            RAISE EXCEPTION 'invalid retirement journal port' USING ERRCODE = '22023';
        END IF;
        v_port := v_record::integer;
        IF v_port > 65535 OR v_port = ANY(v_ports) THEN
            RAISE EXCEPTION 'invalid retirement journal port' USING ERRCODE = '22023';
        END IF;
        v_ports := array_append(v_ports, v_port);
        v_prefix := v_prefix || v_record || chr(10);
        SELECT journal_sha256 INTO STRICT v_prefix_digest
        FROM gasha_physical_witness.reservations
        WHERE installation = p_installation AND generation = p_generation
          AND reservation_count = i;
        IF encode(sha256(convert_to(v_prefix, 'UTF8')), 'hex') <> v_prefix_digest THEN
            RAISE EXCEPTION 'invalid retirement journal prefix' USING ERRCODE = '22023';
        END IF;
    END LOOP;
    SELECT journal_sha256 INTO STRICT v_prefix_digest
    FROM gasha_physical_witness.reservations
    WHERE installation = p_installation AND generation = p_generation
      AND reservation_count = p_ordinal;
    SELECT coalesce(max(observation_sequence), 0) + 1 INTO v_sequence
    FROM gasha_physical_witness.retirement_observations
    WHERE installation = p_installation AND generation = p_generation;
    INSERT INTO gasha_physical_witness.retirement_observations
        (installation, generation, observation_sequence, reservation_count, source_port,
         reservation_sha256, observer_oid, server_system_id, postmaster_started)
    VALUES (p_installation, p_generation, v_sequence, p_ordinal, v_ports[p_ordinal],
            v_prefix_digest, v_caller, p_system_id, p_started);
    RETURN v_sequence;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.record_retirement_observation(
    uuid, uuid, integer, text, text, timestamptz
) FROM PUBLIC;

-- Owner provisioning must not bind a gateway or provisioner as observer.
-- Recheck on each observation as well: later accidental grants fail closed.
CREATE FUNCTION gasha_physical_witness.validate_observer_binding()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
BEGIN
    IF NOT gasha_physical_witness.restricted_login(NEW.login_oid)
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
CREATE TRIGGER validate_retirement_observer
    BEFORE INSERT ON gasha_physical_witness.retirement_observers
    FOR EACH ROW EXECUTE FUNCTION gasha_physical_witness.validate_observer_binding();

-- Owner-only invoker operation; no runtime principal or SECURITY DEFINER
-- elevation. Return the exact port from a verified reservation prefix. The
-- owner must commit this record before attempting the OS fence. Failure,
-- duplicate or uncertain commit is a quarantine, never permission to reuse.
CREATE FUNCTION gasha_physical_witness.record_quarantine_intent(
    p_installation uuid, p_generation uuid, p_ordinal integer, p_prefix text,
    p_system_id text, p_started timestamptz, p_boot_id uuid,
    p_namespace_device bigint, p_namespace_inode bigint
) RETURNS integer
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $witness$
DECLARE
    v_binding gasha_physical_witness.bindings%ROWTYPE;
    v_header text;
    v_records text[];
    v_record text;
    v_port integer;
    v_ports integer[] := ARRAY[]::integer[];
    v_prefix text;
    v_digest text;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace n
        JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner
        WHERE n.nspname = 'gasha_physical_witness' AND r.rolname = current_user
    ) THEN
        RAISE EXCEPTION 'quarantine intent requires witness owner' USING ERRCODE = '42501';
    END IF;
    SELECT b.* INTO v_binding
    FROM gasha_physical_witness.bindings b
    JOIN gasha_physical_witness.route_fence_bindings f USING (installation, generation)
    WHERE b.installation = p_installation AND b.generation = p_generation
      AND f.server_system_id = p_system_id AND f.postmaster_started = p_started
      AND f.boot_id = p_boot_id AND f.namespace_device = p_namespace_device
      AND f.namespace_inode = p_namespace_inode
    FOR UPDATE OF b;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unbound quarantine incarnation' USING ERRCODE = '42501';
    END IF;
    IF p_ordinal IS NULL OR p_ordinal NOT BETWEEN 1 AND v_binding.capacity
        OR p_prefix IS NULL OR octet_length(p_prefix) > 512 THEN
        RAISE EXCEPTION 'invalid quarantine reservation' USING ERRCODE = '22023';
    END IF;
    v_header := format('v3 %s %s %s %s %s %s%s',
        v_binding.installation, v_binding.generation,
        host(v_binding.upstream_ip), v_binding.upstream_port,
        host(v_binding.source_ip), v_binding.capacity, chr(10));
    IF length(p_prefix) <= length(v_header)
        OR left(p_prefix, length(v_header)) <> v_header OR right(p_prefix, 1) <> chr(10) THEN
        RAISE EXCEPTION 'invalid quarantine journal header' USING ERRCODE = '22023';
    END IF;
    v_records := string_to_array(
        substr(p_prefix, length(v_header) + 1, length(p_prefix) - length(v_header) - 1),
        chr(10));
    IF cardinality(v_records) <> p_ordinal THEN
        RAISE EXCEPTION 'invalid quarantine journal count' USING ERRCODE = '22023';
    END IF;
    v_prefix := v_header;
    FOR i IN 1..p_ordinal LOOP
        v_record := v_records[i];
        IF v_record !~ '^[1-9][0-9]{0,4}$' THEN
            RAISE EXCEPTION 'invalid quarantine source port' USING ERRCODE = '22023';
        END IF;
        v_port := v_record::integer;
        IF v_port > 65535 OR v_port = ANY(v_ports) THEN
            RAISE EXCEPTION 'invalid quarantine source port' USING ERRCODE = '22023';
        END IF;
        v_ports := array_append(v_ports, v_port);
        v_prefix := v_prefix || v_record || chr(10);
        SELECT journal_sha256 INTO v_digest
        FROM gasha_physical_witness.reservations
        WHERE installation = p_installation AND generation = p_generation
          AND reservation_count = i;
        IF NOT FOUND OR encode(sha256(convert_to(v_prefix, 'UTF8')), 'hex') <> v_digest THEN
            RAISE EXCEPTION 'invalid quarantine journal prefix' USING ERRCODE = '22023';
        END IF;
    END LOOP;
    INSERT INTO gasha_physical_witness.route_quarantine_intents
        (installation, generation, reservation_count, source_port, reservation_sha256)
    VALUES (p_installation, p_generation, p_ordinal, v_ports[p_ordinal], v_digest);
    RETURN v_ports[p_ordinal];
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.record_quarantine_intent(
    uuid, uuid, integer, text, text, timestamptz, uuid, bigint, bigint
) FROM PUBLIC;
