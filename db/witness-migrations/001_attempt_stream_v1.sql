-- v1 additive migration for the independently provisioned witness database.
-- Install once as the same protected non-login owner as the base witness.
-- No grants, backfill, runtime activation, or capacity reclamation.
-- The gateway's authenticated writer is not proof of kernel/upstream observation.
CREATE TABLE gasha_physical_witness.attempt_streams_v1 (
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    stream_id uuid NOT NULL UNIQUE,
    PRIMARY KEY (installation, generation),
    FOREIGN KEY (installation, generation)
        REFERENCES gasha_physical_witness.bindings (installation, generation)
);
-- A claim is never cleared, even after owner death or zero attempts.
CREATE TABLE gasha_physical_witness.attempt_claims_v1 (
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    writer_oid oid NOT NULL,
    writer_backend_pid integer NOT NULL,
    witness_started timestamptz NOT NULL,
    writer_xid xid8 NOT NULL,
    marker_oid oid NOT NULL,
    claimed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation, generation),
    FOREIGN KEY (installation, generation)
        REFERENCES gasha_physical_witness.attempt_streams_v1 (installation, generation)
);
REVOKE ALL ON gasha_physical_witness.attempt_claims_v1 FROM PUBLIC;
CREATE TRIGGER immutable_attempt_claim_v1
    BEFORE UPDATE OR DELETE OR TRUNCATE ON gasha_physical_witness.attempt_claims_v1
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();
CREATE TABLE gasha_physical_witness.attempt_events_v1 (
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    sequence bigint NOT NULL CHECK (sequence > 0),
    attempt bigint NOT NULL CHECK (attempt > 0),
    pid integer NOT NULL CHECK (pid > 0),
    uid bigint NOT NULL CHECK (uid BETWEEN 0 AND 4294967294),
    gid bigint NOT NULL CHECK (gid BETWEEN 0 AND 4294967294),
    phase text NOT NULL CHECK (phase IN (
        'accepted', 'denied-before-admission', 'cancelled-before-reservation',
        'reserve-started', 'reserved', 'reserved-then-terminated'
    )),
    reservation integer,
    port integer,
    writer_oid oid NOT NULL,
    writer_backend_pid integer NOT NULL,
    witness_started timestamptz NOT NULL,
    writer_xid xid8 NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation, generation, sequence),
    FOREIGN KEY (installation, generation)
        REFERENCES gasha_physical_witness.attempt_streams_v1 (installation, generation),
    CHECK (
        (phase IN ('accepted', 'denied-before-admission', 'cancelled-before-reservation')
         AND reservation IS NULL AND port IS NULL)
        OR (phase IN ('reserve-started', 'reserved', 'reserved-then-terminated')
            AND reservation IS NOT NULL AND port IS NOT NULL
            AND reservation BETWEEN 1 AND 32 AND port BETWEEN 1 AND 65535)
    )
);
CREATE INDEX attempt_events_v1_attempt ON gasha_physical_witness.attempt_events_v1
    (installation, generation, attempt, sequence DESC);
CREATE UNIQUE INDEX attempt_events_v1_reserved_port ON gasha_physical_witness.attempt_events_v1
    (installation, generation, port) WHERE phase = 'reserved';
CREATE UNIQUE INDEX attempt_events_v1_reserved_ordinal ON gasha_physical_witness.attempt_events_v1
    (installation, generation, reservation) WHERE phase = 'reserved';
REVOKE ALL ON gasha_physical_witness.attempt_streams_v1,
    gasha_physical_witness.attempt_events_v1 FROM PUBLIC;
CREATE TRIGGER immutable_attempt_stream_v1
    BEFORE UPDATE OR DELETE OR TRUNCATE ON gasha_physical_witness.attempt_streams_v1
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();
CREATE TRIGGER immutable_attempt_events_v1
    BEFORE UPDATE OR DELETE OR TRUNCATE ON gasha_physical_witness.attempt_events_v1
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();

-- Durable observation of a quiescent witness prefix, never release authority.
CREATE TABLE gasha_physical_witness.attempt_quarantine_v1 (
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    writer_backend_pid integer NOT NULL,
    writer_claim_xid xid8 NOT NULL,
    witness_started timestamptz NOT NULL,
    event_sequence bigint NOT NULL CHECK (event_sequence >= 0),
    reservation_count integer NOT NULL CHECK (reservation_count BETWEEN 0 AND 32),
    journal_sha256 text NOT NULL,
    unresolved_attempts bigint NOT NULL CHECK (unresolved_attempts >= 0),
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation, generation),
    FOREIGN KEY (installation, generation)
        REFERENCES gasha_physical_witness.attempt_claims_v1 (installation, generation)
);
REVOKE ALL ON gasha_physical_witness.attempt_quarantine_v1 FROM PUBLIC;
CREATE TRIGGER immutable_attempt_quarantine_v1
    BEFORE UPDATE OR DELETE OR TRUNCATE ON gasha_physical_witness.attempt_quarantine_v1
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();

-- A committed credential seal is evidence of revocation, not session absence.
-- The seal and ALTER ROLE commit together; no backfill or release authority.
CREATE TABLE gasha_physical_witness.observer_cutoff_seals_v1 (
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    login_oid oid NOT NULL UNIQUE,
    login_name text NOT NULL,
    witness_started timestamptz NOT NULL,
    sealed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation, generation),
    FOREIGN KEY (installation, generation)
        REFERENCES gasha_physical_witness.attempt_quarantine_v1 (installation, generation),
    FOREIGN KEY (installation, generation)
        REFERENCES gasha_physical_witness.retirement_observers (installation, generation)
);
REVOKE ALL ON gasha_physical_witness.observer_cutoff_seals_v1 FROM PUBLIC;
CREATE TRIGGER immutable_observer_cutoff_seal_v1
    BEFORE UPDATE OR DELETE OR TRUNCATE ON gasha_physical_witness.observer_cutoff_seals_v1
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();

-- Independent controller's immutable, single-use post-quarantine deadline.
-- No login is enabled by arming; no record authorizes capacity release.
CREATE TABLE gasha_physical_witness.observer_deadlines_v1 (
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    login_oid oid NOT NULL UNIQUE,
    login_name text NOT NULL,
    witness_started timestamptz NOT NULL,
    armed_at timestamptz NOT NULL,
    deadline_at timestamptz NOT NULL,
    PRIMARY KEY (installation, generation),
    FOREIGN KEY (installation, generation)
        REFERENCES gasha_physical_witness.attempt_quarantine_v1 (installation, generation),
    FOREIGN KEY (installation, generation)
        REFERENCES gasha_physical_witness.retirement_observers (installation, generation),
    CHECK (isfinite(armed_at) AND isfinite(deadline_at)
           AND deadline_at > armed_at
           AND deadline_at <= armed_at + interval '10 seconds')
);
REVOKE ALL ON gasha_physical_witness.observer_deadlines_v1 FROM PUBLIC;
CREATE TRIGGER immutable_observer_deadline_v1
    BEFORE UPDATE OR DELETE OR TRUNCATE ON gasha_physical_witness.observer_deadlines_v1
    FOR EACH STATEMENT EXECUTE FUNCTION gasha_physical_witness.reject_mutation();

-- Extend the shared login gate for both legacy and v1 entry points.
-- CREATE OR REPLACE preserves the original owner and ACL.
CREATE OR REPLACE FUNCTION gasha_physical_witness.restricted_login(p_oid oid)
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
              r.oid, 'gasha_physical_witness.reservation_writers',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.reservation_writers', 'SELECT,INSERT,UPDATE,REFERENCES'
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
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.attempt_streams_v1',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.attempt_streams_v1', 'SELECT,INSERT,UPDATE,REFERENCES'
          )
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.attempt_claims_v1',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.attempt_claims_v1', 'SELECT,INSERT,UPDATE,REFERENCES'
          )
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.attempt_events_v1',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.attempt_events_v1', 'SELECT,INSERT,UPDATE,REFERENCES'
          )
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.attempt_quarantine_v1',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.attempt_quarantine_v1', 'SELECT,INSERT,UPDATE,REFERENCES'
          )
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.observer_cutoff_seals_v1',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.observer_cutoff_seals_v1', 'SELECT,INSERT,UPDATE,REFERENCES'
          )
          AND NOT pg_catalog.has_table_privilege(
              r.oid, 'gasha_physical_witness.observer_deadlines_v1',
              'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
          )
          AND NOT pg_catalog.has_any_column_privilege(
              r.oid, 'gasha_physical_witness.observer_deadlines_v1', 'SELECT,INSERT,UPDATE,REFERENCES'
          )
    );
$witness$;

-- Provision only an empty reservation generation. Historical ports lacking
-- physical attribution stay quarantined; no inferred events or reset.
CREATE FUNCTION gasha_physical_witness.validate_attempt_stream_v1()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $witness$
BEGIN
    PERFORM 1 FROM gasha_physical_witness.bindings
        WHERE installation = NEW.installation AND generation = NEW.generation
        FOR UPDATE;
    IF NOT FOUND OR NOT gasha_physical_witness.complete_writer_history(
        NEW.installation, NEW.generation
    ) OR EXISTS (
        SELECT 1 FROM gasha_physical_witness.reservations
        WHERE installation = NEW.installation AND generation = NEW.generation
          AND reservation_count > 0
    ) THEN
        RAISE EXCEPTION 'attempt stream requires pristine witness generation' USING ERRCODE = '22023';
    END IF;
    RETURN NEW;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.validate_attempt_stream_v1() FROM PUBLIC;
CREATE TRIGGER validate_attempt_stream_v1
    BEFORE INSERT ON gasha_physical_witness.attempt_streams_v1
    FOR EACH ROW EXECUTE FUNCTION gasha_physical_witness.validate_attempt_stream_v1();

-- Require the normal local WAL durability configuration at each v1 write.
-- This checks observed settings, not storage honesty or crash persistence.
-- Explicit caller transactions could change synchronous_commit before COMMIT;
-- the protected runtime must use a dedicated autocommit connection.
CREATE FUNCTION gasha_physical_witness.require_v1_durability()
RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $witness$
BEGIN
    IF pg_catalog.current_setting('fsync') <> 'on'
        OR pg_catalog.current_setting('full_page_writes') <> 'on'
        OR pg_catalog.current_setting('synchronous_commit') NOT IN ('on', 'remote_apply')
        OR pg_catalog.pg_is_in_recovery() THEN
        RAISE EXCEPTION 'v1 witness requires durable primary settings' USING ERRCODE = '22023';
    END IF;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.require_v1_durability() FROM PUBLIC;

-- Validate the marker before acknowledging startup as well as on every
-- subsequent write. Named default table ACLs are not removed by REVOKE PUBLIC.
CREATE FUNCTION gasha_physical_witness.valid_attempt_marker_v1(
    p_marker oid, p_writer oid
) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $witness$
    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
        WHERE c.oid = p_marker
          AND c.relnamespace = pg_catalog.pg_my_temp_schema()
          AND c.relname = 'gasha_attempt_owner_v1'
          AND c.relkind = 'r' AND c.relpersistence = 't'
          AND r.rolname = current_user
          AND NOT pg_catalog.has_table_privilege(
              p_writer, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
          AND NOT pg_catalog.has_any_column_privilege(
              p_writer, c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')
    );
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.valid_attempt_marker_v1(oid,oid) FROM PUBLIC;

-- Require the committed claim and a protected marker in this session's
-- own temporary namespace. Backend PID and postmaster time alone are
-- insufficient: the PID may be reused. The marker is created by the
-- definer, not by the runtime login, and disappears at session termination.
-- It is never an authority for another stream or another transaction's claim.
CREATE FUNCTION gasha_physical_witness.require_attempt_owner_v1(
    p_installation uuid, p_generation uuid, p_writer oid
) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $witness$
DECLARE
    v_claim gasha_physical_witness.attempt_claims_v1%ROWTYPE;
BEGIN
    SELECT * INTO v_claim
    FROM gasha_physical_witness.attempt_claims_v1
    WHERE installation = p_installation AND generation = p_generation;
    IF NOT FOUND OR v_claim.writer_oid <> p_writer
        OR v_claim.writer_backend_pid <> pg_catalog.pg_backend_pid()
        OR v_claim.witness_started <> pg_catalog.pg_postmaster_start_time()
        OR v_claim.writer_xid IS NOT DISTINCT FROM pg_catalog.pg_current_xact_id_if_assigned()
        OR NOT gasha_physical_witness.valid_attempt_marker_v1(
            v_claim.marker_oid, p_writer) THEN
        RAISE EXCEPTION 'unowned attempt stream session' USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_temp.gasha_attempt_owner_v1 m
        WHERE m.installation = p_installation AND m.generation = p_generation
          AND m.claim_xid = v_claim.writer_xid
    ) THEN
        RAISE EXCEPTION 'unowned attempt stream session' USING ERRCODE = '42501';
    END IF;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.require_attempt_owner_v1(uuid,uuid,oid) FROM PUBLIC;

-- Exclusive irreversible startup claim, serialized by the binding row.
-- A lost response cannot authorize readiness or subsequent reclamation.
CREATE FUNCTION gasha_physical_witness.claim_attempt_stream_v1(
    p_installation uuid, p_generation uuid, p_stream uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
DECLARE
    v_binding gasha_physical_witness.bindings%ROWTYPE;
    v_marker oid;
BEGIN
    SELECT b.* INTO v_binding
    FROM gasha_physical_witness.bindings b
    JOIN gasha_physical_witness.attempt_streams_v1 s USING (installation, generation)
    JOIN pg_catalog.pg_roles r ON r.oid = b.login_oid
    WHERE b.installation = p_installation AND b.generation = p_generation
      AND s.stream_id = p_stream AND r.rolname = session_user
      AND gasha_physical_witness.restricted_login(r.oid)
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.provision(name,uuid,uuid,integer,inet,integer,inet)', 'EXECUTE')
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = r.oid)
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
          'EXECUTE')
      AND NOT pg_catalog.has_table_privilege(
          r.oid, 'gasha_physical_witness.attempt_streams_v1',
          'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
      AND NOT pg_catalog.has_table_privilege(
          r.oid, 'gasha_physical_witness.attempt_events_v1',
          'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
      AND NOT pg_catalog.has_any_column_privilege(
          r.oid, 'gasha_physical_witness.attempt_streams_v1', 'SELECT,INSERT,UPDATE,REFERENCES')
      AND NOT pg_catalog.has_any_column_privilege(
          r.oid, 'gasha_physical_witness.attempt_events_v1', 'SELECT,INSERT,UPDATE,REFERENCES')
    FOR UPDATE OF b;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unbound attempt writer' USING ERRCODE = '42501';
    END IF;
    PERFORM gasha_physical_witness.require_v1_durability();
    IF NOT gasha_physical_witness.complete_writer_history(p_installation, p_generation)
        OR (SELECT max(reservation_count) FROM gasha_physical_witness.reservations
            WHERE installation = p_installation AND generation = p_generation) IS DISTINCT FROM 0
        OR EXISTS (
            SELECT 1 FROM gasha_physical_witness.attempt_events_v1
            WHERE installation = p_installation AND generation = p_generation
        ) OR EXISTS (
            SELECT 1 FROM gasha_physical_witness.attempt_claims_v1
            WHERE installation = p_installation AND generation = p_generation
        ) THEN
        RAISE EXCEPTION 'attempt stream is not pristine or already claimed' USING ERRCODE = '22023';
    END IF;
    -- No IF NOT EXISTS: a caller-created namesake must deny startup.
    -- The protected owner needs TEMP on this dedicated witness database.
    -- No runtime grants or secrets passed through caller-controlled settings.
    CREATE TEMP TABLE pg_temp.gasha_attempt_owner_v1 (
        installation uuid NOT NULL, generation uuid NOT NULL, claim_xid xid8 NOT NULL
    ) ON COMMIT PRESERVE ROWS;
    REVOKE ALL ON pg_temp.gasha_attempt_owner_v1 FROM PUBLIC;
    INSERT INTO pg_temp.gasha_attempt_owner_v1 VALUES (
        p_installation, p_generation, pg_catalog.pg_current_xact_id()
    );
    SELECT c.oid INTO STRICT v_marker
    FROM pg_catalog.pg_class c
    WHERE c.relnamespace = pg_catalog.pg_my_temp_schema()
      AND c.relname = 'gasha_attempt_owner_v1';
    IF NOT gasha_physical_witness.valid_attempt_marker_v1(v_marker, v_binding.login_oid) THEN
        RAISE EXCEPTION 'unsafe attempt owner marker' USING ERRCODE = '42501';
    END IF;
    INSERT INTO gasha_physical_witness.attempt_claims_v1 (
        installation, generation, writer_oid, writer_backend_pid, witness_started, writer_xid, marker_oid
    ) VALUES (
        p_installation, p_generation, v_binding.login_oid, pg_catalog.pg_backend_pid(),
        pg_catalog.pg_postmaster_start_time(), pg_catalog.pg_current_xact_id(), v_marker
    );
    RETURN true;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.claim_attempt_stream_v1(uuid,uuid,uuid) FROM PUBLIC;

-- Read-only liveness acknowledgement on the original claimed session.
-- Apply the same binding and role checks as append, without locking the
-- binding or adding evidence. A probe cannot claim, reclaim or advance it.
CREATE FUNCTION gasha_physical_witness.check_attempt_owner_v1(
    p_installation uuid, p_generation uuid, p_stream uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
DECLARE
    v_binding gasha_physical_witness.bindings%ROWTYPE;
BEGIN
    SELECT b.* INTO v_binding
    FROM gasha_physical_witness.bindings b
    JOIN gasha_physical_witness.attempt_streams_v1 s USING (installation, generation)
    JOIN pg_catalog.pg_roles r ON r.oid = b.login_oid
    WHERE b.installation = p_installation AND b.generation = p_generation
      AND s.stream_id = p_stream AND r.rolname = session_user
      AND gasha_physical_witness.restricted_login(r.oid)
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.provision(name,uuid,uuid,integer,inet,integer,inet)', 'EXECUTE')
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = r.oid)
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
          'EXECUTE')
      AND NOT pg_catalog.has_table_privilege(
          r.oid, 'gasha_physical_witness.attempt_streams_v1',
          'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
      AND NOT pg_catalog.has_table_privilege(
          r.oid, 'gasha_physical_witness.attempt_events_v1',
          'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
      AND NOT pg_catalog.has_any_column_privilege(
          r.oid, 'gasha_physical_witness.attempt_streams_v1', 'SELECT,INSERT,UPDATE,REFERENCES')
      AND NOT pg_catalog.has_any_column_privilege(
          r.oid, 'gasha_physical_witness.attempt_events_v1', 'SELECT,INSERT,UPDATE,REFERENCES');
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unbound attempt writer' USING ERRCODE = '42501';
    END IF;
    PERFORM gasha_physical_witness.require_v1_durability();
    PERFORM gasha_physical_witness.require_attempt_owner_v1(
        p_installation, p_generation, v_binding.login_oid);
    RETURN true;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.check_attempt_owner_v1(uuid,uuid,uuid) FROM PUBLIC;

-- The caller must commit each append before crossing the relevant physical
-- boundary. A failed/ambiguous append must stop the gateway, not retry blindly.
-- Binding, phase, ordinals and witness digests are enforced here. Actual
-- kernel/lease/upstream session attribution and external quiescence are NOT
-- established by this function. It is not a restart or retirement certificate.
CREATE FUNCTION gasha_physical_witness.append_attempt_v1(
    p_installation uuid, p_generation uuid, p_stream uuid,
    p_sequence bigint, p_attempt bigint, p_pid integer, p_uid bigint, p_gid bigint,
    p_phase text, p_reservation integer, p_port integer
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
DECLARE
    v_binding gasha_physical_witness.bindings%ROWTYPE;
    v_previous gasha_physical_witness.attempt_events_v1%ROWTYPE;
    v_sequence bigint;
    v_accepted bigint;
    v_reserved integer;
    v_digest text;
    v_header text;
    v_ports text;
BEGIN
    SELECT b.* INTO v_binding
    FROM gasha_physical_witness.bindings b
    JOIN gasha_physical_witness.attempt_streams_v1 s USING (installation, generation)
    JOIN pg_catalog.pg_roles r ON r.oid = b.login_oid
    WHERE b.installation = p_installation AND b.generation = p_generation
      AND s.stream_id = p_stream AND r.rolname = session_user
      AND gasha_physical_witness.restricted_login(r.oid)
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.provision(name,uuid,uuid,integer,inet,integer,inet)', 'EXECUTE')
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.retirement_observers o WHERE o.login_oid = r.oid)
      AND NOT pg_catalog.has_function_privilege(
          r.oid, 'gasha_physical_witness.record_retirement_observation(uuid,uuid,integer,text,text,timestamptz)',
          'EXECUTE')
      AND NOT pg_catalog.has_table_privilege(
          r.oid, 'gasha_physical_witness.attempt_streams_v1',
          'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
      AND NOT pg_catalog.has_table_privilege(
          r.oid, 'gasha_physical_witness.attempt_events_v1',
          'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
      AND NOT pg_catalog.has_any_column_privilege(
          r.oid, 'gasha_physical_witness.attempt_streams_v1', 'SELECT,INSERT,UPDATE,REFERENCES')
      AND NOT pg_catalog.has_any_column_privilege(
          r.oid, 'gasha_physical_witness.attempt_events_v1', 'SELECT,INSERT,UPDATE,REFERENCES')
    FOR UPDATE OF b;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unbound attempt writer' USING ERRCODE = '42501';
    END IF;
    PERFORM gasha_physical_witness.require_v1_durability();
    PERFORM gasha_physical_witness.require_attempt_owner_v1(
        p_installation, p_generation, v_binding.login_oid);
    IF NOT gasha_physical_witness.complete_writer_history(p_installation, p_generation) THEN
        RAISE EXCEPTION 'incomplete reservation writer history' USING ERRCODE = '22023';
    END IF;
    SELECT coalesce(max(sequence), 0), count(*) FILTER (WHERE phase = 'accepted'),
        count(*) FILTER (WHERE phase = 'reserved')::integer
    INTO v_sequence, v_accepted, v_reserved
    FROM gasha_physical_witness.attempt_events_v1
    WHERE installation = p_installation AND generation = p_generation;
    IF p_sequence IS DISTINCT FROM v_sequence + 1 OR p_attempt IS NULL OR p_attempt < 1
        OR p_pid IS NULL OR p_pid < 1 OR p_uid IS NULL OR p_uid NOT BETWEEN 0 AND 4294967294
        OR p_gid IS NULL OR p_gid NOT BETWEEN 0 AND 4294967294
        OR p_phase IS NULL OR p_phase NOT IN (
            'accepted', 'denied-before-admission', 'cancelled-before-reservation',
            'reserve-started', 'reserved', 'reserved-then-terminated'
        ) THEN
        RAISE EXCEPTION 'invalid attempt ordinal or identity' USING ERRCODE = '22023';
    END IF;
    IF p_phase IN ('accepted', 'denied-before-admission', 'cancelled-before-reservation') THEN
        IF p_reservation IS NOT NULL OR p_port IS NOT NULL THEN
            RAISE EXCEPTION 'unexpected reservation' USING ERRCODE = '22023';
        END IF;
    ELSIF p_reservation IS NULL OR p_reservation NOT BETWEEN 1 AND v_binding.capacity
        OR p_port IS NULL OR p_port NOT BETWEEN 1 AND 65535 THEN
        RAISE EXCEPTION 'invalid reservation' USING ERRCODE = '22023';
    END IF;
    -- No new transitions while the independent reservation journal is ahead,
    -- except recording the exact already-witnessed reservation itself.
    IF (SELECT max(reservation_count) FROM gasha_physical_witness.reservations
        WHERE installation = p_installation AND generation = p_generation)
        IS DISTINCT FROM (v_reserved + (CASE WHEN p_phase = 'reserved' THEN 1 ELSE 0 END)) THEN
        RAISE EXCEPTION 'unattributed reservation history' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO v_previous
    FROM gasha_physical_witness.attempt_events_v1
    WHERE installation = p_installation AND generation = p_generation AND attempt = p_attempt
    ORDER BY sequence DESC LIMIT 1;
    IF p_phase = 'accepted' THEN
        IF FOUND OR p_attempt <> v_accepted + 1 THEN
            RAISE EXCEPTION 'invalid acceptance ordinal' USING ERRCODE = '22023';
        END IF;
    ELSE
        IF NOT FOUND OR (p_pid, p_uid, p_gid) IS DISTINCT FROM
            (v_previous.pid, v_previous.uid, v_previous.gid) THEN
            RAISE EXCEPTION 'unbound physical peer' USING ERRCODE = '22023';
        END IF;
        IF p_phase IN ('denied-before-admission', 'cancelled-before-reservation') THEN
            IF v_previous.phase <> 'accepted' THEN
                RAISE EXCEPTION 'invalid pre-reservation terminal' USING ERRCODE = '22023';
            END IF;
        ELSIF p_phase = 'reserve-started' THEN
            IF v_previous.phase <> 'accepted' OR p_reservation <> v_reserved + 1
                OR EXISTS (
                    SELECT 1 FROM gasha_physical_witness.attempt_events_v1 e
                    WHERE e.installation = p_installation AND e.generation = p_generation
                      AND ((e.phase = 'reserved' AND e.port = p_port)
                        OR (e.phase = 'reserve-started' AND e.reservation = p_reservation))
                ) THEN
                RAISE EXCEPTION 'invalid reservation start' USING ERRCODE = '22023';
            END IF;
        ELSE
            IF (p_reservation, p_port) IS DISTINCT FROM (v_previous.reservation, v_previous.port)
                OR (p_phase = 'reserved' AND v_previous.phase <> 'reserve-started')
                OR (p_phase = 'reserved-then-terminated' AND v_previous.phase <> 'reserved') THEN
                RAISE EXCEPTION 'invalid reservation transition' USING ERRCODE = '22023';
            END IF;
            IF p_phase = 'reserved' THEN
                IF p_reservation <> v_reserved + 1 THEN
                    RAISE EXCEPTION 'invalid reservation ordinal' USING ERRCODE = '22023';
                END IF;
                v_header := format('v3 %s %s %s %s %s %s%s',
                    p_installation, p_generation, host(v_binding.upstream_ip),
                    v_binding.upstream_port, host(v_binding.source_ip), v_binding.capacity, chr(10));
                SELECT coalesce(string_agg(e.port::text || chr(10), '' ORDER BY e.reservation), '')
                INTO v_ports FROM gasha_physical_witness.attempt_events_v1 e
                WHERE e.installation = p_installation AND e.generation = p_generation
                    AND e.phase = 'reserved';
                SELECT s.journal_sha256 INTO v_digest
                FROM gasha_physical_witness.reservations s
                WHERE s.installation = p_installation AND s.generation = p_generation
                    AND s.reservation_count = p_reservation;
                IF v_digest IS DISTINCT FROM encode(sha256(convert_to(
                    v_header || v_ports || p_port::text || chr(10), 'UTF8')), 'hex') THEN
                    RAISE EXCEPTION 'reservation digest mismatch' USING ERRCODE = '22023';
                END IF;
            END IF;
        END IF;
    END IF;
    INSERT INTO gasha_physical_witness.attempt_events_v1 (
        installation, generation, sequence, attempt, pid, uid, gid, phase, reservation, port,
        writer_oid, writer_backend_pid, witness_started, writer_xid
    ) VALUES (
        p_installation, p_generation, p_sequence, p_attempt, p_pid, p_uid, p_gid,
        p_phase, p_reservation, p_port, v_binding.login_oid,
        pg_catalog.pg_backend_pid(), pg_catalog.pg_postmaster_start_time(), pg_catalog.pg_current_xact_id()
    );
    RETURN p_sequence;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.append_attempt_v1(
    uuid, uuid, uuid, bigint, bigint, integer, bigint, bigint, text, integer, integer
) FROM PUBLIC;

-- Require a prior committed reserve-started record and exact next digest at
-- the shared reservation write boundary, including legacy append. Generations
-- without a v1 stream retain the legacy protocol and are not v1 evidence.
-- No claim of restart safety or independent physical observation.
CREATE FUNCTION gasha_physical_witness.validate_v1_reservation()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $witness$
DECLARE
    v_binding gasha_physical_witness.bindings%ROWTYPE;
    v_start gasha_physical_witness.attempt_events_v1%ROWTYPE;
    v_reserved integer;
    v_ports text;
    v_header text;
BEGIN
    IF NEW.reservation_count = 0 THEN
        RETURN NEW;
    END IF;
    SELECT * INTO STRICT v_binding
    FROM gasha_physical_witness.bindings
    WHERE installation = NEW.installation AND generation = NEW.generation
    FOR UPDATE;
    IF NOT EXISTS (
        SELECT 1 FROM gasha_physical_witness.attempt_streams_v1
        WHERE installation = NEW.installation AND generation = NEW.generation
    ) THEN
        RETURN NEW;
    END IF;
    PERFORM gasha_physical_witness.require_v1_durability();
    PERFORM gasha_physical_witness.require_attempt_owner_v1(
        NEW.installation, NEW.generation, v_binding.login_oid);
    SELECT count(*)::integer,
        coalesce(string_agg(port::text || chr(10), '' ORDER BY reservation), '')
    INTO v_reserved, v_ports
    FROM gasha_physical_witness.attempt_events_v1
    WHERE installation = NEW.installation AND generation = NEW.generation
      AND phase = 'reserved';
    IF NEW.reservation_count <> v_reserved + 1 THEN
        RAISE EXCEPTION 'unreconciled v1 reservation' USING ERRCODE = '22023';
    END IF;
    SELECT e.* INTO v_start
    FROM gasha_physical_witness.attempt_events_v1 e
    WHERE e.installation = NEW.installation AND e.generation = NEW.generation
      AND e.phase = 'reserve-started' AND e.reservation = NEW.reservation_count
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.attempt_events_v1 later
          WHERE later.installation = e.installation AND later.generation = e.generation
            AND later.attempt = e.attempt AND later.sequence > e.sequence
      );
    IF NOT FOUND OR v_start.writer_oid <> v_binding.login_oid
        OR v_start.writer_backend_pid <> pg_catalog.pg_backend_pid()
        OR v_start.witness_started <> pg_catalog.pg_postmaster_start_time()
        OR v_start.writer_xid = pg_catalog.pg_current_xact_id() THEN
        RAISE EXCEPTION 'missing committed v1 reservation start' USING ERRCODE = '22023';
    END IF;
    v_header := format('v3 %s %s %s %s %s %s%s',
        NEW.installation, NEW.generation, host(v_binding.upstream_ip),
        v_binding.upstream_port, host(v_binding.source_ip), v_binding.capacity, chr(10));
    IF NEW.journal_sha256 IS DISTINCT FROM encode(sha256(convert_to(
        v_header || v_ports || v_start.port::text || chr(10), 'UTF8')), 'hex') THEN
        RAISE EXCEPTION 'incorrect v1 reservation digest' USING ERRCODE = '22023';
    END IF;
    RETURN NEW;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.validate_v1_reservation() FROM PUBLIC;
CREATE TRIGGER validate_v1_reservation
    BEFORE INSERT ON gasha_physical_witness.reservations
    FOR EACH ROW EXECUTE FUNCTION gasha_physical_witness.validate_v1_reservation();

-- Owner-local quarantine observation. The binding lock serializes both
-- write paths; NOWAIT refuses an in-flight ambiguous transaction.
-- PID reuse, server restart, prepared transactions and missing evidence
-- fail closed. READ COMMITTED permits fresh reads after taking the lock.
-- This is NOT upstream session/lease retirement or capacity disposition.
CREATE FUNCTION gasha_physical_witness.observe_attempt_quarantine_v1(
    p_installation uuid, p_generation uuid
) RETURNS boolean
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $witness$
DECLARE
    v_claim gasha_physical_witness.attempt_claims_v1%ROWTYPE;
    v_sequence bigint;
    v_count integer;
    v_digest text;
    v_unresolved bigint;
BEGIN
    IF current_user IS DISTINCT FROM (
        SELECT pg_catalog.pg_get_userbyid(nspowner)
        FROM pg_catalog.pg_namespace WHERE nspname = 'gasha_physical_witness'
    ) THEN
        RAISE EXCEPTION 'quarantine requires witness schema owner' USING ERRCODE = '42501';
    END IF;
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR pg_catalog.current_setting('max_prepared_transactions') <> '0' THEN
        RAISE EXCEPTION 'quarantine requires fresh non-prepared transactions' USING ERRCODE = '22023';
    END IF;
    PERFORM gasha_physical_witness.require_v1_durability();
    PERFORM 1 FROM gasha_physical_witness.bindings
    WHERE installation = p_installation AND generation = p_generation
    FOR UPDATE NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'missing quarantine binding' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO v_claim FROM gasha_physical_witness.attempt_claims_v1
    WHERE installation = p_installation AND generation = p_generation;
    IF NOT FOUND OR v_claim.witness_started <> pg_catalog.pg_postmaster_start_time() THEN
        RAISE EXCEPTION 'missing attributable live-incarnation claim' USING ERRCODE = '22023';
    END IF;
    PERFORM pg_catalog.pg_stat_clear_snapshot();
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_stat_activity
        WHERE pid = v_claim.writer_backend_pid
    ) THEN
        RAISE EXCEPTION 'original witness PID not retired' USING ERRCODE = '22023';
    END IF;
    IF NOT gasha_physical_witness.complete_writer_history(p_installation, p_generation)
        OR EXISTS (
            SELECT 1 FROM gasha_physical_witness.reservation_writers w
            WHERE w.installation = p_installation AND w.generation = p_generation
              AND (w.login_oid, w.backend_pid, w.server_started_at)
                  IS DISTINCT FROM (v_claim.writer_oid, v_claim.writer_backend_pid, v_claim.witness_started)
        )
        OR EXISTS (
            SELECT 1 FROM gasha_physical_witness.attempt_events_v1 e
            WHERE e.installation = p_installation AND e.generation = p_generation
              AND (e.writer_oid, e.writer_backend_pid, e.witness_started)
                  IS DISTINCT FROM (v_claim.writer_oid, v_claim.writer_backend_pid, v_claim.witness_started)
        ) THEN
        RAISE EXCEPTION 'unattributable quarantine history' USING ERRCODE = '22023';
    END IF;
    SELECT coalesce(max(sequence), 0) INTO v_sequence
    FROM gasha_physical_witness.attempt_events_v1
    WHERE installation = p_installation AND generation = p_generation;
    SELECT reservation_count, journal_sha256 INTO STRICT v_count, v_digest
    FROM gasha_physical_witness.reservations
    WHERE installation = p_installation AND generation = p_generation
    ORDER BY reservation_count DESC LIMIT 1;
    SELECT count(*) INTO v_unresolved FROM (
        SELECT DISTINCT ON (attempt) phase
        FROM gasha_physical_witness.attempt_events_v1
        WHERE installation = p_installation AND generation = p_generation
        ORDER BY attempt, sequence DESC
    ) latest WHERE phase NOT IN (
        'denied-before-admission', 'cancelled-before-reservation', 'reserved-then-terminated'
    );
    INSERT INTO gasha_physical_witness.attempt_quarantine_v1 (
        installation, generation, writer_backend_pid, writer_claim_xid, witness_started,
        event_sequence, reservation_count, journal_sha256, unresolved_attempts
    ) VALUES (
        p_installation, p_generation, v_claim.writer_backend_pid, v_claim.writer_xid,
        v_claim.witness_started, v_sequence, v_count, v_digest, v_unresolved
    );
    RETURN true;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.observe_attempt_quarantine_v1(uuid,uuid) FROM PUBLIC;

-- A separately bound retirement observer can compare a locally acquired
-- journal to the frozen witness prefix without joining the schema-owner role.
-- This is a read-only consistency check, NOT proof of local acquisition,
-- upstream retirement, a lease terminal, or authorization to reuse capacity.
-- The committed observation already fences the retired writer. The immutable
-- binding, claim and observed prefix are read in one statement snapshot; a
-- read-only observer must not retain a privileged row lock in its transaction.
CREATE FUNCTION gasha_physical_witness.match_attempt_quarantine_journal_v1(
    p_installation uuid, p_generation uuid, p_stream uuid, p_journal bytea
) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
DECLARE
    -- Avoid resolving witness relation row types before admission checks.
    v_binding record;
    v_quarantine record;
    v_claim record;
    v_header text;
    v_journal text;
    v_prefix text;
    v_records text[];
    v_port integer;
    v_ports integer[] := ARRAY[]::integer[];
    v_digest text;
    v_caller oid;
BEGIN
    -- Reject unsafe settings before the first witness relation lookup. This
    -- reduces pre-admission lock exposure, not total client session lifetime.
    -- PostgreSQL 16 timeouts are caller-adjustable. Require bounded settings
    -- at admission, but do not mistake this for a lifetime fence against a
    -- client that changes settings or keeps issuing commands after this call.
    IF (SELECT count(*) FROM pg_catalog.pg_settings
        WHERE CASE
            WHEN name IN ('statement_timeout', 'lock_timeout',
                          'idle_in_transaction_session_timeout', 'idle_session_timeout')
                AND unit = 'ms' THEN setting::integer BETWEEN 1 AND 3000
            ELSE false
        END) <> 4 THEN
        RAISE EXCEPTION 'quarantine observer requires bounded server timeouts' USING ERRCODE = '22023';
    END IF;
    SELECT r.oid INTO v_caller FROM pg_catalog.pg_roles r WHERE r.rolname = session_user;
    SELECT b.* INTO v_binding
    FROM gasha_physical_witness.bindings b
    JOIN gasha_physical_witness.retirement_observers o USING (installation, generation)
    JOIN gasha_physical_witness.attempt_streams_v1 s USING (installation, generation)
    WHERE b.installation = p_installation AND b.generation = p_generation
      AND s.stream_id = p_stream AND o.login_oid = v_caller
      AND gasha_physical_witness.restricted_login(v_caller)
      AND NOT EXISTS (
          SELECT 1 FROM gasha_physical_witness.bindings other WHERE other.login_oid = v_caller
      )
      AND NOT pg_catalog.has_function_privilege(
          v_caller, 'gasha_physical_witness.provision(name,uuid,uuid,integer,inet,integer,inet)', 'EXECUTE'
      )
      AND NOT pg_catalog.has_function_privilege(
          v_caller, 'gasha_physical_witness.latest(uuid,uuid)', 'EXECUTE'
      )
      AND NOT pg_catalog.has_function_privilege(
          v_caller, 'gasha_physical_witness.append(uuid,uuid,integer,text,text)', 'EXECUTE'
      )
      AND NOT pg_catalog.has_function_privilege(
          v_caller, 'gasha_physical_witness.claim_attempt_stream_v1(uuid,uuid,uuid)', 'EXECUTE'
      )
      AND NOT pg_catalog.has_function_privilege(
          v_caller, 'gasha_physical_witness.append_attempt_v1(uuid,uuid,uuid,bigint,bigint,integer,bigint,bigint,text,integer,integer)', 'EXECUTE'
      );
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unbound quarantine journal observer' USING ERRCODE = '42501';
    END IF;
    IF pg_catalog.current_setting('transaction_isolation') <> 'read committed'
        OR pg_catalog.current_setting('max_prepared_transactions') <> '0' THEN
        RAISE EXCEPTION 'quarantine match requires fresh non-prepared transactions' USING ERRCODE = '22023';
    END IF;
    PERFORM gasha_physical_witness.require_v1_durability();
    SELECT * INTO v_quarantine FROM gasha_physical_witness.attempt_quarantine_v1 q
    WHERE q.installation = p_installation AND q.generation = p_generation;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'missing committed quarantine observation' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO STRICT v_claim FROM gasha_physical_witness.attempt_claims_v1 c
    WHERE c.installation = p_installation AND c.generation = p_generation;
    PERFORM pg_catalog.pg_stat_clear_snapshot();
    IF v_quarantine.witness_started <> pg_catalog.pg_postmaster_start_time()
        OR (v_quarantine.writer_backend_pid, v_quarantine.writer_claim_xid, v_quarantine.witness_started)
            IS DISTINCT FROM (v_claim.writer_backend_pid, v_claim.writer_xid, v_claim.witness_started)
        OR EXISTS (
            SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid = v_claim.writer_backend_pid
        )
        OR NOT gasha_physical_witness.complete_writer_history(p_installation, p_generation)
        OR v_quarantine.event_sequence <> (
            SELECT coalesce(max(e.sequence), 0) FROM gasha_physical_witness.attempt_events_v1 e
            WHERE e.installation = p_installation AND e.generation = p_generation
        )
        OR v_quarantine.reservation_count + 1 <> (
            SELECT count(*) FROM gasha_physical_witness.reservations r
            WHERE r.installation = p_installation AND r.generation = p_generation
        ) THEN
        RAISE EXCEPTION 'quarantine observation no longer attributable' USING ERRCODE = '22023';
    END IF;
    IF p_journal IS NULL OR octet_length(p_journal) NOT BETWEEN 1 AND 512
        OR encode(sha256(p_journal), 'hex') <> v_quarantine.journal_sha256 THEN
        RAISE EXCEPTION 'quarantine journal digest mismatch' USING ERRCODE = '22023';
    END IF;
    v_header := format('v3 %s %s %s %s %s %s%s',
        p_installation, p_generation, host(v_binding.upstream_ip),
        v_binding.upstream_port, host(v_binding.source_ip), v_binding.capacity, chr(10));
    v_journal := convert_from(p_journal, 'UTF8');
    IF left(v_journal, length(v_header)) <> v_header OR right(v_journal, 1) <> chr(10) THEN
        RAISE EXCEPTION 'quarantine journal header mismatch' USING ERRCODE = '22023';
    END IF;
    v_records := string_to_array(
        substr(v_journal, length(v_header) + 1,
            greatest(length(v_journal) - length(v_header) - 1, 0)), chr(10));
    IF cardinality(v_records) <> v_quarantine.reservation_count THEN
        RAISE EXCEPTION 'quarantine journal ordinal mismatch' USING ERRCODE = '22023';
    END IF;
    v_prefix := v_header;
    FOR i IN 0..v_quarantine.reservation_count LOOP
        IF i > 0 THEN
            IF v_records[i] !~ '^[1-9][0-9]{0,4}$' THEN
                RAISE EXCEPTION 'invalid quarantine journal port' USING ERRCODE = '22023';
            END IF;
            v_port := v_records[i]::integer;
            IF v_port > 65535 OR v_port = ANY(v_ports) THEN
                RAISE EXCEPTION 'invalid quarantine journal port' USING ERRCODE = '22023';
            END IF;
            v_ports := array_append(v_ports, v_port);
            v_prefix := v_prefix || v_records[i] || chr(10);
        END IF;
        SELECT r.journal_sha256 INTO STRICT v_digest FROM gasha_physical_witness.reservations r
        WHERE r.installation = p_installation AND r.generation = p_generation
          AND r.reservation_count = i;
        IF encode(sha256(convert_to(v_prefix, 'UTF8')), 'hex') <> v_digest THEN
            RAISE EXCEPTION 'quarantine journal prefix mismatch' USING ERRCODE = '22023';
        END IF;
    END LOOP;
    RETURN true;
END;
$witness$;
REVOKE ALL ON FUNCTION gasha_physical_witness.match_attempt_quarantine_journal_v1(
    uuid,uuid,uuid,bytea
) FROM PUBLIC;
