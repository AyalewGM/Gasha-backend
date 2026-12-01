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

-- Bind the actual authenticated login, not current_user or a caller assertion.
CREATE FUNCTION gasha_physical_witness.latest(p_installation uuid, p_generation uuid)
RETURNS TABLE (reservation_count integer, journal_sha256 text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $witness$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM gasha_physical_witness.bindings b
        JOIN pg_catalog.pg_roles r ON r.oid = b.login_oid
        WHERE r.rolname = session_user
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
-- Protected owner provisions exactly one binding (actual login OID, identity,
-- capacity) before inserting its count=0 header digest after independently verified drainage.
-- Never delete witness history or replace a generation to reclaim capacity.
-- Grant only schema USAGE and EXECUTE on the two functions to that login.
-- Never grant table access, ownership, mutation, reset, or materializer access.
-- The gateway remains trusted to compute the next journal digest; this is not
-- retirement authority or proof of independent storage or installed fencing.
