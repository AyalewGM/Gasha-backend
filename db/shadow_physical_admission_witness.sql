-- Optional, owner-provisioned synthetic admission witness. Not a migration
-- or an activation instruction. Apply only in an independently protected,
-- durable witness database with a distinct non-login owner.
CREATE SCHEMA gasha_physical_witness;
REVOKE ALL ON SCHEMA gasha_physical_witness FROM PUBLIC;
CREATE TABLE gasha_physical_witness.reservations (
    installation uuid NOT NULL,
    generation uuid NOT NULL,
    reservation_count integer NOT NULL CHECK (reservation_count BETWEEN 0 AND 32),
    journal_sha256 text NOT NULL CHECK (journal_sha256 ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (installation, generation, reservation_count)
);
REVOKE ALL ON gasha_physical_witness.reservations FROM PUBLIC;
-- Owner provisions exactly one count=0 row from the pinned header, only
-- after independently verified fenced drainage. Grant the protected gateway
-- login USAGE on schema and SELECT, INSERT on this table; no other grants.
-- Never grant ownership, mutation, reset, or access to materializer logins.
