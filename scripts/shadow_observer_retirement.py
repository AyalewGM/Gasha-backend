"""Independent witness-admin observer cutoff candidate; synthetic only.

Not an installed scheduler or broker. The trusted witness operator must dedicate
the login cluster-wide, serialize role DDL and supply the pinned role identity.
Never call this from a worker or observer. No re-enable or capacity release.
"""
from time import monotonic, sleep

from psycopg import sql


def provision_disabled_observer(db, installation, generation, login):
    """Create and bind a fresh NOLOGIN identity, never admit it.

    Trusted witness operator only; no password, role membership, grants,
    adoption of existing roles, or activation. The separate admission
    supervisor must be implemented before any production login is enabled.
    """
    if (
        not db.autocommit or db.info.transaction_status != 0
        or type(login) is not str or not login.isascii()
        or not login.isidentifier() or not 1 <= len(login) <= 63
    ):
        raise ValueError("observer provisioning requires idle admin and valid role name")
    with db.transaction():
        db.execute("SET LOCAL statement_timeout = 3000")
        db.execute("SET LOCAL lock_timeout = 3000")
        db.execute("SET LOCAL synchronous_commit = on")
        trusted = db.execute(
            """
            SELECT current_user = session_user AND EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles
                WHERE rolname = session_user AND rolsuper
            )
            """,
        ).fetchone()
        if trusted != (True,):
            raise PermissionError("trusted observer provisioning administrator required")
        binding = db.execute(
            """
            SELECT 1 FROM gasha_physical_witness.bindings
            WHERE installation = %s AND generation = %s FOR UPDATE
            """,
            (installation, generation),
        ).fetchone()
        if binding != (1,):
            raise PermissionError("missing observer generation binding")
        if db.execute(
            """
            SELECT 1 FROM gasha_physical_witness.retirement_observers
            WHERE installation = %s AND generation = %s
            """,
            (installation, generation),
        ).fetchone() is not None:
            raise PermissionError("observer generation already bound")
        # CREATE, not ALTER or IF EXISTS: never adopt an existing login.
        db.execute(sql.SQL(
            "CREATE ROLE {} NOLOGIN PASSWORD NULL NOSUPERUSER NOCREATEDB "
            "NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
        ).format(sql.Identifier(login)))
        target = db.execute(
            """
            SELECT r.oid FROM pg_catalog.pg_authid r
            WHERE r.rolname = %s AND NOT r.rolcanlogin AND r.rolpassword IS NULL
              AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb
                       OR r.rolreplication OR r.rolbypassrls OR r.rolinherit)
              AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m
                              WHERE m.member = r.oid OR m.roleid = r.oid)
            """,
            (login,),
        ).fetchone()
        if target is None:
            raise PermissionError("disabled observer identity not verified")
        oid = target[0]
        db.execute(
            """
            INSERT INTO gasha_physical_witness.retirement_observers
                (installation, generation, login_oid)
            VALUES (%s, %s, %s)
            """,
            (installation, generation, oid),
        )
    return oid


def _require_legacy_inventory_provenance(db):
    # Missing receipts are errors, never an empty legacy inventory.
    db.execute("LOCK TABLE gasha_physical_witness.retirement_observers IN SHARE MODE")
    db.execute("LOCK TABLE gasha_physical_witness.attempt_quarantine_v1 IN SHARE MODE")
    db.execute("SET LOCAL row_security = off")
    db.execute(
        "LOCK TABLE gasha_physical_witness.registration_receipt_v2, "
        "gasha_physical_witness.inventory_receipt_v3, "
        "gasha_physical_witness.legacy_observer_inventory_v3 IN SHARE MODE"
    )
    db.execute(
        "LOCK TABLE gasha_physical_witness.legacy_observer_containment_v3 "
        "IN SHARE ROW EXCLUSIVE MODE"
    )
    if db.execute(
        """
        SELECT 1 FROM gasha_physical_witness.inventory_receipt_v3 i
        JOIN gasha_physical_witness.registration_receipt_v2 r ON r.version = 2
        WHERE i.version = 3 AND i.registration_catalog = r.catalog
          AND (SELECT count(*) FROM pg_catalog.pg_class c
               WHERE c.oid IN (
                   'gasha_physical_witness.retirement_observers'::regclass,
                   'gasha_physical_witness.attempt_quarantine_v1'::regclass
               ) AND c.relkind = 'r' AND c.relpersistence = 'p'
                 AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity) = 2
          AND r.catalog = gasha_physical_witness.registration_catalog_v2()
          AND i.inventory_oid = 'gasha_physical_witness.legacy_observer_inventory_v3'::regclass::oid
          AND i.containment_oid = 'gasha_physical_witness.legacy_observer_containment_v3'::regclass::oid
          AND i.provenance_shape = jsonb_build_array(
                  gasha_physical_witness.legacy_relation_shape(
                      'gasha_physical_witness.inventory_receipt_v3'::regclass
                  ),
                  gasha_physical_witness.legacy_relation_shape(
                      'gasha_physical_witness.legacy_observer_inventory_v3'::regclass
                  ),
                  gasha_physical_witness.legacy_relation_shape(
                      'gasha_physical_witness.legacy_observer_containment_v3'::regclass
                  ),
                  'complete_unfiltered_read_committed_inventory_v1'::text
              )
          AND gasha_physical_witness.protected_legacy_relation(
              'gasha_physical_witness.registration_receipt_v2'::regclass,
              'immutable_registration_receipt', 62
          )
          AND gasha_physical_witness.protected_legacy_relation(
              'gasha_physical_witness.inventory_receipt_v3'::regclass,
              'immutable_inventory_receipt', 62
          )
          AND gasha_physical_witness.protected_legacy_relation(
              'gasha_physical_witness.legacy_observer_inventory_v3'::regclass,
              'immutable_legacy_inventory', 62
          )
          AND gasha_physical_witness.protected_legacy_relation(
              'gasha_physical_witness.legacy_observer_containment_v3'::regclass,
              'immutable_legacy_containment', 58
          )
        """
    ).fetchone() != (1,):
        raise PermissionError("unverified legacy inventory provenance")


def discover_legacy_containment(db, installation):
    """Discover the immutable v3 inventory, including previously sampled identities.

    Missing migration is an error, not an empty inventory. No role or status
    filtering: drift and a later quarantine must be reconciled, not hidden.
    """
    if not db.autocommit or db.info.transaction_status != 0:
        raise ValueError("legacy discovery requires idle admin connection")
    with db.transaction():
        db.execute("SET LOCAL statement_timeout = 3000")
        db.execute("SET LOCAL lock_timeout = 3000")
        if db.execute(
            """
            SELECT current_user = session_user AND EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles
                WHERE rolname = session_user AND rolsuper
            )
            """,
        ).fetchone() != (True,):
            raise PermissionError("trusted legacy discovery administrator required")
        _require_legacy_inventory_provenance(db)
        return db.execute(
            """
            SELECT generation::text, login_name, login_oid
            FROM gasha_physical_witness.legacy_observer_inventory_v3
            WHERE installation = %s
            ORDER BY generation
            """,
            (installation,),
        ).fetchall()


def contain_unquarantined_legacy_observer(db, installation, generation, login, expected_oid):
    """Disable a pinned legacy identity before quarantine evidence exists.

    Explicit trusted-operator containment only; never invent a quarantine,
    deadline or cutoff seal. Repeating after interruption rechecks the same
    identity. Sampled absence is not admission readiness or capacity release.
    Quarantined identities must use the existing durable cutoff path.
    """
    if (
        not db.autocommit or db.info.transaction_status != 0
        or type(login) is not str or not login
        or type(expected_oid) is not int or not 0 < expected_oid <= 4294967295
    ):
        raise ValueError("legacy containment requires pinned idle admin connection")

    def identity():
        return db.execute(
            """
            SELECT r.oid, r.rolname::text, r.rolcanlogin, r.rolpassword IS NULL,
                   pg_postmaster_start_time()
            FROM pg_catalog.pg_authid r
            JOIN gasha_physical_witness.retirement_observers o ON o.login_oid = r.oid
            WHERE o.installation = %s AND o.generation = %s
              AND r.oid = %s::oid AND r.rolname = %s
              AND current_user = session_user AND r.rolname <> session_user
              AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles a
                          WHERE a.rolname = session_user AND a.rolsuper)
              AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb
                       OR r.rolreplication OR r.rolbypassrls)
              AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m
                              WHERE m.member = r.oid OR m.roleid = r.oid)
              AND NOT EXISTS (SELECT 1 FROM gasha_physical_witness.bindings b
                              WHERE b.login_oid = r.oid)
              AND NOT EXISTS (
                  SELECT 1 FROM gasha_physical_witness.attempt_quarantine_v1 q
                  WHERE q.installation = o.installation AND q.generation = o.generation
              )
            """,
            (installation, generation, expected_oid, login),
        ).fetchone()

    with db.transaction():
        db.execute("SET LOCAL statement_timeout = 3000")
        db.execute("SET LOCAL lock_timeout = 3000")
        db.execute("SET LOCAL synchronous_commit = on")
        if db.execute(
            """
            SELECT current_user = session_user AND EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles
                WHERE rolname = session_user AND rolsuper
            )
            """,
        ).fetchone() != (True,):
            raise PermissionError("trusted legacy containment administrator required")
        _require_legacy_inventory_provenance(db)
        bound = db.execute(
            """
            SELECT login_oid FROM gasha_physical_witness.retirement_observers
            WHERE installation = %s AND generation = %s FOR UPDATE
            """,
            (installation, generation),
        ).fetchone()
        inventoried = db.execute(
            """
            SELECT login_oid, login_name
            FROM gasha_physical_witness.legacy_observer_inventory_v3
            WHERE installation = %s AND generation = %s
            """,
            (installation, generation),
        ).fetchone()
        original = identity()
        if (
            bound != (expected_oid,) or original is None
            or inventoried != (expected_oid, login)
        ):
            raise PermissionError("unbound or quarantined legacy containment target")
        if original[2:4] != (False, True):
            db.execute(sql.SQL("ALTER ROLE {} NOLOGIN PASSWORD NULL").format(sql.Identifier(login)))
        expected = (expected_oid, login, False, True, original[4])
        if identity() != expected:
            raise PermissionError("legacy containment identity changed")
        _record_legacy_phase(db, installation, generation, original[4], "credentials_disabled")

    def verify():
        if identity() != expected:
            raise PermissionError("legacy containment identity changed; retain quarantine")

    # Credential disable commits before any session signal. There is no
    # historical evidence backfill and no compensating LOGIN on failure.
    _retire_matching_sessions(db, expected_oid, verify)
    with db.transaction():
        db.execute("SET LOCAL statement_timeout = 3000")
        db.execute("SET LOCAL lock_timeout = 3000")
        db.execute("SET LOCAL synchronous_commit = on")
        _require_legacy_inventory_provenance(db)
        verify()
        db.execute("SELECT pg_catalog.pg_stat_clear_snapshot()")
        if db.execute(
            """
            SELECT 1 FROM pg_catalog.pg_stat_activity
            WHERE usesysid = %s::oid AND backend_type = 'client backend'
            """,
            (expected_oid,),
        ).fetchone() is not None:
            raise PermissionError("legacy session reappeared; containment unresolved")
        _record_legacy_phase(db, installation, generation, original[4], "absence_sampled")


def _record_legacy_phase(db, installation, generation, witness_started, phase):
    # Per-incarnation historical observation, never a terminal or release flag.
    db.execute(
        """
        INSERT INTO gasha_physical_witness.legacy_observer_containment_v3
            (installation, generation, witness_started, phase)
        VALUES (%s, %s, %s, %s)
        ON CONFLICT (installation, generation, witness_started, phase) DO NOTHING
        """,
        (installation, generation, witness_started, phase),
    )
    # A successful INSERT command is not proof of the intended observation:
    # an unexpected constraint or a suppressed write must not imply completion.
    if db.execute(
        """
        SELECT 1 FROM gasha_physical_witness.legacy_observer_containment_v3
        WHERE installation = %s AND generation = %s
          AND witness_started = %s AND phase = %s
        """,
        (installation, generation, witness_started, phase),
    ).fetchone() != (1,):
        raise PermissionError("missing durable legacy containment observation")


def seal_observer_login(db, installation, generation, login, expected_oid):
    """Commit only the irreversible credential cutoff and durable seal."""
    _cutoff(db, installation, generation, login, expected_oid, seal_only=True)


def retire_observer_login(db, installation, generation, login, expected_oid):
    """Resume a sealed cutoff or seal first, then attempt session retirement."""
    _cutoff(db, installation, generation, login, expected_oid, seal_only=False)


def recover_sealed_observer(db, installation, generation):
    """Discover a committed cutoff for one configured generation and resume it.

    Never create a seal on the recovery path. The caller must be a separate
    trusted administrator with the same dedicated-role/serialized-DDL contract.
    A successful return is only sampled absence, not release authorization.
    """
    if not db.autocommit or db.info.transaction_status != 0:
        raise ValueError("observer recovery requires idle admin connection")
    with db.transaction():
        db.execute("SET LOCAL statement_timeout = 3000")
        db.execute("SET LOCAL lock_timeout = 3000")
        target = db.execute(
            """
            SELECT s.login_oid, s.login_name
            FROM gasha_physical_witness.observer_cutoff_seals_v1 s
            JOIN gasha_physical_witness.retirement_observers o
              USING (installation, generation)
            WHERE s.installation = %s AND s.generation = %s
              AND s.login_oid = o.login_oid
              AND current_user = session_user
              AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles a
                          WHERE a.rolname = session_user AND a.rolsuper)
            """,
            (installation, generation),
        ).fetchone()
        if target is None:
            raise PermissionError("missing bound observer cutoff seal")
    oid, login = target
    _cutoff(db, installation, generation, login, oid, seal_only=False, require_existing=True)


def discover_retirement_work(db, installation):
    """Read due deadlines and committed seals for one trusted installation.

    No login issuance, renewal, or cross-incarnation authority. Do not filter
    out stale incarnations: the cutoff/recovery path must reject those.
    """
    if not db.autocommit or db.info.transaction_status != 0:
        raise ValueError("observer discovery requires idle admin connection")
    with db.transaction():
        db.execute("SET LOCAL statement_timeout = 3000")
        db.execute("SET LOCAL lock_timeout = 3000")
        trusted = db.execute(
            """
            SELECT current_user = session_user AND EXISTS (
                SELECT 1 FROM pg_catalog.pg_roles
                WHERE rolname = session_user AND rolsuper
            )
            """,
        ).fetchone()
        if trusted != (True,):
            raise PermissionError("trusted observer discovery administrator required")
        return db.execute(
            """
            SELECT d.generation::text, false AS sealed
            FROM gasha_physical_witness.observer_deadlines_v1 d
            WHERE d.installation = %s AND d.deadline_at <= clock_timestamp()
              AND NOT EXISTS (
                  SELECT 1 FROM gasha_physical_witness.observer_cutoff_seals_v1 s
                  WHERE s.installation = d.installation AND s.generation = d.generation
              )
            UNION ALL
            SELECT s.generation::text, true AS sealed
            FROM gasha_physical_witness.observer_cutoff_seals_v1 s
            WHERE s.installation = %s
            ORDER BY sealed, generation
            """,
            (installation, installation),
        ).fetchall()


def arm_observer_deadline(db, installation, generation, lifetime_seconds=10):
    """Atomically arm a deadline and cap password authentication as trusted admin.

    PostgreSQL checks VALID UNTIL for password authentication even when the
    independent controller is absent. This does not fence non-password HBA
    methods, established sessions, or a backward database clock adjustment.
    The trusted operator still must serialize role DDL and fence admission.
    """
    if (
        not db.autocommit or db.info.transaction_status != 0
        or type(lifetime_seconds) is not int or not 1 <= lifetime_seconds <= 10
    ):
        raise ValueError("observer deadline requires idle admin and bounded lifetime")
    with db.transaction():
        db.execute("SET LOCAL statement_timeout = 3000")
        db.execute("SET LOCAL lock_timeout = 3000")
        db.execute("SET LOCAL synchronous_commit = on")
        target = db.execute(
            """
            INSERT INTO gasha_physical_witness.observer_deadlines_v1
                (installation, generation, login_oid, login_name,
                 witness_started, armed_at, deadline_at)
            SELECT o.installation, o.generation, r.oid, r.rolname,
                   pg_postmaster_start_time(), t.now,
                   t.now + %s * interval '1 second'
            FROM gasha_physical_witness.retirement_observers o
            JOIN gasha_physical_witness.attempt_quarantine_v1 q
              USING (installation, generation)
            JOIN pg_catalog.pg_authid r ON r.oid = o.login_oid
            CROSS JOIN (SELECT clock_timestamp() AS now) t
            WHERE o.installation = %s AND o.generation = %s
              AND q.witness_started = pg_postmaster_start_time()
              AND current_user = session_user AND r.rolname <> session_user
              AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles a
                          WHERE a.rolname = session_user AND a.rolsuper)
              AND r.rolcanlogin
              AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb
                       OR r.rolreplication OR r.rolbypassrls)
              AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m
                              WHERE m.member = r.oid OR m.roleid = r.oid)
              AND NOT EXISTS (SELECT 1 FROM gasha_physical_witness.bindings b
                              WHERE b.login_oid = r.oid)
            ON CONFLICT DO NOTHING
            RETURNING login_oid, login_name, deadline_at
            """,
            (lifetime_seconds, installation, generation),
        ).fetchone()
        if target is None:
            raise PermissionError("missing eligible observer or deadline already armed")
        oid, login, deadline = target
        # Keep any earlier expiry; NULL means the password has no expiration.
        # Use server-formatted text because ALTER ROLE requires a string literal.
        expiry = db.execute(
            """
            SELECT LEAST(rolvaliduntil, %s::timestamptz)::text
            FROM pg_catalog.pg_authid
            WHERE oid = %s::oid AND rolname = %s AND rolcanlogin
            """,
            (deadline, oid, login),
        ).fetchone()
        if expiry is None or expiry[0] is None:
            raise PermissionError("observer password expiry identity changed")
        db.execute(sql.SQL("ALTER ROLE {} VALID UNTIL {}").format(
            sql.Identifier(login), sql.Literal(expiry[0]),
        ))
        # If the catalog change cannot be verified, roll back the deadline too.
        capped = db.execute(
            """
            SELECT rolvaliduntil IS NOT NULL AND rolvaliduntil <= %s::timestamptz
                   AND rolvaliduntil = %s::timestamptz
            FROM pg_catalog.pg_authid
            WHERE oid = %s::oid AND rolname = %s AND rolcanlogin
            """,
            (deadline, expiry[0], oid, login),
        ).fetchone()
        if capped != (True,):
            raise PermissionError("observer password expiry not bound")


def enforce_observer_deadline(db, installation, generation):
    """Independent controller for one armed generation, including restart.

    Uses the original durable deadline, never renews it or enables login.
    A local monotonic sleep is bounded to ten seconds even if wall time
    moves backwards. A controller must be separately supervised: loss of
    the controller or database does not prove cutoff or permit reuse.
    """
    if not db.autocommit or db.info.transaction_status != 0:
        raise ValueError("observer deadline requires idle admin connection")
    with db.transaction():
        db.execute("SET LOCAL statement_timeout = 3000")
        db.execute("SET LOCAL lock_timeout = 3000")
        target = db.execute(
            """
            SELECT d.login_oid, d.login_name, d.witness_started,
                   extract(epoch FROM d.deadline_at - clock_timestamp()),
                   EXISTS (
                       SELECT 1 FROM gasha_physical_witness.observer_cutoff_seals_v1 s
                       WHERE s.installation = d.installation AND s.generation = d.generation
                   )
            FROM gasha_physical_witness.observer_deadlines_v1 d
            JOIN gasha_physical_witness.retirement_observers o
              USING (installation, generation)
            WHERE d.installation = %s AND d.generation = %s
              AND d.login_oid = o.login_oid
              AND d.witness_started = pg_postmaster_start_time()
              AND current_user = session_user
              AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles a
                          WHERE a.rolname = session_user AND a.rolsuper)
            """,
            (installation, generation),
        ).fetchone()
        if target is None:
            raise PermissionError("missing bound observer deadline")
    oid, login, witness_started, remaining, sealed = target
    # An irreversible committed seal always takes precedence over wall-clock
    # time. A restarted controller must not wait again after a clock rollback.
    if sealed:
        recover_sealed_observer(db, installation, generation)
        return
    sleep(min(10.0, max(0.0, float(remaining))))
    # Seal first; if interrupted after commit, another controller can
    # rediscover the same deadline and resume the immutable seal.
    _cutoff(
        db, installation, generation, login, oid, seal_only=True,
        expected_witness_started=witness_started,
    )
    recover_sealed_observer(db, installation, generation)


def _cutoff(db, installation, generation, login, expected_oid, *, seal_only,
            require_existing=False, expected_witness_started=None):
    """Commit NOLOGIN before signaling matching client sessions.

    Use a separate, trusted administrative connection. A failed or ambiguous
    operation retains quarantine; there is deliberately no compensating LOGIN.
    The result is sampled absence, not proof against in-flight authentication,
    PID reuse, admin DDL, network stalls or an uninterruptible remote backend.
    """
    if (
        not db.autocommit or db.info.transaction_status != 0
        or type(login) is not str or not login
        or type(expected_oid) is not int or not 0 < expected_oid <= 4294967295
    ):
        raise ValueError("observer retirement requires pinned idle admin connection")

    def identity():
        return db.execute(
            """
            SELECT r.oid, r.rolname::text, r.rolcanlogin, r.rolpassword IS NULL,
                   pg_postmaster_start_time()
            FROM pg_catalog.pg_authid r
            JOIN gasha_physical_witness.retirement_observers o ON o.login_oid = r.oid
            WHERE o.installation = %s AND o.generation = %s
              AND r.oid = %s::oid AND r.rolname = %s
              AND current_user = session_user AND r.rolname <> session_user
              AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles a
                          WHERE a.rolname = session_user AND a.rolsuper)
              AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb
                       OR r.rolreplication OR r.rolbypassrls)
              AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m
                              WHERE m.member = r.oid OR m.roleid = r.oid)
              AND NOT EXISTS (SELECT 1 FROM gasha_physical_witness.bindings b
                              WHERE b.login_oid = r.oid)
            """,
            (installation, generation, expected_oid, login),
        ).fetchone()

    def require_identity(row):
        if row is None or row[:2] != (expected_oid, login):
            raise PermissionError("unbound or non-dedicated observer retirement target")

    def read_seal():
        return db.execute(
            """
            SELECT login_oid, login_name, witness_started
            FROM gasha_physical_witness.observer_cutoff_seals_v1
            WHERE installation = %s AND generation = %s
            """,
            (installation, generation),
        ).fetchone()

    with db.transaction():
        db.execute("SET LOCAL statement_timeout = 3000")
        db.execute("SET LOCAL lock_timeout = 3000")
        db.execute("SET LOCAL synchronous_commit = on")
        original = identity()
        require_identity(original)
        # Serialize cooperating cutoff invocations; external role DDL still
        # requires the trusted operator's exclusive administrative control.
        bound = db.execute(
            """
            SELECT login_oid FROM gasha_physical_witness.retirement_observers
            WHERE installation = %s AND generation = %s FOR UPDATE
            """,
            (installation, generation),
        ).fetchone()
        if bound != (expected_oid,):
            raise PermissionError("observer retirement binding changed")
        original = identity()
        require_identity(original)
        if expected_witness_started is not None and original[4] != expected_witness_started:
            raise PermissionError("observer deadline incarnation changed")
        expected_seal = (expected_oid, login, original[4])
        existing = read_seal()
        if existing is None:
            if require_existing:
                raise PermissionError("missing bound observer cutoff seal")
            db.execute(sql.SQL("ALTER ROLE {} NOLOGIN PASSWORD NULL").format(sql.Identifier(login)))
            sealed = identity()
            require_identity(sealed)
            if sealed[2:4] != (False, True) or sealed[4] != original[4]:
                raise PermissionError("observer retirement identity changed")
            db.execute(
                """
                INSERT INTO gasha_physical_witness.observer_cutoff_seals_v1
                    (installation, generation, login_oid, login_name, witness_started)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (installation, generation, *expected_seal),
            )
        elif existing != expected_seal or original[2:4] != (False, True):
            raise PermissionError("observer retirement seal changed")

    if seal_only:
        return

    def verify():
        current = identity()
        require_identity(current)
        if (
            current[2:4] != (False, True) or current[4] != original[4]
            or read_seal() != expected_seal
        ):
            raise PermissionError("observer retirement seal changed")

    # The role change must be committed before any session signal.
    _retire_matching_sessions(db, expected_oid, verify)


def _retire_matching_sessions(db, expected_oid, verify):
    """Only sample matching client absence after committed credential disable."""
    end = monotonic() + 3
    while monotonic() < end:
        with db.transaction():
            db.execute("SET LOCAL statement_timeout = 1000")
            db.execute("SET LOCAL lock_timeout = 1000")
            verify()
            db.execute("SELECT pg_catalog.pg_stat_clear_snapshot()")
            sessions = db.execute(
                """
                SELECT pid, backend_start FROM pg_catalog.pg_stat_activity
                WHERE usesysid = %s::oid AND backend_type = 'client backend'
                """,
                (expected_oid,),
            ).fetchall()
            if not sessions:
                return
            for pid, started in sessions:
                db.execute(
                    """
                    SELECT pg_catalog.pg_terminate_backend(pid)
                    FROM pg_catalog.pg_stat_activity
                    WHERE pid = %s AND backend_start = %s
                      AND usesysid = %s::oid AND backend_type = 'client backend'
                    """,
                    (pid, started, expected_oid),
                )
        sleep(0.05)
    raise TimeoutError("observer retirement not confirmed; retain quarantine")
