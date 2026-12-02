"""Owner-only, server-side packet quarantine candidate for a synthetic route.

This is deliberately not wired to admission or capacity release. An independently
administered server host must pin the postmaster namespace and install the fence.
Packets already past the hooks, existing PostgreSQL transactions, administrator
rule changes and namespace restart are NOT covered by the return value. No
unfence operation or retirement authorization is provided.
"""
from __future__ import annotations

import json
import os
import select
import stat
import subprocess
from hashlib import sha256
from ipaddress import IPv4Address


def quarantine_table(target: str, target_port: int, source: str, source_port: int) -> str:
    """Derive a stable identifier from a canonical, exact IPv4 route."""
    if (
        str(IPv4Address(target)) != target or str(IPv4Address(source)) != source
        or target == source
        or any(type(port) is not int or not 1 <= port <= 65535
               for port in (target_port, source_port))
    ):
        raise ValueError("invalid quarantine route")
    for address in (IPv4Address(target), IPv4Address(source)):
        if address.is_unspecified or address.is_multicast or address.is_loopback:
            raise ValueError("invalid quarantine address")
    return "gasha_q_" + sha256(
        f"{target}:{target_port}/{source}:{source_port}".encode("ascii"),
    ).hexdigest()[:32]


def install_route_quarantine(
    postmaster_pid: int, namespace_identity: tuple[int, int],
    target: str, target_port: int, source: str, source_port: int,
) -> str:
    """Atomically add ingress and egress drops in a pinned server netns.

    This is an owner-local candidate, not proof of exclusive routing, process
    drainage, durable generation fencing or commit cancellation. A successful
    call only installs the two rules. A failed/ambiguous call must leave the
    reservation quarantined; never reset the journal or remove a rule on error.
    """
    if os.getuid() != 0 or os.geteuid() != 0:
        raise PermissionError("route quarantine requires server owner authority")
    table = quarantine_table(target, target_port, source, source_port)
    if (
        type(postmaster_pid) is not int or postmaster_pid <= 0
        or type(namespace_identity) is not tuple or len(namespace_identity) != 2
        or any(type(value) is not int or value <= 0 for value in namespace_identity)
    ):
        raise ValueError("invalid server namespace identity")
    path = f"/proc/{postmaster_pid}/ns/net"
    pidfd = os.pidfd_open(postmaster_pid)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            poller = select.poll()
            poller.register(pidfd, select.POLLIN)

            def verify() -> None:
                if poller.poll(0):
                    raise ValueError("server process incarnation lost")
                for info in (os.fstat(fd), os.stat(path)):
                    if (info.st_dev, info.st_ino) != namespace_identity:
                        raise ValueError("server network namespace mismatch")

            verify()
            # One atomic nft transaction. 'create' refuses an existing table:
            # no implicit replacement or removal of an earlier quarantine.
            rules = (
                f"create table inet {table}\n"
                f"add chain inet {table} ingress {{ type filter hook input "
                "priority -300; policy accept; }\n"
                f"add chain inet {table} egress {{ type filter hook output "
                "priority -300; policy accept; }\n"
                f"add rule inet {table} ingress ip saddr {source} ip daddr {target} "
                f"tcp sport {source_port} tcp dport {target_port} counter drop\n"
                f"add rule inet {table} egress ip saddr {target} ip daddr {source} "
                f"tcp sport {target_port} tcp dport {source_port} counter drop\n"
            )
            subprocess.run(
                ["/usr/bin/nsenter", f"--net=/proc/self/fd/{fd}",
                 "/usr/sbin/nft", "-f", "-"],
                input=rules, text=True, check=True, capture_output=True, timeout=5,
                pass_fds=(fd,), env={"PATH": "/usr/sbin:/usr/bin"},
            )
            verify()
            return table
        finally:
            os.close(fd)
    finally:
        os.close(pidfd)


# Installed by the independent witness/storage operator, not the gateway or a
# reservation caller. This is an operational prerequisite, not proof of flushes.
_STORAGE_POLICY_PATH = "/etc/gasha/witness-storage.json"


def _read_storage_policy():
    """Read only a bounded regular file below root-owned, non-writable directories."""
    parts = _STORAGE_POLICY_PATH.split("/")
    if parts[0] != "" or any(p in ("", ".", "..") for p in parts[1:]):
        raise PermissionError("invalid witness storage policy path")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts[1:-1]:
            next_fd = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=fd,
            )
            os.close(fd)
            fd = next_fd
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise PermissionError("unsafe witness storage policy directory")
        file_fd = os.open(
            parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=fd,
        )
        try:
            info = os.fstat(file_fd)
            if (
                not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022 or not 0 < info.st_size <= 4096
            ):
                raise PermissionError("unsafe witness storage policy file")
            with os.fdopen(os.dup(file_fd), "rb") as stream:
                raw = stream.read(4097)
            if len(raw) > 4096:
                raise PermissionError("oversize witness storage policy")
            return json.loads(raw)
        finally:
            os.close(file_fd)
    except (OSError, ValueError) as exc:
        raise PermissionError("witness storage policy unavailable or unsafe") from exc
    finally:
        os.close(fd)


def _require_witness_durability(db):
    """Check actual server settings against a separately installed storage policy.

    A matching review reference is only an operator assertion about the storage
    stack. Neither this check nor fsync=on proves physical flushes or fencing
    across concurrent administrator changes, power loss or server restart.
    """
    policy = _read_storage_policy()
    row = db.execute(
        """
        SELECT current_setting('fsync'), current_setting('full_page_writes'),
               current_setting('wal_sync_method'), current_setting('data_directory'),
               system_identifier::text, pg_postmaster_start_time()
        FROM pg_catalog.pg_control_system()
        """,
    ).fetchone()
    if row is None or row[:2] != ("on", "on"):
        raise PermissionError("unsafe witness PostgreSQL durability settings")
    if type(policy) is not dict:
        raise PermissionError("invalid witness storage policy")
    reference = policy.get("storage_review_reference")
    expected = {
        "scope": "synthetic-witness",
        "storage_contract": "flush-and-ordering-reviewed",
        "storage_review_reference": reference,
        "wal_sync_method": row[2],
        "data_directory": row[3],
        "system_identifier": row[4],
        "postmaster_started": row[5].isoformat(),
    }
    if (
        type(reference) is not str or not reference.strip()
        or len(reference) > 512 or policy != expected
    ):
        raise PermissionError("witness storage policy does not match server")
    return expected

def _owner_route(db, owner_login, installation, generation):
    """Read the committed owner binding, denying runtime access to owner role."""
    if not db.autocommit or db.info.transaction_status != 0:
        raise ValueError("quarantine requires idle autocommit owner connections")
    options = db.info.get_parameters()
    if options.get("sslmode") != "verify-full" or not options.get("sslrootcert"):
        raise PermissionError("quarantine witness requires hostname-verified TLS")
    row = db.execute(
        """
        SELECT session_user, current_user, pg_catalog.pg_get_userbyid(n.nspowner),
               pg_catalog.pg_backend_pid(), current_database(),
               host(inet_server_addr()), inet_server_port(), pg_postmaster_start_time(),
               COALESCE((SELECT ssl FROM pg_catalog.pg_stat_ssl
                         WHERE pid = pg_catalog.pg_backend_pid()), false),
               host(b.upstream_ip), b.upstream_port, host(b.source_ip),
               f.server_system_id, f.postmaster_started, f.boot_id::text,
               f.namespace_device, f.namespace_inode,
               pg_catalog.pg_has_role(b.login_oid, n.nspowner, 'MEMBER')
               OR EXISTS (
                   SELECT 1 FROM gasha_physical_witness.retirement_observers o
                   WHERE o.installation = b.installation AND o.generation = b.generation
                     AND pg_catalog.pg_has_role(o.login_oid, n.nspowner, 'MEMBER')
               )
        FROM gasha_physical_witness.bindings b
        JOIN gasha_physical_witness.route_fence_bindings f USING (installation, generation)
        CROSS JOIN pg_catalog.pg_namespace n
        WHERE n.nspname = 'gasha_physical_witness'
          AND b.installation = %s AND b.generation = %s
        """,
        (installation, generation),
    ).fetchone()
    if (
        row is None or row[0] != owner_login or row[1] != row[2]
        or row[8] is not True or row[-1] is not False
    ):
        raise PermissionError("quarantine witness owner or role isolation unavailable")
    return row


def quarantine_committed_reservation(
    writer, reader, *, owner_login, installation, generation, ordinal, prefix,
    server_incarnation, postmaster_pid,
):
    """Commit and independently reread the exact intent BEFORE calling the OS fence.

    Connections and server incarnation come from the protected lifecycle owner,
    not the worker. A distinct committed reader is required. This is a bounded
    composition, not a restart-safe authority: caller-provisioned incarnation
    and route ownership still require independent installed verification.
    Any failure (including an ambiguous write or fence) propagates; there is no
    retry, intent deletion, unquarantine, or capacity release.
    """
    if writer is reader:
        raise ValueError("quarantine requires distinct owner connections")
    if type(prefix) is not str or type(ordinal) is not int or not 1 <= ordinal <= 32:
        raise ValueError("invalid quarantine reservation")
    before = _owner_route(writer, owner_login, installation, generation)
    peer = _owner_route(reader, owner_login, installation, generation)
    if before[3] == peer[3] or before[:3] != peer[:3] or before[4:] != peer[4:]:
        raise ValueError("quarantine witness identity mismatch")
    if before[12:17] != server_incarnation:
        raise ValueError("quarantine server incarnation mismatch")
    target, target_port, source = before[9:12]
    durability = _require_witness_durability(writer)
    if _require_witness_durability(reader) != durability:
        raise PermissionError("witness durability policy mismatch")
    # Autocommit + synchronous_commit ensures the statement's result is not
    # accepted from an uncommitted transaction or an asynchronous commit.
    writer.execute("SET synchronous_commit = on")
    row = writer.execute(
        "SELECT gasha_physical_witness.record_quarantine_intent("
        "%s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (installation, generation, ordinal, prefix, *server_incarnation),
    ).fetchone()
    if writer.info.transaction_status != 0 or row is None:
        raise ValueError("quarantine intent commit not confirmed")
    port = row[0]
    current = _owner_route(reader, owner_login, installation, generation)
    if current != peer:
        raise ValueError("quarantine witness changed after commit")
    committed = reader.execute(
        """
        SELECT source_port, reservation_sha256
        FROM gasha_physical_witness.route_quarantine_intents
        WHERE installation = %s AND generation = %s AND reservation_count = %s
        """,
        (installation, generation, ordinal),
    ).fetchall()
    if committed != [(port, sha256(prefix.encode("utf-8")).hexdigest())]:
        raise ValueError("quarantine intent not independently visible")
    if (
        _require_witness_durability(writer) != durability
        or _require_witness_durability(reader) != durability
    ):
        raise PermissionError("witness durability changed after commit")
    return install_route_quarantine(
        postmaster_pid, server_incarnation[3:5], target, target_port, source, port,
    )

