"""Protected launch candidate for the default-off synthetic admission gateway.

The owner installs this entrypoint and its configuration separately from the
untrusted client. No CLI route/identity options or ambient DSN are accepted.
The legacy shadow_physical_admission CLI is a diagnostic harness, not this
entrypoint. An OS-enforced exclusive network route, protected service account,
independent witness ownership and bounded revocation still must be installed
and verified before any activation. No retirement or reuse is authorized here.
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys
from contextlib import contextmanager
from dataclasses import dataclass, fields
from hashlib import sha256
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

from shadow_admission_witness import ReservationWitness
from shadow_attempt_writer import AttemptStreamWriter
from shadow_physical_admission import _header, run

_CONFIG = Path("/etc/gasha/shadow-admission")
_JOURNAL = Path("/var/lib/gasha-shadow-admission/admission.state")
_SOCKET_DIR = Path("/run/gasha-shadow-admission")
_TRUSTED_UID = 0


def _directory_is_protected(fd: int) -> None:
    info = os.fstat(fd)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != _TRUSTED_UID
        or info.st_mode & 0o022
    ):
        raise PermissionError("unprotected admission configuration directory")


@contextmanager
def _configuration_directory():
    # Open each ancestor relative to the preceding trusted directory. Never
    # follow a symlink or resolve the fixed configuration through client input.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        _directory_is_protected(fd)
        for component in _CONFIG.parts[1:]:
            next_fd = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            _directory_is_protected(fd)
        yield fd
    finally:
        os.close(fd)


def _read_protected(fd: int, name: str, limit: int, *, secret: bool = False) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as file:
        info = os.fstat(file.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != _TRUSTED_UID
            or info.st_nlink != 1
            or info.st_mode & 0o022
            or (secret and info.st_mode & 0o007)
            or not 0 < info.st_size <= limit
        ):
            raise PermissionError("unprotected admission configuration file")
        data = file.read(limit + 1)
        if len(data) != info.st_size:
            raise ValueError("admission configuration changed during read")
        return data


def _unique(pairs):
    values = {}
    for key, value in pairs:
        if key in values:
            raise ValueError("duplicate admission manifest key")
        values[key] = value
    return values


def _address(value: str) -> IPv4Address:
    if type(value) is not str:
        raise ValueError("invalid admission route address")
    address = IPv4Address(value)
    if (
        str(address) != value or address.is_unspecified or address.is_multicast
        or address.is_loopback or address.is_reserved
    ):
        raise ValueError("invalid admission route address")
    return address


@dataclass(frozen=True, slots=True)
class AdmissionManifest:
    installation: str
    generation: str
    attempt_stream: str
    listen_port: int
    upstream_ip: str
    upstream_port: int
    source_ip: str
    capacity: int
    journal_device: int
    journal_inode: int
    lifetime_seconds: int
    service_uid: int
    worker_uid: int
    worker_gid: int
    witness_host: str
    witness_ip: str
    witness_port: int
    witness_database: str
    witness_login: str
    witness_ca_sha256: str

    @classmethod
    def parse(cls, data: bytes):
        values = json.loads(data, object_pairs_hook=_unique)
        if type(values) is not dict or values.keys() != {item.name for item in fields(cls)}:
            raise ValueError("invalid admission manifest fields")
        manifest = cls(**values)
        for value, minimum, maximum in (
            (manifest.listen_port, 1, 65535),
            (manifest.upstream_port, 1, 65535),
            (manifest.witness_port, 1, 65535),
            (manifest.capacity, 1, 32),
            (manifest.lifetime_seconds, 1, 300),
            (manifest.service_uid, 1, 2**32 - 2),
            (manifest.worker_uid, 1, 2**32 - 2),
            (manifest.worker_gid, 1, 2**32 - 2),
            (manifest.journal_device, 0, 2**64 - 1),
            (manifest.journal_inode, 1, 2**64 - 1),
        ):
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError("invalid admission manifest numeric field")
        if manifest.worker_uid == manifest.service_uid:
            raise ValueError("worker and admission service identities must differ")
        for value in (manifest.installation, manifest.generation, manifest.attempt_stream):
            if type(value) is not str or str(UUID(value)) != value:
                raise ValueError("invalid admission manifest identity")
        routes = {
            _address(manifest.upstream_ip),
            _address(manifest.source_ip),
            _address(manifest.witness_ip),
        }
        if len(routes) != 3:
            raise ValueError("witness must have a separate pinned route")
        for value in (manifest.witness_database, manifest.witness_login):
            if type(value) is not str or re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", value) is None:
                raise ValueError("invalid witness database identity")
        if (
            type(manifest.witness_host) is not str
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", manifest.witness_host) is None
            or type(manifest.witness_ca_sha256) is not str
            or re.fullmatch(r"[0-9a-f]{64}", manifest.witness_ca_sha256) is None
        ):
            raise ValueError("invalid witness TLS identity")
        _header(
            manifest.installation, manifest.generation,
            (manifest.upstream_ip, manifest.upstream_port),
            manifest.source_ip, manifest.capacity,
        )
        return manifest


def _reject_ambient_configuration() -> None:
    # No libpq service files, host overrides, client keys or legacy DSN path.
    if (
        any(key.startswith("PG") for key in os.environ)
        or "GASHA_PHYSICAL_WITNESS_DSN" in os.environ
    ):
        raise PermissionError("ambient admission connection configuration forbidden")


@contextmanager
def connect_witness(manifest: AdmissionManifest, ca: bytes, password: bytes):
    """Use only the pinned manifest; never use a caller-supplied DSN."""
    import psycopg

    _reject_ambient_configuration()
    if sha256(ca).hexdigest() != manifest.witness_ca_sha256:
        raise PermissionError("admission witness trust anchor mismatch")
    if not password or not password.isascii() or not password.decode().isprintable():
        raise ValueError("invalid witness credential encoding")
    if psycopg.pq.version() < 160000:
        raise ValueError("admission witness requires libpq 16 or later")
    with TemporaryDirectory(prefix="gasha-admission-ca-", dir="/tmp") as directory:
        snapshot = Path(directory) / "root.crt"
        snapshot.write_bytes(ca)
        snapshot.chmod(0o600)
        with psycopg.connect(
            host=manifest.witness_host, hostaddr=manifest.witness_ip,
            port=manifest.witness_port, dbname=manifest.witness_database,
            user=manifest.witness_login, password=password.decode(),
            sslmode="verify-full", sslrootcert=str(snapshot), sslcertmode="disable",
            require_auth="scram-sha-256", channel_binding="require", gssencmode="disable",
            target_session_attrs="read-write", autocommit=True, connect_timeout=3,
            options="-c statement_timeout=3000 -c lock_timeout=3000",
        ) as db:
            identity = db.execute(
                "SELECT session_user::text, current_user::text, current_database()::text, "
                "pg_catalog.host(pg_catalog.inet_server_addr()), pg_catalog.inet_server_port()"
            ).fetchone()
            if identity != (
                manifest.witness_login, manifest.witness_login, manifest.witness_database,
                manifest.witness_ip, manifest.witness_port,
            ):
                raise PermissionError("admission witness server or login mismatch")
            witness = ReservationWitness(db, manifest.installation, manifest.generation)
            writer = AttemptStreamWriter(
                db, manifest.installation, manifest.generation, manifest.attempt_stream,
            )
            yield witness, writer


def _socket_directory_is_protected(fd: int, manifest: AdmissionManifest) -> None:
    info = os.fstat(fd)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != manifest.service_uid
        or info.st_gid != manifest.worker_gid
        or stat.S_IMODE(info.st_mode) != 0o2750
    ):
        raise PermissionError("unprotected admission socket directory")


def _listener_path(manifest: AdmissionManifest) -> str:
    """Require a preprovisioned private-writer directory under trusted /run."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    root = os.open("/", flags)
    try:
        _directory_is_protected(root)
        parent = os.open(_SOCKET_DIR.parent.name, flags, dir_fd=root)
        try:
            _directory_is_protected(parent)
            directory = os.open(_SOCKET_DIR.name, flags, dir_fd=parent)
            try:
                _socket_directory_is_protected(directory, manifest)
            finally:
                os.close(directory)
        finally:
            os.close(parent)
    finally:
        os.close(root)
    # No unlink or replacement of stale sockets. A failed bind requires owner
    # intervention; a caller cannot select a different endpoint.
    return str(_SOCKET_DIR / f".s.PGSQL.{manifest.listen_port}")


def main() -> None:
    if len(sys.argv) != 1:
        raise SystemExit("protected admission accepts no arguments")
    try:
        _reject_ambient_configuration()
        with _configuration_directory() as directory:
            manifest = AdmissionManifest.parse(_read_protected(directory, "manifest.json", 8192))
            if (
                os.getuid() != manifest.service_uid or os.geteuid() != manifest.service_uid
                or os.getgid() != manifest.worker_gid or os.getegid() != manifest.worker_gid
            ):
                raise PermissionError("admission service identity mismatch")
            ca = _read_protected(directory, "witness-ca.pem", 1024 * 1024)
            password = _read_protected(directory, "witness-password", 512, secret=True)
        listen = _listener_path(manifest)
        with connect_witness(manifest, ca, password) as (witness, writer):
            # run() verifies the exact journal inode/header and the committed
            # witness digest before opening its listener; no optional fallback.
            run(
                listen,
                (manifest.upstream_ip, manifest.upstream_port),
                manifest.capacity, _JOURNAL, manifest.installation, manifest.generation,
                manifest.journal_device, manifest.journal_inode, manifest.source_ip,
                manifest.lifetime_seconds, witness=witness, worker_uid=manifest.worker_uid,
                attempt_writer=writer,
            )
    except Exception:  # noqa: BLE001 - top-level fail-closed diagnostic boundary
        # Even unexpected driver/runtime errors must not expose credentials or
        # connection diagnostics; terminate without a traceback or fallback.
        raise SystemExit("protected admission launch or operation rejected") from None


if __name__ == "__main__":
    main()
