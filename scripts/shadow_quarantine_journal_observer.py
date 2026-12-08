"""Root-local, read-only journal comparison for a quarantined synthetic generation.

The separate observer login must be explicitly provisioned, never a gateway
login or witness schema owner. A match establishes consistency of the local
journal with the trusted witness-owner observation only. It never establishes
upstream session/lease retirement, repairs a journal, or restores authority.
"""
import fcntl
import os
import re
import stat
import sys
from contextlib import contextmanager
from dataclasses import replace

from shadow_physical_admission import _AuthorityDeadline, _header, _ports
from shadow_protected_admission import (
    _JOURNAL,
    AdmissionManifest,
    _configuration_directory,
    _directory_is_protected,
    _read_protected,
    _reject_ambient_configuration,
    connect_witness,
)


def _read_observer_secret(directory, name, limit):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(name, flags, dir_fd=directory), "rb") as file:
        info = os.fstat(file.fileno())
        if (
            not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
            or not 0 < info.st_size <= limit
        ):
            raise PermissionError("unsafe recovery observer credential")
        data = file.read(limit + 1)
        if len(data) != info.st_size:
            raise PermissionError("recovery observer credential changed")
        return data


@contextmanager
def _journal_directory(manifest):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        _directory_is_protected(fd)
        for component in _JOURNAL.parent.parts[1:-1]:
            next_fd = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            _directory_is_protected(fd)
        next_fd = os.open(_JOURNAL.parent.name, flags, dir_fd=fd)
        os.close(fd)
        fd = next_fd
        info = os.fstat(fd)
        if info.st_uid not in (0, manifest.service_uid) or info.st_mode & 0o022:
            raise PermissionError("unsafe recovery journal directory")
        yield fd
        # Check the fixed name still resolves to this protected directory.
        current = _JOURNAL.parent.stat(follow_symlinks=False)
        if (
            (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)
            or current.st_uid != info.st_uid or current.st_mode != info.st_mode
        ):
            raise PermissionError("recovery journal directory changed")
    finally:
        os.close(fd)


@contextmanager
def locked_journal(directory, name, manifest):
    """Use the pinned inode, and hold the gateway's exclusive lock until comparison."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(name, flags, dir_fd=directory), "rb", buffering=0) as file:
        fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

        def identity(info):
            if (
                not stat.S_ISREG(info.st_mode) or info.st_uid != manifest.service_uid
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                or (info.st_dev, info.st_ino) != (manifest.journal_device, manifest.journal_inode)
                or not 0 < info.st_size <= 512
            ):
                raise PermissionError("unsafe recovery journal identity")
            return (
                info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
            )

        before = identity(os.fstat(file.fileno()))

        def verify_name():
            if (
                identity(os.fstat(file.fileno())) != before
                or identity(os.stat(name, dir_fd=directory, follow_symlinks=False)) != before
            ):
                raise PermissionError("recovery journal changed")

        verify_name()
        state = file.read(513)
        if len(state) != before[2]:
            raise PermissionError("recovery journal changed during read")
        header = _header(
            manifest.installation, manifest.generation,
            (manifest.upstream_ip, manifest.upstream_port),
            manifest.source_ip, manifest.capacity,
        )
        _ports(state, header, manifest.capacity)
        verify_name()
        yield state
        file.seek(0)
        if file.read(513) != state:
            raise PermissionError("recovery journal changed during comparison")
        verify_name()


class _ObserverDeadline(_AuthorityDeadline):
    """One non-renewed process deadline for acquisition, comparison and cleanup."""

    seconds = 10.0


def _observe():
    _reject_ambient_configuration()
    with _configuration_directory() as directory:
        manifest = AdmissionManifest.parse(_read_protected(directory, "manifest.json", 8192))
        ca = _read_protected(directory, "witness-ca.pem", 1024 * 1024)
        login = _read_observer_secret(directory, "recovery-observer-login", 63).decode("ascii")
        password = _read_observer_secret(directory, "recovery-observer-password", 512)
    if login == manifest.witness_login or re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", login) is None:
        raise PermissionError("invalid recovery observer login")
    observer = replace(manifest, witness_login=login)
    with _journal_directory(manifest) as directory, locked_journal(
        directory, _JOURNAL.name, manifest,
    ) as state, connect_witness(observer, ca, password) as (witness, _unused_writer):
        witness.match_quarantine_journal(manifest.attempt_stream, state)


def main():
    if len(sys.argv) != 1:
        raise SystemExit("quarantine observer accepts no arguments")
    if os.getuid() != 0 or os.geteuid() != 0:
        raise SystemExit("quarantine observer requires root")
    try:
        # A server statement timeout cannot bound a stalled network or local
        # filesystem operation. Keep the kernel deadline armed through cleanup.
        with _ObserverDeadline() as deadline:
            _observe()
            deadline.require_live()
    except Exception:  # noqa: BLE001 - no credential or journal details in diagnostics
        raise SystemExit("quarantine journal comparison rejected; retain quarantine") from None
    print("quarantine journal matched; retain quarantine", flush=True)


if __name__ == "__main__":
    main()
