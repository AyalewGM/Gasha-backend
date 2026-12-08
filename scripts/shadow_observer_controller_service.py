"""Independent witness-host service for one already armed synthetic generation.

Only the trusted witness operator may provision the root-owned immutable
application and systemd credential on a separate witness-administration host.
Use an explicitly configured local socket and dedicated peer-authenticated
admin. No credential issuance, login enablement, admission or capacity release.
A successful retirement sample is not a lifetime guarantee. Continue monitoring
the pinned generation until the independent operator stops the service.
"""
import json
import os
import stat
from pathlib import Path
from time import sleep
from uuid import UUID

_CREDENTIAL = Path("/run/credentials/gasha-shadow-observer.service/controller.json")


def run_configured_deadline(params, installation, generation):
    """Open a fresh independent connection and consume the original deadline."""
    import psycopg
    from shadow_observer_retirement import enforce_observer_deadline

    with psycopg.connect(**dict(params, connect_timeout=3), autocommit=True) as db:
        enforce_observer_deadline(db, installation, generation)


def supervise_configured_deadline(params, installation, generation):
    """Keep checking sealed retirement on fresh connections after cutoff.

    Never issue credentials, renew a deadline, or infer durable absence from
    one sample. A failed check escapes to the independent service supervisor.
    """
    import psycopg
    from shadow_observer_retirement import recover_sealed_observer

    run_configured_deadline(params, installation, generation)
    while True:
        sleep(0.25)
        with psycopg.connect(**dict(params, connect_timeout=3), autocommit=True) as db:
            recover_sealed_observer(db, installation, generation)


def _configuration(raw):
    config = json.loads(raw)
    if type(config) is not dict or set(config) != {
        "installation", "generation", "host", "port", "dbname", "user",
    }:
        raise ValueError("invalid controller configuration")
    for name in ("installation", "generation"):
        if type(config[name]) is not str or str(UUID(config[name])) != config[name]:
            raise ValueError("invalid controller identity")
    for name in ("host", "dbname", "user"):
        value = config[name]
        if type(value) is not str or not value or any(c.isspace() for c in value):
            raise ValueError("invalid controller endpoint")
        if "," in value or "\x00" in value or "=" in value:
            raise ValueError("invalid controller endpoint")
    if not config["host"].startswith("/") or "/" in config["dbname"]:
        raise ValueError("local witness socket and database required")
    if type(config["port"]) is not int or not 1 <= config["port"] <= 65535:
        raise ValueError("invalid controller port")
    return config


def main():
    try:
        if os.getuid() != 0 or os.geteuid() != 0:
            raise PermissionError("trusted witness administrator required")
        if any(name.startswith("PG") for name in os.environ):
            raise PermissionError("ambient PostgreSQL configuration rejected")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        with os.fdopen(os.open(_CREDENTIAL, flags), "rb") as file:
            info = os.fstat(file.fileno())
            if (
                not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o077 or not 0 < info.st_size <= 4096
            ):
                raise PermissionError("unsafe controller credential")
            raw = file.read(4097)
            if len(raw) != info.st_size:
                raise PermissionError("controller credential changed")
        config = _configuration(raw)
        installation = config.pop("installation")
        generation = config.pop("generation")
        supervise_configured_deadline(config, installation, generation)
    except Exception:  # noqa: BLE001 - never emit credential or identity details
        raise SystemExit("observer controller failed; retain quarantine") from None
