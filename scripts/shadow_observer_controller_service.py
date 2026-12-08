"""Independent witness-host service for one explicitly configured synthetic installation.

Only the trusted witness operator may provision the root-owned immutable
application and systemd credential on a separate witness-administration host.
Use an explicitly configured local socket and dedicated peer-authenticated
admin. No credential issuance, login enablement, admission or capacity release.
A successful retirement sample is not a lifetime guarantee. Continue monitoring
durably discovered generations until the independent operator stops the service.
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


def run_retirement_sweep(params, installation):
    """Discover due work, then isolate each generation on a fresh connection."""
    import psycopg
    from shadow_observer_retirement import (
        discover_retirement_work,
        enforce_observer_deadline,
        recover_sealed_observer,
    )

    with psycopg.connect(**dict(params, connect_timeout=3), autocommit=True) as db:
        pending = discover_retirement_work(db, installation)
    failed = False
    for generation, sealed in pending:
        try:
            with psycopg.connect(**dict(params, connect_timeout=3), autocommit=True) as db:
                if sealed:
                    recover_sealed_observer(db, installation, generation)
                else:
                    enforce_observer_deadline(db, installation, generation)
        except Exception:  # noqa: BLE001 - continue containment for other generations
            failed = True
    if failed:
        raise RuntimeError("observer retirement sweep incomplete; retain quarantine")


def supervise_installation(params, installation):
    """Rediscover durable work; never issue credentials or renew deadlines."""
    while True:
        run_retirement_sweep(params, installation)
        sleep(0.25)


def _configuration(raw):
    config = json.loads(raw)
    if type(config) is not dict or set(config) != {
        "installation", "host", "port", "dbname", "user",
    }:
        raise ValueError("invalid controller configuration")
    installation = config["installation"]
    if type(installation) is not str or str(UUID(installation)) != installation:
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
        supervise_installation(config, installation)
    except Exception:  # noqa: BLE001 - never emit credential or identity details
        raise SystemExit("observer controller failed; retain quarantine") from None
