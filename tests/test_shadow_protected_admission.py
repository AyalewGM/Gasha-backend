"""Protected gateway launch negatives, without activating a runtime."""
import json
import os
import sys
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import pytest


@pytest.fixture
def protected(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    import shadow_protected_admission

    return shadow_protected_admission


@pytest.fixture
def manifest():
    return {
        "installation": str(uuid4()),
        "generation": str(uuid4()),
        "listen_port": 15432,
        "upstream_ip": "192.0.2.1",
        "upstream_port": 5432,
        "source_ip": "192.0.2.2",
        "capacity": 2,
        "journal_device": 1,
        "journal_inode": 2,
        "lifetime_seconds": 60,
        "service_uid": 1001,
        "witness_host": "witness.example.test",
        "witness_ip": "192.0.2.3",
        "witness_port": 5432,
        "witness_database": "witness",
        "witness_login": "gateway",
        "witness_ca_sha256": sha256(b"fixture ca").hexdigest(),
    }


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("capacity", True),
        ("capacity", 33),
        ("listen_port", 0),
        ("lifetime_seconds", 301),
        ("service_uid", 0),
        ("journal_inode", 0),
        ("upstream_ip", "localhost"),
        ("source_ip", "0.0.0.0"),
        ("witness_ip", "192.0.2.1"),
        ("witness_ip", "192.0.2.2"),
        ("witness_ip", "127.0.0.1"),
        ("witness_host", "one.example,two.example"),
        ("witness_login", "gateway other"),
        ("witness_database", "host=other"),
        ("witness_ca_sha256", "0" * 63),
        ("installation", "not-a-uuid"),
        ("generation", None),
    ],
)
def test_manifest_rejects_invalid_route_or_identity(protected, manifest, field, value):
    manifest[field] = value
    with pytest.raises(ValueError):
        protected.AdmissionManifest.parse(json.dumps(manifest).encode())


def test_manifest_is_exact_and_rejects_downgrade(protected, manifest):
    valid = json.dumps(manifest).encode()
    parsed = protected.AdmissionManifest.parse(valid)
    assert parsed.capacity == 2
    assert parsed.witness_ip == "192.0.2.3"
    for malformed in (
        valid[:-1] + b', "capacity": 32}',
        valid[:-1] + b', "witness": false}',
        valid[:-1] + b', "dsn": "host=other"}',
        json.dumps({k: v for k, v in manifest.items() if k != "witness_ip"}).encode(),
    ):
        with pytest.raises(ValueError):
            protected.AdmissionManifest.parse(malformed)


def test_configuration_rejects_untrusted_files(protected, monkeypatch, tmp_path):
    # Substitute the test runner as the authority for this private fixture
    # only; production fixes the authority to root and the directory to /etc.
    monkeypatch.setattr(protected, "_TRUSTED_UID", os.getuid())
    tmp_path.chmod(0o700)
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        protected._directory_is_protected(fd)
        path = tmp_path / "manifest.json"
        path.write_bytes(b"fixture")
        path.chmod(0o600)
        assert protected._read_protected(fd, "manifest.json", 10) == b"fixture"
        path.chmod(0o666)
        with pytest.raises(PermissionError):
            protected._read_protected(fd, "manifest.json", 10)
        path.chmod(0o644)
        with pytest.raises(PermissionError):
            protected._read_protected(fd, "manifest.json", 10, secret=True)
        path.chmod(0o600)
        with pytest.raises(PermissionError):
            protected._read_protected(fd, "manifest.json", 2)
        (tmp_path / "alias").symlink_to(path)
        with pytest.raises(OSError):
            protected._read_protected(fd, "alias", 10)
        os.link(path, tmp_path / "hardlink")
        with pytest.raises(PermissionError):
            protected._read_protected(fd, "manifest.json", 10)
        tmp_path.chmod(0o777)
        with pytest.raises(PermissionError):
            protected._directory_is_protected(fd)
    finally:
        tmp_path.chmod(0o700)
        os.close(fd)


@pytest.fixture
def clean_environment(monkeypatch):
    for key in list(os.environ):
        if key.startswith("PG") or key == "GASHA_PHYSICAL_WITNESS_DSN":
            monkeypatch.delenv(key, raising=False)


@pytest.mark.parametrize("key", ["PGHOSTADDR", "PGSERVICE", "GASHA_PHYSICAL_WITNESS_DSN"])
def test_ambient_connection_configuration_rejected(protected, monkeypatch, key, clean_environment):
    monkeypatch.setenv(key, "unexpected")
    with pytest.raises(PermissionError):
        protected._reject_ambient_configuration()


def test_main_requires_witness_and_exact_service_identity(
    protected, manifest, monkeypatch, clean_environment,
):
    data = json.dumps(manifest).encode()
    files = {
        "manifest.json": data,
        "witness-ca.pem": b"fixture ca",
        "witness-password": b"fixture password",
    }
    captured = []
    witness = object()

    @contextmanager
    def directory():
        yield 7

    @contextmanager
    def connect(config, ca, password):
        assert config == protected.AdmissionManifest.parse(data)
        assert ca == files["witness-ca.pem"] and password == files["witness-password"]
        yield witness

    monkeypatch.setattr(sys, "argv", ["shadow_protected_admission.py"])
    monkeypatch.setattr(protected, "_configuration_directory", directory)
    monkeypatch.setattr(
        protected, "_read_protected", lambda _fd, name, _limit, **_kw: files[name],
    )
    monkeypatch.setattr(protected, "connect_witness", connect)
    monkeypatch.setattr(protected, "run", lambda *a, **kw: captured.append((a, kw)))
    monkeypatch.setattr(os, "getuid", lambda: manifest["service_uid"])
    monkeypatch.setattr(os, "geteuid", lambda: manifest["service_uid"])
    protected.main()
    args, kwargs = captured.pop()
    assert args[:3] == (("127.0.0.1", 15432), ("192.0.2.1", 5432), 2)
    assert kwargs == {"witness": witness}

    monkeypatch.setattr(sys, "argv", ["shadow_protected_admission.py", "--no-witness"])
    with pytest.raises(SystemExit, match="no arguments"):
        protected.main()
    monkeypatch.setattr(sys, "argv", ["shadow_protected_admission.py"])
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(SystemExit, match="rejected"):
        protected.main()
    monkeypatch.setattr(os, "geteuid", lambda: manifest["service_uid"])

    @contextmanager
    def denied(*_args):
        raise PermissionError("unavailable witness")
        yield  # pragma: no cover

    monkeypatch.setattr(protected, "connect_witness", denied)
    with pytest.raises(SystemExit, match="rejected"):
        protected.main()
    assert captured == []
