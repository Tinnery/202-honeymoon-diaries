from __future__ import annotations

import base64
import json
import os
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy.engine import make_url

import schema_migrate as migration


def pubkey_b64():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(pem).decode("ascii")


PUB = pubkey_b64()


def test_config_overrides_are_scoped(monkeypatch):
    monkeypatch.setenv("PROPOSAL", json.dumps({
        "pg_db": "old", "pg_user": "old-user", "pg_password": "old-pass",
        "stunnel_host": "old-host", "stunnel_psk": "old-psk", "extra": "keep",
    }))
    monkeypatch.setenv("TUNNEL_CONFIG", json.dumps({
        "stunnel_host": "new-host", "stunnel_psk": "new-psk", "unexpected": "ignore",
    }))
    monkeypatch.setenv("PG_CONFIG", json.dumps({
        "pg_db": "nooshare", "pg_user": "new-user", "pg_password": "new-pass",
        "unexpected": "ignore",
    }))
    result = migration.parse_infra_config()
    assert result == {
        "pg_db": "nooshare", "pg_user": "new-user", "pg_password": "new-pass",
        "stunnel_host": "new-host", "stunnel_psk": "new-psk", "extra": "keep",
    }


@pytest.mark.parametrize("target,confirm,configured", [
    ("nooshare", "nooshare", "nooshare"),
    ("nooshare_dev", "nooshare_dev", "nooshare_dev"),
    ("other", "other", "other"),
    ("nooshare", "wrong", "nooshare"),
    ("nooshare", "nooshare", "wrong"),
])
def test_target_binding_and_allowlist(target, confirm, configured):
    if (target, confirm, configured) == ("nooshare", "nooshare", "nooshare"):
        migration.validate_target_database(target, confirm, configured)
    else:
        with pytest.raises(ValueError):
            migration.validate_target_database(target, confirm, configured)


def test_build_database_url_quotes_special_password_characters():
    url = migration.build_database_url({
        "pg_user": "user@host", "pg_password": "p@ss:/?#% word",
    }, "nooshare")
    parsed = make_url(url)
    assert parsed.username == "user@host"
    assert parsed.password == "p@ss:/?#% word"
    assert parsed.database == "nooshare"
    assert parsed.host == "127.0.0.1"


def test_dispatch_requires_exactly_one_mode(monkeypatch):
    monkeypatch.setenv("DISPATCH_DRY_RUN", "true")
    monkeypatch.setenv("DISPATCH_APPLY_LIVE_DDL", "true")
    with pytest.raises(ValueError):
        migration.parse_dispatch_request()


def test_request_requires_full_sha_and_exact_keys():
    valid = {
        "schema_version": migration.REQUEST_SCHEMA,
        "operation": "dry_run",
        "target_database": "nooshare",
        "confirm_database": "nooshare",
        "source_commit": "a" * 40,
        "diagnostics_public_key_b64": PUB,
    }
    assert migration.validate_request(valid) == valid
    invalid = dict(valid, source_commit="short")
    with pytest.raises(ValueError):
        migration.validate_request(invalid)
    with pytest.raises(ValueError):
        migration.validate_request(dict(valid, arbitrary_command="whoami"))


def test_offline_alembic_command_does_not_open_network(monkeypatch, tmp_path):
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["env"] = kwargs["env"]
        return subprocess.CompletedProcess(command, 0, "CREATE SCHEMA market;\n", "")

    monkeypatch.setattr(migration.subprocess, "run", fake_run)
    result = migration.run_alembic_migration(
        {"pg_user": "u", "pg_password": "p"}, "nooshare", tmp_path, True
    )
    assert captured["command"] == [migration.sys.executable, "-m", "alembic", "upgrade", "--sql", "head"]
    assert "NOOSHARE_DB_APPLY" not in captured["env"]
    assert captured["env"]["NOOSHARE_DB_CONFIRM_DATABASE"] == "nooshare"
    assert result["success"] is True


def test_private_source_checkout_refuses_missing_token(monkeypatch, tmp_path):
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.delenv("MATRIX_REPO_READ_TOKEN", raising=False)
    with pytest.raises(RuntimeError):
        migration.checkout_source("a" * 40)


def test_private_source_checkout_requires_full_sha(monkeypatch):
    monkeypatch.setenv("MATRIX_REPO_READ_TOKEN", "test-token")
    with pytest.raises(ValueError):
        migration.checkout_source("not-a-full-sha")
