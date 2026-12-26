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


def test_readonly_config_uses_dedicated_nooshare_role(monkeypatch):
    monkeypatch.setenv("PROPOSAL", json.dumps({
        "pg_db": "nooshare", "pg_user": "writer", "pg_password": "writer-pass",
        "stunnel_host": "host", "stunnel_psk": "psk",
    }))
    monkeypatch.setenv("TUNNEL_CONFIG", json.dumps({
        "stunnel_host": "tunnel-host", "stunnel_psk": "tunnel-psk",
    }))
    monkeypatch.setenv("PG_CONFIG", json.dumps({
        "pg_db": "nooshare", "pg_user": "writer", "pg_password": "writer-pass",
    }))
    monkeypatch.setenv("NOOSHARE_RO_PG_CONFIG", json.dumps({
        "pg_db": "nooshare", "pg_user": "nooshare_ro", "pg_password": "reader-pass",
    }))
    result = migration.parse_infra_config(read_only=True)
    assert result["pg_db"] == "nooshare"
    assert result["pg_user"] == "nooshare_ro"
    assert result["pg_password"] == "reader-pass"
    assert result["stunnel_host"] == "tunnel-host"
    assert result["stunnel_psk"] == "tunnel-psk"


def test_readonly_config_requires_dedicated_secret_and_role(monkeypatch):
    monkeypatch.setenv("PROPOSAL", json.dumps({
        "pg_db": "nooshare", "pg_user": "writer", "pg_password": "writer-pass",
    }))
    monkeypatch.delenv("NOOSHARE_RO_PG_CONFIG", raising=False)
    with pytest.raises(ValueError, match="NOOSHARE_RO_PG_CONFIG"):
        migration.parse_infra_config(read_only=True)

    monkeypatch.setenv("NOOSHARE_RO_PG_CONFIG", json.dumps({
        "pg_db": "nooshare", "pg_user": "writer", "pg_password": "writer-pass",
    }))
    with pytest.raises(ValueError, match="nooshare_ro"):
        migration.parse_infra_config(read_only=True)


def test_verify_readonly_role_rejects_elevated_roles():
    class Result:
        def mappings(self):
            return self
        def one(self):
            return {
                "connected_user": "nooshare_ro",
                "is_superuser": False,
                "can_create_database": False,
                "can_create_role": False,
                "can_replicate": False,
                "can_bypass_rls": False,
                "owns_database": False,
                "can_create_in_database": False,
                "can_create_schema_objects": False,
                "can_write_table_data": True,
                "member_of_privileged_write_role": False,
                "has_sequence_usage_privilege": False,
                "has_sequence_select_privilege": False,
                "has_sequence_update_privilege": False,
            }

    class Connection:
        def execute(self, query):
            assert str(query) == migration.READONLY_ROLE_AUDIT_SQL
            return Result()

    with pytest.raises(RuntimeError, match="can_write_table_data"):
        migration.verify_readonly_role(Connection())


def test_verify_readonly_role_accepts_select_only_role():
    class Result:
        def mappings(self):
            return self
        def one(self):
            return {
                "connected_user": "nooshare_ro",
                "is_superuser": False,
                "can_create_database": False,
                "can_create_role": False,
                "can_replicate": False,
                "can_bypassrls": False,
                "owns_database": False,
                "can_create_in_database": False,
                "can_create_schema_objects": False,
                "can_write_table_data": False,
                "member_of_privileged_write_role": False,
                "has_sequence_usage_privilege": False,
                "has_sequence_select_privilege": False,
                "has_sequence_update_privilege": False,
            }

    class Connection:
        def execute(self, query):
            assert str(query) == migration.READONLY_ROLE_AUDIT_SQL
            return Result()

    result = migration.verify_readonly_role(Connection())
    assert result["connected_user"] == "nooshare_ro"
    assert result["read_only_role_verified"] is True
    assert result["forbidden_privileges"] == []
    assert result["sequence_privileges"] == {
        "usage": False, "select": False, "update": False,
    }
    assert "has_sequence_privilege" in migration.READONLY_ROLE_AUDIT_SQL


def test_verify_readonly_role_reports_sequence_grants_separately():
    class Result:
        def mappings(self):
            return self
        def one(self):
            return {
                "connected_user": "nooshare_ro",
                "is_superuser": False,
                "can_create_database": False,
                "can_create_role": False,
                "can_replicate": False,
                "can_bypassrls": False,
                "owns_database": False,
                "can_create_in_database": False,
                "can_create_schema_objects": False,
                "can_write_table_data": False,
                "member_of_privileged_write_role": False,
                "has_sequence_usage_privilege": True,
                "has_sequence_select_privilege": True,
                "has_sequence_update_privilege": True,
            }

    class Connection:
        def execute(self, query):
            return Result()

    result = migration.verify_readonly_role(Connection())
    assert result["read_only_role_verified"] is True
    assert result["forbidden_privileges"] == []
    assert result["sequence_privileges"] == {
        "usage": True, "select": True, "update": True,
    }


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


def test_dry_run_database_url_is_confined_to_local_disposable_service():
    valid = "postgresql+psycopg://postgres:postgres@127.0.0.1:5432/nooshare"
    assert migration.validate_disposable_database_url(valid, "nooshare") == valid

    invalid_urls = [
        "postgresql+psycopg://postgres:secret@db.example.com:5432/nooshare",
        "postgresql+psycopg://postgres:postgres@127.0.0.1:15432/nooshare",
        "postgresql+psycopg://other:postgres@127.0.0.1:5432/nooshare",
        "postgresql+psycopg://postgres:postgres@127.0.0.1:5432/nooshare_dev",
        "postgresql://postgres:postgres@127.0.0.1:5432/nooshare",
    ]
    for url in invalid_urls:
        with pytest.raises(ValueError):
            migration.validate_disposable_database_url(url, "nooshare")


def test_alembic_rehearsal_uses_project_python_and_explicit_target(monkeypatch, tmp_path):
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["env"] = kwargs["env"]
        return subprocess.CompletedProcess(command, 0, "migration completed", "")

    for key in (
        "PROPOSAL", "TUNNEL_CONFIG", "PG_CONFIG",
        "MATRIX_REPO_READ_TOKEN", "DB_READER_REQUEST_PRIVATE_KEY",
        "DIAGNOSTICS_PUBLIC_KEY_B64",
    ):
        monkeypatch.setenv(key, "private-value")
    monkeypatch.setattr(migration.subprocess, "run", fake_run)
    url = "postgresql+psycopg://postgres:postgres@127.0.0.1:5432/nooshare"
    result = migration.run_alembic_migration(url, "nooshare", tmp_path)

    assert captured["command"] == [
        migration.sys.executable, "-m", "alembic", "upgrade", "head"
    ]
    assert captured["env"]["NOOSHARE_DB_URL"] == url
    assert captured["env"]["NOOSHARE_DB_CONFIRM_DATABASE"] == "nooshare"
    assert captured["env"]["NOOSHARE_DB_APPLY"] == "1"
    assert not any(key in captured["env"] for key in (
        "PROPOSAL", "TUNNEL_CONFIG", "PG_CONFIG", "MATRIX_REPO_READ_TOKEN",
        "DB_READER_REQUEST_PRIVATE_KEY", "DIAGNOSTICS_PUBLIC_KEY_B64",
    ))
    assert result["success"] is True


def test_disposable_schema_dump_uses_postgres_service_container(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if command[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(command, 0, "abc123|postgres:18\n", "")
        return subprocess.CompletedProcess(command, 0, "CREATE SCHEMA market;\n", "")

    monkeypatch.setattr(migration.subprocess, "run", fake_run)
    dump = migration.dump_disposable_schema("nooshare")
    assert "CREATE SCHEMA market" in dump
    assert calls[1][:4] == ["docker", "exec", "abc123", "pg_dump"]
    assert "--schema-only" in calls[1]
    assert "--no-owner" in calls[1]


def test_private_source_checkout_refuses_missing_token(monkeypatch, tmp_path):
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.delenv("MATRIX_REPO_READ_TOKEN", raising=False)
    with pytest.raises(RuntimeError):
        migration.checkout_source("a" * 40)


def test_private_source_checkout_requires_full_sha(monkeypatch):
    monkeypatch.setenv("MATRIX_REPO_READ_TOKEN", "test-token")
    with pytest.raises(ValueError):
        migration.checkout_source("not-a-full-sha")


@pytest.mark.parametrize(
    ("identity", "message"),
    [
        (
            {"can_create": False, "can_create_public": True},
            "database CREATE",
        ),
        (
            {"can_create": True, "can_create_public": False},
            "public schema",
        ),
    ],
)
def test_live_preflight_rejects_missing_create_privileges(identity, message):
    with pytest.raises(RuntimeError, match=message):
        migration.validate_live_target_privileges(identity)


def test_live_preflight_accepts_both_required_create_privileges():
    migration.validate_live_target_privileges(
        {"can_create": True, "can_create_public": True}
    )


@pytest.mark.parametrize(
    ("identity", "target", "user", "message"),
    [
        (
            {"database_name": "other", "connected_user": "nooshare"},
            "nooshare",
            "nooshare",
            "database differs",
        ),
        (
            {"database_name": "nooshare", "connected_user": "postgres"},
            "nooshare",
            "nooshare",
            "role differs",
        ),
    ],
)
def test_readonly_verification_rejects_wrong_database_identity(
    identity, target, user, message
):
    with pytest.raises(RuntimeError, match=message):
        migration.validate_live_database_identity(identity, target, user)


def test_readonly_verification_accepts_exact_database_identity():
    identity = {
        "database_name": "nooshare",
        "connected_user": "nooshare",
        "server_version": "18.1",
        "database_size_bytes": 1000,
    }
    assert migration.validate_live_database_identity(
        identity, "nooshare", "nooshare"
    ) == identity


@pytest.mark.parametrize(
    ("operation", "dry_run", "apply_live"),
    [
        ("dry_run", True, False),
        ("apply", False, True),
        ("verify", False, False),
    ],
)
def test_operation_mode_accepts_explicit_gate_combinations(
    operation, dry_run, apply_live
):
    migration.validate_operation_mode(operation, dry_run, apply_live)


@pytest.mark.parametrize(
    ("operation", "dry_run", "apply_live"),
    [
        ("dry_run", False, False),
        ("dry_run", True, True),
        ("apply", True, True),
        ("apply", False, False),
        ("verify", True, False),
        ("verify", False, True),
        ("unknown", False, False),
    ],
)
def test_operation_mode_rejects_unsafe_combinations(
    operation, dry_run, apply_live
):
    with pytest.raises(ValueError):
        migration.validate_operation_mode(operation, dry_run, apply_live)

def test_nooshare_database_schema_boundary_matches_current_ownership():
    assert migration.WAREHOUSE_DDL_SCHEMAS == frozenset({
        "market", "strategy_lab", "backtest", "tong", "ju",
        "iwen", "finance", "capital", "cninfo",
    })
    assert "indicators" in migration.ALLOWED_DATABASE_SCHEMAS
    assert "indicators" not in migration.WAREHOUSE_DDL_SCHEMAS
    assert migration.REQUIRED_WAREHOUSE_SCHEMAS == migration.WAREHOUSE_DDL_SCHEMAS


def test_database_schema_inventory_excludes_ephemeral_temp_schemas():
    assert "pg_temp_%" in migration.DATABASE_SCHEMA_INVENTORY_SQL
    assert "pg_temp_%" in migration.DATABASE_RELATION_COUNTS_SQL
    assert "pg_toast%" in migration.DATABASE_SCHEMA_INVENTORY_SQL
    assert "pg_toast%" in migration.DATABASE_RELATION_COUNTS_SQL


def test_data_audit_is_a_fixed_select_only_allowlist():
    assert set(migration.DATA_AUDIT_QUERIES) == set(migration.DATA_AUDIT_EXPECTED_ROWS)
    for query in migration.DATA_AUDIT_QUERIES.values():
        normalized = query.strip().upper()
        assert normalized.startswith("SELECT ")
        assert ";" not in normalized
        assert not any(token in normalized for token in (
            " INSERT ", " UPDATE ", " DELETE ", " CREATE ", " ALTER ", " DROP ",
            " TRUNCATE ", " CALL ",
        ))
    assert "WHERE TRADE_DATE BETWEEN DATE '2026-11-23' AND DATE '2026-11-27'" in (
        migration.DATA_AUDIT_QUERIES[
            "market.intraday_bar.2026-11-23..2026-11-27"
        ].upper()
    )


def test_data_audit_reports_exact_counts_and_documented_gaps(monkeypatch):
    from contextlib import nullcontext

    class Result:
        def __init__(self, value):
            self.value = value
        def mappings(self):
            return self
        def one(self):
            return self.value

    class Connection:
        def __init__(self):
            self.queries = []
            self.statements = []
        def begin_nested(self):
            return nullcontext()
        def exec_driver_sql(self, statement):
            self.statements.append(statement)
        def execute(self, query):
            self.queries.append(str(query))
            key = next(
                name for name, sql in migration.DATA_AUDIT_QUERIES.items()
                if sql == str(query)
            )
            expected = migration.DATA_AUDIT_EXPECTED_ROWS[key]
            return Result({"row_count": expected})

    connection = Connection()
    result = migration.verify_live_data(connection)
    assert result["read_only"] is True
    assert result["all_expected_counts_match"] is True
    assert len(result["checks"]) == len(migration.DATA_AUDIT_QUERIES)
    assert all(item["query_status"] == "passed" for item in result["checks"].values())
    assert all("statement_timeout" in statement for statement in connection.statements)
    assert "finance.income_statement" in result["checks"]
    assert result["checks"]["finance.income_statement"]["row_count"] == 0
    assert result["checks"]["finance.cash_flow"]["row_count"] == 0

def test_live_identity_helper_reads_from_existing_connection(monkeypatch):
    class Result:
        def mappings(self):
            return self
        def one(self):
            return {
                "database_name": "nooshare",
                "connected_user": "nooshare",
                "server_version": "18.1",
                "database_size_bytes": 12345,
            }

    class Connection:
        def __init__(self):
            self.queries = []
        def execute(self, query):
            self.queries.append(str(query))
            return Result()

    connection = Connection()
    result = migration.live_database_identity_on_connection(
        connection, "nooshare", "nooshare"
    )
    assert result == {
        "database_name": "nooshare",
        "connected_user": "nooshare",
        "server_version": "18.1",
        "database_size_bytes": 12345,
        "read_only_verification": True,
    }
    assert len(connection.queries) == 1
    assert connection.queries[0].lstrip().upper().startswith("SELECT")
