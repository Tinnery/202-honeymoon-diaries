from __future__ import annotations

import base64
import os
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import nooshare_monorepo_ci as ci


def public_key_b64():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(pem).decode("ascii")


PUB = public_key_b64()
REQ = {
    "schema_version": ci.SCHEMA,
    "profile": "full",
    "repository": ci.REPOSITORY,
    "commit": "a" * 40,
    "diagnostic_public_key_b64": PUB,
}


def body(data=None):
    fence = chr(96) * 3
    import json
    return fence + "json\n" + json.dumps(data or REQ) + "\n" + fence


def test_valid_request():
    assert ci.validate_body(body()) == REQ


@pytest.mark.parametrize("text", ["", "bad", body()+body(),
    chr(96)*3 + "json\n{bad}\n" + chr(96)*3])
def test_bad_request_blocks(text):
    with pytest.raises(ValueError):
        ci.validate_body(text)


@pytest.mark.parametrize(("key", "value"), [
    ("profile", "db-integration"), ("profile", ["unit"]), ("repository", "other"),
    ("commit", "short"), ("commit", "A"*40), ("schema_version", "wrong"),
    ("diagnostic_public_key_b64", "bad-key"),
])
def test_invalid_fields(key, value):
    data = dict(REQ)
    data[key] = value
    with pytest.raises(ValueError):
        ci.validate_body(body(data))


def test_extra_field_rejected():
    with pytest.raises(ValueError):
        ci.validate_body(body(dict(REQ, command="shell")))


@pytest.mark.parametrize("profile", ["unit", "quant-db-integration", "full"])
def test_test_env_is_credential_free(profile, monkeypatch):
    for key in ("PROPOSAL", "MATRIX_REPO_READ_TOKEN", "DB_READER_REQUEST_PRIVATE_KEY",
                "WAREHOUSE_TEST_PG_HOST", "WAREHOUSE_TEST_PG_PORT",
                "WAREHOUSE_TEST_PG_USER", "WAREHOUSE_TEST_PG_PASSWORD",
                "PG_HOST", "PG_PORT", "PG_USER", "PG_PASSWORD", "PG_DATABASE", "PG_SSLMODE"):
        monkeypatch.setenv(key, "inherited-shared-value")
    monkeypatch.setenv("INGEST_TEST_DATABASE_URL", "postgres://shared.invalid/shared")
    monkeypatch.setenv("INGEST_FINANCE_TEST_DATABASE_URL", "postgres://shared.invalid/finance")
    env = ci.test_env(profile)
    assert not any(k in env for k in (
        "PROPOSAL", "MATRIX_REPO_READ_TOKEN", "DB_READER_REQUEST_PRIVATE_KEY"
    ))
    if profile == "unit":
        assert "STRATEGY_TEST_DATABASE_DISPOSABLE" not in env
        assert not any(key in env for key in ("PG_HOST", "PG_PORT", "PG_USER", "PG_PASSWORD", "PG_DATABASE", "PG_SSLMODE"))
        assert "INGEST_TEST_DATABASE_URL" not in env
        assert "INGEST_FINANCE_TEST_DATABASE_URL" not in env
        assert "INGEST_REQUIRE_DB_TESTS" not in env
        assert not any(k in env for k in (
            "WAREHOUSE_TEST_PG_HOST", "WAREHOUSE_TEST_PG_PORT",
            "WAREHOUSE_TEST_PG_USER", "WAREHOUSE_TEST_PG_PASSWORD"
        ))
    else:
        if profile == "full":
            assert env["STRATEGY_TEST_DATABASE_DISPOSABLE"] == "1"
            assert env["PG_HOST"] == "127.0.0.1"
            assert env["PG_PORT"] == "5432"
            assert env["PG_USER"] == "postgres"
            assert env["PG_PASSWORD"] == "postgres"
            assert env["PG_DATABASE"] == "backtest_ci"
            assert env["PG_SSLMODE"] == "disable"
        else:
            assert "STRATEGY_TEST_DATABASE_DISPOSABLE" not in env
            assert not any(key in env for key in ("PG_HOST", "PG_PORT", "PG_USER", "PG_PASSWORD", "PG_DATABASE", "PG_SSLMODE"))
        assert env["INGEST_TEST_DATABASE_URL"] == ci.PG_URL
        assert env["INGEST_LISTING_TEST_ADMIN_DATABASE_URL"] == ci.PG_ADMIN_URL
        assert env["INGEST_FINANCE_TEST_DATABASE_URL"] == ci.FINANCE_PG_URL
        assert env["INGEST_FINANCE_TEST_DATABASE_URL"] != env["INGEST_TEST_DATABASE_URL"]
        assert env["INGEST_REQUIRE_DB_TESTS"] == "1"
        assert env["WAREHOUSE_TEST_PG_HOST"] == "127.0.0.1"
        assert env["WAREHOUSE_TEST_PG_PORT"] == "5432"
        assert env["WAREHOUSE_TEST_PG_USER"] == "postgres"
        assert env["WAREHOUSE_TEST_PG_PASSWORD"] == "postgres"


def test_full_profile_keeps_database_apply_gate_scoped_to_migrations(monkeypatch):
    for key in (
        "ZSCORE_TEST_DATABASE_URL", "NOOSHARE_DB_URL", "NOOSHARE_DB_APPLY",
        "NOOSHARE_DB_CONFIRM_DATABASE", "DATABASE_URL", "BACKTEST_REQUIRE_DB",
        "STRATEGY_REQUIRE_DB", "PGHOST", "PGPORT", "PGUSER", "PGPASSWORD",
        "PROPOSAL", "TUNNEL_CONFIG", "PG_CONFIG", "MATRIX_REPO_READ_TOKEN",
        "RUSTFS_ACCESS_KEY", "RUSTFS_SECRET_KEY",
    ):
        monkeypatch.setenv(key, "inherited-shared-value")
    env = ci.test_env("full")
    assert env["ZSCORE_TEST_DATABASE_URL"].endswith("/indicators_ci")
    assert env["DATABASE_URL"].endswith("/backtest_ci")
    assert env["BACKTEST_REQUIRE_DB"] == "1"
    assert env["STRATEGY_REQUIRE_DB"] == "1"
    assert env["STRATEGY_TEST_DATABASE_DISPOSABLE"] == "1"
    assert env["PGHOST"] == "127.0.0.1"
    assert env["PGPORT"] == "5432"
    assert env["PGUSER"] == "postgres"
    assert env["PGPASSWORD"] == "postgres"
    assert not any(key in env for key in (
        "PROPOSAL", "TUNNEL_CONFIG", "PG_CONFIG", "MATRIX_REPO_READ_TOKEN",
        "RUSTFS_ACCESS_KEY", "RUSTFS_SECRET_KEY", "NOOSHARE_DB_URL",
        "NOOSHARE_DB_APPLY", "NOOSHARE_DB_CONFIRM_DATABASE",
    ))

    migration_env = ci.warehouse_migration_env(env)
    assert migration_env["NOOSHARE_DB_URL"].endswith("/backtest_ci")
    assert migration_env["NOOSHARE_DB_APPLY"] == "1"
    assert migration_env["NOOSHARE_DB_CONFIRM_DATABASE"] == "backtest_ci"
    assert migration_env["warehouse_pg_database"] == "backtest_ci"
    finance_migration_env = ci.warehouse_migration_env(env, "ingestion_finance_test")
    assert finance_migration_env["NOOSHARE_DB_URL"].endswith("/ingestion_finance_test")
    assert finance_migration_env["NOOSHARE_DB_CONFIRM_DATABASE"] == "ingestion_finance_test"
    assert finance_migration_env["warehouse_pg_database"] == "ingestion_finance_test"
    with pytest.raises(ValueError, match="unsupported disposable"):
        ci.warehouse_migration_env(env, "ingestion_test")
    with pytest.raises(ValueError, match="unsupported disposable"):
        ci.warehouse_migration_env(env, "nooshare")
    assert not any(key in migration_env for key in (
        "PROPOSAL", "TUNNEL_CONFIG", "PG_CONFIG", "MATRIX_REPO_READ_TOKEN",
        "RUSTFS_ACCESS_KEY", "RUSTFS_SECRET_KEY",
    ))
    assert not any(key in finance_migration_env for key in (
        "PROPOSAL", "TUNNEL_CONFIG", "PG_CONFIG", "MATRIX_REPO_READ_TOKEN",
        "RUSTFS_ACCESS_KEY", "RUSTFS_SECRET_KEY",
    ))

def test_ensure_disposable_database_creates_only_allowlisted_databases():
    calls = []

    class QueryResult:
        def fetchone(self):
            return None

    class Connection:
        def execute(self, query, params=None):
            calls.append((query, params))
            if query.startswith("SELECT 1 FROM pg_database"):
                assert params == ("ingestion_finance_test",)
                return QueryResult()
            return QueryResult()

    ci.ensure_disposable_database(Connection(), "ingestion_finance_test")
    assert calls == [
        ("SELECT 1 FROM pg_database WHERE datname = %s", ("ingestion_finance_test",)),
        ('CREATE DATABASE "ingestion_finance_test"', None),
    ]

    with pytest.raises(ValueError, match="unsupported disposable"):
        ci.ensure_disposable_database(Connection(), "nooshare")


def test_unknown_profile_rejected():
    with pytest.raises(ValueError):
        ci.test_env("db-integration")


def test_checkout_fetch_token_is_not_in_remote_or_command(tmp_path, monkeypatch):
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("MATRIX_REPO_READ_TOKEN", "temporary-test-token")
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, dict(kwargs.get("env") or {})))
        if args[1] == "init":
            Path(args[-1]).mkdir(parents=True, exist_ok=True)
        if args[1:3] == ["-C", str(tmp_path/"nooshare-monorepo-ci"/"nooshare")]:
            op = args[3]
            if op == "checkout":
                Path(args[2], "README.md").write_text("fixture")
            if op == "rev-parse" and args[-1] == "HEAD":
                return subprocess.CompletedProcess(args, 0, "a"*40+"\n", "")
            if op == "rev-parse" and args[-1] == "HEAD^{tree}":
                return subprocess.CompletedProcess(args, 0, "b"*40+"\n", "")
            if op == "remote":
                return subprocess.CompletedProcess(args, 0, ci.REMOTE+"\n", "")
            if op == "ls-files":
                if "--stage" in args:
                    out = b"100644 " + b"c"*40 + b" 0\tREADME.md\0"
                else:
                    out = b"README.md\0"
                return subprocess.CompletedProcess(args, 0, out, b"")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(ci.subprocess, "run", fake_run)
    result = ci.checkout("a"*40)
    args, fetch_env = next(c for c in calls if "fetch" in c[0])
    assert "temporary-test-token" not in " ".join(args)
    expected = base64.b64encode(b"x-access-token:temporary-test-token").decode()
    assert fetch_env["GIT_CONFIG_VALUE_0"] == "AUTHORIZATION: basic " + expected
    assert result["tracked_file_count"] == 1
    assert "MATRIX_REPO_READ_TOKEN" not in os.environ


def test_invalid_sha_rejected_before_fetch(monkeypatch):
    monkeypatch.setenv("MATRIX_REPO_READ_TOKEN", "test-token")
    with pytest.raises(ValueError):
        ci.checkout("not-sha")


def test_checkout_requires_token(tmp_path, monkeypatch):
    monkeypatch.delenv("MATRIX_REPO_READ_TOKEN", raising=False)
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    with pytest.raises(RuntimeError):
        ci.checkout("a"*40)


def test_go_counts_keep_skip_separate():
    output = "--- PASS: TestA\n--- SKIP: TestB\n"
    assert ci.counts(["go", "test"], output) == {"passed": 1, "skipped": 1, "failed": 0}


def test_pytest_counts():
    output = "5 passed, 1 skipped in 0.42s\n"
    assert ci.counts(["uv", "run", "pytest"], output) == {
        "passed": 5, "skipped": 1, "failed": 0
    }


def test_pytest_counts_ignore_port_in_error_diagnostics():
    output = (
        "psycopg.OperationalError: connection to server at 127.0.0.1, "
        "port 5432 failed: connection refused\n"
        "2 failed, 3 passed, 1 skipped in 0.42s\n"
    )
    assert ci.counts(["uv", "run", "pytest"], output) == {
        "passed": 3, "skipped": 1, "failed": 2
    }


def test_unit_test_env_removes_finance_database_endpoint():
    env = ci.unit_test_env({
        "INGEST_FINANCE_TEST_DATABASE_URL": "postgres://disposable.invalid/db",
        "INGEST_TEST_DATABASE_URL": "postgres://disposable.invalid/db",
        "INGEST_REQUIRE_DB_TESTS": "1",
        "STRATEGY_TEST_DATABASE_DISPOSABLE": "1",
        "PG_HOST": "127.0.0.1",
        "PG_DATABASE": "backtest_ci",
        "PG_PASSWORD": "postgres",
    })
    assert "INGEST_FINANCE_TEST_DATABASE_URL" not in env
    assert "INGEST_TEST_DATABASE_URL" not in env
    assert "INGEST_REQUIRE_DB_TESTS" not in env
    assert "STRATEGY_TEST_DATABASE_DISPOSABLE" not in env
    assert "PG_HOST" not in env
    assert "PG_DATABASE" not in env


def test_full_profile_routes_provider_api_contracts_to_disposable_database(
    tmp_path, monkeypatch
):
    """Provider API DB contracts run only with the explicit backtest_ci disposable DB."""
    runner_temp = tmp_path / "runner-temp"
    checkout = tmp_path / "source" / "nooshare"
    checkout.mkdir(parents=True)
    monkeypatch.setenv("RUNNER_TEMP", str(runner_temp))
    env = {
        "DATABASE_URL": "postgresql://postgres:postgres@127.0.0.1:5432/backtest_ci",
        "STRATEGY_REQUIRE_DB": "1",
        "STRATEGY_TEST_DATABASE_DISPOSABLE": "1",
        "PG_HOST": "127.0.0.1",
        "PG_PORT": "5432",
        "PG_USER": "postgres",
        "PG_PASSWORD": "postgres",
        "PG_DATABASE": "backtest_ci",
        "PG_SSLMODE": "disable",
    }
    calls = []

    def step(name, command, cwd, run_env=None):
        calls.append({
            "name": name,
            "command": command,
            "cwd": cwd,
            "run_env": run_env,
        })
        return True

    skipped = []
    ci.run_full_profile_modules(checkout, env, step, lambda name, reason: skipped.append((name, reason)))

    unit = next(x for x in calls if x["name"] == "Strategy unit and contract tests")
    assert "--ignore=tests/contract/test_provider_api.py" in unit["command"]
    assert "STRATEGY_TEST_DATABASE_DISPOSABLE" not in unit["run_env"]
    assert not any(key in unit["run_env"] for key in ("PG_HOST", "PG_PORT", "PG_USER", "PG_PASSWORD", "PG_DATABASE", "PG_SSLMODE"))
    assert "DATABASE_URL" not in unit["run_env"]

    integration = next(x for x in calls if x["name"] == "Strategy-to-Backtest PostgreSQL integration")
    assert "tests/contract/test_provider_api.py" in integration["command"]
    assert integration["run_env"]["DATABASE_URL"].endswith("/backtest_ci")
    assert integration["run_env"]["STRATEGY_REQUIRE_DB"] == "1"
    assert integration["run_env"]["STRATEGY_TEST_DATABASE_DISPOSABLE"] == "1"
    assert integration["run_env"]["PG_DATABASE"] == "backtest_ci"
    assert integration["run_env"]["PG_PASSWORD"] == "postgres"
    assert skipped == []


def test_integration_junit_report_path_is_outside_checkout(tmp_path, monkeypatch):
    checkout = tmp_path / "source" / "nooshare"
    runner_temp = tmp_path / "runner-temp"
    checkout.mkdir(parents=True)
    monkeypatch.setenv("RUNNER_TEMP", str(runner_temp))
    report = ci.integration_junit_report_path(checkout, "backtest")
    assert report == runner_temp / "nooshare-monorepo-ci-reports" / "backtest.xml"
    assert not report.is_relative_to(checkout)


def test_integration_junit_report_path_rejects_source_tree(tmp_path, monkeypatch):
    checkout = tmp_path / "source" / "nooshare"
    checkout.mkdir(parents=True)
    monkeypatch.setenv("RUNNER_TEMP", str(checkout / ".runtime"))
    with pytest.raises(RuntimeError, match="outside the source checkout"):
        ci.integration_junit_report_path(checkout, "strategy")


def test_integration_junit_report_path_rejects_unsafe_name(tmp_path, monkeypatch):
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path / "runner-temp"))
    with pytest.raises(ValueError):
        ci.integration_junit_report_path(tmp_path / "checkout", "../integration")
