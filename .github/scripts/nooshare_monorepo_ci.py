from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from private_artifact import encrypt_json_artifact, validate_public_key_b64

REPOSITORY = "Tinnery/nooshare"
SCHEMA = "nooshare.monorepo-ci.request.v2"
PROFILES = {"unit", "quant-db-integration", "full"}
REMOTE = "https://github.com/Tinnery/nooshare.git"
PG_URL = "postgres://postgres:postgres@127.0.0.1:5432/ingestion_test?sslmode=disable"
FINANCE_PG_URL = "postgres://postgres:postgres@127.0.0.1:5432/ingestion_finance_test?sslmode=disable"
PG_ADMIN_URL = "postgres://postgres:postgres@127.0.0.1:5432/postgres?sslmode=disable"
PROJECTS = (
    ("tong", "modules/acquisition/tong/tong-acquisition", ["--extra", "dev"]),
    ("finance", "modules/acquisition/finance", ["--extra", "dev"]),
    ("capital", "modules/acquisition/capital", ["--group", "dev"]),
    ("cninfo", "modules/acquisition/cninfo", ["--group", "dev"]),
)


def validate_body(body):
    fence = chr(96) * 3
    blocks = re.findall(re.escape(fence) + r"json\s*(.*?)" + re.escape(fence), body or "", re.S | re.I)
    if len(blocks) != 1:
        raise ValueError("Issue body must contain exactly one fenced JSON request")
    try:
        data = json.loads(blocks[0])
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON: {exc.msg}") from exc
    keys = {"schema_version", "profile", "repository", "commit", "diagnostic_public_key_b64"}
    if not isinstance(data, dict) or set(data) != keys:
        raise ValueError("Request keys do not match the fixed v2 schema")
    if not isinstance(data["schema_version"], str) or data["schema_version"] != SCHEMA:
        raise ValueError("Unsupported schema_version")
    if not isinstance(data["repository"], str) or data["repository"] != REPOSITORY:
        raise ValueError("Unsupported repository")
    if not isinstance(data["profile"], str) or data["profile"] not in PROFILES:
        raise ValueError("Unsupported profile")
    if not isinstance(data["commit"], str) or not re.fullmatch(r"[0-9a-f]{40}", data["commit"]):
        raise ValueError("commit must be a full lowercase 40-character SHA")
    validate_public_key_b64(data["diagnostic_public_key_b64"])
    return data


def git(args, env=None, text=True):
    return subprocess.run(
        ["git", *args], env=env, check=True, capture_output=True,
        text=text, timeout=120
    )


def checkout(commit):
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        raise ValueError("checkout requires an immutable full SHA")
    token = os.environ.pop("MATRIX_REPO_READ_TOKEN", "")
    if not token:
        raise RuntimeError("MATRIX_REPO_READ_TOKEN is unavailable")
    base = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "nooshare-monorepo-ci"
    root = base / "nooshare"
    base.mkdir(parents=True, exist_ok=False)
    try:
        git(["init", "--quiet", str(root)])
        git(["-C", str(root), "remote", "add", "origin", REMOTE])
        child_env = os.environ.copy()
        auth = base64.b64encode(("x-access-token:" + token).encode()).decode("ascii")
        child_env.update({
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
            "GIT_CONFIG_VALUE_0": "AUTHORIZATION: basic " + auth,
        })
        try:
            git(["-C", str(root), "fetch", "--depth=1", "--no-tags", "origin", commit], env=child_env)
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(
                f"private source fetch failed (git exit {exc.returncode}); "
                "verify the token has Contents: read access"
            ) from None
        finally:
            child_env.clear()
            auth = ""
            token = ""
        git(["-C", str(root), "checkout", "--quiet", "--detach", "FETCH_HEAD"])
        actual = git(["-C", str(root), "rev-parse", "HEAD"]).stdout.strip()
        if actual != commit:
            raise RuntimeError("fetched SHA differs from requested SHA")
        tree = git(["-C", str(root), "rev-parse", "HEAD^{tree}"]).stdout.strip()
        if git(["-C", str(root), "remote", "get-url", "origin"]).stdout.strip() != REMOTE:
            raise RuntimeError("Git remote contains unexpected credentials or URL")
        index = git(["-C", str(root), "ls-files", "--stage", "-z"], text=False).stdout
        files = git(["-C", str(root), "ls-files", "-z"], text=False).stdout
        paths = [os.fsdecode(p) for p in files.split(b"\0") if p]
        submodules = []
        for entry in index.split(b"\0"):
            if entry and entry.split(b"\t", 1)[0].split(b" ", 1)[0] == b"160000":
                submodules.append(os.fsdecode(entry.split(b"\t", 1)[1]))
        if submodules:
            raise RuntimeError(f"unmaterialized submodules: {submodules}")
        lfs = []
        for name in paths:
            p = root / name
            if p.is_file():
                with p.open("rb") as stream:
                    if stream.read(128).startswith(b"version https://git-lfs.github.com/spec/v1"):
                        lfs.append(name)
        if lfs:
            raise RuntimeError(f"unresolved LFS pointers: {lfs}")
        manifest = {
            "repository": REPOSITORY, "commit": actual, "tree": tree,
            "tracked_file_count": len(paths), "submodules": 0, "lfs_pointers": 0,
        }
        (base / "source-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        out = os.environ.get("GITHUB_OUTPUT")
        if out:
            with open(out, "a", encoding="utf-8") as f:
                f.write(f"commit={actual}\ntree={tree}\ntracked_file_count={len(paths)}\n")
        print(json.dumps(manifest, indent=2))
        return manifest
    finally:
        os.environ.pop("MATRIX_REPO_READ_TOKEN", None)


def test_env(profile):
    if profile not in PROFILES:
        raise ValueError("unsupported profile")
    env = os.environ.copy()
    for key in (
        "MATRIX_REPO_READ_TOKEN", "PROPOSAL", "TUNNEL_CONFIG", "PG_CONFIG",
        "DB_READER_REQUEST_PRIVATE_KEY", "RUSTFS_ACCESS_KEY", "RUSTFS_SECRET_KEY",
        "RUSTFS_ACCESS_KEY_ID", "RUSTFS_SECRET_ACCESS_KEY", "RUSTFS_ENDPOINT",
        "INGEST_TEST_DATABASE_URL", "INGEST_LISTING_TEST_ADMIN_DATABASE_URL",
        "INGEST_FINANCE_TEST_DATABASE_URL", "INGEST_REQUIRE_DB_TESTS", "WAREHOUSE_TEST_PG_HOST", "WAREHOUSE_TEST_PG_PORT",
        "WAREHOUSE_TEST_PG_USER", "WAREHOUSE_TEST_PG_PASSWORD",
        "ZSCORE_TEST_DATABASE_URL", "NOOSHARE_DB_URL", "NOOSHARE_DB_APPLY",
        "NOOSHARE_DB_CONFIRM_DATABASE", "warehouse_pg_database",
        "DATABASE_URL", "BACKTEST_REQUIRE_DB", "STRATEGY_REQUIRE_DB",
        "STRATEGY_TEST_DATABASE_DISPOSABLE",
        "PG_HOST", "PG_PORT", "PG_USER", "PG_PASSWORD", "PG_DATABASE", "PG_SSLMODE",
        "PGHOST", "PGPORT", "PGUSER", "PGPASSWORD",
    ):
        env.pop(key, None)
    if profile in {"quant-db-integration", "full"}:
        env.update({
            "INGEST_TEST_DATABASE_URL": PG_URL,
            "INGEST_LISTING_TEST_ADMIN_DATABASE_URL": PG_ADMIN_URL,
            "INGEST_FINANCE_TEST_DATABASE_URL": FINANCE_PG_URL,
            "INGEST_REQUIRE_DB_TESTS": "1",
            "WAREHOUSE_TEST_PG_HOST": "127.0.0.1",
            "WAREHOUSE_TEST_PG_PORT": "5432",
            "WAREHOUSE_TEST_PG_USER": "postgres",
            "WAREHOUSE_TEST_PG_PASSWORD": "postgres",
        })
    if profile == "full":
        env.update({
            "ZSCORE_TEST_DATABASE_URL": "postgresql://postgres:postgres@127.0.0.1:5432/indicators_ci",
            "DATABASE_URL": "postgresql://postgres:postgres@127.0.0.1:5432/backtest_ci",
            "BACKTEST_REQUIRE_DB": "1",
            "STRATEGY_REQUIRE_DB": "1",
            "STRATEGY_TEST_DATABASE_DISPOSABLE": "1",
            # The Strategy Provider API still uses its module-local PG_* config.
            # Bind that adapter to the same allowlisted disposable DB as DATABASE_URL.
            "PG_HOST": "127.0.0.1",
            "PG_PORT": "5432",
            "PG_USER": "postgres",
            "PG_PASSWORD": "postgres",
            "PG_DATABASE": "backtest_ci",
            "PG_SSLMODE": "disable",
            "PGHOST": "127.0.0.1",
            "PGPORT": "5432",
            "PGUSER": "postgres",
            "PGPASSWORD": "postgres",
        })
    return env


def warehouse_migration_env(test_environment, database_name="backtest_ci"):
    """Add the explicit migration gate for one allowlisted disposable PostgreSQL database."""
    if database_name not in {"ingestion_finance_test", "backtest_ci"}:
        raise ValueError("unsupported disposable Warehouse migration database")
    env = test_environment.copy()
    env.update({
        "NOOSHARE_DB_URL": (
            "postgresql+psycopg://postgres:postgres@127.0.0.1:5432/"
            + database_name
        ),
        "NOOSHARE_DB_APPLY": "1",
        "NOOSHARE_DB_CONFIRM_DATABASE": database_name,
        "warehouse_pg_database": database_name,
    })
    return env


def unit_test_env(test_environment):
    """Remove database endpoints and apply gates from pure unit-test processes."""
    env = test_environment.copy()
    for key in (
        "ZSCORE_TEST_DATABASE_URL", "DATABASE_URL", "BACKTEST_REQUIRE_DB",
        "STRATEGY_REQUIRE_DB", "STRATEGY_TEST_DATABASE_DISPOSABLE",
        "PG_HOST", "PG_PORT", "PG_USER", "PG_PASSWORD", "PG_DATABASE", "PG_SSLMODE",
        "PGHOST", "PGPORT", "PGUSER", "PGPASSWORD",
        "WAREHOUSE_TEST_PG_HOST", "WAREHOUSE_TEST_PG_PORT",
        "WAREHOUSE_TEST_PG_USER", "WAREHOUSE_TEST_PG_PASSWORD",
        "INGEST_TEST_DATABASE_URL", "INGEST_LISTING_TEST_ADMIN_DATABASE_URL",
        "INGEST_FINANCE_TEST_DATABASE_URL", "INGEST_REQUIRE_DB_TESTS",
    ):
        env.pop(key, None)
    return env


def counts(command, output):
    if command[:2] == ["go", "test"]:
        return {
            "passed": len(re.findall(r"^--- PASS:", output, re.M)),
            "skipped": len(re.findall(r"^--- SKIP:", output, re.M)),
            "failed": len(re.findall(r"^--- FAIL:", output, re.M)),
        }
    summaries = re.findall(
        r"^\s*(?:=+\s*)?(.*?)\s+in\s+[\d.]+s\s*(?:=+)?\s*$", output, re.M
    )
    if not summaries:
        return {"passed": 0, "skipped": 0, "failed": 0}
    totals = {"passed": 0, "skipped": 0, "failed": 0}
    labels = {
        "passed": "passed", "xpassed": "passed",
        "skipped": "skipped", "xfailed": "skipped",
        "failed": "failed", "error": "failed", "errors": "failed",
    }
    for count, label in re.findall(
        r"\b(\d+)\s+(passed|skipped|failed|xfailed|xpassed|errors?)\b",
        summaries[-1],
    ):
        totals[labels[label]] += int(count)
    return totals


ALLOWED_DISPOSABLE_DATABASES = frozenset({
    "ingestion_finance_test", "indicators_ci", "backtest_ci",
})


def ensure_disposable_database(connection, database_name: str) -> None:
    """Create one allowlisted database on the current ephemeral PostgreSQL service."""
    if database_name not in ALLOWED_DISPOSABLE_DATABASES:
        raise ValueError("unsupported disposable database")
    exists = connection.execute(
        "SELECT 1 FROM pg_database WHERE datname = %s", (database_name,)
    ).fetchone()
    if exists is None:
        # The strict allowlist above makes this identifier interpolation safe.
        connection.execute(f'CREATE DATABASE "{database_name}"')


def prepare_ingestion_finance_database() -> None:
    """Create the isolated database that receives Warehouse migrations for Finance tests."""
    import psycopg

    with psycopg.connect(PG_ADMIN_URL, autocommit=True) as connection:
        ensure_disposable_database(connection, "ingestion_finance_test")


def prepare_full_profile_databases() -> None:
    """Create only the two named databases on this job's disposable PostgreSQL service."""
    import psycopg
    with psycopg.connect(PG_ADMIN_URL, autocommit=True) as connection:
        for name in ("indicators_ci", "backtest_ci"):
            ensure_disposable_database(connection, name)



def integration_junit_report_path(root: Path, report_name: str) -> Path:
    """Return a JUnit path outside the checked-out source tree."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", report_name or ""):
        raise ValueError("report_name must be a simple lowercase identifier")
    source_root = root.resolve()
    report_dir = (
        Path(os.environ.get("RUNNER_TEMP", "/tmp"))
        / "nooshare-monorepo-ci-reports"
    ).resolve()
    if report_dir == source_root or source_root in report_dir.parents:
        raise RuntimeError("JUnit reports must be stored outside the source checkout")
    report_dir.mkdir(parents=True, exist_ok=True)
    return report_dir / f"{report_name}.xml"


def run_full_profile_modules(root, env, step, skipped):
    """Run Indicators, Strategy and Backtest on the monorepo's local packages."""
    unit_env = unit_test_env(env)
    backtest_report = integration_junit_report_path(root, "backtest-postgres-integration")
    strategy_report = integration_junit_report_path(root, "strategy-backtest-integration")

    indicators = root / "modules/indicators"

    if step(
        "Indicators dependency lock",
        ["uv", "sync", "--frozen", "--extra", "dev"],
        indicators,
        run_env=unit_env,
    ):
        step(
            "Indicators Python tests",
            ["uv", "run", "--frozen", "pytest", "-q"],
            indicators,
            run_env=unit_env,
        )
    else:
        skipped("Indicators Python tests", "dependency installation failed")

    go = indicators / "compute/indicators"
    step("Indicators Go build", ["go", "build", "./..."], go, run_env=unit_env)
    step(
        "Indicators Go unit tests",
        ["go", "test", "./...", "-count=1", "-v"],
        go,
        run_env=unit_env,
    )
    step(
        "Indicators PostgreSQL Producer integration",
        [
            "go", "test", "./...", "-run",
            "TestZscoreProducerAgainstDisposablePostgres", "-count=1", "-v",
        ],
        go,
        run_env=env,
    )

    # Install local distributions in dependency order. This prevents pip
    # from resolving the private/local Backtest package from an external index.
    install_steps = (
        ("Install local Indicators distribution", "./modules/indicators"),
        ("Install local nooshare_db distribution", "./modules/nooshare_db"),
        ("Install local Backtest distribution", "./modules/backtest[dev]"),
        ("Install local Strategy distribution", "./modules/strategy[dev]"),
    )
    installed = True
    for name, argument in install_steps:
        if not step(
            name,
            [sys.executable, "-m", "pip", "install", "--quiet", "-e", argument],
            root,
            run_env=unit_env,
        ):
            installed = False
            break
    if not installed:
        for name in (
            "Strategy dependency lock",
            "Strategy unit and contract tests",
            "Backtest unit and contract tests",
            "Warehouse disposable PostgreSQL migration",
            "Backtest PostgreSQL integration",
            "Backtest integration no-skip assertion",
            "Strategy-to-Backtest PostgreSQL integration",
            "Strategy integration no-skip assertion",
        ):
            skipped(name, "local Python distribution installation failed")
        return

    strategy = root / "modules/strategy"
    if step(
        "Strategy dependency lock",
        ["uv", "sync", "--frozen", "--extra", "dev"],
        strategy,
        run_env=unit_env,
    ):
        step(
            "Strategy unit and contract tests",
            [
                "uv", "run", "--frozen", "pytest", "tests/", "-v",
                "--ignore=tests/integration",
                "--ignore=tests/contract/test_provider_api.py",
            ],
            strategy,
            run_env=unit_env,
        )
    else:
        skipped("Strategy unit and contract tests", "dependency installation failed")

    backtest = root / "modules/backtest"
    step(
        "Backtest unit and contract tests",
        [sys.executable, "-m", "pytest", "tests/", "-v"],
        backtest,
        run_env=unit_env,
    )

    db = root / "modules/nooshare_db"
    migration_ok = step(
        "Warehouse disposable PostgreSQL migration",
        ["uv", "run", "python", "-m", "alembic", "upgrade", "head"],
        db,
        run_env=warehouse_migration_env(env),
    )
    if not migration_ok:
        for name in (
            "Backtest PostgreSQL integration",
            "Backtest integration no-skip assertion",
            "Strategy-to-Backtest PostgreSQL integration",
            "Strategy integration no-skip assertion",
        ):
            skipped(name, "Warehouse disposable migration failed")
        return

    backtest_db_ok = step(
        "Backtest PostgreSQL integration",
        [
            sys.executable, "-m", "pytest", "tests/integration",
            "--ignore=tests/integration/test_cross_repo_integration.py",
            "-v", f"--junitxml={backtest_report}",
        ],
        backtest,
        run_env=env,
    )
    if backtest_db_ok:
        step(
            "Backtest integration no-skip assertion",
            [
                sys.executable, "-c",
                "import sys,xml.etree.ElementTree as E; "
                "r=E.parse(sys.argv[1]).getroot(); "
                "s=r if r.tag=='testsuite' else r.find('testsuite'); "
                "n=int(s.get('tests',0)); k=int(s.get('skipped',0)); "
                "f=int(s.get('failures',0))+int(s.get('errors',0)); "
                "print(f'tests={n} skipped={k} failures={f}'); "
                "sys.exit(1 if n==0 or k or f else 0)",
                str(backtest_report),
            ],
            backtest,
            run_env=env,
        )
    else:
        skipped("Backtest integration no-skip assertion", "pytest command failed")

    strategy_db_ok = step(
        "Strategy-to-Backtest PostgreSQL integration",
        [
            sys.executable, "-m", "pytest",
            "tests/integration",
            "tests/infrastructure/test_universe_dataset_persistence.py",
            "tests/contract/test_provider_api.py",
            "-v", f"--junitxml={strategy_report}",
        ],
        strategy,
        run_env=env,
    )
    if strategy_db_ok:
        step(
            "Strategy integration no-skip assertion",
            [
                sys.executable, "-c",
                "import sys,xml.etree.ElementTree as E; "
                "r=E.parse(sys.argv[1]).getroot(); "
                "s=r if r.tag=='testsuite' else r.find('testsuite'); "
                "n=int(s.get('tests',0)); k=int(s.get('skipped',0)); "
                "f=int(s.get('failures',0))+int(s.get('errors',0)); "
                "print(f'tests={n} skipped={k} failures={f}'); "
                "sys.exit(1 if n==0 or k or f else 0)",
                str(strategy_report),
            ],
            strategy,
            run_env=env,
        )
    else:
        skipped("Strategy integration no-skip assertion", "pytest command failed")


def run_profile(profile, commit):
    if profile not in PROFILES:
        raise ValueError("unsupported profile")
    base = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "nooshare-monorepo-ci"
    root = base / "nooshare"
    if not root.is_dir() or git(["-C", str(root), "rev-parse", "HEAD"]).stdout.strip() != commit:
        raise RuntimeError("fixed-SHA source checkout missing or mismatched")
    env, rows, private_failures = test_env(profile), [], []

    def step(name, command, cwd, run_env=None):
        started = time.monotonic()
        try:
            result = subprocess.run(
                command, cwd=cwd, env=run_env or env, capture_output=True, text=True, timeout=1200
            )
            output = (result.stdout or "") + (result.stderr or "")
            item = {
                "name": name, "status": "passed" if result.returncode == 0 else "failed",
                "exit_code": result.returncode, "seconds": round(time.monotonic()-started, 2),
                **counts(command, output),
            }
            rows.append(item)
            if result.returncode != 0:
                private_failures.append({
                    "name": name, "command": command, "exit_code": result.returncode,
                    "stdout": result.stdout or "", "stderr": result.stderr or "",
                })
            print("\n=== " + name + ": " + item["status"] + " ===")
            return result.returncode == 0
        except subprocess.TimeoutExpired as exc:
            rows.append({
                "name": name, "status": "failed", "exit_code": -1,
                "seconds": round(time.monotonic()-started, 2),
                "passed": 0, "skipped": 0, "failed": 1,
            })
            private_failures.append({
                "name": name, "command": command, "exit_code": -1,
                "stdout": exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
                "stderr": exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or ""),
                "timed_out": True,
            })
            return False

    def skipped(name, reason):
        rows.append({
            "name": name, "status": "skipped", "reason": reason,
            "exit_code": None, "seconds": 0, "passed": 0, "skipped": 0, "failed": 0,
        })

    for label, rel, extra in PROJECTS:
        cwd = root / rel
        if step("Acquisition/" + label + " dependency lock", ["uv", "sync", "--frozen", *extra], cwd):
            step("Acquisition/" + label + " tests", ["uv", "run", "--frozen", "pytest", "-q"], cwd)
        else:
            skipped("Acquisition/" + label + " tests", "dependency installation failed")

    db = root / "modules/nooshare_db"
    locked = step("nooshare_db dependency lock", ["uv", "sync", "--extra", "dev", "--locked"], db)
    if locked:
        db_test_env = env.copy()
        for key in ("DATABASE_URL", "BACKTEST_REQUIRE_DB", "STRATEGY_REQUIRE_DB", "PGHOST",
                    "PGPORT", "PGUSER", "PGPASSWORD", "ZSCORE_TEST_DATABASE_URL"):
            db_test_env.pop(key, None)
        step("nooshare_db tests", ["uv", "run", "pytest", "-q"], db, run_env=db_test_env)
        if profile == "full":
            step("nooshare_db build", ["uv", "build"], db)
    else:
        skipped("nooshare_db tests", "dependency installation failed")
        if profile == "full":
            skipped("nooshare_db build", "dependency installation failed")

    # Finance integration needs Warehouse-owned Finance tables, but the
    # general Ingestion DB intentionally remains unmigrated: JU no-bootstrap
    # tests and market producer fixtures rely on an isolated clean database.
    ingest = root / "modules/ingestion"
    ingest_env = env
    if profile in {"quant-db-integration", "full"}:
        finance_database_ready = False
        if locked:
            provision_started = time.monotonic()
            try:
                prepare_ingestion_finance_database()
                rows.append({
                    "name": "Provision isolated Ingestion Finance database",
                    "status": "passed", "exit_code": 0,
                    "seconds": round(time.monotonic() - provision_started, 2),
                    "passed": 0, "skipped": 0, "failed": 0,
                })
                print("\n=== Provision isolated Ingestion Finance database: passed ===")
                finance_database_ready = True
            except Exception as exc:  # noqa: BLE001 - surfaced as a failed setup stage
                rows.append({
                    "name": "Provision isolated Ingestion Finance database",
                    "status": "failed", "exit_code": 1,
                    "seconds": round(time.monotonic() - provision_started, 2),
                    "passed": 0, "skipped": 0, "failed": 1,
                })
                private_failures.append({
                    "name": "Provision isolated Ingestion Finance database",
                    "command": ["psycopg", "CREATE DATABASE ingestion_finance_test"],
                    "exit_code": 1, "stdout": "", "stderr": repr(exc),
                })
        else:
            skipped(
                "Provision isolated Ingestion Finance database",
                "nooshare_db dependency lock failed",
            )

        finance_schema_ready = False
        if locked and finance_database_ready:
            finance_schema_ready = step(
                "Ingestion Finance disposable Warehouse migration",
                ["uv", "run", "python", "-m", "alembic", "upgrade", "head"],
                db,
                run_env=warehouse_migration_env(env, "ingestion_finance_test"),
            )
        else:
            skipped(
                "Ingestion Finance disposable Warehouse migration",
                "nooshare_db dependency lock or isolated database provisioning failed",
            )
        if not finance_schema_ready:
            # Preserve the remaining Ingestion DB tests, but report the Finance
            # integration as skipped rather than disguising a missing schema.
            ingest_env = env.copy()
            ingest_env.pop("INGEST_FINANCE_TEST_DATABASE_URL", None)
            ingest_env.pop("INGEST_REQUIRE_DB_TESTS", None)

    step(
        "Ingestion Go tests",
        ["go", "test", "./...", "-count=1", "-v"],
        ingest,
        run_env=ingest_env,
    )
    if profile == "full":
        step("Ingestion go vet", ["go", "vet", "./..."], ingest)

    if profile == "full":
        provision_started = time.monotonic()
        try:
            prepare_full_profile_databases()
            rows.append({
                "name": "Provision full-profile disposable databases",
                "status": "passed", "exit_code": 0,
                "seconds": round(time.monotonic() - provision_started, 2),
                "passed": 0, "skipped": 0, "failed": 0,
            })
            print("\\n=== Provision full-profile disposable databases: passed ===")
            run_full_profile_modules(root, env, step, skipped)
        except Exception as exc:  # noqa: BLE001 - surfaced as a failed test stage
            rows.append({
                "name": "Provision full-profile disposable databases",
                "status": "failed", "exit_code": 1,
                "seconds": round(time.monotonic() - provision_started, 2),
                "passed": 0, "skipped": 0, "failed": 1,
            })
            private_failures.append({
                "name": "Provision full-profile disposable databases",
                "command": ["psycopg", "CREATE DATABASE indicators_ci/backtest_ci"],
                "exit_code": 1, "stdout": "", "stderr": repr(exc),
            })
            for name in (
                "Indicators Python tests", "Indicators Go build",
                "Indicators Go unit tests", "Indicators PostgreSQL Producer integration",
                "Install local Indicators distribution",
                "Install local nooshare_db distribution",
                "Install local Backtest distribution",
                "Install local Strategy distribution",
                "Warehouse disposable PostgreSQL migration",
                "Strategy unit and contract tests", "Backtest unit and contract tests",
                "Backtest PostgreSQL integration", "Backtest integration no-skip assertion",
                "Strategy-to-Backtest PostgreSQL integration",
                "Strategy integration no-skip assertion",
            ):
                skipped(name, "disposable full-profile databases could not be provisioned")

    failed = sum(r["status"] == "failed" for r in rows)
    skipped_commands = sum(r["status"] == "skipped" for r in rows)
    passed_tests = sum(r["passed"] for r in rows)
    skipped_tests = sum(r["skipped"] for r in rows)
    failed_tests = sum(r["failed"] for r in rows)
    manifest = json.loads((base / "source-manifest.json").read_text())
    overall = "failed" if failed or failed_tests else (
        "passed_with_skips" if skipped_commands or skipped_tests else "passed"
    )
    report = [
        f"Repository: {REPOSITORY}", f"Commit: {commit}", f"Profile: {profile}",
        f"Tracked files: {manifest['tracked_file_count']}",
        "Source check: 0 submodules, 0 unresolved LFS pointers",
        f"Commands: {len(rows)-failed-skipped_commands} passed, {skipped_commands} skipped, {failed} failed",
        f"Test markers: {passed_tests} passed, {skipped_tests} skipped, {failed_tests} failed", "",
        "| Command | Status | Passed | Skipped | Failed | Seconds |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    report.extend(
        f"| {r['name']} | {r['status']} | {r['passed']} | {r['skipped']} | {r['failed']} | {r['seconds']} |"
        for r in rows
    )
    report.extend(["", f"Overall: {overall}"])

    if private_failures:
        public_key = os.environ.get("CI_DIAGNOSTIC_PUBLIC_KEY_B64", "")
        if not public_key:
            raise RuntimeError("encrypted diagnostics key is required when a private test fails")
        diagnostic_path = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "nooshare-monorepo-ci-diagnostics" / "diagnostics.enc.json"
        encrypted = encrypt_json_artifact({
            "schema_version": "nooshare.monorepo-ci.diagnostics.v1",
            "repository": REPOSITORY, "commit": commit, "profile": profile,
            "failures": private_failures,
        }, public_key, diagnostic_path)
        report.extend(["", f"Private diagnostics: encrypted artifact SHA-256 {encrypted['sha256']}"])

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("\n## NooShare Monorepo fixed-SHA CI\n\n" + "\n".join(report) + "\n")
    print(json.dumps({
        "repository": REPOSITORY, "commit": commit, "profile": profile,
        "overall": overall, "commands": rows,
    }, indent=2))
    return 1 if failed or failed_tests else 0


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"validate", "checkout", "run"}:
        raise SystemExit("Usage: nooshare_monorepo_ci.py <validate|checkout|run>")
    mode = sys.argv[1]
    if mode == "validate":
        data = validate_body(os.environ.get("ISSUE_BODY", ""))
        path = os.environ.get("GITHUB_OUTPUT")
        if path:
            with open(path, "a", encoding="utf-8") as f:
                f.write(f"profile={data['profile']}\ncommit={data['commit']}\n")
                f.write(f"diagnostic_public_key_b64={data['diagnostic_public_key_b64']}\n")
        print(json.dumps({
            "schema_version": data["schema_version"], "profile": data["profile"],
            "repository": data["repository"], "commit": data["commit"],
            "diagnostic_public_key_present": True,
        }, indent=2))
    elif mode == "checkout":
        checkout(os.environ.get("CI_COMMIT_SHA", ""))
    else:
        raise SystemExit(run_profile(
            os.environ.get("CI_PROFILE", ""), os.environ.get("CI_COMMIT_SHA", "")
        ))


if __name__ == "__main__":
    main()
