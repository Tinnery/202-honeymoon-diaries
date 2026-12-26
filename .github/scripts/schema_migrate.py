from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from private_artifact import encrypt_json_artifact, validate_public_key_b64

REPOSITORY = "Tinnery/nooshare"
REQUEST_SCHEMA = "nooshare.schema-migrate.request.v1"
REMOTE = "https://github.com/Tinnery/nooshare.git"
ALLOWED_DATABASES = {"nooshare"}
WAREHOUSE_DDL_SCHEMAS = frozenset({
    "market", "strategy_lab", "backtest", "tong", "ju",
    "iwen", "finance", "capital", "cninfo",
})
# indicators.* is a separately owned schema; it belongs to the database
# boundary but not to Warehouse's DDL authority.
OTHER_OWNER_SCHEMAS = frozenset({"indicators"})
ALLOWED_DATABASE_SCHEMAS = frozenset(
    {"public"} | WAREHOUSE_DDL_SCHEMAS | OTHER_OWNER_SCHEMAS
)
REQUIRED_WAREHOUSE_SCHEMAS = WAREHOUSE_DDL_SCHEMAS

# Fixed, bounded-purpose SELECT inventory for the NooShare target database.
# Large intraday data is checked only over the explicitly reproduced R14 window;
# no unrestricted count is run over the 1.3B-row intraday table.
DATA_AUDIT_QUERIES = {
    "market.listing": "SELECT COUNT(*) AS row_count FROM market.listing",
    "market.daily_bar": (
        "SELECT COUNT(*) AS row_count, MIN(trade_date)::text AS min_trade_date, "
        "MAX(trade_date)::text AS max_trade_date FROM market.daily_bar"
    ),
    "market.daily_bar_hfq": (
        "SELECT COUNT(*) AS row_count, MIN(trade_date)::text AS min_trade_date, "
        "MAX(trade_date)::text AS max_trade_date FROM market.daily_bar_hfq"
    ),
    "market.daily_adjustment_factor": (
        "SELECT COUNT(*) AS row_count, MIN(trade_date)::text AS min_trade_date, "
        "MAX(trade_date)::text AS max_trade_date FROM market.daily_adjustment_factor"
    ),
    "market.intraday_bar.2026-11-23..2026-11-27": (
        "SELECT COUNT(*) AS row_count, MIN(trade_date)::text AS min_trade_date, "
        "MAX(trade_date)::text AS max_trade_date FROM market.intraday_bar "
        "WHERE trade_date BETWEEN DATE '2026-11-23' AND DATE '2026-11-27'"
    ),
    "iwen.limit_up": "SELECT COUNT(*) AS row_count FROM iwen.limit_up",
    "indicators.listing_zscore": (
        "SELECT COUNT(*) AS row_count FROM indicators.listing_zscore"
    ),
    "indicators.change_point_features": (
        "SELECT COUNT(*) AS row_count FROM indicators.change_point_features"
    ),
    "finance.quarterly_report": (
        "SELECT COUNT(*) AS row_count FROM finance.quarterly_report"
    ),
    "finance.balance_sheet": (
        "SELECT COUNT(*) AS row_count FROM finance.balance_sheet"
    ),
    "finance.income_statement": (
        "SELECT COUNT(*) AS row_count FROM finance.income_statement"
    ),
    "finance.cash_flow": "SELECT COUNT(*) AS row_count FROM finance.cash_flow",
    "cninfo.pub_date": "SELECT COUNT(*) AS row_count FROM cninfo.pub_date",
    "tong.g4tic_tick": "SELECT COUNT(*) AS row_count FROM tong.g4tic_tick",
    "tong.g4tic_tick_ingest_manifest": (
        "SELECT COUNT(*) AS row_count FROM tong.g4tic_tick_ingest_manifest"
    ),
}
DATA_AUDIT_EXPECTED_ROWS = {
    "market.listing": 14_605,
    "market.daily_bar": 21_069_064,
    "market.daily_bar_hfq": 21_069_064,
    "market.daily_adjustment_factor": 21_069_064,
    "market.intraday_bar.2026-11-23..2026-11-27": 10_303_062,
    "iwen.limit_up": 42_096,
    "indicators.listing_zscore": 126_414_384,
    "indicators.change_point_features": 14_944_950,
    "finance.quarterly_report": 498_428,
    "finance.balance_sheet": 106,
    # These empty tables are documented source/product gaps, not successful
    # acquisition outputs. Their zero counts are reported explicitly.
    "finance.income_statement": 0,
    "finance.cash_flow": 0,
    "tong.g4tic_tick": 0,
    "tong.g4tic_tick_ingest_manifest": 0,
    "cninfo.pub_date": 77_412,
}


# Exclude PostgreSQL's per-session temporary namespaces from business-schema
# ownership checks. They are implementation details, not persisted NooShare
# modules or Warehouse DDL namespaces.
DATABASE_SCHEMA_INVENTORY_SQL = """
    SELECT nspname FROM pg_namespace
    WHERE nspname NOT IN ('pg_catalog', 'information_schema')
      AND nspname NOT LIKE 'pg_toast%'
      AND nspname NOT LIKE 'pg_temp_%'
"""

DATABASE_RELATION_COUNTS_SQL = """
    SELECT n.nspname, count(*)
    FROM pg_class AS c
    JOIN pg_namespace AS n ON n.oid = c.relnamespace
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
      AND n.nspname NOT LIKE 'pg_toast%'
      AND n.nspname NOT LIKE 'pg_temp_%'
      AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
    GROUP BY n.nspname
"""

def parse_json_env(name: str) -> dict[str, Any]:
    raw = os.environ.get(name, "")
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{name} must contain a JSON object") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{name} must contain a JSON object")
    return value


def parse_infra_config(*, read_only: bool = False) -> dict[str, Any]:
    """Load configuration from TUNNEL_CONFIG and PG_CONFIG secrets.

    Reads two independent JSON secrets:
    - TUNNEL_CONFIG: stunnel_host, stunnel_psk (tunnel configuration)
    - PG_CONFIG: pg_user, pg_db, pg_password (PostgreSQL credentials)

    When read_only=True, PG_CONFIG is replaced by NOOSHARE_RO_PG_CONFIG
    which must define the dedicated nooshare_ro role.
    """
    config: dict[str, str] = {}

    # TUNNEL_CONFIG: tunnel configuration (always required)
    tunnel_config = parse_json_env("TUNNEL_CONFIG")
    if not tunnel_config:
        raise ValueError("TUNNEL_CONFIG secret is required")
    for key in ("stunnel_host", "stunnel_psk"):
        if key not in tunnel_config or not tunnel_config[key]:
            raise ValueError(f"TUNNEL_CONFIG missing required field: {key}")
        config[key] = tunnel_config[key]

    # PostgreSQL credentials
    pg_config_name = "NOOSHARE_RO_PG_CONFIG" if read_only else "PG_CONFIG"
    pg_config = parse_json_env(pg_config_name)
    if not pg_config:
        raise ValueError(f"{pg_config_name} secret is required")

    required = {"pg_db", "pg_user", "pg_password"}
    if not required.issubset(pg_config):
        missing = required - set(pg_config)
        raise ValueError(f"{pg_config_name} missing required fields: {missing}")

    if read_only:
        if pg_config["pg_user"] != "nooshare_ro":
            raise ValueError(
                "NOOSHARE_RO_PG_CONFIG.pg_user must be the dedicated nooshare_ro role"
            )

    for key in required:
        config[key] = pg_config[key]

    if not isinstance(config.get("pg_db"), str) or not config["pg_db"]:
        raise ValueError(f"{pg_config_name} must define a non-empty pg_db")

    return config
    return config


def validate_target_database(target_db: str, confirm_db: str, configured_db: str) -> None:
    if target_db not in ALLOWED_DATABASES:
        raise ValueError("target database is not in this workflow's explicit allowlist")
    if target_db != confirm_db:
        raise ValueError("target_database does not match confirm_database")
    if target_db != configured_db:
        raise ValueError("target_database does not match PG_CONFIG.pg_db")


def validate_request(data: dict[str, Any]) -> dict[str, Any]:
    expected = {
        "schema_version", "operation", "target_database",
        "confirm_database", "source_commit", "diagnostics_public_key_b64",
    }
    if not isinstance(data, dict) or set(data) != expected:
        raise ValueError("migration request keys do not match the fixed schema")
    if data["schema_version"] != REQUEST_SCHEMA:
        raise ValueError("unsupported schema_version")
    if not isinstance(data["operation"], str) or data["operation"] not in {"dry_run", "apply"}:
        raise ValueError("operation must be dry_run or apply")
    if not isinstance(data["source_commit"], str) or not re.fullmatch(r"[0-9a-f]{40}", data["source_commit"]):
        raise ValueError("source_commit must be a full lowercase 40-character SHA")
    for key in ("target_database", "confirm_database"):
        if not isinstance(data[key], str) or not data[key]:
            raise ValueError(f"{key} is required")
    validate_public_key_b64(data["diagnostics_public_key_b64"])
    return data


def parse_issue_body(body: str) -> dict[str, Any]:
    fence = chr(96) * 3
    blocks = re.findall(re.escape(fence) + r"json\s*(.*?)" + re.escape(fence), body or "", re.S | re.I)
    if len(blocks) != 1:
        raise ValueError("Issue body must contain exactly one fenced JSON request")
    try:
        data = json.loads(blocks[0])
    except json.JSONDecodeError as exc:
        raise ValueError("Issue request JSON is invalid") from exc
    return validate_request(data)


def parse_dispatch_request() -> dict[str, Any]:
    dry_run = os.environ.get("DISPATCH_DRY_RUN", "true").lower() == "true"
    apply_live = os.environ.get("DISPATCH_APPLY_LIVE_DDL", "false").lower() == "true"
    if dry_run == apply_live:
        raise ValueError("manual dispatch must select exactly one of dry_run or apply_live_ddl")
    operation = "dry_run" if dry_run else "apply"
    return validate_request({
        "schema_version": REQUEST_SCHEMA,
        "operation": operation,
        "target_database": os.environ.get("DISPATCH_TARGET_DATABASE", ""),
        "confirm_database": os.environ.get("DISPATCH_CONFIRM_DATABASE", ""),
        "source_commit": os.environ.get("DISPATCH_SOURCE_COMMIT", ""),
        "diagnostics_public_key_b64": os.environ.get("DISPATCH_DIAGNOSTICS_PUBLIC_KEY_B64", ""),
    })


def git(args: list[str], env=None, text=True):
    return subprocess.run(
        ["git", *args], env=env, check=True, capture_output=True,
        text=text, timeout=180,
    )


def checkout_source(commit: str) -> dict[str, str | int]:
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        raise ValueError("checkout requires a full immutable source SHA")
    token = os.environ.pop("MATRIX_REPO_READ_TOKEN", "")
    if not token:
        raise RuntimeError("MATRIX_REPO_READ_TOKEN is unavailable")
    base = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "nooshare-schema-migrate"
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
            raise RuntimeError(f"private source fetch failed (git exit {exc.returncode})") from None
        finally:
            child_env.clear()
            auth = ""
            token = ""
        git(["-C", str(root), "checkout", "--quiet", "--detach", "FETCH_HEAD"])
        actual = git(["-C", str(root), "rev-parse", "HEAD"]).stdout.strip()
        if actual != commit:
            raise RuntimeError("fetched source SHA differs from requested SHA")
        tree = git(["-C", str(root), "rev-parse", "HEAD^{tree}"]).stdout.strip()
        if git(["-C", str(root), "remote", "get-url", "origin"]).stdout.strip() != REMOTE:
            raise RuntimeError("Git remote URL contains unexpected credentials or parameters")
        index = git(["-C", str(root), "ls-files", "--stage", "-z"], text=False).stdout
        files = git(["-C", str(root), "ls-files", "-z"], text=False).stdout
        paths = [os.fsdecode(item) for item in files.split(b"\0") if item]
        submodules = [
            os.fsdecode(entry.split(b"\t", 1)[1])
            for entry in index.split(b"\0")
            if entry and entry.split(b"\t", 1)[0].split(b" ", 1)[0] == b"160000"
        ]
        if submodules:
            raise RuntimeError(f"unmaterialized submodules: {submodules}")
        lfs = []
        for name in paths:
            candidate = root / name
            if candidate.is_file():
                with candidate.open("rb") as stream:
                    if stream.read(128).startswith(b"version https://git-lfs.github.com/spec/v1"):
                        lfs.append(name)
        if lfs:
            raise RuntimeError(f"unresolved LFS pointers: {lfs}")
        manifest = {
            "repository": REPOSITORY, "commit": actual, "tree": tree,
            "tracked_file_count": len(paths), "submodules": 0, "lfs_pointers": 0,
        }
        (base / "source-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        output = os.environ.get("GITHUB_OUTPUT")
        if output:
            with open(output, "a", encoding="utf-8") as handle:
                handle.write(f"commit={actual}\ntree={tree}\n")
        print(json.dumps(manifest, indent=2))
        return manifest
    finally:
        os.environ.pop("MATRIX_REPO_READ_TOKEN", None)


def build_database_url(config: dict[str, Any], target_db: str) -> str:
    from sqlalchemy.engine import URL

    url = URL.create(
        "postgresql+psycopg",
        username=str(config["pg_user"]),
        password=str(config["pg_password"]),
        host="127.0.0.1",
        port=15432,
        database=target_db,
    )
    return url.render_as_string(hide_password=False)


def start_stunnel(config: dict[str, Any], work_dir: Path) -> subprocess.Popen:
    required = ("stunnel_host", "stunnel_psk")
    if any(not isinstance(config.get(key), str) or not config[key] for key in required):
        raise ValueError("TUNNEL_CONFIG must define stunnel_host and stunnel_psk")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", config["stunnel_host"]):
        raise ValueError("stunnel_host must be a DNS name or IPv4 address")
    psk_file = work_dir / "psk.txt"
    psk_file.write_text(config["stunnel_psk"] + "\n")
    psk_file.chmod(0o600)
    conf_file = work_dir / "stunnel.conf"
    conf_file.write_text(
        "foreground = yes\npid =\ndebug = 0\nsslVersionMin = TLSv1.2\n\n"
        "[pg]\nclient = yes\naccept = 127.0.0.1:15432\n"
        f"connect = {config['stunnel_host']}:27002\n"
        "sni = pg.noos.com\nciphers = PSK\n"
        f"PSKsecrets = {psk_file}\n"
    )
    conf_file.chmod(0o600)
    process = subprocess.Popen(
        ["stunnel4", str(conf_file)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(30):
        time.sleep(0.5)
        if process.poll() is not None:
            raise RuntimeError("stunnel exited before establishing the listener")
        result = subprocess.run(
            ["ss", "-ltn"], capture_output=True, text=True, check=False
        )
        if "127.0.0.1:15432" in result.stdout:
            return process
    process.terminate()
    raise RuntimeError("stunnel did not start listener on 127.0.0.1:15432")


def validate_live_target_privileges(identity: dict[str, Any]) -> None:
    if not identity.get("can_create"):
        raise RuntimeError("connected role lacks database CREATE privilege required by migrations")
    if not identity.get("can_create_public"):
        raise RuntimeError(
            "connected role lacks CREATE privilege on public schema required by the Alembic ledger"
        )


def live_target_preflight(database_url: str, target_db: str, expected_user: str) -> dict[str, Any]:
    from sqlalchemy import create_engine, text

    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            identity = connection.execute(text("""
                SELECT current_database() AS database_name,
                       current_user AS connected_user,
                       current_setting('server_version') AS server_version,
                       pg_database_size(current_database()) AS database_size_bytes,
                       has_database_privilege(current_user, current_database(), 'CREATE') AS can_create,
                       has_schema_privilege(current_user, 'public', 'CREATE') AS can_create_public
            """)).mappings().one()
            if identity["database_name"] != target_db:
                raise RuntimeError("connected PostgreSQL database differs from requested target")
            if identity["connected_user"] != expected_user:
                raise RuntimeError("connected PostgreSQL role differs from PG_CONFIG.pg_user")
            validate_live_target_privileges(identity)
            schemas = set(connection.execute(text("""
                SELECT nspname FROM pg_namespace
                WHERE nspname NOT IN ('pg_catalog', 'information_schema')
                  AND nspname NOT LIKE 'pg_toast%'
            """)).scalars().all())
            if schemas != {"public"}:
                raise RuntimeError(f"target database has unexpected pre-existing schemas: {sorted(schemas)}")
            relation_count = connection.execute(text("""
                SELECT count(*)
                FROM pg_class AS c
                JOIN pg_namespace AS n ON n.oid = c.relnamespace
                WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
                  AND n.nspname NOT LIKE 'pg_toast%'
                  AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
            """)).scalar_one()
            if relation_count != 0:
                raise RuntimeError(
                    f"target database is not empty: {relation_count} non-system relations found"
                )
            return {
                "database_name": identity["database_name"],
                "connected_user": identity["connected_user"],
                "server_version": identity["server_version"],
                "database_size_bytes": int(identity["database_size_bytes"]),
                "database_create_privilege": bool(identity["can_create"]),
                "public_schema_create_privilege": bool(identity["can_create_public"]),
                "schemas_before": sorted(schemas),
                "relation_count_before": int(relation_count),
            }
    finally:
        engine.dispose()


def validate_disposable_database_url(database_url: str, target_db: str) -> str:
    from sqlalchemy.engine import make_url

    try:
        url = make_url(database_url)
    except Exception as exc:
        raise ValueError("DRY_RUN_DATABASE_URL is not a valid SQLAlchemy URL") from exc
    if url.drivername != "postgresql+psycopg":
        raise ValueError("dry-run database must use the psycopg PostgreSQL driver")
    if url.host not in {"127.0.0.1", "localhost"} or url.port != 5432:
        raise ValueError("dry-run database must be the local disposable PostgreSQL service")
    if url.username != "postgres" or url.password != "postgres":
        raise ValueError("dry-run database must use the fixed disposable-service credentials")
    if url.database != target_db:
        raise ValueError("dry-run database name differs from the requested target")
    return url.render_as_string(hide_password=False)


def run_alembic_migration(database_url: str, target_db: str, monorepo_dir: Path) -> dict[str, Any]:
    env = os.environ.copy()
    env["NOOSHARE_DB_URL"] = database_url
    env["NOOSHARE_DB_CONFIRM_DATABASE"] = target_db
    env["NOOSHARE_DB_APPLY"] = "1"
    for secret_name in (
        "PROPOSAL", "TUNNEL_CONFIG", "PG_CONFIG",
        "MATRIX_REPO_READ_TOKEN", "DB_READER_REQUEST_PRIVATE_KEY",
        "DIAGNOSTICS_PUBLIC_KEY_B64",
    ):
        env.pop(secret_name, None)
    alembic_dir = monorepo_dir / "modules" / "nooshare_db"
    command = [sys.executable, "-m", "alembic", "upgrade", "head"]
    result = subprocess.run(
        command, cwd=str(alembic_dir), env=env,
        capture_output=True, text=True, timeout=900,
    )
    return {
        "success": result.returncode == 0,
        "exit_code": result.returncode,
        "stdout": result.stdout or "",
        "stderr": result.stderr or "",
        "target_database": target_db,
        "command": command,
    }


def dump_disposable_schema(target_db: str) -> str:
    containers = subprocess.run(
        ["docker", "ps", "--format", "{{.ID}}|{{.Image}}"],
        capture_output=True, text=True, check=True, timeout=30,
    )
    postgres_containers = [
        line.split("|", 1)[0]
        for line in containers.stdout.splitlines()
        if len(line.split("|", 1)) == 2
        and line.split("|", 1)[1] == "postgres:18"
    ]
    if len(postgres_containers) != 1:
        raise RuntimeError("expected exactly one PostgreSQL 18 disposable service container")
    result = subprocess.run(
        [
            "docker", "exec", postgres_containers[0],
            "pg_dump", "--schema-only", "--no-owner", "--no-acl",
            "--quote-all-identifiers", "--username", "postgres",
            "--dbname", target_db,
        ],
        capture_output=True, text=True, check=True, timeout=300,
    )
    if not result.stdout.strip():
        raise RuntimeError("PostgreSQL schema dump is empty")
    return result.stdout


def validate_operation_mode(operation: str, dry_run: bool, apply_live: bool) -> None:
    if operation == "dry_run" and (not dry_run or apply_live):
        raise ValueError("dry_run operation requires DRY_RUN=true and APPLY_LIVE_DDL=false")
    if operation == "apply" and (dry_run or not apply_live):
        raise ValueError("apply operation requires DRY_RUN=false and APPLY_LIVE_DDL=true")
    if operation == "verify" and (dry_run or apply_live):
        raise ValueError("verify operation requires DRY_RUN=false and APPLY_LIVE_DDL=false")
    if operation not in {"dry_run", "apply", "verify"}:
        raise ValueError("operation must be dry_run, apply, or verify")


def validate_live_database_identity(
    identity: dict[str, Any], target_db: str, expected_user: str
) -> dict[str, Any]:
    if identity.get("database_name") != target_db:
        raise RuntimeError("connected PostgreSQL database differs from requested target")
    if identity.get("connected_user") != expected_user:
        raise RuntimeError("connected PostgreSQL role differs from PG_CONFIG.pg_user")
    return identity


def live_database_identity_on_connection(
    connection, target_db: str, expected_user: str
) -> dict[str, Any]:
    """Read identity from the caller's existing transaction/connection."""
    from sqlalchemy import text

    identity = connection.execute(text("""
        SELECT current_database() AS database_name,
               current_user AS connected_user,
               current_setting('server_version') AS server_version,
               pg_database_size(current_database()) AS database_size_bytes
    """)).mappings().one()
    checked = validate_live_database_identity(
        dict(identity), target_db, expected_user
    )
    return {
        "database_name": checked["database_name"],
        "connected_user": checked["connected_user"],
        "server_version": checked["server_version"],
        "database_size_bytes": int(checked["database_size_bytes"]),
        "read_only_verification": True,
    }


def live_database_identity(
    database_url: str, target_db: str, expected_user: str
) -> dict[str, Any]:
    """Standalone identity helper retained for unit/manual diagnostics."""
    from sqlalchemy import create_engine

    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            with connection.begin():
                connection.exec_driver_sql("SET TRANSACTION READ ONLY")
                return live_database_identity_on_connection(
                    connection, target_db, expected_user
                )
    finally:
        engine.dispose()


def verify_live_data(connection) -> dict[str, Any]:
    """Run only the version-controlled aggregate SELECT allowlist in a read-only transaction."""
    from sqlalchemy import text

    checks: dict[str, Any] = {}
    for name, query in DATA_AUDIT_QUERIES.items():
        try:
            with connection.begin_nested():
                connection.exec_driver_sql("SET LOCAL statement_timeout = '300000ms'")
                row = connection.execute(text(query)).mappings().one()
                values = dict(row)
                actual = int(values["row_count"])
                expected = DATA_AUDIT_EXPECTED_ROWS[name]
                checks[name] = {
                    **values,
                    "row_count": actual,
                    "expected_row_count": expected,
                    "matches_expected": actual == expected,
                    "query_status": "passed",
                }
        except Exception as exc:
            checks[name] = {
                "expected_row_count": DATA_AUDIT_EXPECTED_ROWS[name],
                "matches_expected": False,
                "query_status": "failed",
                "failure_class": type(exc).__name__,
                "failure_message": str(exc)[:500],
            }
    return {
        "checks": checks,
        "all_expected_counts_match": all(
            item["query_status"] == "passed" and item["matches_expected"]
            for item in checks.values()
        ),
        "read_only": True,
        "query_allowlist_size": len(DATA_AUDIT_QUERIES),
        "scope_note": (
            "Exact COUNT(*) for listed relations; intraday_bar is restricted to "
            "2026-11-23..2026-11-27. Zero rows in finance income_statement/cash_flow "
            "and tong g4tic_tick tables are known source/producer gaps."
        ),
    }


READONLY_ROLE_AUDIT_SQL = """
    SELECT
        current_user AS connected_user,
        r.rolsuper AS is_superuser,
        r.rolcreatedb AS can_create_database,
        r.rolcreaterole AS can_create_role,
        r.rolreplication AS can_replicate,
        r.rolbypassrls AS can_bypass_rls,
        d.datdba = r.oid AS owns_database,
        has_database_privilege(r.oid, d.oid, 'CREATE') AS can_create_in_database,
        EXISTS (
            SELECT 1 FROM pg_namespace n
            WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND n.nspname NOT LIKE 'pg_toast%'
              AND n.nspname NOT LIKE 'pg_temp_%'
              AND (n.nspowner = r.oid
                   OR has_schema_privilege(r.oid, n.oid, 'CREATE'))
        ) AS can_create_schema_objects,
        EXISTS (
            SELECT 1
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND n.nspname NOT LIKE 'pg_toast%'
              AND n.nspname NOT LIKE 'pg_temp_%'
              AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
              AND (
                  c.relowner = r.oid
                  OR has_table_privilege(r.oid, c.oid, 'INSERT')
                  OR has_table_privilege(r.oid, c.oid, 'UPDATE')
                  OR has_table_privilege(r.oid, c.oid, 'DELETE')
                  OR has_table_privilege(r.oid, c.oid, 'TRUNCATE')
                  OR has_table_privilege(r.oid, c.oid, 'REFERENCES')
                  OR has_table_privilege(r.oid, c.oid, 'TRIGGER')
              )
        ) AS can_write_table_data,
        EXISTS (
            SELECT 1 FROM pg_roles w
            WHERE w.rolname IN (
                'pg_write_all_data', 'pg_execute_server_program',
                'pg_write_server_files'
            )
              AND pg_has_role(r.oid, w.oid, 'MEMBER')
        ) AS member_of_privileged_write_role,
        EXISTS (
            SELECT 1
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND n.nspname NOT LIKE 'pg_toast%'
              AND n.nspname NOT LIKE 'pg_temp_%'
              AND c.relkind = 'S'
              AND has_sequence_privilege(r.oid, c.oid, 'USAGE')
        ) AS has_sequence_usage_privilege,
        EXISTS (
            SELECT 1
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND n.nspname NOT LIKE 'pg_toast%'
              AND n.nspname NOT LIKE 'pg_temp_%'
              AND c.relkind = 'S'
              AND has_sequence_privilege(r.oid, c.oid, 'SELECT')
        ) AS has_sequence_select_privilege,
        EXISTS (
            SELECT 1
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND n.nspname NOT LIKE 'pg_toast%'
              AND n.nspname NOT LIKE 'pg_temp_%'
              AND c.relkind = 'S'
              AND has_sequence_privilege(r.oid, c.oid, 'UPDATE')
        ) AS has_sequence_update_privilege
    FROM pg_roles r
    JOIN pg_database d ON d.datname = current_database()
    WHERE r.rolname = current_user
"""


def verify_readonly_role(connection) -> dict[str, Any]:
    """Require the dedicated nooshare_ro identity to remain least-privilege."""
    from sqlalchemy import text

    facts = dict(
        connection.execute(text(READONLY_ROLE_AUDIT_SQL)).mappings().one()
    )
    if facts.get("connected_user") != "nooshare_ro":
        raise RuntimeError("read-only verification did not connect as nooshare_ro")
    forbidden = (
        "is_superuser",
        "can_create_database",
        "can_create_role",
        "can_replicate",
        "can_bypass_rls",
        "owns_database",
        "can_create_in_database",
        "can_create_schema_objects",
        "can_write_table_data",
        "member_of_privileged_write_role",
    )
    elevated = [name for name in forbidden if bool(facts.get(name))]
    if elevated:
        raise RuntimeError(
            "nooshare_ro has privileges incompatible with read-only verification: "
            + ", ".join(elevated)
        )
    return {
        "connected_user": facts["connected_user"],
        "read_only_role_verified": True,
        "forbidden_privileges": [],
        "audited_privileges": {name: bool(facts.get(name)) for name in forbidden},
        # Sequence rights are disclosed separately: they do not imply that
        # table DML or DDL is permitted, and whitelist SELECTs remain valid.
        "sequence_privileges": {
            "usage": bool(facts.get("has_sequence_usage_privilege")),
            "select": bool(facts.get("has_sequence_select_privilege")),
            "update": bool(facts.get("has_sequence_update_privilege")),
        },
    }


def verify_live_migration(connection, monorepo_dir: Path) -> dict[str, Any]:
    """Verify schema, ledger and data through the caller's read-only connection."""
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    from sqlalchemy import text

    alembic_dir = monorepo_dir / "modules" / "nooshare_db"
    heads = set(ScriptDirectory.from_config(Config(str(alembic_dir / "alembic.ini"))).get_heads())
    schemas = set(connection.execute(
        text(DATABASE_SCHEMA_INVENTORY_SQL)
    ).scalars().all())
    unexpected_schemas = schemas - ALLOWED_DATABASE_SCHEMAS
    if unexpected_schemas:
        raise RuntimeError(
            f"database has schemas outside the NooShare module boundary: {sorted(unexpected_schemas)}"
        )
    missing_warehouse_schemas = REQUIRED_WAREHOUSE_SCHEMAS - schemas
    if missing_warehouse_schemas:
        raise RuntimeError(
            f"Warehouse-owned schemas are missing: {sorted(missing_warehouse_schemas)}"
        )
    if not OTHER_OWNER_SCHEMAS.issubset(schemas):
        raise RuntimeError(
            f"separately owned schemas are missing: {sorted(OTHER_OWNER_SCHEMAS - schemas)}"
        )
    relation_counts = dict(connection.execute(
        text(DATABASE_RELATION_COUNTS_SQL)
    ).all())
    versions = set(connection.execute(text(
        "SELECT version_num FROM public.warehouse_alembic_version"
    )).scalars().all())
    ledger_matches_heads = bool(heads) and versions == heads
    data_audit = verify_live_data(connection)
    return {
        "schema_names": sorted(schemas),
        "warehouse_ddl_schemas": sorted(WAREHOUSE_DDL_SCHEMAS),
        "separately_owned_schemas": sorted(OTHER_OWNER_SCHEMAS),
        "relation_counts_by_schema": relation_counts,
        "alembic_heads": sorted(heads),
        "persisted_versions": sorted(versions),
        "ledger_matches_heads": ledger_matches_heads,
        "ledger_pending_revisions": sorted(heads - versions),
        "ledger_unexpected_revisions": sorted(versions - heads),
        "all_schemas_within_expected_monorepo_boundary": True,
        "data_audit": data_audit,
    }

def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else "run"
    if mode == "validate":
        body = os.environ.get("ISSUE_BODY", "")
        request = parse_issue_body(body) if body else parse_dispatch_request()
        output = os.environ.get("GITHUB_OUTPUT")
        if output:
            with open(output, "a", encoding="utf-8") as handle:
                for key in ("operation", "target_database", "confirm_database", "source_commit", "diagnostics_public_key_b64"):
                    handle.write(f"{key}={request[key]}\n")
        print(json.dumps({
            "operation": request["operation"],
            "target_database": request["target_database"],
            "source_commit": request["source_commit"],
            "diagnostic_public_key_present": True,
        }, indent=2))
        return
    if mode == "checkout":
        checkout_source(os.environ.get("SOURCE_COMMIT", ""))
        return
    if mode != "run":
        raise SystemExit("Usage: schema_migrate.py <validate|checkout|run>")

    operation = os.environ.get("OPERATION", "")
    dry_run = os.environ.get("DRY_RUN", "true").lower() == "true"
    apply_live = os.environ.get("APPLY_LIVE_DDL", "false").lower() == "true"
    try:
        validate_operation_mode(operation, dry_run, apply_live)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None

    private_key = os.environ.get("DIAGNOSTICS_PUBLIC_KEY_B64", "")
    config = parse_infra_config(read_only=(operation == "verify"))
    target_db = os.environ.get("TARGET_DATABASE", "")
    confirm_db = os.environ.get("CONFIRM_DATABASE", "")
    validate_target_database(target_db, confirm_db, str(config["pg_db"]))
    if not isinstance(config.get("pg_user"), str) or not config["pg_user"]:
        raise SystemExit("PG_CONFIG must define pg_user")
    if not isinstance(config.get("pg_password"), str) or not config["pg_password"]:
        raise SystemExit("PG_CONFIG must define pg_password")
    source_manifest_path = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "nooshare-schema-migrate" / "source-manifest.json"
    if not source_manifest_path.is_file():
        raise SystemExit("fixed-SHA source manifest is missing")
    source_manifest = json.loads(source_manifest_path.read_text())
    if source_manifest.get("commit") != os.environ.get("SOURCE_COMMIT"):
        raise SystemExit("source manifest commit differs from requested SHA")

    monorepo_dir = Path(os.environ.get(
        "MONOREPO_DIR", "/tmp/nooshare-schema-migrate/nooshare"
    ))
    result: dict[str, Any] = {
        "schema_version": "nooshare.schema-migrate.result.v1",
        "operation": operation,
        "source": source_manifest,
        "target_database": target_db,
    }
    stunnel_process = None
    with tempfile.TemporaryDirectory(prefix="schema-migrate-") as tmpdir:
        try:
            if dry_run:
                database_url = validate_disposable_database_url(
                    os.environ.get("DRY_RUN_DATABASE_URL", ""), target_db
                )
                result["execution_target"] = "GitHub Actions disposable PostgreSQL 18"
                result["preflight"] = live_target_preflight(
                    database_url, target_db, "postgres"
                )
            else:
                stunnel_process = start_stunnel(config, Path(tmpdir))
                database_url = build_database_url(config, target_db)
                result["execution_target"] = "authorized standalone Pro trial database"

            if operation == "verify":
                from sqlalchemy import create_engine

                engine = create_engine(database_url, pool_pre_ping=True)
                try:
                    with engine.connect() as connection:
                        with connection.begin():
                            # Identity, schema, ledger and data checks share one
                            # server-side read-only transaction and one tunnel session.
                            connection.exec_driver_sql("SET TRANSACTION READ ONLY")
                            connection.exec_driver_sql(
                                "SET LOCAL statement_timeout = '300000ms'"
                            )
                            result["readonly_role"] = verify_readonly_role(connection)
                            result["identity"] = live_database_identity_on_connection(
                                connection, target_db, config["pg_user"]
                            )
                            result["verification"] = verify_live_migration(
                                connection, monorepo_dir
                            )
                            result["success"] = (
                                result["verification"]["ledger_matches_heads"]
                                and result["verification"]["data_audit"]["all_expected_counts_match"]
                            )
                finally:
                    engine.dispose()
            else:
                if not dry_run:
                    result["preflight"] = live_target_preflight(
                        database_url, target_db, config["pg_user"]
                    )
                migration = run_alembic_migration(database_url, target_db, monorepo_dir)
                result["migration"] = migration
                if not migration["success"]:
                    result["success"] = False
                else:
                    result["postflight"] = verify_live_migration(database_url, monorepo_dir)
                    if dry_run:
                        schema_dump = dump_disposable_schema(target_db)
                        result["schema_dump_sql"] = schema_dump
                        result["schema_dump_sha256"] = hashlib.sha256(
                            schema_dump.encode("utf-8")
                        ).hexdigest()
                    result["success"] = True
        except Exception as exc:
            result["success"] = False
            result["failure"] = {
                "exception_class": type(exc).__name__,
                "message": str(exc),
            }
        finally:
            if stunnel_process is not None:
                stunnel_process.terminate()
                try:
                    stunnel_process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    stunnel_process.kill()

    output = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "schema-migration" / "migration-result.enc.json"
    try:
        encrypted = encrypt_json_artifact(result, private_key, output)
    except Exception as exc:
        print(f"ERROR: encrypted migration evidence could not be written ({type(exc).__name__})")
        raise SystemExit(1) from None
    print(json.dumps({
        "success": result["success"],
        "operation": operation,
        "target_database": target_db,
        "source_commit": source_manifest["commit"],
        "source_tree": source_manifest["tree"],
        "encrypted_artifact_sha256": encrypted["sha256"],
    }, indent=2))
    if not result["success"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
