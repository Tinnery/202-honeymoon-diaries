#!/usr/bin/env python3
"""PostgreSQL Inventory Probe for 101-marriage-proposals.

Read-only, metadata-first, failure-isolated, sanitized-output probe
that captures the structural composition of Pro PostgreSQL without
exposing raw business records.

Four layers:
  Layer 1 – Database Inventory (version, schemas, extensions) [REQUIRED]
  Layer 2 – Structural Inventory (relations, columns, constraints, indexes) [REQUIRED]
  Layer 3 – Data Statistics (estimated rows, dead tuples, sizes) [OPTIONAL]
  Layer 4 – Sanitized Evidence (versioned JSON snapshot, no raw rows)

Transaction safety:
  - Connection uses autocommit=True
  - Each query runs in its own explicit transaction
  - Failed queries are isolated; subsequent queries unaffected
  - All transactions are READ ONLY
  - statement_timeout and lock_timeout are set

Prohibited operations:
  - INSERT / UPDATE / DELETE
  - DDL (CREATE, ALTER, DROP)
  - VACUUM / ANALYZE
  - Full-table COUNT(*)
  - SELECT * reading business rows
  - Any form of business record sampling
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


QUERY_STATEMENT_TIMEOUT = "30s"
QUERY_LOCK_TIMEOUT = "5s"


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def parse_infra_config(raw: str) -> dict:
    """Parse PROPOSAL JSON secret with independent config override support.
    
    Supports two independent JSON secrets that override PROPOSAL fields:
    - TUNNEL_CONFIG: stunnel_host, stunnel_psk (tunnel configuration)
    - PG_CONFIG: pg_user, pg_db, pg_password (PostgreSQL credentials)
    
    Priority: TUNNEL_CONFIG/PG_CONFIG > PROPOSAL (higher priority overrides)
    """
    try:
        config = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in PROPOSAL: {e}")
    
    # TUNNEL_CONFIG override: check for separate tunnel configuration
    tunnel_config_raw = os.environ.get("TUNNEL_CONFIG", "")
    if tunnel_config_raw:
        try:
            tunnel_config = json.loads(tunnel_config_raw)
            # Override tunnel-related fields if present in TUNNEL_CONFIG
            for key in ("stunnel_host", "stunnel_psk"):
                if key in tunnel_config:
                    config[key] = tunnel_config[key]
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON in TUNNEL_CONFIG: {e}")
    
    # PG_CONFIG override: check for separate PG configuration
    pg_config_raw = os.environ.get("PG_CONFIG", "")
    if pg_config_raw:
        try:
            pg_config = json.loads(pg_config_raw)
            # Override PG-related fields if present in PG_CONFIG
            for key in ("pg_user", "pg_db", "pg_password"):
                if key in pg_config:
                    config[key] = pg_config[key]
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON in PG_CONFIG: {e}")

    required = [
        "stunnel_host", "stunnel_psk",
        "pg_db", "pg_user", "pg_password",
    ]
    missing = [k for k in required if k not in config or not config[k]]
    if missing:
        raise ValueError(f"Missing required fields: {missing}")

    return config


def start_stunnel(config: dict, work_dir: Path) -> subprocess.Popen:
    """Start stunnel client for PostgreSQL connection."""
    psk_file = work_dir / "psk.txt"
    psk_file.write_text(config["stunnel_psk"] + "\n")
    psk_file.chmod(0o600)

    conf_file = work_dir / "stunnel.conf"
    conf_file.write_text(f"""\
foreground = yes
pid =
debug = 0
sslVersionMin = TLSv1.2

[pg]
client = yes
accept = 127.0.0.1:15432
connect = {config["stunnel_host"]}:27002
sni = pg.noos.com
ciphers = PSK
PSKsecrets = {psk_file}
""")
    conf_file.chmod(0o600)

    proc = subprocess.Popen(
        ["stunnel4", str(conf_file)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    for _ in range(30):
        time.sleep(0.5)
        try:
            result = subprocess.run(
                ["ss", "-ltn"],
                capture_output=True,
                text=True,
                check=False,
            )
            if "127.0.0.1:15432" in result.stdout:
                return proc
        except Exception:
            pass

    proc.terminate()
    raise RuntimeError("stunnel did not start listener on 127.0.0.1:15432")


# ---------------------------------------------------------------------------
# Status tracking
# ---------------------------------------------------------------------------

@dataclass
class CollectionItem:
    """Track status of a single collection query."""
    name: str
    required: bool
    completed: bool = False
    row_count: int = 0
    error: dict[str, Any] | None = None


@dataclass
class LayerStatus:
    """Track status of each inventory layer."""
    name: str
    status: str = "PASS"  # PASS | PARTIAL | FAIL | UNAVAILABLE
    items: list[CollectionItem] = field(default_factory=list)

    def add_item(self, name: str, required: bool) -> CollectionItem:
        item = CollectionItem(name=name, required=required)
        self.items.append(item)
        return item

    def record_success(self, item: CollectionItem, row_count: int) -> None:
        """Record a successful query completion."""
        item.completed = True
        item.row_count = row_count

    def record_error(self, item: CollectionItem, sqlstate: str | None, 
                     exception_class: str) -> None:
        """Record a query failure with sanitized error info."""
        item.completed = False
        item.error = {
            "sqlstate": sqlstate,
            "exception_class": exception_class,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        # Update layer status
        if item.required:
            self.status = "FAIL"
        elif self.status == "PASS":
            self.status = "PARTIAL"

    @property
    def items_total(self) -> int:
        return len(self.items)

    @property
    def items_collected(self) -> int:
        return sum(1 for item in self.items if item.completed)

    @property
    def errors(self) -> list[dict[str, Any]]:
        return [item.error for item in self.items if item.error]


# Required collection manifest
REQUIRED_COLLECTION = {
    "database_inventory": ["database_info", "schemas"],
    "structural_inventory": ["relations", "columns", "constraints", "indexes"],
}

OPTIONAL_COLLECTION = {
    "database_inventory": ["extensions"],
    "data_statistics": ["table_statistics"],
}


def compute_overall_status(layers: list[LayerStatus]) -> str:
    """Compute overall capture_status from layer statuses.

    Rules:
    - FAIL if any required collection item failed
    - FAIL if database_inventory or structural_inventory layer is FAIL
    - PARTIAL if required structure complete but optional statistics missing
    - PASS only if all required and optional collections complete
    """
    if not layers:
        return "FAIL"

    # Check required collections
    for layer in layers:
        for item in layer.items:
            if item.required and not item.completed:
                return "FAIL"

    # Check layer statuses
    layer_map = {l.name: l for l in layers}
    
    # Required layers must exist and not be FAIL
    for required_layer in ["database_inventory", "structural_inventory"]:
        if required_layer not in layer_map:
            return "FAIL"
        if layer_map[required_layer].status == "FAIL":
            return "FAIL"

    # Check if all collections complete
    all_complete = all(l.status == "PASS" for l in layers)
    if all_complete:
        return "PASS"

    # Any FAIL in optional layers degrades to PARTIAL
    any_fail = any(l.status == "FAIL" for l in layers)
    if any_fail:
        return "PARTIAL"

    # PARTIAL or UNAVAILABLE in any layer
    if any(l.status in ("PARTIAL", "UNAVAILABLE") for l in layers):
        return "PARTIAL"

    return "PASS"


# ---------------------------------------------------------------------------
# Safe query execution
# ---------------------------------------------------------------------------

def execute_query(conn, query: str, layer: LayerStatus, item: CollectionItem) -> list | None:
    """Execute a query in an isolated, read-only transaction.

    Uses autocommit connection with explicit transaction per query.
    On failure, records sanitized error and returns None.
    """
    try:
        # Each query gets its own explicit transaction
        with conn.transaction():
            # Set transaction to read-only with timeouts
            conn.execute("SET TRANSACTION READ ONLY")
            conn.execute(f"SET LOCAL statement_timeout = '{QUERY_STATEMENT_TIMEOUT}'")
            conn.execute(f"SET LOCAL lock_timeout = '{QUERY_LOCK_TIMEOUT}'")
            
            result = conn.execute(query).fetchall()
            layer.record_success(item, len(result))
            return result
    except Exception as exc:
        # Sanitize: only keep sqlstate and exception class name
        sqlstate = getattr(exc, "sqlstate", None)
        exception_class = type(exc).__name__
        layer.record_error(item, sqlstate, exception_class)
        return None


# ---------------------------------------------------------------------------
# Layer 1: Database Inventory [REQUIRED]
# ---------------------------------------------------------------------------

QUERY_DATABASE_INFO = """\
SELECT
    current_database() AS database_name,
    current_user AS connected_user,
    version() AS postgres_version,
    pg_database_size(current_database()) AS database_size_bytes
"""

QUERY_SCHEMAS = """\
SELECT
    n.nspname AS schema_name,
    pg_catalog.pg_get_userbyid(n.nspowner) AS owner
FROM pg_catalog.pg_namespace n
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg_toast%'
  AND n.nspname NOT LIKE 'pg_temp_%'
ORDER BY n.nspname
"""

QUERY_EXTENSIONS = """\
SELECT
    e.extname AS extension_name,
    e.extversion AS version,
    n.nspname AS schema_name
FROM pg_catalog.pg_extension e
JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
ORDER BY e.extname
"""


def collect_database_inventory(conn, layer: LayerStatus) -> dict:
    """Layer 1: database-level metadata."""
    result: dict[str, Any] = {}

    # database_info [REQUIRED]
    db_info_item = layer.add_item("database_info", required=True)
    try:
        with conn.transaction():
            conn.execute("SET TRANSACTION READ ONLY")
            conn.execute(f"SET LOCAL statement_timeout = '{QUERY_STATEMENT_TIMEOUT}'")
            info = conn.execute(QUERY_DATABASE_INFO).fetchone()
            layer.record_success(db_info_item, 1)
            result["database_name"] = info["database_name"]
            result["connected_user"] = info["connected_user"]
            result["postgres_version"] = info["postgres_version"]
            result["database_size_bytes"] = info["database_size_bytes"]
    except Exception as exc:
        sqlstate = getattr(exc, "sqlstate", None)
        layer.record_error(db_info_item, sqlstate, type(exc).__name__)
        return result

    # schemas [REQUIRED]
    schemas_item = layer.add_item("schemas", required=True)
    schemas = execute_query(conn, QUERY_SCHEMAS, layer, schemas_item)
    if schemas is not None:
        result["schemas"] = [dict(r) for r in schemas]
    else:
        result["schemas"] = []

    # extensions [OPTIONAL]
    extensions_item = layer.add_item("extensions", required=False)
    extensions = execute_query(conn, QUERY_EXTENSIONS, layer, extensions_item)
    if extensions is not None:
        result["extensions"] = [dict(r) for r in extensions]
    else:
        result["extensions"] = []

    return result


# ---------------------------------------------------------------------------
# Layer 2: Structural Inventory [REQUIRED]
# ---------------------------------------------------------------------------

QUERY_RELATIONS = """\
SELECT
    n.nspname AS schema_name,
    c.relname AS relation_name,
    CASE c.relkind
        WHEN 'r' THEN 'table'
        WHEN 'p' THEN 'partitioned_table'
        WHEN 'v' THEN 'view'
        WHEN 'm' THEN 'materialized_view'
        WHEN 'f' THEN 'foreign_table'
        WHEN 'S' THEN 'sequence'
        ELSE c.relkind::text
    END AS relation_kind,
    pg_catalog.pg_get_userbyid(c.relowner) AS owner,
    CASE 
        WHEN c.reltuples = -1 THEN NULL
        ELSE c.reltuples::bigint
    END AS planner_row_estimate,
    c.relispartition AS is_partition,
    parent_c.relname AS partition_parent
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_catalog.pg_inherits inh ON inh.inhrelid = c.oid
LEFT JOIN pg_catalog.pg_class parent_c ON parent_c.oid = inh.inhparent
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg_toast%'
  AND n.nspname NOT LIKE 'pg_temp_%'
  AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
ORDER BY n.nspname, c.relname
"""

QUERY_COLUMNS = """\
SELECT
    n.nspname AS schema_name,
    c.relname AS table_name,
    a.attnum AS column_number,
    a.attname AS column_name,
    pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type,
    NOT a.attnotnull AS nullable,
    pg_catalog.pg_get_expr(d.adbin, d.adrelid) AS default_value
FROM pg_catalog.pg_attribute a
JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg_toast%'
  AND n.nspname NOT LIKE 'pg_temp_%'
  AND a.attnum > 0
  AND NOT a.attisdropped
  AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
ORDER BY n.nspname, c.relname, a.attnum
"""

QUERY_CONSTRAINTS = """\
SELECT
    n.nspname AS schema_name,
    c.relname AS table_name,
    con.conname AS constraint_name,
    CASE con.contype
        WHEN 'p' THEN 'primary_key'
        WHEN 'f' THEN 'foreign_key'
        WHEN 'u' THEN 'unique'
        WHEN 'c' THEN 'check'
        WHEN 'x' THEN 'exclusion'
        ELSE con.contype::text
    END AS constraint_type,
    pg_catalog.pg_get_constraintdef(con.oid, true) AS definition,
    con.conislocal AS is_local
FROM pg_catalog.pg_constraint con
JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg_toast%'
  AND n.nspname NOT LIKE 'pg_temp_%'
ORDER BY n.nspname, c.relname, con.conname
"""

QUERY_INDEXES = """\
SELECT
    n.nspname AS schema_name,
    c.relname AS table_name,
    i.relname AS index_name,
    ix.indisunique AS is_unique,
    ix.indisprimary AS is_primary,
    pg_catalog.pg_get_indexdef(ix.indexrelid) AS index_definition,
    pg_relation_size(ix.indexrelid) AS index_bytes
FROM pg_catalog.pg_index ix
JOIN pg_catalog.pg_class c ON c.oid = ix.indrelid
JOIN pg_catalog.pg_class i ON i.oid = ix.indexrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg_toast%'
  AND n.nspname NOT LIKE 'pg_temp_%'
ORDER BY n.nspname, c.relname, i.relname
"""


def collect_structural_inventory(conn, layer: LayerStatus) -> dict:
    """Layer 2: relations, columns, constraints, indexes."""
    result: dict[str, Any] = {}

    # relations [REQUIRED]
    relations_item = layer.add_item("relations", required=True)
    relations = execute_query(conn, QUERY_RELATIONS, layer, relations_item)
    if relations is not None:
        result["relations"] = [dict(r) for r in relations]
    else:
        result["relations"] = []

    # columns [REQUIRED]
    columns_item = layer.add_item("columns", required=True)
    columns = execute_query(conn, QUERY_COLUMNS, layer, columns_item)
    if columns is not None:
        result["columns"] = [dict(r) for r in columns]
    else:
        result["columns"] = []

    # constraints [REQUIRED]
    constraints_item = layer.add_item("constraints", required=True)
    constraints = execute_query(conn, QUERY_CONSTRAINTS, layer, constraints_item)
    if constraints is not None:
        result["constraints"] = [dict(r) for r in constraints]
    else:
        result["constraints"] = []

    # indexes [REQUIRED]
    indexes_item = layer.add_item("indexes", required=True)
    indexes = execute_query(conn, QUERY_INDEXES, layer, indexes_item)
    if indexes is not None:
        result["indexes"] = [dict(r) for r in indexes]
    else:
        result["indexes"] = []

    return result


# ---------------------------------------------------------------------------
# Layer 3: Data Statistics [OPTIONAL]
# ---------------------------------------------------------------------------

QUERY_STATISTICS = """\
SELECT
    n.nspname AS schema_name,
    c.relname AS relation_name,
    CASE c.relkind
        WHEN 'r' THEN 'table'
        WHEN 'p' THEN 'partitioned_table'
        WHEN 'm' THEN 'materialized_view'
        ELSE c.relkind::text
    END AS relation_kind,
    CASE 
        WHEN c.reltuples = -1 THEN NULL
        ELSE c.reltuples::bigint
    END AS planner_row_estimate,
    s.n_live_tup,
    s.n_dead_tup,
    s.n_mod_since_analyze AS mods_since_analyze,
    s.last_analyze,
    s.last_autoanalyze,
    pg_relation_size(c.oid) AS relation_bytes,
    pg_indexes_size(c.oid) AS index_bytes,
    pg_total_relation_size(c.oid) AS total_bytes
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_catalog.pg_stat_user_tables s ON s.relid = c.oid
WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg_toast%'
  AND n.nspname NOT LIKE 'pg_temp_%'
  AND c.relkind IN ('r', 'p', 'm')
ORDER BY n.nspname, c.relname
"""


def collect_data_statistics(conn, layer: LayerStatus) -> dict:
    """Layer 3: estimated row counts, dead tuples, table/index sizes."""
    stats_item = layer.add_item("table_statistics", required=False)
    stats = execute_query(conn, QUERY_STATISTICS, layer, stats_item)

    if stats is not None:
        # Preserve NULL values; mark estimates explicitly
        processed = []
        for row in stats:
            row_dict = dict(row)
            # Mark planner_row_estimate semantics
            if row_dict.get("planner_row_estimate") is None:
                row_dict["planner_row_estimate_unknown"] = True
            # Mark n_live_tup / n_dead_tup NULL semantics
            if row_dict.get("n_live_tup") is None:
                row_dict["n_live_tup_unknown"] = True
            if row_dict.get("n_dead_tup") is None:
                row_dict["n_dead_tup_unknown"] = True
            processed.append(row_dict)
        
        return {
            "table_statistics": processed,
            "status": "PASS",
            "note": "All row counts are estimates from pg_stat_user_tables and pg_class.reltuples",
        }
    else:
        return {
            "table_statistics": [],
            "status": "UNAVAILABLE",
        }


# ---------------------------------------------------------------------------
# Main probe orchestrator
# ---------------------------------------------------------------------------

def connect_probe_database(
    config: dict, *, host: str = "127.0.0.1", port: int = 15432
):
    """Open the probe connection with explicit autocommit transaction control."""
    import psycopg
    from psycopg.rows import dict_row

    conn = psycopg.connect(
        host=host,
        port=port,
        dbname=config["pg_db"],
        user=config["pg_user"],
        password=config["pg_password"],
        connect_timeout=10,
        autocommit=True,
        row_factory=dict_row,
    )
    conn.execute("SET application_name = '101-marriage-proposals-probe'")
    return conn


def probe_postgresql(config: dict, output_dir: Path) -> dict:
    """Run all four inventory layers and write sanitized evidence."""
    conn = connect_probe_database(config)

    layers: list[LayerStatus] = []

    try:
        # Layer 1: Database Inventory
        print("Layer 1: Database Inventory...")
        layer1 = LayerStatus(name="database_inventory")
        db_info = collect_database_inventory(conn, layer1)
        layers.append(layer1)
        print(f"  schemas: {len(db_info.get('schemas', []))}")

        # Layer 2: Structural Inventory
        print("Layer 2: Structural Inventory...")
        layer2 = LayerStatus(name="structural_inventory")
        structural = collect_structural_inventory(conn, layer2)
        layers.append(layer2)
        print(f"  relations: {len(structural.get('relations', []))}")
        print(f"  columns: {len(structural.get('columns', []))}")
        print(f"  constraints: {len(structural.get('constraints', []))}")
        print(f"  indexes: {len(structural.get('indexes', []))}")

        # Layer 3: Data Statistics
        print("Layer 3: Data Statistics...")
        layer3 = LayerStatus(name="data_statistics")
        statistics = collect_data_statistics(conn, layer3)
        layers.append(layer3)
        print(f"  table stats: {len(statistics.get('table_statistics', []))}")

        # Compute overall status
        capture_status = compute_overall_status(layers)

        # Parse PostgreSQL version
        pg_version = db_info.get("postgres_version", "")
        pg_major = pg_version.split()[1] if pg_version else "unknown"
        pg_minor = pg_major.split(".")[0] if pg_major != "unknown" else "unknown"

        # Count tables and views
        relations = structural.get("relations", [])
        table_count = sum(1 for r in relations if r.get("relation_kind") in ("table", "partitioned_table"))
        view_count = sum(1 for r in relations if r.get("relation_kind") in ("view", "materialized_view"))

        # Build manifest
        manifest = {
            "schema_version": "pro-db-inventory.v2",
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "capture_status": capture_status,
            "postgres_major_version": pg_major,
            "postgres_minor_version": pg_minor,
            "schema_count": len(db_info.get("schemas", [])),
            "relation_count": len(relations),
            "table_count": table_count,
            "view_count": view_count,
            "column_count": len(structural.get("columns", [])),
            "constraint_count": len(structural.get("constraints", [])),
            "index_count": len(structural.get("indexes", [])),
            "statistics_status": statistics.get("status"),
            "raw_rows_included": False,
            "layers": [
                {
                    "name": l.name,
                    "status": l.status,
                    "items_total": l.items_total,
                    "items_collected": l.items_collected,
                    "error_count": len(l.errors),
                }
                for l in layers
            ],
        }

        # Write evidence files
        evidence_dir = output_dir
        evidence_dir.mkdir(parents=True, exist_ok=True)

        _write_json(evidence_dir / "manifest.json", manifest)
        _write_json(evidence_dir / "database.json", db_info)
        _write_json(evidence_dir / "relations.json", structural.get("relations", []))
        _write_json(evidence_dir / "columns.json", structural.get("columns", []))
        _write_json(evidence_dir / "constraints.json", structural.get("constraints", []))
        _write_json(evidence_dir / "indexes.json", structural.get("indexes", []))
        _write_json(evidence_dir / "statistics.json", statistics)

        # Diagnostics: sanitized errors only
        diagnostics = {
            "schema_version": "pro-db-inventory-diagnostics.v2",
            "captured_at": manifest["captured_at"],
            "layer_errors": {
                l.name: l.errors for l in layers if l.errors
            },
        }
        _write_json(evidence_dir / "diagnostics.json", diagnostics)

        print(f"\nEvidence written to {evidence_dir}/")
        print(f"Overall status: {capture_status}")

        return {
            "status": capture_status,
            "manifest": manifest,
        }

    finally:
        conn.close()


def _write_json(path: Path, data: Any) -> None:
    """Write JSON with safe serialization for datetime and bytes."""
    path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False, default=_json_default)
    )


def _json_default(obj: Any) -> Any:
    """Serialize datetime and bytes for JSON output."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, bytes):
        return obj.hex()
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    output_dir = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir())) / "pro-evidence"
    output_dir.mkdir(parents=True, exist_ok=True)

    # Load config
    raw_config = os.environ.get("PROPOSAL", "")
    if not raw_config:
        print("ERROR: PROPOSAL environment variable not set")
        sys.exit(2)

    try:
        config = parse_infra_config(raw_config)
    except ValueError as e:
        print(f"ERROR: {e}")
        sys.exit(2)

    # Mask sensitive values
    for key in ["stunnel_psk", "pg_password"]:
        print(f"::add-mask::{config[key]}")

    # Start stunnel and probe
    with tempfile.TemporaryDirectory(prefix="101-proposals-probe-") as tmpdir:
        work_dir = Path(tmpdir)
        stunnel_proc = None

        try:
            print("Starting stunnel tunnel...")
            stunnel_proc = start_stunnel(config, work_dir)
            print("stunnel tunnel established")

            print("Probing PostgreSQL...")
            result = probe_postgresql(config, output_dir)
            print(f"PostgreSQL probe: {result['status']}")

            # Exit code reflects status
            if result["status"] == "FAIL":
                sys.exit(1)
            # PASS and PARTIAL both exit 0

        except Exception as e:
            # Sanitized error: only exception class, no message
            exception_class = type(e).__name__
            print(f"ERROR: {exception_class}")

            # Write sanitized failure diagnostics
            _write_json(output_dir / "diagnostics.json", {
                "schema_version": "pro-db-inventory-diagnostics.v2",
                "captured_at": datetime.now(timezone.utc).isoformat(),
                "fatal_error_class": exception_class,
                "capture_status": "FAIL",
            })
            sys.exit(1)

        finally:
            if stunnel_proc:
                stunnel_proc.terminate()
                try:
                    stunnel_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    stunnel_proc.kill()


if __name__ == "__main__":
    main()
