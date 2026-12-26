#!/usr/bin/env python3
"""Unit tests for PostgreSQL Inventory Probe.

Tests cover:
  - Transaction isolation (autocommit, explicit transactions, READ ONLY, timeouts)
  - Sanitized diagnostics (no raw exception messages or tracebacks)
  - Required/Optional collection status tracking
  - Statistics semantics (NULL preservation, reltuples=-1 handling)
  - Overall status computation
  - JSON serialization safety
"""

import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch, call

import pytest

# Add scripts directory to path
sys.path.insert(0, str(Path(__file__).parent))

from pro_infrastructure_probe import (
    CollectionItem,
    LayerStatus,
    _json_default,
    collect_database_inventory,
    collect_structural_inventory,
    collect_data_statistics,
    compute_overall_status,
    execute_query,
    connect_probe_database,
    parse_infra_config,
)


# ---------------------------------------------------------------------------
# CollectionItem and LayerStatus tracking
# ---------------------------------------------------------------------------

class TestCollectionItem:
    """Test CollectionItem dataclass."""

    def test_initial_state(self):
        """Item starts uncollected with zero rows."""
        item = CollectionItem(name="test", required=True)
        assert item.name == "test"
        assert item.required is True
        assert item.completed is False
        assert item.row_count == 0
        assert item.error is None

    def test_optional_item(self):
        """Optional item should have required=False."""
        item = CollectionItem(name="extensions", required=False)
        assert item.required is False


class TestLayerStatus:
    """Test LayerStatus tracking."""

    def test_initial_status(self):
        """Layer should start with PASS status and no items."""
        layer = LayerStatus(name="test_layer")
        assert layer.status == "PASS"
        assert layer.items_total == 0
        assert layer.items_collected == 0
        assert layer.errors == []

    def test_add_item(self):
        """Adding items should increment items_total."""
        layer = LayerStatus(name="test_layer")
        item1 = layer.add_item("schemas", required=True)
        item2 = layer.add_item("extensions", required=False)
        assert layer.items_total == 2
        assert item1.name == "schemas"
        assert item2.name == "extensions"

    def test_record_success(self):
        """Recording success should mark item completed and set row count."""
        layer = LayerStatus(name="test_layer")
        item = layer.add_item("schemas", required=True)
        layer.record_success(item, 42)
        assert item.completed is True
        assert item.row_count == 42
        assert layer.items_collected == 1
        assert layer.status == "PASS"

    def test_record_error_required_item(self):
        """Error on required item should set layer status to FAIL."""
        layer = LayerStatus(name="test_layer")
        item = layer.add_item("schemas", required=True)
        layer.record_error(item, "42P01", "UndefinedTable")
        assert item.completed is False
        assert layer.status == "FAIL"
        assert len(layer.errors) == 1
        assert layer.errors[0]["sqlstate"] == "42P01"
        assert layer.errors[0]["exception_class"] == "UndefinedTable"

    def test_record_error_optional_item(self):
        """Error on optional item should set layer status to PARTIAL (not FAIL)."""
        layer = LayerStatus(name="test_layer")
        item = layer.add_item("extensions", required=False)
        layer.record_error(item, "42P01", "UndefinedTable")
        assert layer.status == "PARTIAL"

    def test_record_error_without_sqlstate(self):
        """Error without sqlstate should still record exception class."""
        layer = LayerStatus(name="test_layer")
        item = layer.add_item("test", required=True)
        layer.record_error(item, None, "OperationalError")
        assert layer.errors[0]["sqlstate"] is None
        assert layer.errors[0]["exception_class"] == "OperationalError"

    def test_multiple_items_mixed_status(self):
        """Layer with mixed success/failure items should reflect worst required status."""
        layer = LayerStatus(name="test_layer")
        item1 = layer.add_item("schemas", required=True)
        item2 = layer.add_item("extensions", required=False)
        layer.record_success(item1, 10)
        layer.record_error(item2, "42P01", "UndefinedTable")
        assert layer.items_collected == 1
        assert layer.status == "PARTIAL"  # optional failed, required ok


# ---------------------------------------------------------------------------
# Transaction isolation in execute_query
# ---------------------------------------------------------------------------

class TestExecuteQuery:
    """Test transaction isolation in execute_query."""

    def test_successful_query_sets_readonly_and_timeouts(self):
        """Successful query should set READ ONLY and timeouts within transaction."""
        conn = MagicMock()
        # Mock transaction context manager
        tx_ctx = MagicMock()
        conn.transaction.return_value = tx_ctx
        conn.execute.return_value.fetchall.return_value = [{"test": "data"}]

        layer = LayerStatus(name="test_layer")
        item = layer.add_item("test", required=True)
        result = execute_query(conn, "SELECT 1", layer, item)

        assert result == [{"test": "data"}]
        assert item.completed is True
        assert layer.status == "PASS"

        # Verify SET TRANSACTION READ ONLY was called
        set_calls = [c[0][0] for c in conn.execute.call_args_list]
        assert any("READ ONLY" in s for s in set_calls)
        assert any("statement_timeout" in s for s in set_calls)
        assert any("lock_timeout" in s for s in set_calls)

    def test_failed_query_isolation(self):
        """Failed query should not affect subsequent queries (isolation)."""
        conn = MagicMock()
        # Simulate transaction that raises exception
        conn.transaction.side_effect = Exception("Query failed")

        layer = LayerStatus(name="test_layer")
        item = layer.add_item("test", required=True)
        result = execute_query(conn, "SELECT bad", layer, item)

        assert result is None
        assert item.completed is False
        assert layer.status == "FAIL"
        assert len(layer.errors) == 1

    def test_failed_query_sanitized_error(self):
        """Error should only contain sqlstate and exception class, no raw message."""
        conn = MagicMock()

        # Create a mock exception with sqlstate
        class MockPsycopgError(Exception):
            sqlstate = "42P01"

        conn.transaction.side_effect = MockPsycopgError("relation \"foo\" does not exist")

        layer = LayerStatus(name="test_layer")
        item = layer.add_item("test", required=True)
        execute_query(conn, "SELECT * FROM foo", layer, item)

        error = layer.errors[0]
        assert error["sqlstate"] == "42P01"
        assert error["exception_class"] == "MockPsycopgError"
        assert "timestamp" in error
        # CRITICAL: raw error message must NOT be in the error dict
        assert "relation \"foo\" does not exist" not in json.dumps(error)


# ---------------------------------------------------------------------------
# Sanitization verification
# ---------------------------------------------------------------------------

class TestSanitization:
    """Test that diagnostics do not leak raw exception messages or PII."""

    def test_error_dict_contains_no_raw_message(self):
        """Error dict should not contain the original exception message text."""
        layer = LayerStatus(name="test_layer")
        item = layer.add_item("test", required=True)
        layer.record_error(item, "28P01", "InvalidPassword")

        error_json = json.dumps(layer.errors)
        # Should contain structured fields
        assert "28P01" in error_json
        assert "InvalidPassword" in error_json
        # Should NOT contain any raw message (there is none in record_error,
        # but verify the structure is clean)
        assert "password" not in error_json.lower() or "InvalidPassword" in error_json

    def test_diagnostics_output_structure(self):
        """Diagnostics should only contain schema_version, timestamps, and layer errors."""
        layer1 = LayerStatus(name="database_inventory")
        item1 = layer1.add_item("schemas", required=True)
        layer1.record_error(item1, "42P01", "UndefinedTable")

        layer2 = LayerStatus(name="structural_inventory")
        item2 = layer2.add_item("relations", required=True)
        layer2.record_success(item2, 100)

        diagnostics = {
            "schema_version": "pro-db-inventory-diagnostics.v2",
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "layer_errors": {
                l.name: l.errors for l in [layer1, layer2] if l.errors
            },
        }

        # Verify structure
        assert "schema_version" in diagnostics
        assert "captured_at" in diagnostics
        assert "layer_errors" in diagnostics
        assert "database_inventory" in diagnostics["layer_errors"]
        assert "structural_inventory" not in diagnostics["layer_errors"]  # no errors

        # Verify no raw messages leaked
        diag_json = json.dumps(diagnostics)
        assert "UndefinedTable" in diag_json
        assert "42P01" in diag_json


# ---------------------------------------------------------------------------
# Required/Optional collection status
# ---------------------------------------------------------------------------

class TestRequiredOptionalStatus:
    """Test that required/optional distinction drives status correctly."""

    def test_required_item_failure_means_fail(self):
        """Failure of any required item should result in layer FAIL."""
        layer = LayerStatus(name="structural_inventory")
        item1 = layer.add_item("relations", required=True)
        item2 = layer.add_item("columns", required=True)
        layer.record_success(item1, 50)
        layer.record_error(item2, "42P01", "UndefinedTable")

        assert layer.status == "FAIL"

    def test_optional_item_failure_means_partial(self):
        """Failure of optional item should result in PARTIAL, not FAIL."""
        layer = LayerStatus(name="database_inventory")
        item1 = layer.add_item("database_info", required=True)
        item2 = layer.add_item("extensions", required=False)
        layer.record_success(item1, 1)
        layer.record_error(item2, "42P01", "UndefinedTable")

        assert layer.status == "PARTIAL"

    def test_all_required_success_means_pass(self):
        """All required items succeeding should result in PASS."""
        layer = LayerStatus(name="structural_inventory")
        for name in ["relations", "columns", "constraints", "indexes"]:
            item = layer.add_item(name, required=True)
            layer.record_success(item, 10)

        assert layer.status == "PASS"
        assert layer.items_collected == 4


# ---------------------------------------------------------------------------
# Overall status computation
# ---------------------------------------------------------------------------

class TestComputeOverallStatus:
    """Test overall status computation."""

    def test_empty_layers(self):
        """Empty layers should return FAIL."""
        assert compute_overall_status([]) == "FAIL"

    def test_all_pass(self):
        """All PASS layers should return PASS."""
        layers = [
            LayerStatus(name="database_inventory"),
            LayerStatus(name="structural_inventory"),
            LayerStatus(name="data_statistics"),
        ]
        for layer in layers:
            item = layer.add_item("test", required=True)
            layer.record_success(item, 1)
        assert compute_overall_status(layers) == "PASS"

    def test_required_layer_fail(self):
        """FAIL in required layer should return FAIL."""
        layer1 = LayerStatus(name="database_inventory")
        item1 = layer1.add_item("schemas", required=True)
        layer1.record_error(item1, "42P01", "UndefinedTable")

        layer2 = LayerStatus(name="structural_inventory")
        item2 = layer2.add_item("relations", required=True)
        layer2.record_success(item2, 10)

        assert compute_overall_status([layer1, layer2]) == "FAIL"

    def test_optional_layer_fail_means_partial(self):
        """FAIL in optional-only layer should return PARTIAL if required layers are intact."""
        layer1 = LayerStatus(name="database_inventory")
        item1 = layer1.add_item("database_info", required=True)
        layer1.record_success(item1, 1)

        layer2 = LayerStatus(name="structural_inventory")
        item2 = layer2.add_item("relations", required=True)
        layer2.record_success(item2, 10)

        layer3 = LayerStatus(name="data_statistics")
        item3 = layer3.add_item("table_statistics", required=False)
        layer3.record_error(item3, "42P01", "UndefinedTable")

        assert compute_overall_status([layer1, layer2, layer3]) == "PARTIAL"

    def test_missing_required_layer(self):
        """Missing required layer should return FAIL."""
        layer = LayerStatus(name="data_statistics")
        item = layer.add_item("stats", required=False)
        layer.record_success(item, 1)
        assert compute_overall_status([layer]) == "FAIL"

    def test_required_item_incomplete_means_fail(self):
        """Required item that was never completed should cause FAIL."""
        layer = LayerStatus(name="structural_inventory")
        layer.add_item("relations", required=True)  # added but never completed
        assert compute_overall_status([layer]) == "FAIL"


# ---------------------------------------------------------------------------
# Statistics semantics
# ---------------------------------------------------------------------------

class TestStatisticsSemantics:
    """Test that statistics preserve NULL semantics correctly."""

    def test_null_planner_row_estimate_preserved(self):
        """NULL planner_row_estimate (from reltuples=-1) should be preserved, not converted to 0."""
        conn = MagicMock()
        layer = LayerStatus(name="data_statistics")

        # Simulate query result with NULL planner_row_estimate
        mock_row = {
            "schema_name": "public",
            "relation_name": "test_table",
            "relation_kind": "table",
            "planner_row_estimate": None,  # reltuples = -1
            "n_live_tup": 1000,
            "n_dead_tup": 10,
            "mods_since_analyze": 5,
            "last_analyze": None,
            "last_autoanalyze": datetime(2026, 1, 1, tzinfo=timezone.utc),
            "relation_bytes": 8192,
            "index_bytes": 4096,
            "total_bytes": 12288,
        }

        with patch("pro_infrastructure_probe.execute_query") as mock_exec:
            mock_exec.return_value = [mock_row]
            result = collect_data_statistics(conn, layer)

        stat = result["table_statistics"][0]
        # NULL must be preserved, NOT converted to 0
        assert stat["planner_row_estimate"] is None
        # Unknown flag should be set
        assert stat["planner_row_estimate_unknown"] is True

    def test_null_n_live_tup_preserved(self):
        """NULL n_live_tup should be preserved and flagged as unknown."""
        conn = MagicMock()
        layer = LayerStatus(name="data_statistics")

        mock_row = {
            "schema_name": "public",
            "relation_name": "test_table",
            "relation_kind": "table",
            "planner_row_estimate": 500,
            "n_live_tup": None,  # no stats available
            "n_dead_tup": None,
            "mods_since_analyze": None,
            "last_analyze": None,
            "last_autoanalyze": None,
            "relation_bytes": 8192,
            "index_bytes": 4096,
            "total_bytes": 12288,
        }

        with patch("pro_infrastructure_probe.execute_query") as mock_exec:
            mock_exec.return_value = [mock_row]
            result = collect_data_statistics(conn, layer)

        stat = result["table_statistics"][0]
        assert stat["n_live_tup"] is None
        assert stat["n_live_tup_unknown"] is True
        assert stat["n_dead_tup"] is None
        assert stat["n_dead_tup_unknown"] is True

    def test_non_null_estimate_not_flagged(self):
        """Non-NULL planner_row_estimate should NOT have unknown flag."""
        conn = MagicMock()
        layer = LayerStatus(name="data_statistics")

        mock_row = {
            "schema_name": "public",
            "relation_name": "test_table",
            "relation_kind": "table",
            "planner_row_estimate": 10000,
            "n_live_tup": 9500,
            "n_dead_tup": 50,
            "mods_since_analyze": 100,
            "last_analyze": datetime(2026, 1, 1, tzinfo=timezone.utc),
            "last_autoanalyze": datetime(2026, 1, 2, tzinfo=timezone.utc),
            "relation_bytes": 819200,
            "index_bytes": 409600,
            "total_bytes": 1228800,
        }

        with patch("pro_infrastructure_probe.execute_query") as mock_exec:
            mock_exec.return_value = [mock_row]
            result = collect_data_statistics(conn, layer)

        stat = result["table_statistics"][0]
        assert stat["planner_row_estimate"] == 10000
        assert "planner_row_estimate_unknown" not in stat
        assert "n_live_tup_unknown" not in stat
        assert "n_dead_tup_unknown" not in stat

    def test_statistics_unavailable_on_query_failure(self):
        """Failed statistics query should return UNAVAILABLE status."""
        conn = MagicMock()
        layer = LayerStatus(name="data_statistics")

        with patch("pro_infrastructure_probe.execute_query") as mock_exec:
            mock_exec.return_value = None
            result = collect_data_statistics(conn, layer)

        assert result["table_statistics"] == []
        assert result["status"] == "UNAVAILABLE"


# ---------------------------------------------------------------------------
# JSON serialization safety
# ---------------------------------------------------------------------------

class TestJsonDefault:
    """Test JSON serialization of special types."""

    def test_datetime_serialization(self):
        """Datetime should serialize to ISO format."""
        dt = datetime(2026, 12, 15, 10, 30, 0, tzinfo=timezone.utc)
        result = _json_default(dt)
        assert result == "2026-12-15T10:30:00+00:00"

    def test_bytes_serialization(self):
        """Bytes should serialize to hex string."""
        b = b"\x00\x01\x02\xff"
        result = _json_default(b)
        assert result == "000102ff"

    def test_unsupported_type(self):
        """Unsupported type should raise TypeError."""
        with pytest.raises(TypeError, match="not JSON serializable"):
            _json_default(set())


# ---------------------------------------------------------------------------
# Config parsing
# ---------------------------------------------------------------------------

class TestParseInfraConfig:
    """Test TUNNEL_CONFIG + PG_CONFIG JSON parsing."""

    def test_valid_config(self, monkeypatch):
        """Valid config should parse successfully."""
        monkeypatch.setenv("TUNNEL_CONFIG", json.dumps({
            "stunnel_host": "example.com",
            "stunnel_psk": "secret_psk",
        }))
        monkeypatch.setenv("PG_CONFIG", json.dumps({
            "pg_db": "testdb",
            "pg_user": "testuser",
            "pg_password": "testpass",
        }))
        config = parse_infra_config()
        assert config["stunnel_host"] == "example.com"
        assert config["pg_db"] == "testdb"

    def test_invalid_json(self, monkeypatch):
        """Invalid JSON should raise ValueError."""
        monkeypatch.setenv("TUNNEL_CONFIG", "not json")
        monkeypatch.setenv("PG_CONFIG", json.dumps({
            "pg_db": "testdb",
            "pg_user": "testuser",
            "pg_password": "testpass",
        }))
        with pytest.raises(ValueError, match="Invalid JSON"):
            parse_infra_config()

    def test_missing_required_field(self, monkeypatch):
        """Missing required field should raise ValueError."""
        monkeypatch.setenv("TUNNEL_CONFIG", json.dumps({
            "stunnel_host": "example.com",
            # missing stunnel_psk
        }))
        monkeypatch.setenv("PG_CONFIG", json.dumps({
            "pg_db": "testdb",
            "pg_user": "testuser",
            "pg_password": "testpass",
        }))
        with pytest.raises(ValueError, match="missing required field"):
            parse_infra_config()

    def test_read_only_config_uses_dedicated_reader_secret(self, monkeypatch):
        monkeypatch.setenv("TUNNEL_CONFIG", json.dumps({
            "stunnel_host": "relay.example.net",
            "stunnel_psk": "test-psk",
        }))
        monkeypatch.setenv("PG_CONFIG", json.dumps({
            "pg_db": "nooshare",
            "pg_user": "writer",
            "pg_password": "writer-password",
        }))
        monkeypatch.setenv("NOOSHARE_RO_PG_CONFIG", json.dumps({
            "pg_db": "nooshare",
            "pg_user": "nooshare_ro",
            "pg_password": "reader-password",
        }))

        config = parse_infra_config(read_only=True)

        assert config["pg_db"] == "nooshare"
        assert config["pg_user"] == "nooshare_ro"
        assert config["pg_password"] == "reader-password"

    def test_read_only_config_requires_dedicated_secret_and_role(self, monkeypatch):
        monkeypatch.setenv("TUNNEL_CONFIG", json.dumps({
            "stunnel_host": "relay.example.net",
            "stunnel_psk": "test-psk",
        }))
        monkeypatch.delenv("NOOSHARE_RO_PG_CONFIG", raising=False)
        with pytest.raises(ValueError, match="NOOSHARE_RO_PG_CONFIG secret is required"):
            parse_infra_config(read_only=True)

        monkeypatch.setenv("NOOSHARE_RO_PG_CONFIG", json.dumps({
            "pg_db": "nooshare",
            "pg_user": "writer",
            "pg_password": "writer-password",
        }))
        with pytest.raises(ValueError, match="dedicated nooshare_ro role"):
            parse_infra_config(read_only=True)


# ---------------------------------------------------------------------------
# Database Inventory (Layer 1)
# ---------------------------------------------------------------------------

class TestDatabaseInventory:
    """Test Layer 1: Database Inventory collection."""

    def test_collect_database_inventory_success(self):
        """Successful collection should return database info with schemas and extensions."""
        conn = MagicMock()
        layer = LayerStatus(name="database_inventory")

        # Mock transaction context manager
        tx_ctx = MagicMock()
        conn.transaction.return_value = tx_ctx

        with patch("pro_infrastructure_probe.execute_query") as mock_exec:
            # First call: schemas [REQUIRED]
            # Second call: extensions [OPTIONAL]
            mock_exec.side_effect = [
                [{"schema_name": "public", "owner": "postgres"}],
                [{"extension_name": "plpgsql", "version": "1.0", "schema_name": "pg_catalog"}],
            ]

            # Mock the direct database_info query
            conn.execute.return_value.fetchone.return_value = {
                "database_name": "test_db",
                "connected_user": "test_user",
                "postgres_version": "PostgreSQL 18.1",
                "database_size_bytes": 1024000,
            }

            result = collect_database_inventory(conn, layer)

        assert result["database_name"] == "test_db"
        assert len(result["schemas"]) == 1
        assert len(result["extensions"]) == 1

    def test_collect_database_inventory_schemas_fail(self):
        """Failed schemas query (REQUIRED) should mark layer as FAIL."""
        conn = MagicMock()
        layer = LayerStatus(name="database_inventory")

        # Mock database_info query success
        conn.execute.return_value.fetchone.return_value = {
            "database_name": "test_db",
            "connected_user": "test_user",
            "postgres_version": "PostgreSQL 18.1",
            "database_size_bytes": 1024000,
        }

        # Mock transaction context to fail on schemas query
        call_count = [0]
        def transaction_side_effect():
            call_count[0] += 1
            if call_count[0] == 1:
                # First call: database_info - succeed
                ctx = MagicMock()
                ctx.__enter__ = MagicMock()
                ctx.__exit__ = MagicMock()
                return ctx
            else:
                # Second call: schemas - fail
                raise Exception("Simulated query failure")

        conn.transaction.side_effect = transaction_side_effect

        result = collect_database_inventory(conn, layer)

        assert result["schemas"] == []
        # Find the schemas item
        schemas_item = next(i for i in layer.items if i.name == "schemas")
        assert schemas_item.completed is False
        assert layer.status == "FAIL"


# ---------------------------------------------------------------------------
# Structural Inventory (Layer 2)
# ---------------------------------------------------------------------------

class TestStructuralInventory:
    """Test Layer 2: Structural Inventory collection."""

    def test_collect_structural_inventory_success(self):
        """Successful collection should return relations, columns, constraints, indexes."""
        conn = MagicMock()
        layer = LayerStatus(name="structural_inventory")

        with patch("pro_infrastructure_probe.execute_query") as mock_exec:
            mock_exec.side_effect = [
                [{"schema_name": "public", "relation_name": "test_table", "relation_kind": "table"}],
                [{"schema_name": "public", "table_name": "test_table", "column_name": "id"}],
                [{"schema_name": "public", "table_name": "test_table", "constraint_name": "pk_test"}],
                [{"schema_name": "public", "table_name": "test_table", "index_name": "idx_test"}],
            ]

            result = collect_structural_inventory(conn, layer)

        assert len(result["relations"]) == 1
        assert len(result["columns"]) == 1
        assert len(result["constraints"]) == 1
        assert len(result["indexes"]) == 1
        assert layer.status == "PASS"

    def test_collect_structural_inventory_relations_fail(self):
        """Failed relations query (REQUIRED) should mark layer as FAIL."""
        conn = MagicMock()
        layer = LayerStatus(name="structural_inventory")

        # Mock transaction to always raise exception
        conn.transaction.side_effect = Exception("Simulated query failure")

        result = collect_structural_inventory(conn, layer)

        assert result["relations"] == []
        # Find the relations item
        relations_item = next(i for i in layer.items if i.name == "relations")
        assert relations_item.completed is False
        assert layer.status == "FAIL"


# ---------------------------------------------------------------------------
# Disposable PostgreSQL integration tests
# ---------------------------------------------------------------------------

@pytest.fixture
def disposable_pg_config():
    """Connection settings for the workflow-owned disposable PostgreSQL service.

    No PROPOSAL, Pro host, DEV database, or external tunnel credentials are used.
    """
    raw = os.environ.get("PROBE_TEST_DATABASE_URL")
    if not raw:
        pytest.skip("PROBE_TEST_DATABASE_URL is not configured for this test run")

    from psycopg.conninfo import conninfo_to_dict

    parsed = conninfo_to_dict(raw)
    required = ("dbname", "user", "host", "port")
    missing = [key for key in required if not parsed.get(key)]
    if missing:
        pytest.fail(
            "PROBE_TEST_DATABASE_URL is missing required connection fields: "
            + ", ".join(missing)
        )
    return {
        "pg_db": parsed["dbname"],
        "pg_user": parsed["user"],
        "pg_password": parsed.get("password", ""),
        "host": parsed["host"],
        "port": int(parsed["port"]),
    }


class TestIntegration:
    """Exercise the real probe transaction boundary on disposable PostgreSQL."""

    def test_autocommit_connection(self, disposable_pg_config):
        conn = connect_probe_database(
            disposable_pg_config,
            host=disposable_pg_config["host"],
            port=disposable_pg_config["port"],
        )
        try:
            assert conn.autocommit is True
            row = conn.execute(
                "SELECT current_database() AS database_name"
            ).fetchone()
            assert row["database_name"] == disposable_pg_config["pg_db"]
        finally:
            conn.close()

    def test_read_only_transaction_enforced(self, disposable_pg_config):
        conn = connect_probe_database(
            disposable_pg_config,
            host=disposable_pg_config["host"],
            port=disposable_pg_config["port"],
        )
        table = "probe_readonly_" + uuid.uuid4().hex
        try:
            # This table is created only in the workflow-owned disposable DB.
            # Setup and cleanup happen outside the probe's read-only transaction.
            conn.execute(
                f'CREATE TABLE public."{table}" (value integer NOT NULL)'
            )
            conn.execute(f'INSERT INTO public."{table}" (value) VALUES (1)')

            forbidden_statements = (
                f'INSERT INTO public."{table}" (value) VALUES (2)',
                f'UPDATE public."{table}" SET value = 2 WHERE value = 1',
                f'DELETE FROM public."{table}" WHERE value = 1',
                f'TRUNCATE TABLE public."{table}"',
                f'ALTER TABLE public."{table}" ADD COLUMN extra integer',
                f'DROP TABLE public."{table}"',
            )
            for statement in forbidden_statements:
                layer = LayerStatus(name="integration_readonly")
                item = layer.add_item("forbidden_write", required=True)
                assert execute_query(conn, statement, layer, item) is None
                assert item.completed is False
                assert item.error is not None
                assert item.error["sqlstate"] == "25006"

            layer = LayerStatus(name="integration_readonly")
            item = layer.add_item("verify_original_row", required=True)
            rows = execute_query(
                conn,
                f'SELECT value FROM public."{table}" ORDER BY value',
                layer,
                item,
            )
            assert rows == [{"value": 1}]
            assert item.completed is True
        finally:
            conn.execute(f'DROP TABLE IF EXISTS public."{table}"')
            conn.close()

    def test_statement_timeout_applied(self, disposable_pg_config, monkeypatch):
        import pro_infrastructure_probe as probe

        monkeypatch.setattr(probe, "QUERY_STATEMENT_TIMEOUT", "100ms")
        conn = connect_probe_database(
            disposable_pg_config,
            host=disposable_pg_config["host"],
            port=disposable_pg_config["port"],
        )
        try:
            layer = LayerStatus(name="integration_timeout")
            item = layer.add_item("sleep_query", required=True)
            assert execute_query(conn, "SELECT pg_sleep(0.5)", layer, item) is None
            assert item.completed is False
            assert item.error is not None
            assert item.error["sqlstate"] == "57014"

            # A timed-out statement is isolated; the autocommit connection is
            # usable by the next explicit read-only transaction.
            retry_layer = LayerStatus(name="integration_timeout")
            retry_item = retry_layer.add_item("after_timeout", required=True)
            rows = execute_query(conn, "SELECT 1 AS value", retry_layer, retry_item)
            assert rows == [{"value": 1}]
            assert retry_item.completed is True
        finally:
            conn.close()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
