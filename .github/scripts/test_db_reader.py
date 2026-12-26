from __future__ import annotations

import base64
import json
import os
from datetime import date
from decimal import Decimal
from uuid import UUID

import pytest
from unittest.mock import MagicMock, call
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from db_reader import (
    AAD,
    ENVELOPE_SCHEMA_VERSION,
    REQUEST_SCHEMA_VERSION,
    RequestError,
    assert_readonly_role,
    assert_request_private_key_matches_repository,
    load_request_private_key,
    _build_select,
    _authorized_schema_details,
    _json_value,
    _safe_failure_diagnostics,
    decrypt_request,
    encrypt_request_for_public_key,
    encrypt_result,
    parse_issue_body,
    read_table,
    validate_query_spec,
    validate_readonly_role_facts,
)


@pytest.fixture(scope="module")
def request_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, private_pem, public_pem


def _base_spec(include_schema_inventory: bool = False):
    return {
        "schema": "backtest",
        "table": "trade_lifecycle",
        "columns": ["trade_id", "listing_id", "net_pnl", "net_return"],
        "filters": [
            {"column": "backtest_run_id", "op": "eq", "value": "brun-test"},
            {"column": "status", "op": "in", "value": ["CLOSED", "OPEN"]},
        ],
        "order_by": [{"column": "opened_date", "direction": "desc"}],
        "limit": 100,
        "offset": 0,
        "include_schema_inventory": include_schema_inventory,
        "include_schema_details": False,
    }


def test_validate_query_spec_normalizes_defaults():
    spec = validate_query_spec({
        "schema": "market",
        "table": "daily_bar",
        "columns": ["listing_id", "trade_date", "close"],
    })
    assert spec["limit"] == 200
    assert spec["offset"] == 0
    assert spec["filters"] == []
    assert spec["order_by"] == []
    assert spec["include_schema_inventory"] is False
    assert spec["include_schema_details"] is False



def test_annual_report_pit_reconciliation_is_a_fixed_selector():
    spec = validate_query_spec({
        "schema": "annual_semi",
        "table": "reconciled_report",
        "include_annual_report_pit_reconciliation": True,
    })
    assert spec["include_annual_report_pit_reconciliation"] is True
    assert spec["columns"] == []
    assert spec["filters"] == []
    assert spec["aggregates"] == []
    assert spec["limit"] == 100
    assert spec["offset"] == 0


@pytest.mark.parametrize(
    "spec",
    [
        {
            "schema": "ju",
            "table": "pub_date",
            "include_annual_report_pit_reconciliation": True,
        },
        {
            "schema": "annual_semi",
            "table": "reconciled_report",
            "include_annual_report_pit_reconciliation": True,
            "filters": [{"column": "stock_code", "op": "eq", "value": "000001"}],
        },
        {
            "schema": "annual_semi",
            "table": "reconciled_report",
            "include_annual_report_pit_reconciliation": True,
            "columns": ["stock_code"],
        },
    ],
)
def test_annual_report_pit_reconciliation_rejects_scope_expansion(spec):
    with pytest.raises(RequestError):
        validate_query_spec(spec)


def test_read_table_fails_closed_when_optional_annual_reconciliation_module_is_missing(monkeypatch):
    import builtins
    import db_reader

    conn = MagicMock()
    monkeypatch.setattr(
        db_reader,
        "_database_identity",
        lambda _conn: {
            "database_name": "nooshare_dev",
            "database_user": "ci",
            "current_schema": "public",
            "server_version": "PostgreSQL 18.1",
            "server_version_num": 180001,
        },
    )
    original_import = builtins.__import__

    def import_without_optional_module(name, *args, **kwargs):
        if name == "annual_report_pit_reconciliation":
            raise ModuleNotFoundError(
                "optional module is not installed",
                name="annual_report_pit_reconciliation",
            )
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", import_without_optional_module)
    spec = validate_query_spec({
        "schema": "annual_semi",
        "table": "reconciled_report",
        "include_annual_report_pit_reconciliation": True,
    })

    with pytest.raises(
        RequestError,
        match="optional annual report PIT reconciliation implementation is not installed",
    ):
        db_reader.read_table(conn, spec)

    statements = [call.args[0] for call in conn.execute.call_args_list]
    assert statements[0] == "SET TRANSACTION READ ONLY"
    assert statements[1] == "SET LOCAL statement_timeout = '60s'"


def test_validate_query_spec_inventory_opt_in_is_explicit():
    spec = _base_spec(include_schema_inventory=True)
    assert validate_query_spec(spec)["include_schema_inventory"] is True


def test_validate_query_spec_rejects_non_boolean_inventory_flag():
    request = _base_spec()
    request["include_schema_inventory"] = "true"
    with pytest.raises(RequestError, match="must be a boolean"):
        validate_query_spec(request)



def test_validate_query_spec_details_opt_in_is_explicit():
    request = _base_spec()
    request["include_schema_details"] = True
    assert validate_query_spec(request)["include_schema_details"] is True


def test_validate_query_spec_rejects_non_boolean_details_flag():
    request = _base_spec()
    request["include_schema_details"] = "true"
    with pytest.raises(RequestError, match="must be a boolean"):
        validate_query_spec(request)


def test_read_table_includes_database_identity_and_authorized_schema_inventory(monkeypatch):
    import db_reader

    conn = MagicMock()
    conn.execute.return_value.fetchall.return_value = []
    monkeypatch.setattr(
        db_reader,
        "_database_identity",
        lambda _conn: {
            "database_name": "nooshare_dev",
            "database_user": "ci",
            "current_schema": "public",
            "server_version": "PostgreSQL 16.4",
            "server_version_num": 160004,
        },
    )
    inventory = {
        "schemas": ["iwen", "annual_semi", "extraction", "research", "ju", "cninfo", "market", "strategy_lab", "backtest", "tong"],
        "table_count": 43,
        "column_count": 400,
        "tables": [{"schema": "market", "table": "listing", "columns": [{"name": "listing_id"}]}],
    }
    monkeypatch.setattr(db_reader, "_authorized_schema_inventory", lambda _conn: inventory)
    monkeypatch.setattr(db_reader, "_relation_metadata", lambda *_args: ({"listing_id"}, ["listing_id"]))

    spec = validate_query_spec({
        "schema": "market",
        "table": "listing",
        "columns": ["listing_id"],
        "filters": [{"column": "listing_id", "op": "is_null"}],
        "limit": 1,
        "include_schema_inventory": True,
    })
    result = read_table(conn, spec)

    assert result["schema_version"] == "nooshare.db-read.result.v2"
    assert result["database_identity"]["database_name"] == "nooshare_dev"
    assert result["database_identity"]["current_schema"] == "public"
    assert result["database_identity"]["server_version_num"] == 160004
    assert result["captured_at"].endswith("+00:00")
    assert result["row_count"] == 0
    assert result["schema_inventory"] == inventory




def test_authorized_schema_details_projects_only_bounded_catalog_metadata():
    from db_reader import AUTHORIZED_SCHEMA_INVENTORY

    conn = MagicMock()
    table_rows = [{
        "schema_name": "strategy_lab",
        "table_name": "run_package_bak_fixture_20261129",
        "relation_kind": "table",
        "estimated_row_count": 12,
        "main_relation_bytes": 8192,
        "total_relation_bytes": 16384,
        "comment": None,
    }]
    constraint_rows = [{
        "schema_name": "strategy_lab",
        "table_name": "run_order",
        "constraint_name": "fk_run_order_run",
        "constraint_type": "foreign_key",
        "definition": "FOREIGN KEY (run_id) REFERENCES strategy_lab.experiment_run(run_id)",
        "referenced_schema": "strategy_lab",
        "referenced_table": "experiment_run",
        "is_deferrable": False,
        "initially_deferred": False,
    }]
    index_rows = [{
        "schema_name": "strategy_lab",
        "table_name": "run_order",
        "index_name": "run_order_pkey",
        "is_primary": True,
        "is_unique": True,
        "is_valid": True,
        "definition": "CREATE UNIQUE INDEX run_order_pkey ON strategy_lab.run_order USING btree (order_id)",
    }]
    trigger_rows = [{
        "schema_name": "strategy_lab",
        "table_name": "universe_dataset",
        "trigger_name": "no_silent_overwrite",
        "enabled_state": "O",
        "definition": "CREATE TRIGGER no_silent_overwrite BEFORE UPDATE ON strategy_lab.universe_dataset FOR EACH ROW EXECUTE FUNCTION strategy_lab.reject_universe_mutation()",
    }]
    for rows in (table_rows, constraint_rows, index_rows, trigger_rows):
        cursor = MagicMock()
        cursor.fetchall.return_value = rows
        conn.execute.side_effect = list(conn.execute.side_effect or []) + [cursor]

    details = _authorized_schema_details(conn)

    assert details["schemas"] == list(AUTHORIZED_SCHEMA_INVENTORY)
    assert details["table_count"] == 1
    assert details["constraint_count"] == 1
    assert details["index_count"] == 1
    assert details["trigger_count"] == 1
    assert details["tables"][0]["estimated_row_count"] == 12
    assert details["constraints"][0]["referenced_table"] == "experiment_run"
    assert details["indexes"][0]["is_primary"] is True
    assert details["triggers"][0]["trigger_name"] == "no_silent_overwrite"
    assert "not an exact COUNT(*)" in details["estimated_row_count_note"]

    assert len(conn.execute.call_args_list) == 4
    for call_item in conn.execute.call_args_list:
        assert call_item.args[1][0] == list(AUTHORIZED_SCHEMA_INVENTORY)
        assert "pg_catalog" in call_item.args[0]


def test_authorized_schema_details_enforces_metadata_limits():
    conn = MagicMock()
    oversized = [MagicMock()] * 301
    cursor = MagicMock()
    cursor.fetchall.return_value = oversized
    conn.execute.return_value = cursor

    with pytest.raises(RequestError, match="table metadata exceeds its limit"):
        _authorized_schema_details(conn)


def test_read_table_includes_schema_details_only_when_explicit(monkeypatch):
    import db_reader

    conn = MagicMock()
    conn.execute.return_value.fetchall.return_value = []
    monkeypatch.setattr(
        db_reader,
        "_database_identity",
        lambda _conn: {"database_name": "nooshare_dev", "database_user": "ci"},
    )
    monkeypatch.setattr(
        db_reader,
        "_relation_metadata",
        lambda *_args: ({"listing_id"}, ["listing_id"]),
    )
    details = {
        "schemas": ["iwen", "annual_semi", "extraction", "research", "ju", "cninfo", "market", "strategy_lab", "backtest", "tong"],
        "table_count": 1,
        "constraint_count": 0,
        "index_count": 1,
        "trigger_count": 0,
        "estimated_row_count_note": "approximate",
        "tables": [{"schema_name": "strategy_lab", "table_name": "x"}],
        "constraints": [],
        "indexes": [],
        "triggers": [],
    }
    calls = []
    def load_details(_conn):
        calls.append(True)
        return details
    monkeypatch.setattr(db_reader, "_authorized_schema_details", load_details)

    request = validate_query_spec({
        "schema": "market",
        "table": "listing",
        "columns": ["listing_id"],
        "include_schema_details": True,
    })
    result = read_table(conn, request)

    assert result["schema_details"] == details
    assert calls == [True]

    request_without_details = validate_query_spec({
        "schema": "market",
        "table": "listing",
        "columns": ["listing_id"],
    })
    result_without_details = read_table(conn, request_without_details)
    assert "schema_details" not in result_without_details
    assert calls == [True]


def test_authorized_schema_details_against_disposable_postgresql():
    """Exercise the catalog SQL against the disposable PG service used by Matrix CI."""
    dsn = os.environ.get("DB_READER_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("DB_READER_TEST_DATABASE_URL is not configured")

    import psycopg
    from psycopg.rows import dict_row

    with psycopg.connect(dsn, autocommit=True, row_factory=dict_row) as conn:
        # This test is wired only to the workflow's disposable PostgreSQL service.
        conn.execute("DROP SCHEMA IF EXISTS strategy_lab CASCADE")
        conn.execute("CREATE SCHEMA strategy_lab")
        try:
            conn.execute(
                "CREATE TABLE strategy_lab.reader_metadata_parent "
                "(id integer PRIMARY KEY)"
            )
            conn.execute(
                "CREATE TABLE strategy_lab.reader_metadata_child ("
                "id integer PRIMARY KEY, "
                "parent_id integer NOT NULL REFERENCES strategy_lab.reader_metadata_parent(id), "
                "score integer NOT NULL CHECK (score >= 0), "
                "payload text)"
            )
            conn.execute(
                "CREATE INDEX reader_metadata_child_payload_idx "
                "ON strategy_lab.reader_metadata_child(payload)"
            )
            conn.execute(
                "COMMENT ON TABLE strategy_lab.reader_metadata_child "
                "IS 'disposable catalog metadata test'"
            )
            conn.execute(
                "CREATE FUNCTION strategy_lab.reader_metadata_trigger_fn() "
                "RETURNS trigger LANGUAGE plpgsql AS "
                "$fn$ BEGIN RETURN NEW; END $fn$"
            )
            conn.execute(
                "CREATE TRIGGER reader_metadata_test_trigger "
                "BEFORE INSERT ON strategy_lab.reader_metadata_child "
                "FOR EACH ROW EXECUTE FUNCTION strategy_lab.reader_metadata_trigger_fn()"
            )

            with conn.transaction():
                conn.execute("SET TRANSACTION READ ONLY")
                details = _authorized_schema_details(conn)

            child = next(
                row for row in details["tables"]
                if row["schema_name"] == "strategy_lab"
                and row["table_name"] == "reader_metadata_child"
            )
            child_constraints = [
                row for row in details["constraints"]
                if row["schema_name"] == "strategy_lab"
                and row["table_name"] == "reader_metadata_child"
            ]
            child_indexes = [
                row for row in details["indexes"]
                if row["schema_name"] == "strategy_lab"
                and row["table_name"] == "reader_metadata_child"
            ]
            child_triggers = [
                row for row in details["triggers"]
                if row["schema_name"] == "strategy_lab"
                and row["table_name"] == "reader_metadata_child"
            ]

            assert child["relation_kind"] == "table"
            # Small empty relations can legitimately occupy zero main-fork pages.
            assert child["main_relation_bytes"] >= 0
            assert child["total_relation_bytes"] >= child["main_relation_bytes"]
            assert child["comment"] == "disposable catalog metadata test"
            assert {row["constraint_type"] for row in child_constraints} >= {
                "primary_key", "foreign_key", "check"
            }
            assert any(row["referenced_table"] == "reader_metadata_parent" for row in child_constraints)
            assert any(row["index_name"] == "reader_metadata_child_payload_idx" for row in child_indexes)
            assert any(row["trigger_name"] == "reader_metadata_test_trigger" for row in child_triggers)
        finally:
            conn.execute("DROP SCHEMA IF EXISTS strategy_lab CASCADE")


def test_database_identity_queries_current_schema():
    import db_reader

    conn = MagicMock()
    expected = {
        "database_name": "nooshare_dev",
        "database_user": "ci",
        "current_schema": "public",
        "server_version": "PostgreSQL 18.1",
        "server_version_num": 180001,
    }
    conn.execute.return_value.fetchone.return_value = expected

    assert db_reader._database_identity(conn) == expected
    conn.execute.assert_called_once_with(db_reader.DATABASE_IDENTITY_SQL)

def test_validate_rejects_sql_injection_identifiers():
    request = _base_spec()
    request["table"] = 'trade_lifecycle; DROP TABLE users'
    with pytest.raises(RequestError):
        validate_query_spec(request)


def test_validate_rejects_system_schema():
    request = _base_spec()
    request["schema"] = "pg_catalog"
    with pytest.raises(RequestError):
        validate_query_spec(request)


def test_validate_rejects_unknown_fields_and_raw_sql():
    request = _base_spec()
    request["sql"] = "SELECT * FROM backtest.trade_lifecycle"
    with pytest.raises(RequestError):
        validate_query_spec(request)


def test_validate_caps_limit_offset_and_filters():
    request = _base_spec()
    request["limit"] = 1001
    with pytest.raises(RequestError):
        validate_query_spec(request)
    request = _base_spec()
    request["offset"] = 100001
    with pytest.raises(RequestError):
        validate_query_spec(request)
    request = _base_spec()
    request["filters"] = [{"column": "id", "op": "in", "value": list(range(101))}]
    with pytest.raises(RequestError):
        validate_query_spec(request)


def test_build_select_uses_quoted_identifiers_and_bound_values():
    spec = validate_query_spec(_base_spec())
    statement, params = _build_select(
        spec,
        {"trade_id", "listing_id", "net_pnl", "net_return", "backtest_run_id", "status", "opened_date"},
        ["trade_id"],
    )
    rendered = statement.as_string(None)
    assert '"backtest"."trade_lifecycle"' in rendered
    assert '"trade_id"' in rendered
    assert "%s" in rendered
    assert "brun-test" not in rendered
    assert params == ["brun-test", "CLOSED", "OPEN", 100, 0]


def test_build_select_uses_primary_key_for_stable_offset_paging():
    spec = validate_query_spec({
        "schema": "backtest",
        "table": "cash_ledger",
        "columns": ["seq", "cash_delta"],
        "offset": 20,
        "limit": 50,
    })
    statement, params = _build_select(spec, {"seq", "cash_delta"}, ["seq"])
    assert 'ORDER BY "seq" ASC' in statement.as_string(None)
    assert params == [50, 20]


def test_validate_query_spec_accepts_bounded_aggregates_and_grouping():
    spec = validate_query_spec({
        "schema": "market",
        "table": "daily_bar_hfq",
        "group_by": ["trade_date"],
        "aggregates": [
            {"op": "count", "column": "*", "alias": "row_count"},
            {"op": "count_distinct", "column": "listing_id", "alias": "listing_count"},
            {"op": "min", "column": "trade_date", "alias": "first_date"},
            {"op": "max", "column": "trade_date", "alias": "last_date"},
        ],
        "filters": [{"column": "trade_date", "op": "gte", "value": "2020-01-01"}],
        "order_by": [{"column": "trade_date", "direction": "asc"}],
        "limit": 10,
        "offset": 0,
    })
    assert spec["columns"] == []
    assert spec["group_by"] == ["trade_date"]
    assert spec["aggregates"] == [
        {"op": "count", "column": "*", "alias": "row_count"},
        {"op": "count_distinct", "column": "listing_id", "alias": "listing_count"},
        {"op": "min", "column": "trade_date", "alias": "first_date"},
        {"op": "max", "column": "trade_date", "alias": "last_date"},
    ]


@pytest.mark.parametrize(
    "overrides,match",
    [
        ({"columns": ["listing_id"]}, "columns must be omitted or empty"),
        ({"aggregates": [{"op": "avg", "column": "close_price", "alias": "x"}]}, "unsupported aggregate operator"),
        ({"aggregates": [{"op": "count_distinct", "alias": "x"}]}, "count_distinct requires a column"),
        ({"aggregates": [{"op": "count", "column": "listing_id", "alias": "bad alias"}]}, "aggregate alias must be a PostgreSQL identifier"),
        ({"aggregates": [{"op": "count", "alias": "x"}, {"op": "count", "alias": "x"}]}, "aggregate aliases must not contain duplicates"),
        ({"group_by": ["trade_date"], "aggregates": [{"op": "count", "alias": "trade_date"}]}, "must not collide with group_by"),
        ({"group_by": ["trade_date"], "aggregates": []}, "group_by requires aggregates"),
        ({"aggregates": [], "columns": []}, "columns must contain between 1 and 128 names"),
        ({"aggregates": [{"op": "count", "alias": f"c{i}"} for i in range(17)]}, "aggregates must be a list of at most 16 items"),
        ({"group_by": [f"c{i}" for i in range(9)], "aggregates": [{"op": "count", "alias": "n"}]}, "group_by must be a list of at most 8 columns"),
    ],
)
def test_validate_query_spec_rejects_invalid_aggregate_specs(overrides, match):
    spec = {
        "schema": "market",
        "table": "daily_bar_hfq",
        "aggregates": [{"op": "count", "column": "*", "alias": "n"}],
    }
    spec.update(overrides)
    with pytest.raises(RequestError, match=match):
        validate_query_spec(spec)


def test_build_select_builds_parameterized_grouped_aggregates():
    spec = validate_query_spec({
        "schema": "market",
        "table": "daily_bar_hfq",
        "group_by": ["trade_date"],
        "aggregates": [
            {"op": "count", "column": "*", "alias": "bar_count"},
            {"op": "count_distinct", "column": "listing_id", "alias": "listing_count"},
            {"op": "min", "column": "close_price", "alias": "min_close"},
        ],
        "filters": [
            {"column": "trade_date", "op": "gte", "value": "2020-01-01"},
            {"column": "listing_id", "op": "is_null"},
        ],
        "order_by": [{"column": "trade_date", "direction": "desc"}],
        "limit": 50,
        "offset": 100,
    })
    statement, params = _build_select(
        spec, {"trade_date", "listing_id", "close_price"}, ["listing_id", "trade_date"]
    )
    rendered = statement.as_string(None)
    assert '"market"."daily_bar_hfq"' in rendered
    assert 'COUNT(*) AS "bar_count"' in rendered
    assert 'COUNT(DISTINCT "listing_id") AS "listing_count"' in rendered
    assert 'MIN("close_price") AS "min_close"' in rendered
    assert 'GROUP BY "trade_date"' in rendered
    assert 'ORDER BY "trade_date" DESC' in rendered
    assert "2020-01-01" not in rendered
    assert params == ["2020-01-01", 50, 100]


def test_build_select_supports_aggregate_global_row_and_alias_order():
    spec = validate_query_spec({
        "schema": "market",
        "table": "daily_bar_hfq",
        "aggregates": [
            {"op": "count", "column": "*", "alias": "row_count"},
            {"op": "max", "column": "trade_date", "alias": "last_date"},
        ],
        "order_by": [{"column": "last_date", "direction": "desc"}],
        "limit": 1,
    })
    statement, params = _build_select(
        spec, {"trade_date", "listing_id"}, ["listing_id", "trade_date"]
    )
    rendered = statement.as_string(None)
    assert "GROUP BY" not in rendered
    assert 'ORDER BY "last_date" DESC' in rendered
    assert "LIMIT %s OFFSET %s" in rendered
    assert params == [1, 0]


def test_build_select_rejects_unknown_aggregate_columns_and_order_columns():
    spec = validate_query_spec({
        "schema": "market",
        "table": "daily_bar_hfq",
        "group_by": ["trade_date"],
        "aggregates": [{"op": "count", "column": "*", "alias": "n"}],
    })
    with pytest.raises(RequestError, match="group_by column does not exist"):
        _build_select(spec, {"listing_id"}, ["listing_id"])
    with pytest.raises(RequestError, match="aggregate column does not exist"):
        _build_select(
            validate_query_spec({
                "schema": "market",
                "table": "daily_bar_hfq",
                "aggregates": [{"op": "min", "column": "missing_col", "alias": "m"}],
            }),
            {"listing_id"},
            ["listing_id"],
        )
    with pytest.raises(RequestError, match="order_by column does not exist"):
        _build_select(
            validate_query_spec({
                "schema": "market",
                "table": "daily_bar_hfq",
                "group_by": ["trade_date"],
                "aggregates": [{"op": "count", "column": "*", "alias": "n"}],
                "order_by": [{"column": "listing_id", "direction": "asc"}],
            }),
            {"trade_date", "listing_id"},
            ["listing_id"],
        )


def test_offset_without_order_or_primary_key_is_rejected():
    spec = validate_query_spec({
        "schema": "public",
        "table": "unkeyed_view",
        "columns": ["value"],
        "offset": 1,
    })
    with pytest.raises(RequestError):
        _build_select(spec, {"value"}, [])


def test_encrypt_request_and_decrypt_roundtrip(request_keypair):
    _, private_pem, public_pem = request_keypair
    encrypted = encrypt_request_for_public_key(_base_spec(), public_pem)
    decrypted = decrypt_request(encrypted, private_pem)
    assert decrypted == validate_query_spec(_base_spec())


def test_parse_issue_body_accepts_only_expected_shape(request_keypair):
    _, _, public_pem = request_keypair
    body = json.dumps({
        "schema_version": REQUEST_SCHEMA_VERSION,
        "encrypted_request_b64": base64.b64encode(b"opaque").decode("ascii"),
        "result_public_key_b64": base64.b64encode(public_pem).decode("ascii"),
    })
    encrypted_request, result_key = parse_issue_body(body)
    assert base64.b64decode(encrypted_request) == b"opaque"
    assert base64.b64decode(result_key) == public_pem


def test_parse_issue_body_rejects_wrong_schema():
    with pytest.raises(RequestError):
        parse_issue_body('{"schema_version":"wrong"}')


def test_encrypt_result_is_hybrid_encrypted_and_decryptable(request_keypair):
    private_key, _, public_pem = request_keypair
    public_key_b64 = base64.b64encode(public_pem).decode("ascii")
    payload = {"schema_version": "test", "rows": [{"net_pnl": "-12.5"}]}
    encrypted = encrypt_result(payload, public_key_b64)
    envelope = json.loads(encrypted)
    assert envelope["schema_version"] == ENVELOPE_SCHEMA_VERSION
    wrapped_key = base64.b64decode(envelope["wrapped_key_b64"])
    key = private_key.decrypt(
        wrapped_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    plaintext = AESGCM(key).decrypt(
        base64.b64decode(envelope["nonce_b64"]),
        base64.b64decode(envelope["ciphertext_b64"]),
        AAD,
    )
    assert json.loads(plaintext) == payload


def test_json_value_normalizes_pg_types():
    assert _json_value(Decimal("12.3400")) == "12.3400"
    assert _json_value(date(2026, 12, 16)) == "2026-12-16"
    assert _json_value(UUID("00000000-0000-0000-0000-000000000001")) == "00000000-0000-0000-0000-000000000001"


def test_request_ciphertext_tampering_is_rejected(request_keypair):
    _, private_pem, public_pem = request_keypair
    encrypted = encrypt_request_for_public_key(_base_spec(), public_pem)
    envelope = json.loads(base64.b64decode(encrypted))
    envelope["ciphertext_b64"] = base64.b64encode(b"tampered").decode("ascii")
    tampered = base64.b64encode(json.dumps(envelope).encode()).decode("ascii")
    with pytest.raises(RequestError):
        decrypt_request(tampered, private_pem)


def _readonly_role_facts():
    return {
        "is_superuser": False,
        "can_create_database": False,
        "can_create_role": False,
        "can_replicate": False,
        "can_bypass_rls": False,
        "owns_database": False,
        "can_create_in_database": False,
        "can_create_temp_objects": False,
        "can_create_schema_objects": False,
        "can_write_table_data": False,
        "can_write_sequence_data": False,
        "member_of_privileged_write_role": False,
    }


def test_readonly_role_accepts_sequence_grants_for_readonly_transactions():
    facts = _readonly_role_facts()
    facts["can_write_sequence_data"] = True

    # Sequence USAGE/UPDATE privileges do not invalidate this reader because
    # every accepted query runs in an enforced READ ONLY transaction.
    validate_readonly_role_facts(facts)


def test_assert_readonly_role_queries_catalog_in_readonly_transaction():
    conn = MagicMock()
    conn.execute.return_value.fetchone.return_value = _readonly_role_facts()

    assert_readonly_role(conn)

    statements = [call.args[0] for call in conn.execute.call_args_list]
    assert statements[0] == "SET TRANSACTION READ ONLY"
    assert statements[1] == "SET LOCAL statement_timeout = '10s'"
    assert "pg_catalog.pg_roles" in statements[2]


def test_assert_readonly_role_logs_sequence_grants_as_non_blocking_audit(capsys):
    facts = _readonly_role_facts()
    facts["can_write_sequence_data"] = True
    conn = MagicMock()
    conn.execute.return_value.fetchone.return_value = facts

    assert_readonly_role(conn)

    output = capsys.readouterr().out
    assert "can_write_sequence_data" in output
    assert "accepted for enforced READ ONLY SELECT route" in output


def test_assert_readonly_role_rejects_write_capable_database_role():
    facts = _readonly_role_facts()
    facts["can_write_table_data"] = True
    conn = MagicMock()
    conn.execute.return_value.fetchone.return_value = facts

    with pytest.raises(RequestError, match="blocking_flags=can_write_table_data"):
        assert_readonly_role(conn)


@pytest.mark.parametrize(
    "flag",
    [
        "is_superuser",
        "can_create_database",
        "can_create_role",
        "can_replicate",
        "can_bypass_rls",
        "owns_database",
        "can_create_in_database",
        "can_create_temp_objects",
        "can_create_schema_objects",
        "can_write_table_data",
        "member_of_privileged_write_role",
    ],
)
def test_readonly_role_rejects_elevated_privileges(flag):
    facts = _readonly_role_facts()
    facts[flag] = True
    with pytest.raises(RequestError):
        validate_readonly_role_facts(facts)


def test_readonly_role_rejects_missing_catalog_facts():
    with pytest.raises(RequestError):
        validate_readonly_role_facts(None)



def test_request_private_key_mismatch_is_reported(request_keypair):
    _, private_pem, _ = request_keypair
    with pytest.raises(RequestError, match="does not match repository request public key"):
        assert_request_private_key_matches_repository(private_pem)


def test_request_private_key_rejects_malformed_pem():
    with pytest.raises(RequestError, match="single-line Base64-encoded PEM"):
        load_request_private_key("not a PEM key")


def test_request_private_key_accepts_single_line_base64(request_keypair):
    _, private_pem, _ = request_keypair
    encoded = base64.b64encode(private_pem.encode("utf-8")).decode("ascii")
    raw_key = load_request_private_key(private_pem)
    encoded_key = load_request_private_key(encoded)
    assert raw_key.private_numbers() == encoded_key.private_numbers()

def test_failure_diagnostics_include_phase_sqlstate_and_callsite_without_exception_text():
    class FakeOperationalError(Exception):
        sqlstate = "08006"

    try:
        raise FakeOperationalError("password=must-not-appear host=db.internal")
    except FakeOperationalError as exc:
        diagnostics = _safe_failure_diagnostics("database_connect", exc)

    assert diagnostics["schema_version"] == "nooshare.db-read.failure-diagnostics.v1"
    assert diagnostics["status"] == "FAIL"
    assert diagnostics["phase"] == "database_connect"
    assert diagnostics["exception_class"] == "FakeOperationalError"
    assert diagnostics["sqlstate"] == "08006"
    assert diagnostics["location"]["file"] == "test_db_reader.py"
    assert diagnostics["location"]["function"] == (
        "test_failure_diagnostics_include_phase_sqlstate_and_callsite_without_exception_text"
    )
    serialized = json.dumps(diagnostics)
    assert "must-not-appear" not in serialized
    assert "db.internal" not in serialized
    assert "password" not in serialized


def test_readonly_role_failure_diagnostics_include_only_allowlisted_permission_flags():
    facts = _readonly_role_facts()
    facts["can_write_table_data"] = True
    facts["member_of_privileged_write_role"] = True

    with pytest.raises(RequestError) as caught:
        validate_readonly_role_facts(facts)

    diagnostics = _safe_failure_diagnostics("readonly_role_audit", caught.value)
    assert diagnostics["diagnostic_code"] == "readonly_role_privileges"
    assert diagnostics["blocking_flags"] == [
        "can_write_table_data",
        "member_of_privileged_write_role",
    ]
    serialized = json.dumps(diagnostics)
    assert "PROPOSAL" not in serialized
    assert "password" not in serialized
    assert "role_name" not in serialized
    assert "host" not in serialized


def test_readonly_role_failure_diagnostics_drop_unrecognized_metadata():
    error = RequestError("unsafe diagnostic metadata")
    error.diagnostic_code = "readonly_role_privileges"
    error.blocking_flags = (
        "can_create_schema_objects",
        "password=secret",
        "host=db.internal",
        123,
    )

    diagnostics = _safe_failure_diagnostics("readonly_role_audit", error)
    assert diagnostics["blocking_flags"] == ["can_create_schema_objects"]
    serialized = json.dumps(diagnostics)
    assert "secret" not in serialized
    assert "db.internal" not in serialized


def test_failure_diagnostics_reject_non_sqlstate_values():
    class UnsafeSqlstateError(Exception):
        sqlstate = "password=secret"

    try:
        raise UnsafeSqlstateError("do not serialize")
    except UnsafeSqlstateError as exc:
        diagnostics = _safe_failure_diagnostics("readonly_query", exc)

    assert diagnostics["sqlstate"] is None
    assert diagnostics["phase"] == "readonly_query"
    assert "secret" not in json.dumps(diagnostics)



def test_schema_inventory_allowlist_is_fixed_to_phase0_audit_scope():
    from db_reader import AUTHORIZED_SCHEMA_INVENTORY

    assert AUTHORIZED_SCHEMA_INVENTORY == (
        "iwen",
        "annual_semi",
        "extraction",
        "research",
        "ju",
        "cninfo",
        "market",
        "strategy_lab",
        "backtest",
        "tong",
    )
