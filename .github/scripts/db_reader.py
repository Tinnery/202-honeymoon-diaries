#!/usr/bin/env python3
"""Read-only, encrypted PostgreSQL table reader for 101-marriage-proposals.

Requests arrive through an authenticated GitHub issue event. The request body
contains a hybrid-encrypted query specification. Results are hybrid-encrypted
for a one-run recipient public key before being written to a public Actions
artifact. No business rows are written to logs or plaintext files.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
import traceback
from datetime import date, datetime, time, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from psycopg import sql
from psycopg.rows import dict_row

# Reuse the already-tested Pro stunnel and secret parsing implementation.
from pro_infrastructure_probe import parse_infra_config, start_stunnel

SCHEMA_VERSION = "nooshare.db-read.result.v2"
REQUEST_SCHEMA_VERSION = "nooshare.db-read.request.v1"
ENVELOPE_SCHEMA_VERSION = "nooshare.db-read.envelope.v1"
AAD = b"nooshare-db-read:v1"
MAX_ROWS = 1000
MAX_OFFSET = 100_000
MAX_RESULT_BYTES = 4 * 1024 * 1024
MAX_FILTERS = 32
MAX_COLUMNS = 128
MAX_GROUP_BY = 8
MAX_AGGREGATES = 16
MAX_INVENTORY_TABLES = 300
MAX_INVENTORY_COLUMNS = 8000
MAX_INVENTORY_CONSTRAINTS = 3000
MAX_INVENTORY_INDEXES = 3000
MAX_INVENTORY_TRIGGERS = 1000
AUTHORIZED_SCHEMA_INVENTORY = ("iwen", "annual_semi", "extraction", "research", "ju", "cninfo", "market", "strategy_lab", "backtest", "tong")
IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
SYSTEM_SCHEMAS = {"pg_catalog", "information_schema"}
ALLOWED_RELKINDS = {"r", "p", "m"}  # table, partitioned table, materialized view
ALLOWED_OPERATORS = {"eq": "=", "ne": "<>", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}
ALLOWED_AGGREGATES = {"count", "count_distinct", "min", "max"}


class RequestError(ValueError):
    """A safe, user-correctable request validation error."""


def _b64decode(value: str, field: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise RequestError(f"{field} is required")
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:
        raise RequestError(f"{field} must be valid base64") from exc


def _validate_identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER_RE.fullmatch(value):
        raise RequestError(f"{field} must be a PostgreSQL identifier")
    return value


def parse_issue_body(body: str) -> tuple[str, str]:
    """Return encrypted request and one-run result public key from issue JSON."""
    try:
        payload = json.loads(body or "")
    except json.JSONDecodeError as exc:
        raise RequestError("issue body must contain a JSON request envelope") from exc
    if not isinstance(payload, dict) or payload.get("schema_version") != REQUEST_SCHEMA_VERSION:
        raise RequestError("unsupported request schema")
    encrypted_request = payload.get("encrypted_request_b64")
    result_public_key_b64 = payload.get("result_public_key_b64")
    if not isinstance(encrypted_request, str) or not isinstance(result_public_key_b64, str):
        raise RequestError("encrypted request and result public key are required")
    if len(encrypted_request) > 90_000 or len(result_public_key_b64) > 12_000:
        raise RequestError("request envelope exceeds size limits")
    _b64decode(encrypted_request, "encrypted_request_b64")
    _b64decode(result_public_key_b64, "result_public_key_b64")
    return encrypted_request, result_public_key_b64


def encrypt_request_for_public_key(request: dict[str, Any], public_key_pem: bytes) -> str:
    """Client helper: encrypt a query specification for the Actions request secret."""
    try:
        public_key = load_pem_public_key(public_key_pem)
    except Exception as exc:
        raise RequestError("request public key is invalid") from exc
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
        raise RequestError("request public key must be RSA 2048-bit or stronger")
    validated = validate_query_spec(request)
    plaintext = json.dumps(validated, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    data_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, AAD)
    wrapped_key = public_key.encrypt(
        data_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    envelope = {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "wrapped_key_b64": base64.b64encode(wrapped_key).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
    }
    return base64.b64encode(json.dumps(envelope, separators=(",", ":")).encode("utf-8")).decode("ascii")


def load_request_private_key(private_key_value: str):
    """Load a raw PEM or a single-line Base64 encoding of the PEM private key."""
    normalized = private_key_value.lstrip("\ufeff").strip()
    if not normalized.startswith("-----BEGIN "):
        try:
            decoded = base64.b64decode(normalized, validate=True)
            normalized = decoded.decode("utf-8").lstrip("\ufeff").strip()
        except Exception as exc:
            raise RequestError(
                "DB_READER_REQUEST_PRIVATE_KEY must be a complete PEM private key or single-line Base64-encoded PEM"
            ) from exc
    normalized = normalized.replace("\r\n", "\n")
    try:
        private_key = load_pem_private_key(normalized.encode("utf-8"), password=None)
    except Exception as exc:
        raise RequestError(
            "DB_READER_REQUEST_PRIVATE_KEY is not a valid unencrypted PEM private key"
        ) from exc
    if not isinstance(private_key, rsa.RSAPrivateKey) or private_key.key_size < 2048:
        raise RequestError("request decryption key must be RSA 2048-bit or stronger")
    return private_key


def assert_request_private_key_matches_repository(private_key_pem: str) -> None:
    """Fail with a safe diagnostic if the Environment private key is not paired with the repo public key."""
    private_key = load_request_private_key(private_key_pem)
    try:
        public_key_path = Path(__file__).with_name("db_reader_request_public.pem")
        configured_public_key = load_pem_public_key(public_key_path.read_bytes())
    except Exception as exc:
        raise RequestError("repository request public key file is invalid") from exc
    if not isinstance(configured_public_key, rsa.RSAPublicKey):
        raise RequestError("repository request public key must use RSA")
    if configured_public_key.key_size < 2048:
        raise RequestError("repository request public key must be RSA 2048-bit or stronger")
    if private_key.public_key().public_numbers() != configured_public_key.public_numbers():
        raise RequestError("DB_READER_REQUEST_PRIVATE_KEY does not match repository request public key")


def decrypt_request(encrypted_request_b64: str, private_key_pem: str) -> dict[str, Any]:
    """Decrypt RSA-OAEP/AES-GCM hybrid request using the Actions secret key."""
    try:
        envelope = json.loads(_b64decode(encrypted_request_b64, "encrypted_request_b64"))
        if envelope.get("schema_version") != ENVELOPE_SCHEMA_VERSION:
            raise RequestError("unsupported encrypted request envelope")
        private_key = load_request_private_key(private_key_pem)
        wrapped_key = _b64decode(envelope["wrapped_key_b64"], "wrapped_key_b64")
        nonce = _b64decode(envelope["nonce_b64"], "nonce_b64")
        ciphertext = _b64decode(envelope["ciphertext_b64"], "ciphertext_b64")
        key = private_key.decrypt(
            wrapped_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, AAD)
        request = json.loads(plaintext)
    except RequestError:
        raise
    except Exception as exc:
        raise RequestError("request decryption or validation failed") from exc
    if not isinstance(request, dict):
        raise RequestError("decrypted query specification must be a JSON object")
    return validate_query_spec(request)


def validate_query_spec(spec: dict[str, Any]) -> dict[str, Any]:
    allowed = {
        "schema", "table", "columns", "filters", "order_by", "limit", "offset",
        "include_schema_inventory", "include_schema_details",
        "include_annual_report_pit_reconciliation", "group_by", "aggregates",
    }
    unknown = set(spec) - allowed
    if unknown:
        raise RequestError("query specification contains unsupported fields")

    schema = _validate_identifier(spec.get("schema"), "schema")
    table = _validate_identifier(spec.get("table"), "table")
    if schema in SYSTEM_SCHEMAS or schema.startswith("pg_toast") or schema.startswith("pg_temp"):
        raise RequestError("system schemas are not queryable")

    include_annual_report_pit_reconciliation = spec.get(
        "include_annual_report_pit_reconciliation", False
    )
    if not isinstance(include_annual_report_pit_reconciliation, bool):
        raise RequestError("include_annual_report_pit_reconciliation must be a boolean")
    if include_annual_report_pit_reconciliation:
        # Fixed, aggregate-only cross-schema audit. No caller-supplied columns,
        # predicates, joins, ordering, SQL, or output row identities are accepted.
        if set(spec) != {
            "schema", "table", "include_annual_report_pit_reconciliation"
        }:
            raise RequestError(
                "annual report PIT reconciliation accepts only its fixed schema/table selector"
            )
        if schema != "annual_semi" or table != "reconciled_report":
            raise RequestError(
                "annual report PIT reconciliation is restricted to annual_semi.reconciled_report"
            )
        return {
            "schema": schema,
            "table": table,
            "columns": [],
            "group_by": [],
            "aggregates": [],
            "filters": [],
            "order_by": [],
            "limit": 100,
            "offset": 0,
            "include_schema_inventory": False,
            "include_schema_details": False,
            "include_annual_report_pit_reconciliation": True,
        }

    include_schema_inventory = spec.get("include_schema_inventory", False)
    if not isinstance(include_schema_inventory, bool):
        raise RequestError("include_schema_inventory must be a boolean")

    include_schema_details = spec.get("include_schema_details", False)
    if not isinstance(include_schema_details, bool):
        raise RequestError("include_schema_details must be a boolean")

    group_by = spec.get("group_by", [])
    if not isinstance(group_by, list) or len(group_by) > MAX_GROUP_BY:
        raise RequestError(f"group_by must be a list of at most {MAX_GROUP_BY} columns")
    group_by = [_validate_identifier(c, "group_by column") for c in group_by]
    if len(set(group_by)) != len(group_by):
        raise RequestError("group_by columns must not contain duplicates")

    raw_aggregates = spec.get("aggregates", [])
    if not isinstance(raw_aggregates, list) or len(raw_aggregates) > MAX_AGGREGATES:
        raise RequestError(f"aggregates must be a list of at most {MAX_AGGREGATES} items")
    normalized_aggregates = []
    for item in raw_aggregates:
        if not isinstance(item, dict) or set(item) - {"op", "column", "alias"}:
            raise RequestError("each aggregate must contain op, alias, and optional column")
        op = item.get("op")
        if op not in ALLOWED_AGGREGATES:
            raise RequestError("unsupported aggregate operator")
        alias = _validate_identifier(item.get("alias"), "aggregate alias")
        if op == "count":
            column = item.get("column", "*")
            if column != "*":
                column = _validate_identifier(column, "aggregate column")
        else:
            column = item.get("column")
            if column == "*" or column is None:
                raise RequestError(f"{op} requires a column")
            column = _validate_identifier(column, "aggregate column")
        normalized_aggregates.append({"op": op, "column": column, "alias": alias})
    aliases = [item["alias"] for item in normalized_aggregates]
    if len(set(aliases)) != len(aliases):
        raise RequestError("aggregate aliases must not contain duplicates")
    if set(aliases) & set(group_by):
        raise RequestError("aggregate aliases must not collide with group_by columns")

    if group_by and not normalized_aggregates:
        raise RequestError("group_by requires aggregates")
    columns = spec.get("columns", [])
    if not isinstance(columns, list) or len(columns) > MAX_COLUMNS:
        raise RequestError(f"columns must contain between 1 and {MAX_COLUMNS} names")
    if normalized_aggregates and columns:
        raise RequestError("columns must be omitted or empty when aggregates are requested")
    if not normalized_aggregates and not columns:
        raise RequestError(f"columns must contain between 1 and {MAX_COLUMNS} names")
    columns = [_validate_identifier(c, "column") for c in columns]
    if len(set(columns)) != len(columns):
        raise RequestError("columns must not contain duplicates")

    filters = spec.get("filters", [])
    if not isinstance(filters, list) or len(filters) > MAX_FILTERS:
        raise RequestError(f"filters must be a list of at most {MAX_FILTERS} items")
    normalized_filters = []
    for item in filters:
        if not isinstance(item, dict) or set(item) - {"column", "op", "value"}:
            raise RequestError("each filter must contain column, op, and optional value")
        column = _validate_identifier(item.get("column"), "filter column")
        op = item.get("op")
        if op in ALLOWED_OPERATORS:
            if "value" not in item:
                raise RequestError("comparison filters require a value")
            value = item["value"]
        elif op in {"in", "not_in"}:
            value = item.get("value")
            if not isinstance(value, list) or not value or len(value) > 100:
                raise RequestError("in/not_in filters require 1 to 100 values")
        elif op == "is_null":
            value = None
        else:
            raise RequestError("unsupported filter operator")
        normalized_filters.append({"column": column, "op": op, "value": value})

    order_by = spec.get("order_by", [])
    if not isinstance(order_by, list) or len(order_by) > 8:
        raise RequestError("order_by must contain at most 8 items")
    normalized_order = []
    for item in order_by:
        if not isinstance(item, dict) or set(item) - {"column", "direction"}:
            raise RequestError("each order_by item must contain column and direction")
        column = _validate_identifier(item.get("column"), "order_by column")
        direction = str(item.get("direction", "asc")).lower()
        if direction not in {"asc", "desc"}:
            raise RequestError("order_by direction must be asc or desc")
        normalized_order.append({"column": column, "direction": direction})

    limit = spec.get("limit", 200)
    offset = spec.get("offset", 0)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_ROWS:
        raise RequestError(f"limit must be an integer from 1 to {MAX_ROWS}")
    if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset <= MAX_OFFSET:
        raise RequestError(f"offset must be an integer from 0 to {MAX_OFFSET}")

    return {
        "schema": schema, "table": table, "columns": columns,
        "group_by": group_by, "aggregates": normalized_aggregates,
        "filters": normalized_filters, "order_by": normalized_order,
        "limit": limit, "offset": offset,
        "include_schema_inventory": include_schema_inventory,
        "include_schema_details": include_schema_details,
        "include_annual_report_pit_reconciliation": False,
    }

def _aggregate_expression(item: dict[str, Any]):
    op = item["op"]
    column = item["column"]
    if op == "count" and column == "*":
        return sql.SQL("COUNT(*)")
    identifier = sql.Identifier(column)
    if op == "count":
        return sql.SQL("COUNT({})").format(identifier)
    if op == "count_distinct":
        return sql.SQL("COUNT(DISTINCT {})").format(identifier)
    if op == "min":
        return sql.SQL("MIN({})").format(identifier)
    return sql.SQL("MAX({})").format(identifier)


def _build_select(spec: dict[str, Any], available_columns: set[str], primary_key: list[str]):
    """Build a parameterized SELECT; identifiers are quoted, values are bound."""
    aggregates = spec.get("aggregates", [])
    group_by = spec.get("group_by", [])
    if aggregates:
        output_columns = list(group_by) + [item["alias"] for item in aggregates]
        for column in group_by:
            if column not in available_columns:
                raise RequestError("group_by column does not exist on selected relation")
        for item in aggregates:
            if item["column"] != "*" and item["column"] not in available_columns:
                raise RequestError("aggregate column does not exist on selected relation")
        select_items = [sql.Identifier(c) for c in group_by] + [
            sql.SQL("{} AS {}").format(
                _aggregate_expression(item), sql.Identifier(item["alias"])
            )
            for item in aggregates
        ]
    else:
        output_columns = list(spec["columns"])
        for column in output_columns:
            if column not in available_columns:
                raise RequestError("requested column does not exist on selected relation")
        select_items = [sql.Identifier(c) for c in output_columns]
    for item in spec["filters"]:
        if item["column"] not in available_columns:
            raise RequestError("filter column does not exist on selected relation")
    valid_order_columns = output_columns if aggregates else available_columns
    for item in spec["order_by"]:
        if item["column"] not in valid_order_columns:
            raise RequestError("order_by column does not exist on selected relation")

    query = sql.SQL("SELECT {columns} FROM {relation}").format(
        columns=sql.SQL(", ").join(select_items),
        relation=sql.Identifier(spec["schema"], spec["table"]),
    )
    params: list[Any] = []
    clauses = []
    for item in spec["filters"]:
        col = sql.Identifier(item["column"])
        op = item["op"]
        if op == "is_null":
            clauses.append(sql.SQL("{} IS NULL").format(col))
        elif op in ALLOWED_OPERATORS:
            clauses.append(sql.SQL("{} {} %s").format(col, sql.SQL(ALLOWED_OPERATORS[op])))
            params.append(item["value"])
        else:
            placeholders = sql.SQL(", ").join(sql.Placeholder() for _ in item["value"])
            operator = "NOT IN" if op == "not_in" else "IN"
            clauses.append(sql.SQL("{} {} ({})").format(col, sql.SQL(operator), placeholders))
            params.extend(item["value"])

    if clauses:
        query += sql.SQL(" WHERE ") + sql.SQL(" AND ").join(clauses)

    if aggregates and group_by:
        query += sql.SQL(" GROUP BY ") + sql.SQL(", ").join(
            sql.Identifier(c) for c in group_by
        )

    order = spec["order_by"]
    if aggregates:
        if not order and group_by:
            order = [{"column": c, "direction": "asc"} for c in group_by]
        if not order and spec["offset"] > 0:
            raise RequestError("offset pagination requires order_by or group_by")
    else:
        if not order and primary_key:
            order = [{"column": c, "direction": "asc"} for c in primary_key]
        if not order and spec["offset"] > 0:
            raise RequestError("offset pagination requires order_by or a primary key")
    if order:
        order_expr = []
        for item in order:
            direction = sql.SQL("ASC" if item["direction"] == "asc" else "DESC")
            order_expr.append(sql.SQL("{} {}").format(sql.Identifier(item["column"]), direction))
        query += sql.SQL(" ORDER BY ") + sql.SQL(", ").join(order_expr)

    query += sql.SQL(" LIMIT %s OFFSET %s")
    params.extend([spec["limit"], spec["offset"]])
    return query, params


READONLY_ROLE_FACTS_SQL = """\
SELECT
    r.rolsuper AS is_superuser,
    r.rolcreatedb AS can_create_database,
    r.rolcreaterole AS can_create_role,
    r.rolreplication AS can_replicate,
    r.rolbypassrls AS can_bypass_rls,
    d.datdba = r.oid AS owns_database,
    has_database_privilege(r.oid, d.oid, 'CREATE') AS can_create_in_database,
    has_database_privilege(r.oid, d.oid, 'TEMP') AS can_create_temp_objects,
    EXISTS (
        SELECT 1
        FROM pg_catalog.pg_namespace n
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%'
          AND n.nspname NOT LIKE 'pg_temp_%'
          AND (
              n.nspowner = r.oid
              OR pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE')
          )
    ) AS can_create_schema_objects,
    EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%'
          AND n.nspname NOT LIKE 'pg_temp_%'
          AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND (
              c.relowner = r.oid
              OR pg_catalog.has_table_privilege(r.oid, c.oid, 'INSERT')
              OR pg_catalog.has_table_privilege(r.oid, c.oid, 'UPDATE')
              OR pg_catalog.has_table_privilege(r.oid, c.oid, 'DELETE')
              OR pg_catalog.has_table_privilege(r.oid, c.oid, 'TRUNCATE')
              OR pg_catalog.has_table_privilege(r.oid, c.oid, 'REFERENCES')
              OR pg_catalog.has_table_privilege(r.oid, c.oid, 'TRIGGER')
          )
    ) AS can_write_table_data,
    EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%'
          AND n.nspname NOT LIKE 'pg_temp_%'
          AND c.relkind = 'S'
          AND (
              c.relowner = r.oid
              OR pg_catalog.has_sequence_privilege(r.oid, c.oid, 'USAGE')
              OR pg_catalog.has_sequence_privilege(r.oid, c.oid, 'UPDATE')
          )
    ) AS can_write_sequence_data,
    EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles w
        WHERE w.rolname IN ('pg_write_all_data', 'pg_execute_server_program', 'pg_write_server_files')
          AND pg_catalog.pg_has_role(r.oid, w.oid, 'MEMBER')
    ) AS member_of_privileged_write_role
FROM pg_catalog.pg_roles r
JOIN pg_catalog.pg_database d ON d.datname = current_database()
WHERE r.rolname = current_user
"""


# Sequence privileges are retained as audit facts, not a blocker for this
# query-only route. Each query is still executed in a READ ONLY transaction,
# and the connection defaults to read-only before any query is accepted.
AUDIT_ONLY_READER_ROLE_FLAGS = (
    "can_write_sequence_data",
)

FORBIDDEN_READER_ROLE_FLAGS = (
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
)


def validate_readonly_role_facts(facts: dict[str, Any] | None) -> None:
    """Reject role powers incompatible with bounded SELECT; audit sequence grants separately."""
    if not facts:
        raise RequestError("could not verify database role privileges")
    elevated = [name for name in FORBIDDEN_READER_ROLE_FLAGS if bool(facts.get(name))]
    if elevated:
        # These are permission-category identifiers only; never include connection
        # values, object names, SQL text, or database rows in the diagnostic.
        error = RequestError(
            "configured PROPOSAL database role is not least-privilege read-only; "
            f"blocking_flags={','.join(elevated)}"
        )
        # Expose only fixed permission-category identifiers in encrypted
        # diagnostics. Never serialize role names, object names, connection
        # settings, SQL, query parameters, or database rows.
        error.diagnostic_code = "readonly_role_privileges"
        error.blocking_flags = tuple(elevated)
        raise error


def assert_readonly_role(conn) -> None:
    """Check role-level powers that invalidate this read route; query transactions remain READ ONLY."""
    with conn.transaction():
        conn.execute("SET TRANSACTION READ ONLY")
        conn.execute("SET LOCAL statement_timeout = '10s'")
        facts = conn.execute(READONLY_ROLE_FACTS_SQL).fetchone()
    role_facts = dict(facts) if facts else None
    validate_readonly_role_facts(role_facts)
    audit_flags = [
        name for name in AUDIT_ONLY_READER_ROLE_FLAGS
        if role_facts and bool(role_facts.get(name))
    ]
    if audit_flags:
        # Permission-category identifiers only; never expose sequence names or ACL details.
        print(
            "DB_READ_ROLE_AUDIT: non_blocking_flags="
            f"{','.join(audit_flags)} (accepted for enforced READ ONLY SELECT route)"
        )


def _relation_metadata(conn, schema: str, table: str):
    relation = conn.execute(
        """SELECT c.oid, c.relkind
           FROM pg_catalog.pg_class c
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = %s AND c.relname = %s""",
        (schema, table),
    ).fetchone()
    if relation is None:
        raise RequestError("selected relation does not exist")
    if relation["relkind"] not in ALLOWED_RELKINDS:
        raise RequestError("selected relation is not a table or materialized view")
    permitted = conn.execute(
        "SELECT pg_catalog.has_table_privilege(current_user, %s::oid, 'SELECT') AS permitted",
        (relation["oid"],),
    ).fetchone()["permitted"]
    if not permitted:
        raise RequestError("database role does not have SELECT permission")

    column_rows = conn.execute(
        """SELECT a.attname AS column_name
           FROM pg_catalog.pg_attribute a
           WHERE a.attrelid = %s AND a.attnum > 0 AND NOT a.attisdropped
           ORDER BY a.attnum""",
        (relation["oid"],),
    ).fetchall()
    columns = {r["column_name"] for r in column_rows}
    pk_rows = conn.execute(
        """SELECT a.attname AS column_name
           FROM pg_catalog.pg_index i
           CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord)
           JOIN pg_catalog.pg_attribute a
             ON a.attrelid = i.indrelid AND a.attnum = k.attnum
           WHERE i.indrelid = %s AND i.indisprimary AND k.ord <= i.indnkeyatts
           ORDER BY k.ord""",
        (relation["oid"],),
    ).fetchall()
    primary_key = [r["column_name"] for r in pk_rows]
    return columns, primary_key


DATABASE_IDENTITY_SQL = """
SELECT
    current_database() AS database_name,
    current_user AS database_user,
    current_schema() AS current_schema,
    current_setting('server_version') AS server_version,
    current_setting('server_version_num')::integer AS server_version_num,
    inet_server_addr()::text AS server_address,
    inet_server_port() AS server_port,
    pg_postmaster_start_time() AS postmaster_started_at,
    pg_is_in_recovery() AS is_standby
"""


def _database_identity(conn) -> dict[str, Any]:
    """Capture the actual PostgreSQL database and server identity in a READ ONLY transaction."""
    row = conn.execute(DATABASE_IDENTITY_SQL).fetchone()
    if row is None:
        raise RequestError("database identity could not be captured")
    return {key: _json_value(value) for key, value in dict(row).items()}


def _authorized_schema_inventory(conn) -> dict[str, Any]:
    """Return bounded table/column metadata for the fixed read-only audit allowlist."""
    rows = conn.execute(
        """
        SELECT
            c.table_schema,
            c.table_name,
            c.ordinal_position,
            c.column_name,
            c.data_type,
            c.udt_name,
            c.is_nullable,
            c.character_maximum_length,
            c.numeric_precision,
            c.numeric_scale
        FROM information_schema.columns AS c
        JOIN information_schema.tables AS t
          ON t.table_schema = c.table_schema
         AND t.table_name = c.table_name
        WHERE c.table_schema = ANY(%s)
          AND t.table_type = 'BASE TABLE'
        ORDER BY c.table_schema, c.table_name, c.ordinal_position
        """,
        (list(AUTHORIZED_SCHEMA_INVENTORY),),
    ).fetchall()

    if len(rows) > MAX_INVENTORY_COLUMNS:
        raise RequestError("authorized schema inventory exceeds its column limit")

    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in rows:
        key = (row["table_schema"], row["table_name"])
        grouped.setdefault(key, []).append({
            "ordinal_position": row["ordinal_position"],
            "name": row["column_name"],
            "data_type": row["data_type"],
            "udt_name": row["udt_name"],
            "is_nullable": row["is_nullable"] == "YES",
            "character_maximum_length": row["character_maximum_length"],
            "numeric_precision": row["numeric_precision"],
            "numeric_scale": row["numeric_scale"],
        })

    if len(grouped) > MAX_INVENTORY_TABLES:
        raise RequestError("authorized schema inventory exceeds its table limit")

    tables = [
        {"schema": schema, "table": table, "columns": columns}
        for (schema, table), columns in sorted(grouped.items())
    ]
    return {
        "schemas": list(AUTHORIZED_SCHEMA_INVENTORY),
        "table_count": len(tables),
        "column_count": len(rows),
        "tables": tables,
    }


def _authorized_schema_details(conn) -> dict[str, Any]:
    """Return bounded pg_catalog structure metadata for the fixed read-only audit allowlist.

    This deliberately returns no business rows and accepts no caller-supplied SQL,
    relation names, expressions, or schema list. Estimated rows come from
    pg_class.reltuples and are explicitly approximate.
    """
    schema_params = (list(AUTHORIZED_SCHEMA_INVENTORY),)

    relation_rows = conn.execute(
        """
        SELECT
            n.nspname AS schema_name,
            c.relname AS table_name,
            CASE c.relkind
                WHEN 'r' THEN 'table'
                WHEN 'p' THEN 'partitioned_table'
                WHEN 'm' THEN 'materialized_view'
            END AS relation_kind,
            CASE WHEN c.reltuples >= 0
                 THEN c.reltuples::bigint
                 ELSE NULL
            END AS estimated_row_count,
            pg_catalog.pg_relation_size(c.oid)::bigint AS main_relation_bytes,
            pg_catalog.pg_total_relation_size(c.oid)::bigint AS total_relation_bytes,
            pg_catalog.obj_description(c.oid, 'pg_class') AS comment
        FROM pg_catalog.pg_class AS c
        JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
        WHERE n.nspname = ANY(%s)
          AND c.relkind IN ('r', 'p', 'm')
        ORDER BY n.nspname, c.relname
        """,
        schema_params,
    ).fetchall()

    constraint_rows = conn.execute(
        """
        SELECT
            n.nspname AS schema_name,
            t.relname AS table_name,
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
            refn.nspname AS referenced_schema,
            reft.relname AS referenced_table,
            con.condeferrable AS is_deferrable,
            con.condeferred AS initially_deferred
        FROM pg_catalog.pg_constraint AS con
        JOIN pg_catalog.pg_class AS t ON t.oid = con.conrelid
        JOIN pg_catalog.pg_namespace AS n ON n.oid = t.relnamespace
        LEFT JOIN pg_catalog.pg_class AS reft
          ON reft.oid = con.confrelid AND con.confrelid <> 0
        LEFT JOIN pg_catalog.pg_namespace AS refn ON refn.oid = reft.relnamespace
        WHERE n.nspname = ANY(%s)
          AND con.contype IN ('p', 'f', 'u', 'c', 'x')
        ORDER BY n.nspname, t.relname, con.conname
        """,
        schema_params,
    ).fetchall()

    index_rows = conn.execute(
        """
        SELECT
            n.nspname AS schema_name,
            t.relname AS table_name,
            i.relname AS index_name,
            x.indisprimary AS is_primary,
            x.indisunique AS is_unique,
            x.indisvalid AS is_valid,
            pg_catalog.pg_get_indexdef(i.oid) AS definition
        FROM pg_catalog.pg_index AS x
        JOIN pg_catalog.pg_class AS t ON t.oid = x.indrelid
        JOIN pg_catalog.pg_namespace AS n ON n.oid = t.relnamespace
        JOIN pg_catalog.pg_class AS i ON i.oid = x.indexrelid
        WHERE n.nspname = ANY(%s)
        ORDER BY n.nspname, t.relname, i.relname
        """,
        schema_params,
    ).fetchall()

    trigger_rows = conn.execute(
        """
        SELECT
            n.nspname AS schema_name,
            c.relname AS table_name,
            tg.tgname AS trigger_name,
            tg.tgenabled AS enabled_state,
            pg_catalog.pg_get_triggerdef(tg.oid, true) AS definition
        FROM pg_catalog.pg_trigger AS tg
        JOIN pg_catalog.pg_class AS c ON c.oid = tg.tgrelid
        JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
        WHERE n.nspname = ANY(%s)
          AND NOT tg.tgisinternal
        ORDER BY n.nspname, c.relname, tg.tgname
        """,
        schema_params,
    ).fetchall()

    limits = (
        (relation_rows, MAX_INVENTORY_TABLES, "table"),
        (constraint_rows, MAX_INVENTORY_CONSTRAINTS, "constraint"),
        (index_rows, MAX_INVENTORY_INDEXES, "index"),
        (trigger_rows, MAX_INVENTORY_TRIGGERS, "trigger"),
    )
    for rows, limit, label in limits:
        if len(rows) > limit:
            raise RequestError(f"authorized schema {label} metadata exceeds its limit")

    return {
        "schemas": list(AUTHORIZED_SCHEMA_INVENTORY),
        "table_count": len(relation_rows),
        "constraint_count": len(constraint_rows),
        "index_count": len(index_rows),
        "trigger_count": len(trigger_rows),
        "estimated_row_count_note": (
            "estimated_row_count uses pg_class.reltuples and may be stale; "
            "it is not an exact COUNT(*)."
        ),
        "tables": [{k: _json_value(v) for k, v in dict(row).items()} for row in relation_rows],
        "constraints": [{k: _json_value(v) for k, v in dict(row).items()} for row in constraint_rows],
        "indexes": [{k: _json_value(v) for k, v in dict(row).items()} for row in index_rows],
        "triggers": [{k: _json_value(v) for k, v in dict(row).items()} for row in trigger_rows],
    }


def read_table(conn, spec: dict[str, Any]) -> dict[str, Any]:
    """Read a bounded page plus database identity in a single READ ONLY transaction."""
    with conn.transaction():
        conn.execute("SET TRANSACTION READ ONLY")
        statement_timeout = (
            "60s"
            if spec.get("aggregates") or spec["include_annual_report_pit_reconciliation"]
            else "15s"
        )
        conn.execute(f"SET LOCAL statement_timeout = '{statement_timeout}'")
        conn.execute("SET LOCAL lock_timeout = '3s'")
        conn.execute("SET LOCAL idle_in_transaction_session_timeout = '30s'")
        captured_at = datetime.now(timezone.utc).isoformat()
        database_identity = _database_identity(conn)
        schema_inventory = (
            _authorized_schema_inventory(conn)
            if spec["include_schema_inventory"]
            else None
        )
        schema_details = (
            _authorized_schema_details(conn)
            if spec["include_schema_details"]
            else None
        )
        if spec["include_annual_report_pit_reconciliation"]:
            try:
                from annual_report_pit_reconciliation import run_annual_report_pit_reconciliation
            except ModuleNotFoundError as exc:
                if exc.name != "annual_report_pit_reconciliation":
                    raise
                raise RequestError(
                    "optional annual report PIT reconciliation implementation is not installed"
                ) from exc
            rows = run_annual_report_pit_reconciliation(conn)
        else:
            available_columns, primary_key = _relation_metadata(
                conn, spec["schema"], spec["table"]
            )
            statement, parameters = _build_select(spec, available_columns, primary_key)
            rows = conn.execute(statement, parameters).fetchall()
        normalized_rows = [{k: _json_value(v) for k, v in row.items()} for row in rows]

    result = {
        "schema_version": SCHEMA_VERSION,
        "captured_at": captured_at,
        "database_identity": database_identity,
        "query": spec,
        "row_count": len(normalized_rows),
        "rows": normalized_rows,
    }
    if schema_inventory is not None:
        result["schema_inventory"] = schema_inventory
    if schema_details is not None:
        result["schema_details"] = schema_details

    encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_RESULT_BYTES:
        raise RequestError("query result exceeds the 4 MiB output limit; reduce columns or limit")
    return result


def _json_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (date, datetime, time)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, bytes):
        return {"__bytes_base64__": base64.b64encode(value).decode("ascii")}
    if isinstance(value, dict):
        return {str(k): _json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(v) for v in value]
    raise RequestError("query returned an unsupported data type")


def _public_key_from_b64(public_key_b64: str):
    public_key_pem = _b64decode(public_key_b64, "result_public_key_b64")
    try:
        key = load_pem_public_key(public_key_pem)
    except Exception as exc:
        raise RequestError("result public key is invalid") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise RequestError("result public key must be RSA 2048-bit or stronger")
    return key


def encrypt_result(result: dict[str, Any], result_public_key_b64: str) -> bytes:
    """Encrypt JSON with AES-256-GCM and wrap the key with recipient RSA-OAEP."""
    public_key = _public_key_from_b64(result_public_key_b64)
    plaintext = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(plaintext) > MAX_RESULT_BYTES:
        raise RequestError("query result exceeds the 4 MiB output limit")
    data_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, AAD)
    wrapped_key = public_key.encrypt(
        data_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    envelope = {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "algorithm": "RSA-OAEP-SHA256+AES-256-GCM",
        "wrapped_key_b64": base64.b64encode(wrapped_key).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
    }
    return json.dumps(envelope, separators=(",", ":")).encode("utf-8")


def _write_encrypted_output(result: dict[str, Any], public_key_b64: str, output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    encrypted = encrypt_result(result, public_key_b64)
    encrypted_path = output_dir / "result.json.enc"
    encrypted_path.write_bytes(encrypted)
    manifest = {
        "schema_version": "nooshare.db-read.artifact.v1",
        "encrypted_file": encrypted_path.name,
        "encrypted_size_bytes": len(encrypted),
        "sha256": hashlib.sha256(encrypted).hexdigest(),
    }
    (output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def _safe_failure_diagnostics(phase: str, exc: BaseException) -> dict[str, Any]:
    """Return bounded failure metadata without exception messages or connection details."""
    sqlstate = getattr(exc, "sqlstate", None)
    if not isinstance(sqlstate, str) or not re.fullmatch(r"[0-9A-Z]{5}", sqlstate):
        sqlstate = None

    frames = traceback.extract_tb(exc.__traceback__) if exc.__traceback__ else []
    location = None
    if frames:
        frame = frames[-1]
        location = {
            "file": Path(frame.filename).name,
            "line": frame.lineno,
            "function": frame.name,
        }

    diagnostics = {
        "schema_version": "nooshare.db-read.failure-diagnostics.v1",
        "status": "FAIL",
        "phase": phase,
        "exception_class": type(exc).__name__,
        "sqlstate": sqlstate,
        "location": location,
    }
    if getattr(exc, "diagnostic_code", None) == "readonly_role_privileges":
        allowed_flags = set(FORBIDDEN_READER_ROLE_FLAGS)
        blocking_flags = getattr(exc, "blocking_flags", ())
        if isinstance(blocking_flags, (list, tuple, set)):
            safe_flags = sorted({
                flag for flag in blocking_flags
                if isinstance(flag, str) and flag in allowed_flags
            })
            diagnostics["diagnostic_code"] = "readonly_role_privileges"
            diagnostics["blocking_flags"] = safe_flags
    return diagnostics


def _write_failure_diagnostics(output_dir: Path, diagnostics: dict[str, Any]) -> None:
    """Persist only allowlisted diagnostic metadata; never serialize exception text."""
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "failure-diagnostics.json").write_text(
        json.dumps(diagnostics, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _format_failure_diagnostics(diagnostics: dict[str, Any]) -> str:
    location = diagnostics.get("location")
    if isinstance(location, dict):
        location_text = (
            f"{location['file']}:{location['line']}:{location['function']}"
        )
    else:
        location_text = "unavailable"
    return (
        f"phase={diagnostics['phase']} "
        f"class={diagnostics['exception_class']} "
        f"sqlstate={diagnostics['sqlstate'] or 'unavailable'} "
        f"location={location_text}"
    )


def run() -> int:
    """GitHub Actions entry point. Prints status and sanitized failure metadata only."""
    phase = "event_payload"
    output_dir = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir())) / "pro-db-read"
    try:
        event_path = os.environ.get("GITHUB_EVENT_PATH")
        if not event_path:
            raise RequestError("GitHub event payload is unavailable")
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
        issue = event.get("issue") or {}

        phase = "issue_authorization"
        if issue.get("user", {}).get("login") != "Tinnery":
            raise RequestError("request author is not authorized")
        if not str(issue.get("title", "")).startswith("[db-read]"):
            raise RequestError("issue is not a database read request")

        phase = "request_envelope"
        encrypted_request, result_public_key_b64 = parse_issue_body(issue.get("body") or "")
        request_private_key = os.environ.get("DB_READER_REQUEST_PRIVATE_KEY", "")
        if not request_private_key:
            raise RequestError("database read request key secret is not configured")

        phase = "request_key_validation"
        assert_request_private_key_matches_repository(request_private_key)

        phase = "request_decryption"
        spec = decrypt_request(encrypted_request, request_private_key)

        phase = "database_config"
        raw_config = os.environ.get("PROPOSAL", "")
        if not raw_config:
            raise RequestError("existing PROPOSAL database connection secret is not configured")
        config = parse_infra_config(raw_config)

        with tempfile.TemporaryDirectory(prefix="101-db-reader-") as temp_dir:
            phase = "stunnel_start"
            stunnel = start_stunnel(config, Path(temp_dir))
            try:
                import psycopg

                phase = "database_connect"
                conn = psycopg.connect(
                    host="127.0.0.1", port=15432,
                    dbname=config["pg_db"], user=config["pg_user"],
                    password=config["pg_password"], connect_timeout=10,
                    autocommit=True, row_factory=dict_row,
                    options="-c default_transaction_read_only=on",
                )
                try:
                    phase = "readonly_role_audit"
                    # Check actual database-role privileges before reading any business relation.
                    assert_readonly_role(conn)

                    phase = "readonly_query"
                    result = read_table(conn, spec)
                finally:
                    try:
                        conn.close()
                    except Exception:
                        phase = "database_close"
                        raise
            finally:
                try:
                    stunnel.terminate()
                    try:
                        stunnel.wait(timeout=5)
                    except Exception:
                        stunnel.kill()
                        stunnel.wait(timeout=5)
                except Exception:
                    phase = "stunnel_cleanup"
                    raise

        phase = "artifact_encryption"
        _write_encrypted_output(result, result_public_key_b64, output_dir)
        print("Encrypted database query artifact created successfully.")
        return 0
    except RequestError as exc:
        diagnostics = _safe_failure_diagnostics(phase, exc)
        _write_failure_diagnostics(output_dir, diagnostics)
        print(
            "DB_READ_REQUEST_ERROR: "
            + _format_failure_diagnostics(diagnostics),
            file=sys.stderr,
        )
        return 2
    except Exception as exc:
        # Never emit exception messages: they may contain SQL values or connection details.
        diagnostics = _safe_failure_diagnostics(phase, exc)
        _write_failure_diagnostics(output_dir, diagnostics)
        print(
            "DB_READ_ERROR: "
            + _format_failure_diagnostics(diagnostics),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(run())
