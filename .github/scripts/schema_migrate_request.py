from __future__ import annotations

import json
import os
import re
from typing import Any

from private_artifact import validate_public_key_b64

SCHEMA = "nooshare.schema-migrate.request.v1"
ALLOWED_DATABASE = "nooshare"


def parse_dict(raw: str, name: str) -> dict[str, Any]:
    try:
        value = json.loads(raw or "")
    except json.JSONDecodeError as exc:
        raise ValueError(f"{name} must be a JSON object") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    return value


def validate_request(data: dict[str, Any], configured_database: str) -> dict[str, Any]:
    expected = {
        "schema_version", "operation", "target_database",
        "confirm_database", "source_commit", "diagnostics_public_key_b64",
    }
    if not isinstance(data, dict) or set(data) != expected:
        raise ValueError("migration request keys do not match the fixed schema")
    if data["schema_version"] != SCHEMA:
        raise ValueError("unsupported schema_version")
    if not isinstance(data["operation"], str) or data["operation"] not in {"dry_run", "apply"}:
        raise ValueError("operation must be dry_run or apply")
    if not isinstance(data["source_commit"], str) or not re.fullmatch(r"[0-9a-f]{40}", data["source_commit"]):
        raise ValueError("source_commit must be a full lowercase 40-character SHA")
    for key in ("target_database", "confirm_database"):
        if not isinstance(data[key], str) or not data[key]:
            raise ValueError(f"{key} is required")
    if data["target_database"] != ALLOWED_DATABASE:
        raise ValueError("target_database is not in the explicit trial-database allowlist")
    if data["confirm_database"] != data["target_database"]:
        raise ValueError("target_database does not match confirm_database")
    if data["target_database"] != configured_database:
        raise ValueError("target_database does not match PG_CONFIG.pg_db")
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
    if not isinstance(data, dict):
        raise ValueError("Issue request must be a JSON object")
    return data


def parse_dispatch_request() -> dict[str, Any]:
    dry_run = os.environ.get("DISPATCH_DRY_RUN", "true").lower() == "true"
    apply_live = os.environ.get("DISPATCH_APPLY_LIVE_DDL", "false").lower() == "true"
    if dry_run == apply_live:
        raise ValueError("manual dispatch must select exactly one of dry_run or apply_live_ddl")
    return {
        "schema_version": SCHEMA,
        "operation": "dry_run" if dry_run else "apply",
        "target_database": os.environ.get("DISPATCH_TARGET_DATABASE", ""),
        "confirm_database": os.environ.get("DISPATCH_CONFIRM_DATABASE", ""),
        "source_commit": os.environ.get("DISPATCH_SOURCE_COMMIT", ""),
        "diagnostics_public_key_b64": os.environ.get("DISPATCH_DIAGNOSTICS_PUBLIC_KEY_B64", ""),
    }


def main() -> None:
    issue_body = os.environ.get("ISSUE_BODY", "")
    request = parse_issue_body(issue_body) if issue_body else parse_dispatch_request()
    pg_config = parse_dict(os.environ.get("PG_CONFIG", ""), "PG_CONFIG")
    configured_database = pg_config.get("pg_db")
    if not isinstance(configured_database, str) or not configured_database:
        raise ValueError("PG_CONFIG.pg_db is required")
    validated = validate_request(request, configured_database)

    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            for key in (
                "operation", "target_database", "confirm_database",
                "source_commit", "diagnostics_public_key_b64",
            ):
                handle.write(f"{key}={validated[key]}\n")
            handle.write(f"configured_database={configured_database}\n")
    print(json.dumps({
        "operation": validated["operation"],
        "target_database": validated["target_database"],
        "source_commit": validated["source_commit"],
        "diagnostic_public_key_present": True,
        "pg_config_target_matches": True,
    }, indent=2))


if __name__ == "__main__":
    main()
