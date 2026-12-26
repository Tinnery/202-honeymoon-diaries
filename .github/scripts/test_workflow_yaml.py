from __future__ import annotations

from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]


def load(name):
    value = yaml.load(
        (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8"),
        Loader=yaml.BaseLoader,
    )
    assert isinstance(value, dict)
    return value


def test_schema_migration_workflow_has_safe_defaults_and_explicit_live_gate():
    workflow = load("schema-migrate.yml")
    assert "workflow_dispatch" in workflow["on"]
    dispatch = workflow["on"]["workflow_dispatch"]["inputs"]
    assert dispatch["dry_run"]["default"] == "true"
    assert dispatch["apply_live_ddl"]["default"] == "false"
    job = workflow["jobs"]["migrate"]
    assert "github.event.issue.user.login == 'Tinnery'" in job["if"]
    service = job["services"]["postgres"]
    assert service["image"] == "postgres:18"
    assert service["env"]["POSTGRES_DB"] == "nooshare"
    assert service["env"]["POSTGRES_USER"] == "postgres"
    steps = job["steps"]
    validate = next(step for step in steps if step.get("name") == "Validate owner-issued request without database credentials")
    assert "PG_CONFIG" not in str(validate.get("env", {}))
    assert "PROPOSAL" not in str(validate.get("env", {}))
    assert "TUNNEL_CONFIG" not in str(validate.get("env", {}))
    dry_run = next(step for step in steps if step.get("name") == "Run schema migration (disposable PostgreSQL rehearsal)")
    live = next(step for step in steps if step.get("name") == "Run schema migration (live DDL)")
    verify = next(step for step in steps if step.get("name") == "Run schema migration (read-only verification)")
    assert "secrets.PROPOSAL" not in str(dry_run.get("env", {}))
    assert "secrets.TUNNEL_CONFIG" not in str(dry_run.get("env", {}))
    assert "secrets.PG_CONFIG" not in str(dry_run.get("env", {}))
    assert dry_run["env"]["DRY_RUN"] == "true"
    assert dry_run["env"]["APPLY_LIVE_DDL"] == "false"
    assert "127.0.0.1:5432/nooshare" in dry_run["env"]["DRY_RUN_DATABASE_URL"]
    assert "secrets." not in dry_run["env"]["DRY_RUN_DATABASE_URL"]
    assert "secrets.PROPOSAL" in live["env"]["PROPOSAL"]
    assert "secrets.TUNNEL_CONFIG" in live["env"]["TUNNEL_CONFIG"]
    assert "secrets.PG_CONFIG" in live["env"]["PG_CONFIG"]
    assert live["env"]["DRY_RUN"] == "false"
    assert live["env"]["APPLY_LIVE_DDL"] == "true"
    assert "127.0.0.1:5432" not in str(live.get("env", {}))
    assert "secrets.PROPOSAL" in verify["env"]["PROPOSAL"]
    assert "secrets.TUNNEL_CONFIG" in verify["env"]["TUNNEL_CONFIG"]
    assert "secrets.NOOSHARE_RO_PG_CONFIG" in verify["env"]["NOOSHARE_RO_PG_CONFIG"]
    assert "PG_CONFIG" not in verify["env"]
    assert verify["env"]["OPERATION"] == "${{ steps.request.outputs.operation }}"
    assert verify["env"]["DRY_RUN"] == "false"
    assert verify["env"]["APPLY_LIVE_DDL"] == "false"


def test_nooshare_ci_uploads_only_encrypted_private_diagnostic_artifact():
    workflow = load("nooshare-monorepo-ci.yml")
    steps = workflow["jobs"]["nooshare-monorepo"]["steps"]
    fetch = next(step for step in steps if step.get("name") == "Fetch exact private NooShare commit")
    run = next(step for step in steps if step.get("name") == "Run selected NooShare module profile")
    upload = next(step for step in steps if step.get("name") == "Upload encrypted private failure diagnostics")
    assert "MATRIX_REPO_READ_TOKEN" in fetch["env"]
    assert "MATRIX_REPO_READ_TOKEN" not in str(run.get("env", {}))
    assert "PROPOSAL" not in str(run.get("env", {}))
    assert "diagnostics.enc.json" in upload["with"]["path"]
    assert upload["with"]["retention-days"] == "1"
