#!/usr/bin/env python3
"""Schema Migration Executor for NooShare Monorepo.

Executes Alembic migrations through stunnel tunnel to PRO PostgreSQL.
Reads configuration from PROPOSAL/TUNNEL_CONFIG/PG_CONFIG secrets.

Safety gates:
- Refuses to run against protected databases (nooshare_dev/validation/stable)
- Requires explicit confirmation of target database
- Supports dry-run mode (offline SQL generation)
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


PROTECTED_DATABASES = {"nooshare_dev", "nooshare_validation", "nooshare_stable"}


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
    
    # TUNNEL_CONFIG override
    tunnel_config_raw = os.environ.get("TUNNEL_CONFIG", "")
    if tunnel_config_raw:
        try:
            tunnel_config = json.loads(tunnel_config_raw)
            for key in ("stunnel_host", "stunnel_psk"):
                if key in tunnel_config:
                    config[key] = tunnel_config[key]
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON in TUNNEL_CONFIG: {e}")
    
    # PG_CONFIG override
    pg_config_raw = os.environ.get("PG_CONFIG", "")
    if pg_config_raw:
        try:
            pg_config = json.loads(pg_config_raw)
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


def validate_target_database(target_db: str, confirm_db: str) -> None:
    """Validate target database against safety rules."""
    if not target_db:
        raise ValueError("target_database is required")
    
    if target_db != confirm_db:
        raise ValueError(
            f"target_database ({target_db}) does not match "
            f"confirm_database ({confirm_db})"
        )
    
    if target_db.lower() in PROTECTED_DATABASES:
        raise ValueError(
            f"Cannot migrate to protected database: {target_db}"
        )
    
    print(f"✓ Target database validated: {target_db}")


def run_alembic_migration(
    config: dict,
    target_db: str,
    monorepo_dir: Path,
    dry_run: bool = False,
) -> dict:
    """Execute Alembic migration through stunnel tunnel.
    
    Returns:
        dict with keys: success, stdout, stderr, target_db, dry_run
    """
    # Build database URL (through stunnel tunnel)
    db_url = (
        f"postgresql://{config['pg_user']}:{config['pg_password']}"
        f"@127.0.0.1:15432/{target_db}"
    )
    
    # Set environment variables for Alembic
    env = os.environ.copy()
    env["NOOSHARE_DB_URL"] = db_url
    env["NOOSHARE_DB_CONFIRM_DATABASE"] = target_db
    
    alembic_dir = monorepo_dir / "modules" / "nooshare_db"
    
    if dry_run:
        print("=== DRY RUN MODE ===")
        print(f"Target database: {target_db}")
        print("Generating SQL without applying...\n")
        
        # Run alembic upgrade head in offline mode (generates SQL)
        result = subprocess.run(
            ["alembic", "upgrade", "head"],
            cwd=str(alembic_dir),
            env=env,
            capture_output=True,
            text=True,
        )
    else:
        print("=== LIVE MIGRATION MODE ===")
        print(f"Target database: {target_db}")
        print("Applying migrations...\n")
        
        # Set apply flag for live migration
        env["NOOSHARE_DB_APPLY"] = "1"
        
        # Run alembic upgrade head
        result = subprocess.run(
            ["alembic", "upgrade", "head"],
            cwd=str(alembic_dir),
            env=env,
            capture_output=True,
            text=True,
        )
    
    return {
        "success": result.returncode == 0,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "target_db": target_db,
        "dry_run": dry_run,
    }


def main() -> None:
    """Main entry point for schema migration."""
    # Parse workflow inputs
    target_db = os.environ.get("TARGET_DATABASE", "")
    confirm_db = os.environ.get("CONFIRM_DATABASE", "")
    dry_run = os.environ.get("DRY_RUN", "false").lower() == "true"
    monorepo_dir = Path(os.environ.get("MONOREPO_DIR", "nooshare-monorepo"))
    
    # Load configuration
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
    
    # Validate target database
    try:
        validate_target_database(target_db, confirm_db)
    except ValueError as e:
        print(f"ERROR: {e}")
        sys.exit(2)
    
    # Start stunnel and run migration
    with tempfile.TemporaryDirectory(prefix="schema-migrate-") as tmpdir:
        work_dir = Path(tmpdir)
        stunnel_proc = None
        
        try:
            print("Starting stunnel tunnel...")
            stunnel_proc = start_stunnel(config, work_dir)
            print("✓ stunnel tunnel established on 127.0.0.1:15432")
            
            print("\nRunning Alembic migration...")
            result = run_alembic_migration(
                config, target_db, monorepo_dir, dry_run
            )
            
            # Print output
            print(result["stdout"])
            if result["stderr"]:
                print(result["stderr"], file=sys.stderr)
            
            # Save output to file for artifact
            output_dir = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir())) / "migration-output"
            output_dir.mkdir(parents=True, exist_ok=True)
            
            output_file = output_dir / "migration-result.json"
            output_file.write_text(json.dumps(result, indent=2, ensure_ascii=False))
            
            print(f"\nMigration result saved to {output_file}")
            
            if not result["success"]:
                print(f"\nERROR: Migration failed with exit code")
                sys.exit(1)
            
            print("\n✓ Migration completed successfully")
            
        except Exception as e:
            exception_class = type(e).__name__
            print(f"ERROR: {exception_class}")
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
