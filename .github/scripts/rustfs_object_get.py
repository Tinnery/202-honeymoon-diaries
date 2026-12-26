#!/usr/bin/env python3
"""Read exactly one RustFS object through the CI SNI tunnel; never list or write."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BUCKET = "ju-data"
S3_LOCAL_PORT = 15500
DEFAULT_OBJECT_KEY = "sklearn_data.dat"
MAX_OBJECT_BYTES = 16 * 1024 * 1024
READ_CHUNK_BYTES = 64 * 1024

REFERENCE = {
    "repository": "Tinnery/nooshare-uni",
    "commit": "a802a1c1358e3a470a8fa0dacd7bd340510016e0",
    "path": "third_script/sklearn_data.dat",
    "git_blob_sha1": "25bfd9206b3feb352fc2427baedfd8c3b6b72d94",
    "size_bytes": 2_250_152,
}
SAFE_S3_ERROR_CODES = {
    "AccessDenied",
    "InvalidAccessKeyId",
    "SignatureDoesNotMatch",
    "NoSuchBucket",
    "NoSuchKey",
    "SlowDown",
    "RequestTimeout",
    "ServiceUnavailable",
    "InternalError",
    "InvalidRequest",
    "MethodNotAllowed",
}


class ProbeError(RuntimeError):
    """A fixed diagnostic code; never contains secret or remote error text."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def validate_object_key(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ProbeError("object_key_missing")
    if len(value.encode("utf-8")) > 1024:
        raise ProbeError("object_key_too_long")
    if value.startswith("/") or any(part == ".." for part in value.split("/")):
        raise ProbeError("object_key_invalid_path")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ProbeError("object_key_contains_control_character")
    return value


def parse_relay_endpoint(value: str) -> tuple[str, int]:
    if not isinstance(value, str) or not value or "\n" in value or "\r" in value:
        raise ProbeError("stunnel_endpoint_invalid")
    try:
        parsed = urlsplit(f"tcp://{value.strip()}")
        host = parsed.hostname
        port = parsed.port or 27002
    except ValueError as exc:
        raise ProbeError("stunnel_endpoint_invalid") from exc

    if (
        not host
        or parsed.username
        or parsed.password
        or parsed.path
        or parsed.query
        or parsed.fragment
        or not 1 <= port <= 65535
    ):
        raise ProbeError("stunnel_endpoint_invalid")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        # The CI relay is a DNS name or IPv4 address, not an arbitrary URI.
        raise ProbeError("stunnel_endpoint_invalid")
    return host, port


def load_probe_config() -> dict[str, str]:
    """Load configuration from TUNNEL_CONFIG and RUSTFS_CONFIG secrets.
    
    The two required Secrets are intentionally scoped:
    - TUNNEL_CONFIG: stunnel_host and stunnel_psk for the CI SNI tunnel
    - RUSTFS_CONFIG: rustfs_access_key and rustfs_secret_key only

    The approved bucket (ju-data) and local S3 tunnel port (15500) are fixed
    by this probe; they are not read from RUSTFS_CONFIG.
    """
    # Load TUNNEL_CONFIG
    tunnel_raw = os.environ.get("TUNNEL_CONFIG", "")
    if not tunnel_raw:
        raise ProbeError("tunnel_config_secret_missing")
    try:
        tunnel = json.loads(tunnel_raw)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ProbeError("tunnel_config_secret_invalid_json") from exc
    if not isinstance(tunnel, dict):
        raise ProbeError("tunnel_config_secret_not_object")

    tunnel_required = ("stunnel_host", "stunnel_psk")
    tunnel_missing = [
        name for name in tunnel_required
        if not isinstance(tunnel.get(name), str) or not tunnel[name].strip()
    ]
    if tunnel_missing:
        raise ProbeError("tunnel_config_missing_fields:" + ",".join(tunnel_missing))

    if "\n" in tunnel["stunnel_psk"] or "\r" in tunnel["stunnel_psk"]:
        raise ProbeError("stunnel_psk_invalid")
    parse_relay_endpoint(tunnel["stunnel_host"])

    # Load RUSTFS_CONFIG
    rustfs_raw = os.environ.get("RUSTFS_CONFIG", "")
    if not rustfs_raw:
        raise ProbeError("rustfs_config_secret_missing")
    try:
        rustfs = json.loads(rustfs_raw)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ProbeError("rustfs_config_secret_invalid_json") from exc
    if not isinstance(rustfs, dict):
        raise ProbeError("rustfs_config_secret_not_object")

    rustfs_required = ("rustfs_access_key", "rustfs_secret_key")
    rustfs_missing = [
        name for name in rustfs_required
        if not isinstance(rustfs.get(name), str) or not rustfs[name].strip()
    ]
    if rustfs_missing:
        raise ProbeError("rustfs_config_missing_fields:" + ",".join(rustfs_missing))

    return {
        "stunnel_host": tunnel["stunnel_host"],
        "stunnel_psk": tunnel["stunnel_psk"],
        "rustfs_access_key": rustfs["rustfs_access_key"],
        "rustfs_secret_key": rustfs["rustfs_secret_key"],
    }


def listener_ready(port: int) -> bool:
    result = subprocess.run(
        ["ss", "-ltnH"],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode == 0 and f"127.0.0.1:{port}" in result.stdout


def start_rustfs_stunnel(config: dict[str, str], work_dir: Path) -> subprocess.Popen[bytes]:
    host, port = parse_relay_endpoint(config["stunnel_host"])
    psk_file = work_dir / "ci-psk.txt"
    conf_file = work_dir / "ci-rustfs-stunnel.conf"

    psk_file.write_text(config["stunnel_psk"] + "\n", encoding="utf-8")
    psk_file.chmod(0o600)
    conf_file.write_text(
        "\n".join(
            (
                "foreground = yes",
                "pid =",
                "debug = 0",
                "sslVersionMin = TLSv1.2",
                "",
                "[rustfs]",
                "client = yes",
                f"accept = 127.0.0.1:{S3_LOCAL_PORT}",
                f"connect = {host}:{port}",
                "sni = rustfs.noos.com",
                "ciphers = PSK",
                f"PSKsecrets = {psk_file}",
                "",
            )
        ),
        encoding="utf-8",
    )
    conf_file.chmod(0o600)

    binary = shutil.which("stunnel") or shutil.which("stunnel4")
    if not binary:
        raise ProbeError("stunnel_executable_missing")

    process = subprocess.Popen(
        [binary, str(conf_file)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise ProbeError("stunnel_process_exited")
        if listener_ready(S3_LOCAL_PORT):
            return process
        time.sleep(0.25)

    terminate_stunnel(process)
    raise ProbeError("stunnel_listener_timeout")


def terminate_stunnel(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def create_s3_client(config: dict[str, str]):
    import boto3
    from botocore.config import Config

    return boto3.client(
        "s3",
        endpoint_url=f"http://127.0.0.1:{S3_LOCAL_PORT}",
        region_name="us-east-1",
        aws_access_key_id=config["rustfs_access_key"],
        aws_secret_access_key=config["rustfs_secret_key"],
        config=Config(
            connect_timeout=10,
            read_timeout=60,
            retries={"total_max_attempts": 1},
            s3={"addressing_style": "path"},
            signature_version="s3v4",
        ),
    )


def calculate_file_hashes(path: Path) -> dict[str, Any]:
    size_bytes = path.stat().st_size
    sha256 = hashlib.sha256()
    git_blob_sha1 = hashlib.sha1()
    git_blob_sha1.update(f"blob {size_bytes}\0".encode("ascii"))

    with path.open("rb") as stream:
        while chunk := stream.read(READ_CHUNK_BYTES):
            sha256.update(chunk)
            git_blob_sha1.update(chunk)

    blob_hex = git_blob_sha1.hexdigest()
    return {
        "size_bytes": size_bytes,
        "sha256": sha256.hexdigest(),
        "git_blob_sha1": blob_hex,
        "matches_reference_size": size_bytes == REFERENCE["size_bytes"],
        "matches_reference_git_blob": blob_hex == REFERENCE["git_blob_sha1"],
    }


def download_one_object(client: Any, object_key: str, output_dir: Path) -> dict[str, Any]:
    """Make one GetObject call, stream it to disk, and verify all received bytes."""
    object_key = validate_object_key(object_key)
    response = client.get_object(Bucket=BUCKET, Key=object_key)
    body = response.get("Body")
    if body is None or not callable(getattr(body, "read", None)):
        raise ProbeError("get_object_body_missing")

    content_length = response.get("ContentLength")
    if content_length is not None:
        if not isinstance(content_length, int) or content_length < 0:
            body.close()
            raise ProbeError("get_object_content_length_invalid")
        if content_length > MAX_OBJECT_BYTES:
            body.close()
            raise ProbeError("object_exceeds_size_limit")

    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / "sklearn_data.dat"
    partial = output_dir / "sklearn_data.dat.partial"
    target.unlink(missing_ok=True)
    partial.unlink(missing_ok=True)
    bytes_written = 0

    try:
        with partial.open("wb") as stream:
            while True:
                chunk = body.read(READ_CHUNK_BYTES)
                if not chunk:
                    break
                if not isinstance(chunk, (bytes, bytearray, memoryview)):
                    raise ProbeError("get_object_body_invalid_chunk")
                bytes_written += len(chunk)
                if bytes_written > MAX_OBJECT_BYTES:
                    raise ProbeError("object_exceeds_size_limit")
                stream.write(chunk)

        if content_length is not None and bytes_written != content_length:
            raise ProbeError("download_length_mismatch")
        if bytes_written == 0:
            raise ProbeError("object_empty")
        partial.replace(target)
        hashes = calculate_file_hashes(target)
        return {
            "bucket": BUCKET,
            "object_key": object_key,
            "get_object_calls": 1,
            "operation": "GetObject",
            "writes_to_rustfs": False,
            "content_length_header": content_length,
            **hashes,
            "plaintext_file_name": target.name,
            "_local_path": str(target),
            "reference": REFERENCE,
            "captured_at": utc_now(),
        }
    except Exception:
        partial.unlink(missing_ok=True)
        target.unlink(missing_ok=True)
        raise
    finally:
        body.close()


def load_recipient_public_key(encoded: str):
    """Load a user-supplied RSA public key; the matching private key stays local."""
    if not isinstance(encoded, str) or not encoded.strip():
        raise ProbeError("recipient_public_key_missing")
    if len(encoded) > 16_384:
        raise ProbeError("recipient_public_key_too_large")
    try:
        pem = base64.b64decode(encoded, validate=True)
        public_key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError) as exc:
        raise ProbeError("recipient_public_key_invalid") from exc

    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
        raise ProbeError("recipient_public_key_unsupported")
    public_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fingerprint = hashlib.sha256(public_der).hexdigest()
    return public_key, fingerprint


def encrypt_artifact(
    plaintext_path: Path,
    artifact_dir: Path,
    recipient_public_key: rsa.RSAPublicKey,
    recipient_fingerprint: str,
) -> dict[str, Any]:
    """Encrypt the downloaded bytes; only ciphertext is eligible for upload."""
    plaintext = plaintext_path.read_bytes()
    if not plaintext or len(plaintext) > MAX_OBJECT_BYTES:
        raise ProbeError("plaintext_size_out_of_bounds")

    data_key = os.urandom(32)
    nonce = os.urandom(12)
    aad = b"nooshare.rustfs.single-object.v1"
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, aad)
    wrapped_key = recipient_public_key.encrypt(
        data_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    artifact_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = artifact_dir / "sklearn_data.dat.aesgcm"
    artifact_path.write_bytes(ciphertext)
    return {
        "artifact_file": artifact_path.name,
        "encrypted_size_bytes": len(ciphertext),
        "encrypted_sha256": hashlib.sha256(ciphertext).hexdigest(),
        "encryption": {
            "content_algorithm": "AES-256-GCM",
            "key_wrap_algorithm": "RSA-OAEP-SHA256",
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "wrapped_data_key_b64": base64.b64encode(wrapped_key).decode("ascii"),
            "aad_b64": base64.b64encode(aad).decode("ascii"),
            "recipient_public_key_sha256": recipient_fingerprint,
        },
        "plaintext_uploaded": False,
    }


def sanitized_failure(exc: Exception, phase: str, object_key: str) -> dict[str, Any]:
    diagnostic: dict[str, Any] = {
        "schema_version": "rustfs-single-object-get.v1",
        "status": "FAIL",
        "phase": phase,
        "bucket": BUCKET,
        "object_key": object_key,
        "writes_to_rustfs": False,
        "captured_at": utc_now(),
        "exception_class": type(exc).__name__,
    }

    if isinstance(exc, ProbeError):
        diagnostic["error_code"] = exc.code
    else:
        try:
            from botocore.exceptions import ClientError
            if isinstance(exc, ClientError):
                error = exc.response.get("Error", {})
                code = error.get("Code")
                if isinstance(code, str) and code in SAFE_S3_ERROR_CODES:
                    diagnostic["s3_error_code"] = code
                status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
                if isinstance(status, int):
                    diagnostic["http_status"] = status
        except ImportError:
            pass

    frames = traceback.extract_tb(exc.__traceback__)
    if frames:
        frame = frames[-1]
        diagnostic["callsite"] = {
            "file": Path(frame.filename).name,
            "line": frame.lineno,
            "function": frame.name,
        }
    # Deliberately omit exception messages, request headers, hostnames and credentials.
    return diagnostic


def main() -> int:
    runner_temp = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir()))
    artifact_dir = runner_temp / "rustfs-object"
    plaintext_dir = runner_temp / "rustfs-work"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    object_key = os.environ.get("RUSTFS_OBJECT_KEY", DEFAULT_OBJECT_KEY)
    phase = "object_key_validation"
    process: subprocess.Popen[bytes] | None = None

    try:
        object_key = validate_object_key(object_key)
        phase = "recipient_key_validation"
        recipient_public_key, recipient_fingerprint = load_recipient_public_key(
            os.environ.get("RUSTFS_ARTIFACT_PUBLIC_KEY_B64", "")
        )
        phase = "tunnel_and_rustfs_config_validation"
        config = load_probe_config()
        phase = "stunnel_start"
        with tempfile.TemporaryDirectory(prefix="101-rustfs-get-") as tmp:
            process = start_rustfs_stunnel(config, Path(tmp))
            try:
                phase = "s3_client_creation"
                client = create_s3_client(config)
                phase = "get_object"
                metadata = download_one_object(client, object_key, plaintext_dir)
            finally:
                terminate_stunnel(process)
                process = None

        phase = "encrypt_artifact"
        plaintext_path = Path(metadata.pop("_local_path"))
        metadata.pop("plaintext_file_name", None)
        encryption_metadata = encrypt_artifact(
            plaintext_path,
            artifact_dir,
            recipient_public_key,
            recipient_fingerprint,
        )
        plaintext_path.unlink(missing_ok=True)

        result = {
            "schema_version": "rustfs-single-object-get.v1",
            "status": "PASS",
            "phase": "completed",
            **metadata,
            **encryption_metadata,
        }
        write_json(artifact_dir / "manifest.json", result)
        print(
            "RUSTFS_OBJECT_GET=PASS "
            f"bytes={metadata['size_bytes']} "
            f"sha256={metadata['sha256']} "
            f"encrypted_sha256={encryption_metadata['encrypted_sha256']} "
            f"git_blob_match={str(metadata['matches_reference_git_blob']).lower()} "
            "plaintext_uploaded=false"
        )
        return 0
    except Exception as exc:  # noqa: BLE001 - only sanitized fields are emitted
        result = sanitized_failure(exc, phase, object_key)
        try:
            write_json(artifact_dir / "manifest.json", result)
        except Exception:
            pass
        print(
            "RUSTFS_OBJECT_GET=FAIL "
            f"phase={phase} "
            f"exception={result['exception_class']} "
            f"code={result.get('error_code', result.get('s3_error_code', 'unavailable'))} "
            f"location={result.get('callsite', {}).get('file', 'unavailable')}:"
            f"{result.get('callsite', {}).get('line', 'unavailable')}"
        )
        return 1
    finally:
        if process is not None:
            terminate_stunnel(process)
        shutil.rmtree(plaintext_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
