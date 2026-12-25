from __future__ import annotations

import base64
import hashlib
import json
import secrets
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AAD = b"nooshare.private-artifact.v1"
SCHEMA = "nooshare.private-artifact.v1"


def validate_public_key_b64(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError("diagnostic_public_key_b64 is required")
    try:
        pem = base64.b64decode(value, validate=True)
        key = serialization.load_pem_public_key(pem)
    except Exception as exc:
        raise ValueError("diagnostic public key is not valid base64 PEM") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("diagnostic public key must be RSA 2048-bit or stronger")
    return pem


def encrypt_json_artifact(payload: dict[str, Any], public_key_b64: str, output: Path) -> dict[str, str]:
    public_key = serialization.load_pem_public_key(validate_public_key_b64(public_key_b64))
    plaintext = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    data_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, AAD)
    wrapped_key = public_key.encrypt(
        data_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    envelope = {
        "schema_version": SCHEMA,
        "algorithm": "RSA-OAEP-SHA256+A256GCM",
        "wrapped_key_b64": base64.b64encode(wrapped_key).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(envelope, indent=2) + "\n").encode("utf-8")
    output.write_bytes(raw)
    return {"path": str(output), "sha256": hashlib.sha256(raw).hexdigest()}
