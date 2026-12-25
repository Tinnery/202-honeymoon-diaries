from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from private_artifact import AAD, SCHEMA, encrypt_json_artifact, validate_public_key_b64


def keypair():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return private, base64.b64encode(public_pem).decode("ascii"), private_pem


def decrypt(path, private_pem):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    envelope = json.loads(path.read_text())
    assert envelope["schema_version"] == SCHEMA
    private = load_pem_private_key(private_pem, password=None)
    data_key = private.decrypt(
        base64.b64decode(envelope["wrapped_key_b64"]),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    plaintext = AESGCM(data_key).decrypt(
        base64.b64decode(envelope["nonce_b64"]),
        base64.b64decode(envelope["ciphertext_b64"]),
        AAD,
    )
    return json.loads(plaintext)


def test_encrypt_json_artifact_round_trip(tmp_path):
    payload = {"step": "tests", "stderr": "private traceback", "passed": 12}
    private, public_b64, private_pem = keypair()
    output = tmp_path / "private.enc.json"
    result = encrypt_json_artifact(payload, public_b64, output)
    assert output.exists()
    assert result["sha256"]
    assert decrypt(output, private_pem) == payload
    assert b"private traceback" not in output.read_bytes()


def test_rejects_non_rsa_key():
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1()).public_key()
    pem = key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with pytest.raises(ValueError):
        validate_public_key_b64(base64.b64encode(pem).decode("ascii"))


def test_rejects_invalid_base64_or_pem():
    with pytest.raises(ValueError):
        validate_public_key_b64("not-base64!")
    with pytest.raises(ValueError):
        validate_public_key_b64(base64.b64encode(b"not pem").decode("ascii"))
