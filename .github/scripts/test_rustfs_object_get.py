from __future__ import annotations

import base64
import hashlib
import io
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import rustfs_object_get as probe


class FakeBody(io.BytesIO):
    def __init__(self, payload: bytes):
        super().__init__(payload)
        self.closed_by_probe = False
        self.bytes_read = 0

    def read(self, size=-1):
        chunk = super().read(size)
        self.bytes_read += len(chunk)
        return chunk

    def close(self):
        self.closed_by_probe = True
        super().close()


class FakeS3:
    def __init__(self, payload: bytes, content_length: int | None = None):
        self.body = FakeBody(payload)
        self.content_length = len(payload) if content_length is None else content_length
        self.calls: list[dict[str, str]] = []

    def get_object(self, **kwargs):
        self.calls.append(kwargs)
        return {"Body": self.body, "ContentLength": self.content_length}


def test_validate_object_key_rejects_path_traversal_and_control_chars():
    with pytest.raises(probe.ProbeError, match="object_key_invalid_path"):
        probe.validate_object_key("../sklearn_data.dat")
    with pytest.raises(probe.ProbeError, match="object_key_contains_control_character"):
        probe.validate_object_key("folder/\nfile.dat")


def test_parse_relay_endpoint_defaults_to_ci_router_port():
    assert probe.parse_relay_endpoint("ci-relay.example.net") == (
        "ci-relay.example.net",
        27002,
    )
    assert probe.parse_relay_endpoint("ci-relay.example.net:27003") == (
        "ci-relay.example.net",
        27003,
    )


def test_load_probe_config_requires_rustfs_config_secret(monkeypatch, capsys):
    """Missing RUSTFS_CONFIG secret should fail with a non-leaking error."""
    tunnel_secret = "do-not-print-this-tunnel-secret"
    monkeypatch.setenv(
        "TUNNEL_CONFIG",
        json.dumps(
            {
                "stunnel_host": "relay.example.net",
                "stunnel_psk": tunnel_secret,
            }
        ),
    )
    # RUSTFS_CONFIG not set - should fail immediately
    with pytest.raises(probe.ProbeError) as error:
        probe.load_probe_config()
    assert "rustfs_config_secret_missing" in str(error.value)
    assert tunnel_secret not in str(error.value)
    assert tunnel_secret not in capsys.readouterr().out


def test_load_probe_config_requires_rustfs_fields_without_leaking_values(monkeypatch, capsys):
    """RUSTFS_CONFIG present but missing required fields should fail without leaking secrets."""
    tunnel_secret = "do-not-print-this-tunnel-secret"
    rustfs_secret = "do-not-print-this-rustfs-secret"
    monkeypatch.setenv(
        "TUNNEL_CONFIG",
        json.dumps(
            {
                "stunnel_host": "relay.example.net",
                "stunnel_psk": tunnel_secret,
            }
        ),
    )
    monkeypatch.setenv(
        "RUSTFS_CONFIG",
        json.dumps(
            {
                "rustfs_access_key": rustfs_secret,
                # missing rustfs_secret_key and rustfs_bucket
            }
        ),
    )
    with pytest.raises(probe.ProbeError) as error:
        probe.load_probe_config()
    err_str = str(error.value)
    assert "rustfs_secret_key" in err_str or "rustfs_bucket" in err_str or "missing" in err_str
    assert tunnel_secret not in err_str
    assert rustfs_secret not in err_str
    assert tunnel_secret not in capsys.readouterr().out


def test_download_one_object_calls_get_object_once_and_hashes_full_bytes(tmp_path: Path):
    payload = b"single object bytes for integrity verification"
    expected_blob = hashlib.sha1(
        f"blob {len(payload)}\0".encode("ascii") + payload
    ).hexdigest()
    original_blob = probe.REFERENCE["git_blob_sha1"]
    original_size = probe.REFERENCE["size_bytes"]
    probe.REFERENCE["git_blob_sha1"] = expected_blob
    probe.REFERENCE["size_bytes"] = len(payload)
    client = FakeS3(payload)
    try:
        metadata = probe.download_one_object(client, "sklearn_data.dat", tmp_path)
    finally:
        probe.REFERENCE["git_blob_sha1"] = original_blob
        probe.REFERENCE["size_bytes"] = original_size

    assert client.calls == [{"Bucket": "ju-data", "Key": "sklearn_data.dat"}]
    assert client.body.closed_by_probe is True
    assert (tmp_path / "sklearn_data.dat").read_bytes() == payload
    assert metadata["get_object_calls"] == 1
    assert metadata["operation"] == "GetObject"
    assert metadata["writes_to_rustfs"] is False
    assert metadata["size_bytes"] == len(payload)
    assert metadata["sha256"] == hashlib.sha256(payload).hexdigest()
    assert metadata["matches_reference_git_blob"] is True


def test_download_length_mismatch_removes_partial_and_closes_body(tmp_path: Path):
    client = FakeS3(b"short", content_length=99)
    with pytest.raises(probe.ProbeError, match="download_length_mismatch"):
        probe.download_one_object(client, "sklearn_data.dat", tmp_path)
    assert client.body.closed_by_probe is True
    assert not (tmp_path / "sklearn_data.dat").exists()
    assert not (tmp_path / "sklearn_data.dat.partial").exists()


def test_download_rejects_oversized_content_before_reading(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(probe, "MAX_OBJECT_BYTES", 4)
    client = FakeS3(b"large", content_length=5)
    with pytest.raises(probe.ProbeError, match="object_exceeds_size_limit"):
        probe.download_one_object(client, "sklearn_data.dat", tmp_path)
    assert client.body.closed_by_probe is True
    assert client.body.bytes_read == 0
    assert not (tmp_path / "sklearn_data.dat").exists()


def test_sanitized_failure_omits_exception_message_and_secret():
    secret = "never-log-secret"
    try:
        raise RuntimeError(f"failure containing {secret}")
    except RuntimeError as exc:
        diagnostic = probe.sanitized_failure(exc, "get_object", "sklearn_data.dat")
    serialized = json.dumps(diagnostic)
    assert secret not in serialized
    assert "failure containing" not in serialized
    assert diagnostic["status"] == "FAIL"
    assert diagnostic["writes_to_rustfs"] is False

def test_load_recipient_public_key_requires_valid_rsa_key():
    with pytest.raises(probe.ProbeError, match="recipient_public_key_missing"):
        probe.load_recipient_public_key("")

    with pytest.raises(probe.ProbeError, match="recipient_public_key_invalid"):
        probe.load_recipient_public_key("not-base64!")


def test_encrypt_artifact_uploads_only_authenticated_ciphertext(tmp_path: Path):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    encoded_public_key = base64.b64encode(pem).decode("ascii")
    loaded_public_key, fingerprint = probe.load_recipient_public_key(encoded_public_key)

    plaintext = b"private RustFS object bytes"
    plaintext_path = tmp_path / "private-work" / "sklearn_data.dat"
    plaintext_path.parent.mkdir(parents=True)
    plaintext_path.write_bytes(plaintext)
    artifact_dir = tmp_path / "public-artifact"

    metadata = probe.encrypt_artifact(
        plaintext_path,
        artifact_dir,
        loaded_public_key,
        fingerprint,
    )

    ciphertext_path = artifact_dir / metadata["artifact_file"]
    ciphertext = ciphertext_path.read_bytes()
    encryption = metadata["encryption"]
    wrapped_key = base64.b64decode(encryption["wrapped_data_key_b64"])
    nonce = base64.b64decode(encryption["nonce_b64"])
    aad = base64.b64decode(encryption["aad_b64"])
    data_key = private_key.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=probe.hashes.SHA256()),
            algorithm=probe.hashes.SHA256(),
            label=None,
        ),
    )
    assert AESGCM(data_key).decrypt(nonce, ciphertext, aad) == plaintext
    assert metadata["plaintext_uploaded"] is False
    assert metadata["encrypted_sha256"] == hashlib.sha256(ciphertext).hexdigest()
    assert fingerprint == encryption["recipient_public_key_sha256"]
    assert sorted(path.name for path in artifact_dir.iterdir()) == [
        "sklearn_data.dat.aesgcm"
    ]
    assert plaintext not in ciphertext

