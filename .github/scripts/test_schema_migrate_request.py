from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import schema_migrate_request as request


def public_key_b64():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(pem).decode("ascii")


PUB = public_key_b64()
VALID = {
    "schema_version": request.SCHEMA,
    "operation": "dry_run",
    "target_database": "nooshare",
    "confirm_database": "nooshare",
    "source_commit": "a" * 40,
    "diagnostics_public_key_b64": PUB,
}


def test_request_requires_exact_allowlisted_target_and_pg_binding():
    assert request.validate_request(VALID, "nooshare") == VALID
    with pytest.raises(ValueError):
        request.validate_request(dict(VALID, target_database="nooshare_dev",
                                      confirm_database="nooshare_dev"), "nooshare_dev")
    with pytest.raises(ValueError):
        request.validate_request(VALID, "nooshare_dev")
    with pytest.raises(ValueError):
        request.validate_request(dict(VALID, confirm_database="wrong"), "nooshare")


def test_request_rejects_bad_sha_operation_and_extra_command():
    with pytest.raises(ValueError):
        request.validate_request(dict(VALID, source_commit="short"), "nooshare")
    with pytest.raises(ValueError):
        request.validate_request(dict(VALID, operation="shell"), "nooshare")
    with pytest.raises(ValueError):
        request.validate_request(dict(VALID, command="id"), "nooshare")


def test_request_requires_one_json_fence():
    fence = chr(96) * 3
    body = fence + "json\n" + json.dumps(VALID) + "\n" + fence
    assert request.parse_issue_body(body) == VALID
    with pytest.raises(ValueError):
        request.parse_issue_body(body + body)


def test_request_requires_valid_recipient_public_key():
    with pytest.raises(ValueError):
        request.validate_request(dict(VALID, diagnostics_public_key_b64="bad"), "nooshare")
