"""Public-key signing helpers for pairing over an unencrypted LAN transport."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def encode_key(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_key(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def generate_agent_keypair() -> tuple[str, str]:
    private_key = Ed25519PrivateKey.generate()
    private_raw = private_key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    public_raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return encode_key(private_raw), encode_key(public_raw)


def derive_pairing_poll_token(
    secret_key: str,
    request_id: int,
    agent_public_key: str,
) -> str:
    message = (
        b"netmon-pairing-poll-v1\0"
        + str(request_id).encode("ascii")
        + b"\0"
        + agent_public_key.encode("ascii")
    )
    digest = hmac.new(secret_key.encode("utf-8"), message, hashlib.sha256).digest()
    return "nmr_" + encode_key(digest)


def derive_browser_device_token(secret_key: str, device_id: int) -> str:
    message = b"netmon-browser-device-v1\0" + str(device_id).encode("ascii")
    digest = hmac.new(secret_key.encode("utf-8"), message, hashlib.sha256).digest()
    return "nmd_" + encode_key(digest)


def derive_server_private_key(secret_key: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(
        b"netmon-ui-pairing-server-key-v1\0" + secret_key.encode("utf-8")
    ).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def server_public_key(secret_key: str) -> str:
    raw = derive_server_private_key(secret_key).public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return encode_key(raw)


def server_fingerprint(public_key: str) -> str:
    digest = hashlib.sha256(decode_key(public_key)).hexdigest()
    return ":".join(digest[index : index + 4] for index in range(0, len(digest), 4))


def request_signing_bytes(
    method: str,
    target: str,
    timestamp: str,
    nonce: str,
    body: bytes,
) -> bytes:
    body_hash = hashlib.sha256(body).hexdigest()
    fields = (
        "NETMON-SIGNED-REQUEST-v1",
        method.upper(),
        target,
        timestamp,
        nonce,
        body_hash,
    )
    return "\n".join(fields).encode("utf-8")


def sign_agent_request(
    private_key: str,
    method: str,
    target: str,
    timestamp: str,
    nonce: str,
    body: bytes,
) -> str:
    key = Ed25519PrivateKey.from_private_bytes(decode_key(private_key))
    return encode_key(key.sign(request_signing_bytes(method, target, timestamp, nonce, body)))


def verify_agent_request(
    public_key: str,
    signature: str,
    method: str,
    target: str,
    timestamp: str,
    nonce: str,
    body: bytes,
) -> bool:
    try:
        key = Ed25519PublicKey.from_public_bytes(decode_key(public_key))
        key.verify(
            decode_key(signature),
            request_signing_bytes(method, target, timestamp, nonce, body),
        )
    except (ValueError, InvalidSignature):
        return False
    return True


def sign_server_response(
    secret_key: str,
    method: str,
    target: str,
    timestamp: str,
    nonce: str,
    body: bytes,
) -> str:
    return encode_key(
        derive_server_private_key(secret_key).sign(
            request_signing_bytes(method, target, timestamp, nonce, body)
        )
    )


def sign_server_payload(secret_key: str, payload: Mapping[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return encode_key(derive_server_private_key(secret_key).sign(canonical))


def verify_server_payload(
    public_key: str,
    payload: Mapping[str, Any],
    signature: str,
) -> bool:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    try:
        Ed25519PublicKey.from_public_bytes(decode_key(public_key)).verify(
            decode_key(signature),
            canonical,
        )
    except (ValueError, InvalidSignature):
        return False
    return True


def verify_server_response(
    public_key: str,
    signature: str,
    method: str,
    target: str,
    timestamp: str,
    nonce: str,
    body: bytes,
) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(decode_key(public_key)).verify(
            decode_key(signature),
            request_signing_bytes(method, target, timestamp, nonce, body),
        )
    except (ValueError, InvalidSignature):
        return False
    return True
