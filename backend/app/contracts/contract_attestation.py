"""Cryptographic contract canonicalisation and Ed25519 signing/verification (Add-On 2)."""
from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)

CANONICALIZATION_VERSION = "recoverygate-canonical-v1"
STRIPPED_ENVELOPE_KEYS = frozenset(
    {
        "signature",
        "signer_key_id",
        "approved_at",
        "signature_valid",
        "content_hash",
        "canonicalization",
    }
)


def canonicalize_contract(content: dict[str, Any]) -> bytes:
    """Convert a parsed contract dictionary into deterministic canonical UTF-8 bytes.

    Formatting, whitespace, and key ordering changes do not affect canonical output.
    """
    cleaned = {k: v for k, v in content.items() if k not in STRIPPED_ENVELOPE_KEYS}
    canonical_str = json.dumps(
        cleaned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return canonical_str.encode("utf-8")


def compute_content_hash(canonical_bytes: bytes) -> str:
    """Return prefixed SHA-256 digest of canonical contract bytes."""
    return f"sha256:{hashlib.sha256(canonical_bytes).hexdigest()}"


def sign_canonical_bytes(canonical_bytes: bytes, private_key_pem: bytes) -> str:
    """Produce a base64-encoded detached Ed25519 signature over canonical bytes."""
    key = load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Contract signing key must be an Ed25519 private key")
    signature_bytes = key.sign(canonical_bytes)
    return base64.b64encode(signature_bytes).decode("ascii")


def load_public_key_pem(pem_bytes: bytes) -> Ed25519PublicKey:
    """Load an Ed25519 public key from PEM bytes."""
    key = load_pem_public_key(pem_bytes)
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("Public key must be an Ed25519 public key")
    return key


class PublicKeyRegistry:
    """In-memory / filesystem registry of trusted Ed25519 verification public keys.

    Keys are never sourced from PostgreSQL contract records.
    """

    def __init__(self, keys: dict[str, Ed25519PublicKey] | None = None) -> None:
        self._keys: dict[str, Ed25519PublicKey] = dict(keys or {})

    def register_pem(self, key_id: str, pem_bytes: bytes) -> None:
        self._keys[key_id] = load_public_key_pem(pem_bytes)

    def register_file(self, key_id: str, path: Path) -> None:
        self.register_pem(key_id, path.read_bytes())

    def get(self, key_id: str) -> Ed25519PublicKey | None:
        return self._keys.get(key_id)

    def merge(self, other: PublicKeyRegistry) -> PublicKeyRegistry:
        merged = PublicKeyRegistry(self._keys)
        merged._keys.update(other._keys)
        return merged


@dataclass(frozen=True)
class ContractSignatureMetadata:
    """Detached Ed25519 signature metadata attached to an approved contract version."""

    contract_id: str
    version: int
    algorithm: str
    canonicalization: str
    content_hash: str
    signer_key_id: str
    signature: str
    approved_at: datetime


@dataclass(frozen=True)
class ContractVerificationResult:
    """Independent worker-side verification outcome."""

    verified: bool
    decision_override: str | None  # None, "REJECT", or "MANUAL_REVIEW"
    failure_code: str | None
    recomputed_hash: str
    message: str


def verify_contract_attestation(
    *,
    contract_content: dict[str, Any],
    expected_content_hash: str | None,
    signature_b64: str | None,
    signer_key_id: str | None,
    key_registry: PublicKeyRegistry,
    approved_key_ids: list[str] | None = None,
    is_revoked: bool = False,
    version_number: int = 1,
    latest_approved_version: int | None = None,
    rollback_authorized: bool = False,
    expires_at: datetime | None = None,
    now: datetime | None = None,
    require_signature: bool = True,
) -> ContractVerificationResult:
    """Independently verify contract integrity, status, and Ed25519 signature.

    Never relies on any DB-supplied boolean such as `signature_valid`.
    """
    canonical_bytes = canonicalize_contract(contract_content)
    recomputed_hash = compute_content_hash(canonical_bytes)
    current_time = now or datetime.now(UTC)

    if is_revoked:
        return ContractVerificationResult(
            verified=False,
            decision_override="REJECT",
            failure_code="CONTRACT_VERSION_REVOKED",
            recomputed_hash=recomputed_hash,
            message="Contract version has been revoked.",
        )

    if (
        latest_approved_version is not None
        and version_number < latest_approved_version
        and not rollback_authorized
    ):
        return ContractVerificationResult(
            verified=False,
            decision_override="REJECT",
            failure_code="CONTRACT_VERSION_ROLLBACK",
            recomputed_hash=recomputed_hash,
            message=(
                f"Version {version_number} is older than latest approved version "
                f"{latest_approved_version} without rollback authorisation."
            ),
        )

    if expires_at is not None and expires_at <= current_time:
        return ContractVerificationResult(
            verified=False,
            decision_override="REJECT",
            failure_code="CONTRACT_EXPIRED",
            recomputed_hash=recomputed_hash,
            message="Contract version validity period has expired.",
        )

    if expected_content_hash is not None and expected_content_hash != recomputed_hash:
        return ContractVerificationResult(
            verified=False,
            decision_override="REJECT",
            failure_code="CONTRACT_SIGNATURE_MISMATCH",
            recomputed_hash=recomputed_hash,
            message="Recomputed canonical contract hash does not match stored hash.",
        )

    if not require_signature and not signature_b64:
        return ContractVerificationResult(
            verified=True,
            decision_override=None,
            failure_code=None,
            recomputed_hash=recomputed_hash,
            message="Contract integrity and lifecycle verified (signature not required).",
        )

    if not signature_b64 or not signer_key_id:
        return ContractVerificationResult(
            verified=False,
            decision_override="REJECT",
            failure_code="CONTRACT_SIGNATURE_MISMATCH",
            recomputed_hash=recomputed_hash,
            message="Missing detached Ed25519 signature or signer_key_id.",
        )

    if approved_key_ids and signer_key_id not in approved_key_ids:
        return ContractVerificationResult(
            verified=False,
            decision_override="REJECT",
            failure_code="CONTRACT_SIGNATURE_MISMATCH",
            recomputed_hash=recomputed_hash,
            message=f"Signer key '{signer_key_id}' is not in approved_key_ids.",
        )

    public_key = key_registry.get(signer_key_id)
    if public_key is None:
        return ContractVerificationResult(
            verified=False,
            decision_override="MANUAL_REVIEW",
            failure_code="CONTRACT_PUBLIC_KEY_UNAVAILABLE",
            recomputed_hash=recomputed_hash,
            message=f"Trusted public key '{signer_key_id}' is unavailable.",
        )

    try:
        signature_bytes = base64.b64decode(signature_b64, validate=True)
        public_key.verify(signature_bytes, canonical_bytes)
    except (ValueError, InvalidSignature):
        return ContractVerificationResult(
            verified=False,
            decision_override="REJECT",
            failure_code="CONTRACT_SIGNATURE_MISMATCH",
            recomputed_hash=recomputed_hash,
            message="Ed25519 signature verification failed against canonical contract.",
        )

    return ContractVerificationResult(
        verified=True,
        decision_override=None,
        failure_code=None,
        recomputed_hash=recomputed_hash,
        message="Contract signature and version verified.",
    )
