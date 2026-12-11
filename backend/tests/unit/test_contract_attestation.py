"""Unit tests for Ed25519 contract attestation and tamper detection (Add-On 2)."""
from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.contracts.contract_attestation import (
    PublicKeyRegistry,
    canonicalize_contract,
    compute_content_hash,
    sign_canonical_bytes,
    verify_contract_attestation,
)
from app.contracts.signature_verifier import verify_contract_before_execution


def _make_keypair() -> tuple[bytes, bytes]:
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


SAMPLE_CONTENT = {
    "contract_version": "2.0",
    "application": {"name": "gitea-platform", "criticality": "high"},
    "recovery_objectives": {"rto_seconds": 900, "rpo_seconds": 300},
    "security": {"enforce_non_root": True},
    "contract_attestation": {
        "signature_required": True,
        "approved_key_ids": ["recoverygate-contract-v1"],
    },
}


def test_canonicalisation_is_key_order_invariant() -> None:
    reordered = {
        "contract_attestation": SAMPLE_CONTENT["contract_attestation"],
        "security": {"enforce_non_root": True},
        "recovery_objectives": {"rpo_seconds": 300, "rto_seconds": 900},
        "application": {"criticality": "high", "name": "gitea-platform"},
        "contract_version": "2.0",
    }
    c1 = canonicalize_contract(SAMPLE_CONTENT)
    c2 = canonicalize_contract(reordered)
    assert c1 == c2
    assert compute_content_hash(c1) == compute_content_hash(c2)


def test_valid_ed25519_signature_and_tamper_detection() -> None:
    priv_pem, pub_pem = _make_keypair()
    registry = PublicKeyRegistry()
    registry.register_pem("recoverygate-contract-v1", pub_pem)

    canonical = canonicalize_contract(SAMPLE_CONTENT)
    content_hash = compute_content_hash(canonical)
    sig = sign_canonical_bytes(canonical, priv_pem)

    ok = verify_contract_before_execution(
        contract_content=SAMPLE_CONTENT,
        expected_content_hash=content_hash,
        signature_b64=sig,
        signer_key_id="recoverygate-contract-v1",
        key_registry=registry,
    )
    assert ok.verified is True
    assert ok.decision_override is None

    # Simulate Scenario 16: attacker modifies DB contract without re-signing
    tampered = deepcopy(SAMPLE_CONTENT)
    tampered["security"] = {"enforce_non_root": False}
    rejected = verify_contract_before_execution(
        contract_content=tampered,
        expected_content_hash=content_hash,
        signature_b64=sig,
        signer_key_id="recoverygate-contract-v1",
        key_registry=registry,
    )
    assert rejected.verified is False
    assert rejected.decision_override == "REJECT"
    assert rejected.failure_code == "CONTRACT_SIGNATURE_MISMATCH"


def test_revoked_expired_rollback_and_missing_key_codes() -> None:
    priv_pem, pub_pem = _make_keypair()
    registry = PublicKeyRegistry()
    registry.register_pem("recoverygate-contract-v1", pub_pem)

    canonical = canonicalize_contract(SAMPLE_CONTENT)
    content_hash = compute_content_hash(canonical)
    sig = sign_canonical_bytes(canonical, priv_pem)

    revoked = verify_contract_attestation(
        contract_content=SAMPLE_CONTENT,
        expected_content_hash=content_hash,
        signature_b64=sig,
        signer_key_id="recoverygate-contract-v1",
        key_registry=registry,
        is_revoked=True,
    )
    assert revoked.failure_code == "CONTRACT_VERSION_REVOKED"
    assert revoked.decision_override == "REJECT"

    rollback = verify_contract_attestation(
        contract_content=SAMPLE_CONTENT,
        expected_content_hash=content_hash,
        signature_b64=sig,
        signer_key_id="recoverygate-contract-v1",
        key_registry=registry,
        version_number=1,
        latest_approved_version=2,
        rollback_authorized=False,
    )
    assert rollback.failure_code == "CONTRACT_VERSION_ROLLBACK"
    assert rollback.decision_override == "REJECT"

    expired = verify_contract_attestation(
        contract_content=SAMPLE_CONTENT,
        expected_content_hash=content_hash,
        signature_b64=sig,
        signer_key_id="recoverygate-contract-v1",
        key_registry=registry,
        expires_at=datetime.now(UTC) - timedelta(seconds=10),
    )
    assert expired.failure_code == "CONTRACT_EXPIRED"
    assert expired.decision_override == "REJECT"

    missing_key = verify_contract_attestation(
        contract_content=SAMPLE_CONTENT,
        expected_content_hash=content_hash,
        signature_b64=sig,
        signer_key_id="recoverygate-contract-v1",
        key_registry=PublicKeyRegistry(),
    )
    assert missing_key.failure_code == "CONTRACT_PUBLIC_KEY_UNAVAILABLE"
    assert missing_key.decision_override == "MANUAL_REVIEW"
