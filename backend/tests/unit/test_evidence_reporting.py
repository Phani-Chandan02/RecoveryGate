"""Unit tests for SHA-256 + Ed25519 evidence signing, verification, and HTML escaping."""
from __future__ import annotations

from copy import deepcopy
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.evidence.report_signer import (
    sign_evidence_report,
    verify_evidence_report,
)


def _gen_ed25519_pem() -> tuple[bytes, bytes]:
    priv = Ed25519PrivateKey.generate()
    return (
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )


def test_evidence_sign_verify_tamper_and_key_separation() -> None:
    ev_priv, ev_pub = _gen_ed25519_pem()
    _contract_priv, contract_pub = _gen_ed25519_pem()

    sample_report: dict[str, Any] = {
        "report_version": "1.0",
        "drill_id": "11111111-1111-1111-1111-111111111111",
        "decision": "ACCEPT",
        "decision_explanation": "All <script>alert(1)</script> checks passed.",
        "application": {"id": "app-1", "name": "gitea"},
        "contract": {"contract_id": "c-1", "version_number": 1, "schema_version": "1.0"},
        "recovery_point": {"id": "rp-1", "backup_name": "gitea-poc-backup-02"},
        "restore": {"velero_restore_name": "rg-1", "target_namespace_uid": "ns-uid-1"},
        "timestamps": {
            "started_at": "2026-12-16T09:00:00Z",
            "completed_at": "2026-12-16T09:01:00Z",
        },
        "metrics": {"restore_duration_seconds": 30, "total_rto_seconds": 60, "rpo_seconds": 120},
        "tool_versions": {"kubectl": "kubectl.exe", "signing_algorithm": "Ed25519+SHA-256"},
        "triggered_rules": ["RULE_ALL_MANDATORY_CHECKS_PASSED"],
        "validations": [
            {
                "category": "database",
                "validator_name": "database_integrity",
                "outcome": "PASS",
                "failure_code": None,
                "evidence_ref": "k8s://ns/pod/pg",
                "explanation": "PostgreSQL ready",
            }
        ],
    }

    bundle = sign_evidence_report(
        sample_report,
        private_key_pem=ev_priv,
        signer_key_id="recoverygate-evidence-v1",
    )
    assert bundle.report_hash_sha256.startswith("sha256:")
    # Verify XSS script tag was HTML-escaped
    assert "<script>alert(1)</script>" not in bundle.html_content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in bundle.html_content

    ok = verify_evidence_report(
        json_report=sample_report,
        expected_hash_sha256=bundle.report_hash_sha256,
        signature_b64=bundle.signature_ed25519,
        public_key_pem=ev_pub,
    )
    assert ok.verified is True
    assert ok.hash_valid is True
    assert ok.signature_valid is True

    # Tampered JSON payload detects hash mismatch
    tampered = deepcopy(sample_report)
    tampered["decision"] = "REJECT"
    bad_hash = verify_evidence_report(
        json_report=tampered,
        expected_hash_sha256=bundle.report_hash_sha256,
        signature_b64=bundle.signature_ed25519,
        public_key_pem=ev_pub,
    )
    assert bad_hash.verified is False
    assert bad_hash.hash_valid is False

    # Key separation: contract approval public key must NOT verify evidence report
    wrong_key = verify_evidence_report(
        json_report=sample_report,
        expected_hash_sha256=bundle.report_hash_sha256,
        signature_b64=bundle.signature_ed25519,
        public_key_pem=contract_pub,
    )
    assert wrong_key.verified is False
    assert wrong_key.hash_valid is True
    assert wrong_key.signature_valid is False
