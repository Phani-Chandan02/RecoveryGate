"""Unit tests for Add-On 4 Secret HMAC Fingerprinting, TLS, Plaintext, and KMS checks."""
from __future__ import annotations

import base64
import json
import subprocess
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from app.contracts.contract_engine import evaluate_acceptance_decision, load_and_validate_contract
from app.contracts.schemas import RecoveryContractDocument
from app.models.security import SecretFingerprint
from app.security.secret_lineage import (
    compute_secret_hmac_fingerprint,
    validate_secret_lineage,
    validate_tls_secret_material,
)
from app.validation.base import K8sClusterClient

HMAC_KEY = (b"test-secret-lineage-hmac-key-32-bytes!!", "recoverygate-fingerprint-key-v1")


def _b64(val: bytes | str) -> str:
    raw = val.encode("utf-8") if isinstance(val, str) else val
    return base64.b64encode(raw).decode("ascii")


def _make_contract(
    *,
    enabled: bool = True,
    fp_mismatch_action: str = "MANUAL_REVIEW",
    kms_enabled: bool = False,
) -> tuple[RecoveryContractDocument, Any]:
    raw = f"""
contract_version: "2.0"
application:
  name: "gitea"
  criticality: "high"
recovery_objectives:
  rto_seconds: 900
  rpo_seconds: 300
components:
  - name: "gitea"
    type: "application"
    criticality: "high"
secret_lineage:
  enabled: {"true" if enabled else "false"}
  required_references:
    - namespace: "gitea"
      name: "gitea-db-secret"
      required: true
    - namespace: "gitea"
      name: "gitea-tls"
      required: true
  fingerprint:
    algorithm: "HMAC-SHA256"
    key_id: "recoverygate-fingerprint-key-v1"
    source_comparison_required: true
    recovery_comparison_required: true
  tls:
    verify_expiration: true
    verify_certificate_chain: true
    require_matching_private_key: true
    minimum_rsa_bits: 2048
    minimum_ecdsa_curve: "P-256"
  configuration:
    detect_plaintext_credentials: true
    require_secret_references: true
  kms:
    verify_reference_access: {"true" if kms_enabled else "false"}
    canary_decryption_test: false
  decision:
    missing_required_secret_action: "REJECT"
    fingerprint_mismatch_action: "{fp_mismatch_action}"
    expired_certificate_action: "REJECT"
    inaccessible_kms_key_action: "REJECT"
    plaintext_credential_action: "REJECT"
"""
    parsed = load_and_validate_contract(raw)
    assert parsed.valid and parsed.document is not None and parsed.assessment_plan is not None
    return parsed.document, parsed.assessment_plan


def _gen_ca_and_leaf(
    *,
    rsa_bits: int = 2048,
    days_valid: int = 90,
    not_after_offset_days: int | None = None,
    san_host: str = "gitea.recovery.internal",
    wrong_signer: bool = False,
) -> dict[str, bytes]:
    now = datetime.now(UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "RecoveryGate Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, san_host)])
    exp_days = not_after_offset_days if not_after_offset_days is not None else days_valid
    signer_key = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if wrong_signer
        else ca_key
    )
    not_before = now - timedelta(days=30 if exp_days < 0 else 1)
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(now + timedelta(days=exp_days))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(san_host)]),
            critical=False,
        )
        .sign(signer_key, hashes.SHA256())
    )
    return {
        "tls.crt": leaf_cert.public_bytes(serialization.Encoding.PEM),
        "tls.key": leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        "ca.crt": ca_cert.public_bytes(serialization.Encoding.PEM),
    }


def _mock_k8s_client(
    tmp_path: Path, name: str, state: dict[str, dict[str, Any]]
) -> K8sClusterClient:
    kc = tmp_path / f"{name}.yaml"
    kc.write_text(name, encoding="utf-8")

    def run(cmd: list[str], _s: str | None, _t: int) -> subprocess.CompletedProcess[str]:
        res = cmd[cmd.index("get") + 1]
        return subprocess.CompletedProcess(cmd, 0, json.dumps(state.get(res, {"items": []})), "")

    return K8sClusterClient(str(kc), kubectl_binary="kubectl", runner=run)


def _base_ns_state(
    *,
    db_password: str = "SuperSecretPgPass123!",
    tls_bundle: dict[str, bytes] | None = None,
    extra_secrets: list[dict[str, Any]] | None = None,
    plaintext_env: bool = False,
    plaintext_cm: bool = False,
) -> dict[str, dict[str, Any]]:
    tls = tls_bundle or _gen_ca_and_leaf()
    env_list: list[dict[str, Any]] = [
        {
            "name": "DB_PASSWORD",
            "valueFrom": {"secretKeyRef": {"name": "gitea-db-secret", "key": "password"}},
        }
    ]
    if plaintext_env:
        env_list.append({"name": "ADMIN_API_TOKEN", "value": "ghp_1234567890abcdefghijklmnop"})

    secrets_items = [
        {
            "metadata": {"name": "gitea-db-secret", "uid": "uid-db-1"},
            "type": "Opaque",
            "data": {"username": _b64("gitea"), "password": _b64(db_password)},
        },
        {
            "metadata": {"name": "gitea-tls", "uid": "uid-tls-1"},
            "type": "kubernetes.io/tls",
            "data": {k: _b64(v) for k, v in tls.items()},
        },
    ]
    if extra_secrets:
        secrets_items.extend(extra_secrets)

    cm_items = []
    if plaintext_cm:
        cm_items.append(
            {
                "metadata": {"name": "gitea-env-cm"},
                "data": {"JWT_SECRET": "plaintext-leak-value-999"},
            }
        )

    return {
        "deployments": {
            "items": [
                {
                    "metadata": {"name": "gitea"},
                    "spec": {
                        "template": {
                            "spec": {
                                "volumes": [{"name": "tls", "secret": {"secretName": "gitea-tls"}}],
                                "containers": [{"name": "gitea", "env": env_list}],
                            }
                        }
                    },
                }
            ]
        },
        "statefulsets": {"items": []},
        "cronjobs": {"items": []},
        "jobs": {"items": []},
        "ingresses": {
            "items": [
                {
                    "metadata": {"name": "gitea-ing"},
                    "spec": {
                        "tls": [{"secretName": "gitea-tls", "hosts": ["gitea.recovery.internal"]}]
                    },
                }
            ]
        },
        "configmaps": {"items": cm_items},
        "secrets": {"items": secrets_items},
    }


def test_hmac_fingerprint_is_keyed_canonical_and_never_leaks_plaintext() -> None:
    d1 = {"password": b"pw1", "user": b"alice"}
    d2 = {"user": b"alice", "password": b"pw1"}
    fp1 = compute_secret_hmac_fingerprint(d1, b"key-a")
    fp2 = compute_secret_hmac_fingerprint(d2, b"key-a")
    fp_other_key = compute_secret_hmac_fingerprint(d1, b"key-b")
    assert fp1 == fp2
    assert fp1.startswith("hmac-sha256:")
    assert fp1 != fp_other_key
    assert "pw1" not in fp1 and "alice" not in fp1


def test_tls_certificate_validation_positive_and_all_failure_modes() -> None:
    valid_tls = _gen_ca_and_leaf()
    ok = validate_tls_secret_material(
        namespace="recovery-1",
        secret_name="gitea-tls",
        secret_data=valid_tls,
        expected_hostnames=["gitea.recovery.internal"],
    )
    assert ok.outcome == "PASS" and ok.chain_verified is True and ok.private_key_matched is True

    # Expired cert -> TLS_CERTIFICATE_EXPIRED
    expired_tls = _gen_ca_and_leaf(not_after_offset_days=-2)
    exp = validate_tls_secret_material(
        namespace="recovery-1", secret_name="gitea-tls", secret_data=expired_tls
    )
    assert exp.outcome == "FAIL" and exp.failure_code == "TLS_CERTIFICATE_EXPIRED"

    # Mismatched private key -> TLS_PRIVATE_KEY_MISMATCH
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    mismatch_tls = {**valid_tls, "tls.key": other_key}
    mm = validate_tls_secret_material(
        namespace="recovery-1", secret_name="gitea-tls", secret_data=mismatch_tls
    )
    assert mm.outcome == "FAIL" and mm.failure_code == "TLS_PRIVATE_KEY_MISMATCH"

    # Invalid CA signature chain -> TLS_CERTIFICATE_CHAIN_INVALID
    bad_chain_tls = _gen_ca_and_leaf(wrong_signer=True)
    bad_chain = validate_tls_secret_material(
        namespace="recovery-1", secret_name="gitea-tls", secret_data=bad_chain_tls
    )
    assert bad_chain.outcome == "FAIL" and bad_chain.failure_code == "TLS_CERTIFICATE_CHAIN_INVALID"

    # Weak RSA 1024 / ECDSA P-192 -> TLS_KEY_STRENGTH_INSUFFICIENT
    weak_rsa = _gen_ca_and_leaf(rsa_bits=1024)
    w_rsa = validate_tls_secret_material(
        namespace="recovery-1", secret_name="gitea-tls", secret_data=weak_rsa
    )
    assert w_rsa.outcome == "FAIL" and w_rsa.failure_code == "TLS_KEY_STRENGTH_INSUFFICIENT"

    weak_ec_key = ec.generate_private_key(ec.SECP192R1())
    now = datetime.now(UTC)
    weak_ec_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "weak")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "weak")]))
        .public_key(weak_ec_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=10))
        .sign(weak_ec_key, hashes.SHA256())
    )
    w_ec = validate_tls_secret_material(
        namespace="recovery-1",
        secret_name="gitea-tls",
        secret_data={
            "tls.crt": weak_ec_cert.public_bytes(serialization.Encoding.PEM),
            "tls.key": weak_ec_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        },
    )
    assert w_ec.outcome == "FAIL" and w_ec.failure_code == "TLS_KEY_STRENGTH_INSUFFICIENT"


def test_secret_lineage_full_outcomes_and_zero_plaintext_exposure(tmp_path: Path) -> None:
    tls = _gen_ca_and_leaf()
    src_state = _base_ns_state(db_password="SuperSecretPgPass123!", tls_bundle=tls)
    src_client = _mock_k8s_client(tmp_path, "src", src_state)
    rec_client = _mock_k8s_client(tmp_path, "rec", src_state)

    # 1. Disabled -> SKIPPED_DISABLED
    doc_dis, _ = _make_contract(enabled=False)
    assert (
        validate_secret_lineage(
            rec_client,
            target_namespace="rec-1",
            source_namespace="gitea",
            contract=doc_dis,
        ).outcome
        == "SKIPPED_DISABLED"
    )

    # 2. Missing HMAC key -> UNKNOWN (HMAC_KEY_UNAVAILABLE), never PASS
    doc, plan = _make_contract(enabled=True)
    res_nokey = validate_secret_lineage(
        rec_client,
        target_namespace="rec-1",
        source_namespace="gitea",
        contract=doc,
        hmac_key_material=None,
    )
    assert res_nokey.outcome == "UNKNOWN" and res_nokey.failure_code == "HMAC_KEY_UNAVAILABLE"

    # 3. Matching source/recovery HMAC + TLS + no plaintext leaks -> PASS
    res_ok = validate_secret_lineage(
        rec_client,
        target_namespace="rec-1",
        source_namespace="gitea",
        contract=doc,
        source_client=src_client,
        hmac_key_material=HMAC_KEY,
    )
    assert res_ok.outcome == "PASS"
    serialized = json.dumps(res_ok.findings)
    assert "SuperSecretPgPass123!" not in serialized
    assert HMAC_KEY[0].decode("ascii") not in serialized
    assert len(res_ok.findings["lineage"]) == 2

    # 4. Missing required Secret -> FAIL (REQUIRED_SECRET_MISSING) -> REJECT
    missing_state = _base_ns_state(tls_bundle=tls)
    missing_state["secrets"]["items"] = missing_state["secrets"]["items"][1:]  # drop db secret
    rec_missing = _mock_k8s_client(tmp_path, "rec_missing", missing_state)
    res_miss = validate_secret_lineage(
        rec_missing,
        target_namespace="rec-1",
        source_namespace="gitea",
        contract=doc,
        source_client=src_client,
        hmac_key_material=HMAC_KEY,
    )
    assert res_miss.outcome == "FAIL" and res_miss.failure_code == "REQUIRED_SECRET_MISSING"

    # 5. Rotated secret without approval -> UNKNOWN (SECRET_ROTATION_UNAPPROVED) -> MANUAL_REVIEW
    rot_state = _base_ns_state(db_password="RotatedSecret999!", tls_bundle=tls)
    rec_rot = _mock_k8s_client(tmp_path, "rec_rot", rot_state)
    res_unapproved = validate_secret_lineage(
        rec_rot,
        target_namespace="rec-1",
        source_namespace="gitea",
        contract=doc,
        source_client=src_client,
        hmac_key_material=HMAC_KEY,
    )
    assert (
        res_unapproved.outcome == "UNKNOWN"
        and res_unapproved.failure_code == "SECRET_ROTATION_UNAPPROVED"
    )
    dec_rot = evaluate_acceptance_decision(plan, [res_unapproved.to_observation()])
    assert dec_rot.decision == "MANUAL_REVIEW"

    # With approved SecretFingerprint row -> PASS
    approved_row = SecretFingerprint(
        id=uuid.uuid4(),
        application_id=uuid.uuid4(),
        cluster_id="src",
        namespace="gitea",
        secret_name="gitea-db-secret",
        secret_uid="uid-db-1",
        secret_type="Opaque",
        hmac_key_id=HMAC_KEY[1],
        fingerprint_hmac=compute_secret_hmac_fingerprint(
            {"username": b"gitea", "password": b"SuperSecretPgPass123!"}, HMAC_KEY[0]
        ),
        key_names=["password", "username"],
        rotation_status="approved",
        collected_at=datetime.now(UTC),
    )
    res_approved = validate_secret_lineage(
        rec_rot,
        target_namespace="rec-1",
        source_namespace="gitea",
        contract=doc,
        source_client=src_client,
        baseline_fingerprints=[approved_row],
        hmac_key_material=HMAC_KEY,
    )
    assert res_approved.outcome == "PASS"

    # 6. Plaintext credential in env + ConfigMap -> FAIL (NEVER prints secret literal)
    pt_state = _base_ns_state(
        db_password="SuperSecretPgPass123!", tls_bundle=tls, plaintext_env=True, plaintext_cm=True
    )
    rec_pt = _mock_k8s_client(tmp_path, "rec_pt", pt_state)
    res_pt = validate_secret_lineage(
        rec_pt,
        target_namespace="rec-1",
        source_namespace="gitea",
        contract=doc,
        source_client=src_client,
        hmac_key_material=HMAC_KEY,
    )
    assert res_pt.outcome == "FAIL" and res_pt.failure_code == "PLAINTEXT_CREDENTIAL_SUSPECTED"
    pt_dump = json.dumps(res_pt.findings)
    assert "ghp_1234567890abcdefghijklmnop" not in pt_dump
    assert "plaintext-leak-value-999" not in pt_dump
    assert len(res_pt.findings["plaintext_findings"]) == 2

    # 7. KMS enabled -> UNKNOWN without verifier, FAIL when KMS fails
    doc_kms, _ = _make_contract(enabled=True, kms_enabled=True)
    res_kms_unk = validate_secret_lineage(
        rec_client,
        target_namespace="rec-1",
        source_namespace="gitea",
        contract=doc_kms,
        source_client=src_client,
        hmac_key_material=HMAC_KEY,
    )
    assert res_kms_unk.outcome == "UNKNOWN" and res_kms_unk.failure_code == "KMS_REFERENCE_INVALID"
    res_kms_fail = validate_secret_lineage(
        rec_client,
        target_namespace="rec-1",
        source_namespace="gitea",
        contract=doc_kms,
        source_client=src_client,
        hmac_key_material=HMAC_KEY,
        kms_verifier=lambda _c: (False, "KMS_DECRYPTION_TEST_FAILED", "Access denied to KMS key"),
    )
    assert res_kms_fail.outcome == "FAIL"
    assert res_kms_fail.failure_code == "KMS_DECRYPTION_TEST_FAILED"
