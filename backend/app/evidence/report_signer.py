"""Cryptographic SHA-256 + Ed25519 signing, verification, and HTML rendering for evidence."""
from __future__ import annotations

import base64
import html
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.contracts.contract_attestation import compute_content_hash
from app.core.config import settings
from app.recovery.velero_provider import resolve_repo_path


@dataclass(frozen=True)
class SignedEvidenceBundle:
    """Canonical report bytes, SHA-256 hash, detached Ed25519 signature, and HTML output."""

    report_hash_sha256: str
    signature_ed25519: str
    signer_key_id: str
    html_content: str


@dataclass(frozen=True)
class EvidenceVerificationResult:
    """Result of independent evidence integrity and Ed25519 signature verification."""

    verified: bool
    hash_valid: bool
    signature_valid: bool
    recomputed_hash_sha256: str
    message: str


def canonicalize_report(json_report: dict[str, Any]) -> bytes:
    """Serialize an evidence report dictionary into deterministic canonical JSON bytes."""
    return json.dumps(
        json_report,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def compute_report_sha256(json_report: dict[str, Any]) -> str:
    """Compute SHA-256 digest over canonicalized JSON evidence report."""
    return compute_content_hash(canonicalize_report(json_report))


def load_evidence_signing_private_key() -> tuple[bytes, str] | None:
    """Load separated Ed25519 private key strictly from EVIDENCE_SIGNING_KEY_PATH."""
    path = Path(resolve_repo_path(settings.EVIDENCE_SIGNING_KEY_PATH))
    if not path.is_file():
        return None
    return path.read_bytes(), settings.EVIDENCE_SIGNING_KEY_ID


def load_evidence_public_key(signer_key_id: str | None = None) -> bytes | None:
    """Load separated Ed25519 public key for evidence verification (never uses contract keys)."""
    key_path = Path(resolve_repo_path(settings.EVIDENCE_SIGNING_KEY_PATH))
    candidates = [
        key_path.with_suffix(".pub"),
        key_path.parent / "evidence_signing.pub",
    ]
    if signer_key_id:
        candidates.insert(0, key_path.parent / f"{signer_key_id}.pub")

    for candidate in candidates:
        if candidate.is_file():
            return candidate.read_bytes()

    # Fallback: derive public bytes from private key file if present on trusted verifier host
    if key_path.is_file():
        priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        if isinstance(priv, Ed25519PrivateKey):
            return priv.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
    return None


def sign_evidence_report(
    json_report: dict[str, Any],
    *,
    private_key_pem: bytes,
    signer_key_id: str,
) -> SignedEvidenceBundle:
    """Compute SHA-256 hash, detached Ed25519 signature, and escaped HTML report."""
    priv = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise ValueError("Evidence signing key must be an Ed25519 private key.")

    canonical = canonicalize_report(json_report)
    report_hash = compute_content_hash(canonical)
    sig_b64 = base64.b64encode(priv.sign(canonical)).decode("ascii")
    html_content = render_evidence_html(
        json_report,
        report_hash_sha256=report_hash,
        signature_ed25519=sig_b64,
        signer_key_id=signer_key_id,
    )
    return SignedEvidenceBundle(
        report_hash_sha256=report_hash,
        signature_ed25519=sig_b64,
        signer_key_id=signer_key_id,
        html_content=html_content,
    )


def verify_evidence_report(
    *,
    json_report: dict[str, Any],
    expected_hash_sha256: str,
    signature_b64: str,
    public_key_pem: bytes | None,
) -> EvidenceVerificationResult:
    """Independently verify evidence report SHA-256 digest and Ed25519 signature."""
    canonical = canonicalize_report(json_report)
    recomputed_hash = compute_content_hash(canonical)
    hash_valid = recomputed_hash == expected_hash_sha256

    if public_key_pem is None:
        return EvidenceVerificationResult(
            verified=False,
            hash_valid=hash_valid,
            signature_valid=False,
            recomputed_hash_sha256=recomputed_hash,
            message="Evidence verification public key is unavailable.",
        )

    pub = serialization.load_pem_public_key(public_key_pem)
    if not isinstance(pub, Ed25519PublicKey):
        return EvidenceVerificationResult(
            verified=False,
            hash_valid=hash_valid,
            signature_valid=False,
            recomputed_hash_sha256=recomputed_hash,
            message="Loaded public key is not a valid Ed25519 key.",
        )

    try:
        sig_bytes = base64.b64decode(signature_b64, validate=True)
        pub.verify(sig_bytes, canonical)
        sig_valid = True
    except (ValueError, InvalidSignature):
        sig_valid = False

    verified = hash_valid and sig_valid
    if verified:
        msg = "Evidence SHA-256 hash and Ed25519 signature verified."
    elif not hash_valid:
        msg = "Evidence report SHA-256 hash mismatch (report tampered or corrupted)."
    else:
        msg = "Evidence report Ed25519 signature verification failed."

    return EvidenceVerificationResult(
        verified=verified,
        hash_valid=hash_valid,
        signature_valid=sig_valid,
        recomputed_hash_sha256=recomputed_hash,
        message=msg,
    )


def render_evidence_html(
    json_report: dict[str, Any],
    *,
    report_hash_sha256: str,
    signature_ed25519: str,
    signer_key_id: str,
) -> str:
    """Render an XSS-safe standalone HTML summary of a RecoveryGate evidence report."""
    esc = html.escape
    decision = str(json_report.get("decision", "UNKNOWN"))
    badge_color = {
        "ACCEPT": "#15803d",
        "REJECT": "#b91c1c",
        "MANUAL_REVIEW": "#b45309",
    }.get(decision, "#475569")

    app_info = json_report.get("application") or {}
    contract_info = json_report.get("contract") or {}
    rp_info = json_report.get("recovery_point") or {}
    restore_info = json_report.get("restore") or {}
    timestamps = json_report.get("timestamps") or {}
    metrics = json_report.get("metrics") or {}
    tool_versions = json_report.get("tool_versions") or {}
    validations = json_report.get("validations") or []
    triggered_rules = json_report.get("triggered_rules") or []
    adv_ext = json_report.get("adversarial_extensions") or {}

    adv_items: list[str] = []
    for key, label in (
        ("contract_signature", "Contract Signature"),
        ("anti_replay_challenge", "Anti-Replay Challenge"),
        ("pvc_forensics", "PVC Merkle Forensics"),
        ("secret_lineage", "Secret &amp; TLS Lineage"),
        ("network_containment", "Network Containment Probes"),
        ("blast_radius", "Blast-Radius Snapshot"),
    ):
        entry = adv_ext.get(key)
        if isinstance(entry, dict):
            adv_items.append(
                f"<li><strong>{label}:</strong> <code>{esc(str(entry.get('outcome', '-')))}</code>"
                + (
                    f" (<code>{esc(str(entry.get('failure_code')))}</code>)"
                    if entry.get("failure_code")
                    else ""
                )
                + "</li>"
            )
    adv_html = (
        "<h2>Adversarial Extensions Summary (Part X)</h2><ul>"
        + "".join(adv_items)
        + "</ul>"
        if adv_items
        else ""
    )

    rows_html = "\n".join(
        "<tr>"
        f"<td>{esc(str(v.get('category', '')))}</td>"
        f"<td><code>{esc(str(v.get('validator_name', '')))}</code></td>"
        f"<td><strong>{esc(str(v.get('outcome', '')))}</strong></td>"
        f"<td><code>{esc(str(v.get('failure_code') or '-'))}</code></td>"
        f"<td><code>{esc(str(v.get('evidence_ref', '')))}</code></td>"
        f"<td>{esc(str(v.get('explanation', '')))}</td>"
        "</tr>"
        for v in validations
    )

    tools_html = ", ".join(
        f"{esc(str(k))}: {esc(str(val))}" for k, val in tool_versions.items()
    )
    rules_html = ", ".join(f"<code>{esc(str(r))}</code>" for r in triggered_rules) or "-"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>RecoveryGate Evidence Report — {esc(str(json_report.get('drill_id', '')))}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #0f172a; }}
    .badge {{
      display: inline-block; padding: 0.35rem 0.75rem; border-radius: 6px;
      color: #fff; font-weight: 700; background: {badge_color};
    }}
    .grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 1rem; margin: 1.5rem 0;
    }}
    .card {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 1rem; background: #f8fafc; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; font-size: 0.9rem; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 0.5rem; text-align: left; vertical-align: top; }}
    th {{ background: #e2e8f0; }}
    code {{ background: #f1f5f9; padding: 0.1rem 0.3rem; border-radius: 4px; }}
  </style>
</head>
<body>
  <h1>RecoveryGate Recovery Assurance Evidence Report</h1>
  <p><strong>Decision:</strong> <span class="badge">{esc(decision)}</span></p>
  <p><strong>Explanation:</strong> {esc(str(json_report.get('decision_explanation', '')))}</p>
  <p><strong>Triggered Rules:</strong> {rules_html}</p>

  <div class="grid">
    <div class="card">
      <h3>Application &amp; Contract</h3>
      <p>App: <strong>{esc(str(app_info.get('name', '')))}</strong></p>
      <p>App ID: <code>{esc(str(app_info.get('id', '')))}</code></p>
      <p>Contract ID: <code>{esc(str(contract_info.get('contract_id', '')))}</code></p>
      <p>Version: v{esc(str(contract_info.get('version_number', '')))}
        ({esc(str(contract_info.get('schema_version', '')))})</p>
      <p>Hash: <code>{esc(str(contract_info.get('content_hash', '')))}</code></p>
    </div>
    <div class="card">
      <h3>Recovery Point &amp; Restore</h3>
      <p>Backup Name: <code>{esc(str(rp_info.get('backup_name', '')))}</code></p>
      <p>Recovery Point: <code>{esc(str(rp_info.get('id', '')))}</code></p>
      <p>Restore: <code>{esc(str(restore_info.get('velero_restore_name', '')))}</code></p>
      <p>Namespace UID: <code>{esc(str(restore_info.get('target_namespace_uid', '')))}</code></p>
    </div>
    <div class="card">
      <h3>Timings &amp; Metrics</h3>
      <p>Started: {esc(str(timestamps.get('started_at', '')))}</p>
      <p>Completed: {esc(str(timestamps.get('completed_at', '')))}</p>
      <p>Restore Duration: {esc(str(metrics.get('restore_duration_seconds', '-')))}s</p>
      <p>RTO: {esc(str(metrics.get('total_rto_seconds', '-')))}s |
        RPO: {esc(str(metrics.get('rpo_seconds', '-')))}s</p>
      <p>Tools: {tools_html}</p>
    </div>
  </div>

  {adv_html}

  <h2>Validation Results</h2>
  <table>
    <thead>
      <tr>
        <th>Category</th><th>Validator</th><th>Outcome</th>
        <th>Failure Code</th><th>Evidence Ref</th><th>Explanation</th>
      </tr>
    </thead>
    <tbody>
      {rows_html}
    </tbody>
  </table>

  <h2>Cryptographic Integrity</h2>
  <p><strong>SHA-256 Hash:</strong> <code>{esc(report_hash_sha256)}</code></p>
  <p><strong>Signer Key ID:</strong> <code>{esc(signer_key_id)}</code></p>
  <p><strong>Ed25519 Signature:</strong> <code>{esc(signature_ed25519)}</code></p>
</body>
</html>
"""
