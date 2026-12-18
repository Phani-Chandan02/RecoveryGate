"""Secrets and Encryption-Key Lineage Verification (Add-On 4).

Computes keyed HMAC-SHA256 Secret fingerprints strictly in memory without exposing
or persisting plaintext Secret values or HMAC keys, validates X.509 TLS certificates,
detects plaintext credentials in manifests, and builds Secret lineage evidence.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtensionOID

from app.contracts.schemas import PolicyAction, RecoveryContractDocument
from app.core.config import settings
from app.models.security import SecretFingerprint
from app.recovery.velero_provider import resolve_repo_path
from app.validation.base import K8sClusterClient, K8sQueryError, ValidatorFinding

K8S_TLS_SECRET_TYPE = "kubernetes.io/tls"  # noqa: S105  # nosec B105
IGNORED_SYSTEM_SECRET_TYPES = frozenset(
    {
        "kubernetes.io/service-account-token",
        "helm.sh/release.v1",
    }
)
NON_SECRET_SUFFIXES = ("_FILE", "_MODE", "_PATH", "_DIR", "_KEY_NAME", "_SECRET_NAME")
SENSITIVE_NAME_RE = re.compile(
    r"(?:^|_)(?:PASS(?:WORD)?|SECRET|TOKEN|API_KEY|ACCESS_KEY|PRIVATE_KEY|"
    r"AUTH_KEY|CLIENT_SECRET|CREDENTIAL|SIGNING_KEY)$",
    re.IGNORECASE,
)
SENSITIVE_VALUE_RE = re.compile(
    r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|"
    r"ghp_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,}|"
    r"postgres(?:ql)?://[^/\s:@]+:[^/\s@]+@)"
)
PEM_CERT_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)
WEAK_HASH_OIDS = frozenset({"md5", "sha1"})
EC_CURVE_BITS: dict[str, int] = {
    "secp256r1": 256,
    "p-256": 256,
    "prime256v1": 256,
    "secp384r1": 384,
    "p-384": 384,
    "secp521r1": 521,
    "p-521": 521,
}

KmsVerifierFn = Callable[[RecoveryContractDocument], tuple[bool, str | None, str]]


@dataclass(frozen=True)
class SecretReferenceEdge:
    """Lineage mapping edge between a Kubernetes workload component and a Secret."""

    component_resource: str
    secret_name: str
    namespace: str
    reference_type: Literal["env_secretKeyRef", "envFrom", "volume_mount", "imagePullSecret", "tls"]
    referenced_keys: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "component_resource": self.component_resource,
            "secret_name": self.secret_name,
            "namespace": self.namespace,
            "reference_type": self.reference_type,
            "referenced_keys": list(self.referenced_keys),
        }


@dataclass(frozen=True)
class TlsValidationReport:
    """X.509 certificate, chain, key-strength, and key-pair correspondence report."""

    secret_name: str
    namespace: str
    outcome: Literal["PASS", "FAIL", "UNKNOWN"]
    failure_code: str | None
    subject: str | None = None
    issuer: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    days_remaining: int | None = None
    signature_algorithm: str | None = None
    public_key_type: str | None = None
    public_key_bits: int | None = None
    san_dns_names: list[str] = field(default_factory=list)
    chain_verified: bool = False
    private_key_matched: bool | None = None
    explanation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "secret_name": self.secret_name,
            "namespace": self.namespace,
            "outcome": self.outcome,
            "failure_code": self.failure_code,
            "subject": self.subject,
            "issuer": self.issuer,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "days_remaining": self.days_remaining,
            "signature_algorithm": self.signature_algorithm,
            "public_key_type": self.public_key_type,
            "public_key_bits": self.public_key_bits,
            "san_dns_names": self.san_dns_names,
            "chain_verified": self.chain_verified,
            "private_key_matched": self.private_key_matched,
            "explanation": self.explanation,
        }


@dataclass(frozen=True)
class CollectedSecretRecord:
    """Safe, non-secret metadata + keyed HMAC-SHA256 fingerprint of a Secret."""

    cluster_id: str
    namespace: str
    secret_name: str
    secret_uid: str | None
    secret_type: str
    hmac_key_id: str
    fingerprint_hmac: str
    key_names: list[str]
    collected_at: datetime
    tls_report: TlsValidationReport | None = None


@dataclass(frozen=True)
class PlaintextCredentialFinding:
    """Suspected plaintext credential in env/ConfigMap (never includes raw literal value)."""

    resource: str
    field_path: str
    key_name: str
    matched_rule: str

    def to_dict(self) -> dict[str, str]:
        return {
            "resource": self.resource,
            "field": self.field_path,
            "key_name": self.key_name,
            "matched_rule": self.matched_rule,
        }


def load_hmac_fingerprint_key(
    *,
    key_path: str | None = None,
    key_id: str | None = None,
) -> tuple[bytes, str] | None:
    """Load HMAC-SHA256 secret-fingerprinting key strictly from local filesystem path."""
    resolved = Path(resolve_repo_path(key_path or settings.HMAC_FINGERPRINT_KEY_PATH))
    if not resolved.is_file():
        return None
    raw_bytes = resolved.read_bytes().strip()
    if not raw_bytes:
        return None
    return raw_bytes, (key_id or settings.HMAC_FINGERPRINT_KEY_ID)


def compute_secret_hmac_fingerprint(data: dict[str, bytes], hmac_key: bytes) -> str:
    """Compute keyed HMAC-SHA256 over canonical length-prefixed sorted Secret key/values."""
    buf = bytearray()
    for key in sorted(data.keys()):
        k_bytes = key.encode("utf-8")
        v_bytes = data[key]
        buf.extend(len(k_bytes).to_bytes(4, "big"))
        buf.extend(k_bytes)
        buf.extend(len(v_bytes).to_bytes(4, "big"))
        buf.extend(v_bytes)
    digest = hmac.new(hmac_key, bytes(buf), hashlib.sha256).hexdigest()
    # Explicitly clear temporary byte buffer before returning non-reversible HMAC tag
    buf.clear()
    return f"hmac-sha256:{digest}"


def _decode_k8s_secret_data(secret_obj: dict[str, Any]) -> dict[str, bytes]:
    decoded: dict[str, bytes] = {}
    raw_data = secret_obj.get("data") or {}
    for key, val in raw_data.items():
        k_str = str(key)
        if isinstance(val, str):
            try:
                decoded[k_str] = base64.b64decode(val.encode("ascii"), validate=False)
            except ValueError:
                decoded[k_str] = val.encode("utf-8")
    raw_string_data = secret_obj.get("stringData") or {}
    for key, val in raw_string_data.items():
        decoded[str(key)] = str(val).encode("utf-8")
    return decoded


def _parse_pem_certs(pem_bytes: bytes) -> list[x509.Certificate]:
    text = pem_bytes.decode("utf-8", errors="ignore")
    blocks = PEM_CERT_BLOCK_RE.findall(text)
    if not blocks:
        return []
    return [x509.load_pem_x509_certificate(blk.encode("utf-8")) for blk in blocks]


def validate_tls_secret_material(
    *,
    namespace: str,
    secret_name: str,
    secret_data: dict[str, bytes],
    verify_expiration: bool = True,
    verify_certificate_chain: bool = True,
    require_matching_private_key: bool = True,
    minimum_rsa_bits: int = 2048,
    minimum_ecdsa_curve: str = "P-256",
    expected_hostnames: list[str] | None = None,
    now: datetime | None = None,
) -> TlsValidationReport:
    """Validate X.509 certificate metadata, strength, chain, SANs, and private-key match."""
    current_time = now or datetime.now(UTC)
    cert_bytes = secret_data.get("tls.crt")
    if not cert_bytes:
        return TlsValidationReport(
            secret_name=secret_name,
            namespace=namespace,
            outcome="FAIL",
            failure_code="TLS_CERTIFICATE_MISSING",
            explanation=f"TLS Secret '{secret_name}' lacks 'tls.crt' data.",
        )

    try:
        certs = _parse_pem_certs(cert_bytes)
    except ValueError as exc:
        return TlsValidationReport(
            secret_name=secret_name,
            namespace=namespace,
            outcome="FAIL",
            failure_code="TLS_CERTIFICATE_CHAIN_INVALID",
            explanation=f"Unable to parse X.509 PEM certificate in '{secret_name}': {exc}",
        )

    if not certs:
        return TlsValidationReport(
            secret_name=secret_name,
            namespace=namespace,
            outcome="FAIL",
            failure_code="TLS_CERTIFICATE_CHAIN_INVALID",
            explanation=f"No valid PEM certificate block present in '{secret_name}'.",
        )

    leaf = certs[0]
    sig_alg = leaf.signature_hash_algorithm.name.lower() if leaf.signature_hash_algorithm else None
    not_before = leaf.not_valid_before_utc
    not_after = leaf.not_valid_after_utc
    days_remaining = int((not_after - current_time).total_seconds() // 86400)

    try:
        san_ext = leaf.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san_val = san_ext.value
        san_dns: list[str] = (
            [str(n) for n in san_val.get_values_for_type(x509.DNSName)]
            if isinstance(san_val, x509.SubjectAlternativeName)
            else []
        )
    except x509.ExtensionNotFound:
        san_dns = []

    pub = leaf.public_key()
    key_type = type(pub).__name__
    key_bits: int | None = None
    weak_key_reason: str | None = None

    if isinstance(pub, rsa.RSAPublicKey):
        key_type = "RSA"
        key_bits = pub.key_size
        if pub.key_size < minimum_rsa_bits:
            weak_key_reason = f"RSA key length {pub.key_size} bits < minimum {minimum_rsa_bits}"
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_type = "ECDSA"
        key_bits = pub.curve.key_size
        min_bits = EC_CURVE_BITS.get(minimum_ecdsa_curve.lower(), 256)
        if pub.curve.key_size < min_bits:
            weak_key_reason = (
                f"ECDSA curve '{pub.curve.name}' ({pub.curve.key_size} bits) < minimum "
                f"{minimum_ecdsa_curve}"
            )
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        key_type = "Ed25519"
        key_bits = 256

    base_kwargs: dict[str, Any] = {
        "secret_name": secret_name,
        "namespace": namespace,
        "subject": leaf.subject.rfc4514_string(),
        "issuer": leaf.issuer.rfc4514_string(),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": days_remaining,
        "signature_algorithm": sig_alg,
        "public_key_type": key_type,
        "public_key_bits": key_bits,
        "san_dns_names": san_dns,
    }

    if verify_expiration and (current_time < not_before or current_time > not_after):
        return TlsValidationReport(
            **base_kwargs,
            outcome="FAIL",
            failure_code="TLS_CERTIFICATE_EXPIRED",
            explanation=(
                f"TLS certificate in '{secret_name}' outside validity window "
                f"({not_before.isoformat()} .. {not_after.isoformat()})."
            ),
        )

    if sig_alg in WEAK_HASH_OIDS:
        return TlsValidationReport(
            **base_kwargs,
            outcome="FAIL",
            failure_code="TLS_KEY_STRENGTH_INSUFFICIENT",
            explanation=f"TLS certificate uses weak signature algorithm '{sig_alg}'.",
        )

    if weak_key_reason:
        return TlsValidationReport(
            **base_kwargs,
            outcome="FAIL",
            failure_code="TLS_KEY_STRENGTH_INSUFFICIENT",
            explanation=weak_key_reason,
        )

    priv_matched: bool | None = None
    if require_matching_private_key:
        tls_key_bytes = secret_data.get("tls.key")
        if not tls_key_bytes:
            return TlsValidationReport(
                **base_kwargs,
                outcome="FAIL",
                failure_code="TLS_PRIVATE_KEY_MISMATCH",
                private_key_matched=False,
                explanation=f"TLS Secret '{secret_name}' lacks 'tls.key'.",
            )
        try:
            priv_obj = serialization.load_pem_private_key(tls_key_bytes, password=None)
            priv_pub_der = priv_obj.public_key().public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            leaf_pub_der = pub.public_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            priv_matched = hmac.compare_digest(priv_pub_der, leaf_pub_der)
        except Exception:
            priv_matched = False

        if not priv_matched:
            return TlsValidationReport(
                **base_kwargs,
                outcome="FAIL",
                failure_code="TLS_PRIVATE_KEY_MISMATCH",
                private_key_matched=False,
                explanation=(
                    f"Private key in '{secret_name}' does not match leaf X.509 certificate."
                ),
            )

    chain_ok = False
    if verify_certificate_chain:
        ca_bytes = secret_data.get("ca.crt")
        extra_ca_certs = _parse_pem_certs(ca_bytes) if ca_bytes else []
        chain_pool = certs[1:] + extra_ca_certs

        if not chain_pool:
            # Self-signed leaf is valid only if issuer == subject and self-signature verifies
            if leaf.issuer != leaf.subject:
                return TlsValidationReport(
                    **base_kwargs,
                    outcome="FAIL",
                    failure_code="TLS_CERTIFICATE_CHAIN_INVALID",
                    private_key_matched=priv_matched,
                    chain_verified=False,
                    explanation=(
                        f"Leaf certificate in '{secret_name}' is CA-issued but lacks "
                        "intermediate/CA bundle in tls.crt or ca.crt."
                    ),
                )
            try:
                leaf.verify_directly_issued_by(leaf)
                chain_ok = True
            except (InvalidSignature, ValueError, TypeError) as exc:
                return TlsValidationReport(
                    **base_kwargs,
                    outcome="FAIL",
                    failure_code="TLS_CERTIFICATE_CHAIN_INVALID",
                    private_key_matched=priv_matched,
                    chain_verified=False,
                    explanation=f"Self-signed TLS signature verification failed: {exc}",
                )
        else:
            current_cert = leaf
            visited: set[bytes] = set()
            while True:
                if current_cert.issuer == current_cert.subject:
                    try:
                        current_cert.verify_directly_issued_by(current_cert)
                        chain_ok = True
                        break
                    except (InvalidSignature, ValueError, TypeError):
                        chain_ok = False
                        break
                issuer_cert = next(
                    (
                        cand
                        for cand in chain_pool
                        if cand.subject == current_cert.issuer
                        and cand.fingerprint(hashes.SHA256()) not in visited
                    ),
                    None,
                )
                if issuer_cert is None:
                    chain_ok = False
                    break
                if current_time < issuer_cert.not_valid_before_utc or (
                    current_time > issuer_cert.not_valid_after_utc
                ):
                    chain_ok = False
                    break
                try:
                    current_cert.verify_directly_issued_by(issuer_cert)
                except (InvalidSignature, ValueError, TypeError):
                    chain_ok = False
                    break
                visited.add(issuer_cert.fingerprint(hashes.SHA256()))
                current_cert = issuer_cert

            if not chain_ok:
                return TlsValidationReport(
                    **base_kwargs,
                    outcome="FAIL",
                    failure_code="TLS_CERTIFICATE_CHAIN_INVALID",
                    private_key_matched=priv_matched,
                    chain_verified=False,
                    explanation=f"TLS certificate chain verification failed for '{secret_name}'.",
                )

    if expected_hostnames:
        lower_sans = {s.lower() for s in san_dns}
        missing_hosts = [h for h in expected_hostnames if h.lower() not in lower_sans]
        if missing_hosts:
            return TlsValidationReport(
                **base_kwargs,
                outcome="FAIL",
                failure_code="TLS_CERTIFICATE_CHAIN_INVALID",
                private_key_matched=priv_matched,
                chain_verified=chain_ok,
                explanation=f"Certificate SANs missing expected hostname(s): {missing_hosts}.",
            )

    return TlsValidationReport(
        **base_kwargs,
        outcome="PASS",
        failure_code=None,
        chain_verified=chain_ok,
        private_key_matched=priv_matched,
        explanation=f"TLS certificate and key pair verified for '{secret_name}'.",
    )


def _classify_plaintext_rule(key_name: str, literal: str, *, context: str) -> str | None:
    """Detect credential-like literal values without triggering on file paths or mode flags."""
    stripped = literal.strip()
    if not stripped or stripped.startswith("$("):
        return None
    if SENSITIVE_VALUE_RE.search(stripped):
        return (
            "credential-like literal value in ConfigMap"
            if context == "configmap"
            else "credential-like literal value pattern"
        )
    upper_name = key_name.upper()
    if upper_name.endswith(NON_SECRET_SUFFIXES) and (
        upper_name.endswith("_MODE") or stripped.startswith("/")
    ):
        return None
    if SENSITIVE_NAME_RE.search(key_name) and len(stripped) >= 6:
        return (
            "credential-like ConfigMap key"
            if context == "configmap"
            else "credential-like variable with literal assignment"
        )
    return None


def _extract_workload_secret_refs_and_plaintext(
    client: K8sClusterClient,
    namespace: str,
) -> tuple[list[SecretReferenceEdge], list[PlaintextCredentialFinding], list[str]]:
    """Inspect Deployments, StatefulSets, Pods, Jobs, CronJobs, Ingress, and ConfigMaps."""
    edges: list[SecretReferenceEdge] = []
    plaintext_findings: list[PlaintextCredentialFinding] = []
    expected_tls_hosts: list[str] = []

    def _scan_pod_spec(resource_label: str, spec: dict[str, Any]) -> None:
        for ips in spec.get("imagePullSecrets") or []:
            sname = str(ips.get("name", ""))
            if sname:
                edges.append(
                    SecretReferenceEdge(resource_label, sname, namespace, "imagePullSecret")
                )
        for vol in spec.get("volumes") or []:
            sec_vol = vol.get("secret") or {}
            sname = str(sec_vol.get("secretName", ""))
            if sname:
                edges.append(
                    SecretReferenceEdge(resource_label, sname, namespace, "volume_mount")
                )

        all_containers = list(spec.get("containers") or []) + list(
            spec.get("initContainers") or []
        )
        for c_idx, cont in enumerate(all_containers):
            for ef in cont.get("envFrom") or []:
                sref = ef.get("secretRef") or {}
                sname = str(sref.get("name", ""))
                if sname:
                    edges.append(
                        SecretReferenceEdge(resource_label, sname, namespace, "envFrom")
                    )
            for e_idx, env_item in enumerate(cont.get("env") or []):
                env_name = str(env_item.get("name", ""))
                vf = env_item.get("valueFrom") or {}
                sk = vf.get("secretKeyRef") or {}
                if sk.get("name"):
                    edges.append(
                        SecretReferenceEdge(
                            resource_label,
                            str(sk["name"]),
                            namespace,
                            "env_secretKeyRef",
                            (str(sk.get("key", "")),) if sk.get("key") else (),
                        )
                    )
                elif "value" in env_item and env_item.get("value") is not None:
                    lit = str(env_item["value"])
                    rule = _classify_plaintext_rule(env_name, lit, context="env")
                    if rule is not None:
                        plaintext_findings.append(
                            PlaintextCredentialFinding(
                                resource=resource_label,
                                field_path=f"spec.containers[{c_idx}].env[{e_idx}].value",
                                key_name=env_name,
                                matched_rule=rule,
                            )
                        )

    for kind in ("deployments", "statefulsets", "cronjobs", "jobs"):
        try:
            items = (client.get_json(kind, namespace=namespace)).get("items") or []
        except K8sQueryError:
            items = []
        singular = kind[:-1]
        for obj in items:
            name = str((obj.get("metadata") or {}).get("name", ""))
            spec = obj.get("spec") or {}
            if kind == "cronjobs":
                pod_spec = (
                    ((spec.get("jobTemplate") or {}).get("spec") or {})
                    .get("template", {})
                    .get("spec")
                    or {}
                )
            else:
                pod_spec = (spec.get("template") or {}).get("spec") or {}
            _scan_pod_spec(f"{singular}/{name}", pod_spec)

    # Scan ConfigMaps for literal credential leakage (ignoring kube-root-ca.crt)
    try:
        cms = (client.get_json("configmaps", namespace=namespace)).get("items") or []
    except K8sQueryError:
        cms = []
    for cm in cms:
        cm_name = str((cm.get("metadata") or {}).get("name", ""))
        if cm_name == "kube-root-ca.crt":
            continue
        data = cm.get("data") or {}
        for k, v in data.items():
            k_str = str(k)
            v_str = str(v)
            rule_cm = _classify_plaintext_rule(k_str, v_str, context="configmap")
            if rule_cm is not None:
                plaintext_findings.append(
                    PlaintextCredentialFinding(
                        resource=f"configmap/{cm_name}",
                        field_path=f"data.{k_str}",
                        key_name=k_str,
                        matched_rule=rule_cm,
                    )
                )

    # Collect optional Ingress TLS hints + secrets
    try:
        ingresses = (client.get_json("ingresses", namespace=namespace)).get("items") or []
    except K8sQueryError:
        ingresses = []
    for ing in ingresses:
        ing_name = str((ing.get("metadata") or {}).get("name", ""))
        for tls_entry in (ing.get("spec") or {}).get("tls") or []:
            sname = str(tls_entry.get("secretName", ""))
            if sname:
                edges.append(SecretReferenceEdge(f"ingress/{ing_name}", sname, namespace, "tls"))
            for host in tls_entry.get("hosts") or []:
                expected_tls_hosts.append(str(host))

    return edges, plaintext_findings, sorted(set(expected_tls_hosts))


def collect_namespace_secret_fingerprints(
    client: K8sClusterClient,
    *,
    namespace: str,
    cluster_id: str,
    hmac_key: bytes,
    hmac_key_id: str,
    tls_cfg: Any | None = None,
    expected_hostnames: list[str] | None = None,
) -> list[CollectedSecretRecord]:
    """Read cluster Secrets purely in memory to compute HMAC fingerprints & TLS status."""
    secrets_resp = client.get_json("secrets", namespace=namespace)
    items = secrets_resp.get("items") or []
    now_utc = datetime.now(UTC)
    records: list[CollectedSecretRecord] = []

    for sec in items:
        meta = sec.get("metadata") or {}
        secret_name = str(meta.get("name", ""))
        sec_type = str(sec.get("type", "Opaque"))
        if sec_type in IGNORED_SYSTEM_SECRET_TYPES:
            continue
        decoded = _decode_k8s_secret_data(sec)
        try:
            fp_hmac = compute_secret_hmac_fingerprint(decoded, hmac_key)
            key_names = sorted(decoded.keys())
            tls_report: TlsValidationReport | None = None
            is_tls = sec_type == K8S_TLS_SECRET_TYPE or "tls.crt" in decoded
            if is_tls and tls_cfg is not None:
                tls_report = validate_tls_secret_material(
                    namespace=namespace,
                    secret_name=secret_name,
                    secret_data=decoded,
                    verify_expiration=bool(getattr(tls_cfg, "verify_expiration", True)),
                    verify_certificate_chain=bool(
                        getattr(tls_cfg, "verify_certificate_chain", True)
                    ),
                    require_matching_private_key=bool(
                        getattr(tls_cfg, "require_matching_private_key", True)
                    ),
                    minimum_rsa_bits=int(getattr(tls_cfg, "minimum_rsa_bits", 2048)),
                    minimum_ecdsa_curve=str(getattr(tls_cfg, "minimum_ecdsa_curve", "P-256")),
                    expected_hostnames=expected_hostnames,
                    now=now_utc,
                )
        finally:
            decoded.clear()

        records.append(
            CollectedSecretRecord(
                cluster_id=cluster_id,
                namespace=namespace,
                secret_name=secret_name,
                secret_uid=str(meta["uid"]) if meta.get("uid") else None,
                secret_type=sec_type,
                hmac_key_id=hmac_key_id,
                fingerprint_hmac=fp_hmac,
                key_names=key_names,
                collected_at=now_utc,
                tls_report=tls_report,
            )
        )
    return sorted(records, key=lambda r: r.secret_name)


def _policy_action_outcome(action: PolicyAction) -> Literal["FAIL", "UNKNOWN"]:
    if action == "REJECT":
        return "FAIL"
    return "UNKNOWN"


def validate_secret_lineage(
    recovery_client: K8sClusterClient,
    *,
    target_namespace: str,
    source_namespace: str,
    contract: RecoveryContractDocument,
    source_client: K8sClusterClient | None = None,
    baseline_fingerprints: list[SecretFingerprint] | None = None,
    hmac_key_material: tuple[bytes, str] | None = None,
    kms_verifier: KmsVerifierFn | None = None,
    cluster_id: str | None = None,
) -> ValidatorFinding:
    """Execute Add-On 4 keyed HMAC Secret lineage, TLS, plaintext & KMS validation."""
    evidence_ref = f"secret-lineage://{target_namespace}"
    cfg = contract.secret_lineage
    if not cfg.enabled:
        return ValidatorFinding(
            category="secret_lineage",
            validator_name="hmac_secret_and_tls_lineage",
            outcome="SKIPPED_DISABLED",
            mandatory=False,
            evidence_ref=evidence_ref,
            explanation="secret_lineage is disabled in Recovery Contract.",
        )

    need_hmac = (
        cfg.fingerprint.source_comparison_required
        or cfg.fingerprint.recovery_comparison_required
    )
    if need_hmac and hmac_key_material is None:
        return ValidatorFinding(
            category="secret_lineage",
            validator_name="hmac_secret_and_tls_lineage",
            outcome="UNKNOWN",
            mandatory=True,
            failure_code="HMAC_KEY_UNAVAILABLE",
            evidence_ref=evidence_ref,
            explanation=(
                "HMAC secret-fingerprinting key is unavailable on verifier host; "
                "cannot validate Secret fingerprints."
            ),
            findings={"hmac_key_id": cfg.fingerprint.key_id},
        )

    hmac_bytes, hmac_key_id = (
        hmac_key_material if hmac_key_material else (b"", cfg.fingerprint.key_id)
    )
    target_cluster = cluster_id or settings.RECOVERY_CLUSTER_ID

    try:
        rec_edges, plaintext_findings, expected_hosts = _extract_workload_secret_refs_and_plaintext(
            recovery_client, target_namespace
        )
        rec_records = collect_namespace_secret_fingerprints(
            recovery_client,
            namespace=target_namespace,
            cluster_id=target_cluster,
            hmac_key=hmac_bytes,
            hmac_key_id=hmac_key_id,
            tls_cfg=cfg.tls,
            expected_hostnames=expected_hosts or None,
        )
    except K8sQueryError as exc:
        return ValidatorFinding(
            category="secret_lineage",
            validator_name="hmac_secret_and_tls_lineage",
            outcome="ERROR",
            mandatory=True,
            failure_code="SECRET_LINEAGE_QUERY_ERROR",
            evidence_ref=evidence_ref,
            explanation=str(exc),
        )

    rec_by_name = {r.secret_name: r for r in rec_records}
    baseline_by_name: dict[str, SecretFingerprint] = {
        b.secret_name: b
        for b in sorted(baseline_fingerprints or [], key=lambda x: x.collected_at)
    }

    # Build expected source records dynamically if source_client provided, else fall back to DB rows
    source_by_name: dict[str, tuple[str, list[str], str]] = {}
    if source_client is not None and source_namespace:
        try:
            src_records = collect_namespace_secret_fingerprints(
                source_client,
                namespace=source_namespace,
                cluster_id="source",
                hmac_key=hmac_bytes,
                hmac_key_id=hmac_key_id,
            )
            for sr in src_records:
                source_by_name[sr.secret_name] = (
                    sr.fingerprint_hmac,
                    sr.key_names,
                    "source_live",
                )
        except K8sQueryError:
            pass

    for bname, b_row in baseline_by_name.items():
        if bname not in source_by_name:
            source_by_name[bname] = (
                b_row.fingerprint_hmac,
                [str(k) for k in (b_row.key_names or [])],
                "stored_baseline",
            )

    missing_secrets: list[dict[str, Any]] = []
    fingerprint_mismatches: list[dict[str, Any]] = []
    approved_rotations: list[str] = []
    unexpected_secrets: list[str] = []
    tls_failures: list[dict[str, Any]] = []
    lineage_entries: list[dict[str, Any]] = []

    required_names: set[str] = {
        ref.name for ref in cfg.required_references if ref.required
    }
    if cfg.configuration.require_secret_references:
        for edge in rec_edges:
            required_names.add(edge.secret_name)
    for bname in baseline_by_name:
        required_names.add(bname)

    for sname in sorted(required_names | set(rec_by_name.keys()) | set(source_by_name.keys())):
        rec = rec_by_name.get(sname)
        src_tuple = source_by_name.get(sname)
        matched_baseline_row = baseline_by_name.get(sname)
        refs = [e.to_dict() for e in rec_edges if e.secret_name == sname]

        status_label = "VERIFIED"
        expected_fp = src_tuple[0] if src_tuple else None

        if sname in required_names and rec is None:
            status_label = "MISSING"
            missing_secrets.append({"secret_name": sname, "referenced_by": refs})
        elif rec is not None and src_tuple is None and sname not in required_names:
            status_label = "UNEXPECTED"
            unexpected_secrets.append(sname)
        elif rec is not None and src_tuple is not None:
            if not hmac.compare_digest(rec.fingerprint_hmac, src_tuple[0]):
                if (
                    matched_baseline_row is not None
                    and matched_baseline_row.rotation_status == "approved"
                ):
                    status_label = "APPROVED_ROTATION"
                    approved_rotations.append(sname)
                else:
                    status_label = "ROTATION_UNAPPROVED"
                    fingerprint_mismatches.append(
                        {
                            "secret_name": sname,
                            "expected_hmac": src_tuple[0],
                            "observed_hmac": rec.fingerprint_hmac,
                            "expected_keys": src_tuple[1],
                            "observed_keys": rec.key_names,
                            "baseline_source": src_tuple[2],
                        }
                    )

        if rec is not None and rec.tls_report is not None and rec.tls_report.outcome == "FAIL":
            tls_failures.append(rec.tls_report.to_dict())

        lineage_entries.append(
            {
                "secret_name": sname,
                "secret_uid": rec.secret_uid if rec else None,
                "secret_type": rec.secret_type if rec else None,
                "key_names": rec.key_names if rec else [],
                "expected_fingerprint_hmac": expected_fp,
                "restored_fingerprint_hmac": rec.fingerprint_hmac if rec else None,
                "hmac_key_id": hmac_key_id,
                "referenced_by": refs,
                "tls": rec.tls_report.to_dict() if rec and rec.tls_report else None,
                "status": status_label,
            }
        )

    kms_status: dict[str, Any] = {"enabled": False, "outcome": "SKIPPED_DISABLED"}
    kms_failure_code: str | None = None
    kms_outcome: Literal["PASS", "FAIL", "UNKNOWN"] = "PASS"
    if cfg.kms.verify_reference_access or cfg.kms.canary_decryption_test:
        if kms_verifier is None:
            kms_outcome = "UNKNOWN"
            kms_failure_code = "KMS_REFERENCE_INVALID"
            kms_status = {
                "enabled": True,
                "outcome": "UNKNOWN",
                "failure_code": kms_failure_code,
                "message": "KMS verification enabled in contract but no KMS verifier configured.",
            }
        else:
            ok_kms, code_kms, msg_kms = kms_verifier(contract)
            kms_outcome = "PASS" if ok_kms else "FAIL"
            kms_failure_code = code_kms
            kms_status = {
                "enabled": True,
                "outcome": kms_outcome,
                "failure_code": kms_failure_code,
                "message": msg_kms,
            }

    pt_list = (
        [p.to_dict() for p in plaintext_findings]
        if cfg.configuration.detect_plaintext_credentials
        else []
    )
    findings_payload: dict[str, Any] = {
        "hmac_key_id": hmac_key_id,
        "lineage": lineage_entries,
        "missing_secrets": missing_secrets,
        "fingerprint_mismatches": fingerprint_mismatches,
        "approved_rotations": approved_rotations,
        "unexpected_secrets": unexpected_secrets,
        "plaintext_findings": pt_list,
        "tls_failures": tls_failures,
        "kms": kms_status,
        "source_comparison_available": bool(source_by_name),
    }

    if missing_secrets:
        names = [m["secret_name"] for m in missing_secrets]
        return ValidatorFinding(
            category="secret_lineage",
            validator_name="hmac_secret_and_tls_lineage",
            outcome=_policy_action_outcome(cfg.decision.missing_required_secret_action),
            mandatory=True,
            failure_code="REQUIRED_SECRET_MISSING",
            evidence_ref=evidence_ref,
            explanation=f"Required Kubernetes Secret(s) missing in {target_namespace}: {names}.",
            findings=findings_payload,
        )

    if tls_failures:
        top_tls = tls_failures[0]
        code_tls = str(top_tls.get("failure_code") or "TLS_CERTIFICATE_EXPIRED")
        outcome_tls = (
            _policy_action_outcome(cfg.decision.expired_certificate_action)
            if code_tls == "TLS_CERTIFICATE_EXPIRED"
            else "FAIL"
        )
        return ValidatorFinding(
            category="secret_lineage",
            validator_name="hmac_secret_and_tls_lineage",
            outcome=outcome_tls,
            mandatory=True,
            failure_code=code_tls,
            evidence_ref=f"k8s://{target_namespace}/secret/{top_tls['secret_name']}",
            explanation=str(top_tls.get("explanation") or "TLS certificate validation failed."),
            findings=findings_payload,
        )

    if pt_list:
        return ValidatorFinding(
            category="secret_lineage",
            validator_name="hmac_secret_and_tls_lineage",
            outcome=_policy_action_outcome(cfg.decision.plaintext_credential_action),
            mandatory=True,
            failure_code="PLAINTEXT_CREDENTIAL_SUSPECTED",
            evidence_ref=evidence_ref,
            explanation=(
                f"Detected {len(pt_list)} suspected plaintext credential literal(s) in "
                "workload env or ConfigMap."
            ),
            findings=findings_payload,
        )

    if kms_outcome == "FAIL":
        return ValidatorFinding(
            category="secret_lineage",
            validator_name="hmac_secret_and_tls_lineage",
            outcome=_policy_action_outcome(cfg.decision.inaccessible_kms_key_action),
            mandatory=True,
            failure_code=kms_failure_code or "KMS_DECRYPTION_TEST_FAILED",
            evidence_ref=evidence_ref,
            explanation=str(kms_status.get("message") or "KMS validation failed."),
            findings=findings_payload,
        )

    if kms_outcome == "UNKNOWN":
        return ValidatorFinding(
            category="secret_lineage",
            validator_name="hmac_secret_and_tls_lineage",
            outcome="UNKNOWN",
            mandatory=True,
            failure_code=kms_failure_code or "KMS_REFERENCE_INVALID",
            evidence_ref=evidence_ref,
            explanation=str(kms_status.get("message") or "KMS verification inconclusive."),
            findings=findings_payload,
        )

    if (
        cfg.fingerprint.source_comparison_required
        and cfg.fingerprint.recovery_comparison_required
        and not source_by_name
        and rec_records
    ):
        return ValidatorFinding(
            category="secret_lineage",
            validator_name="hmac_secret_and_tls_lineage",
            outcome="UNKNOWN",
            mandatory=True,
            failure_code="SOURCE_SECRET_LINEAGE_UNAVAILABLE",
            evidence_ref=evidence_ref,
            explanation=(
                "No source cluster Secret view or stored SecretFingerprint baselines available "
                "for HMAC lineage comparison."
            ),
            findings=findings_payload,
        )

    if fingerprint_mismatches:
        code_fp = (
            "SECRET_FINGERPRINT_MISMATCH"
            if cfg.decision.fingerprint_mismatch_action == "REJECT"
            else "SECRET_ROTATION_UNAPPROVED"
        )
        return ValidatorFinding(
            category="secret_lineage",
            validator_name="hmac_secret_and_tls_lineage",
            outcome=_policy_action_outcome(cfg.decision.fingerprint_mismatch_action),
            mandatory=True,
            failure_code=code_fp,
            evidence_ref=evidence_ref,
            explanation=(
                f"Detected {len(fingerprint_mismatches)} Secret HMAC-SHA256 fingerprint "
                "divergence(s) without approved rotation."
            ),
            findings=findings_payload,
        )

    if unexpected_secrets:
        return ValidatorFinding(
            category="secret_lineage",
            validator_name="hmac_secret_and_tls_lineage",
            outcome="UNKNOWN",
            mandatory=True,
            failure_code="UNEXPECTED_SECRET_DETECTED",
            evidence_ref=evidence_ref,
            explanation=(
                f"Unexpected Secret(s) present in {target_namespace}: {unexpected_secrets}."
            ),
            findings=findings_payload,
        )

    return ValidatorFinding(
        category="secret_lineage",
        validator_name="hmac_secret_and_tls_lineage",
        outcome="PASS",
        mandatory=True,
        evidence_ref=evidence_ref,
        explanation=(
            f"Verified HMAC-SHA256 Secret lineage ({len(rec_records)} Secret(s)) and "
            "TLS/plaintext rules without exposing secret material."
        ),
        findings=findings_payload,
    )
