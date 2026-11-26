# RecoveryGate — Recovery Contract Specification

**Document:** `docs/RECOVERY_CONTRACT.md`  
**Versions Supported:** `1.0` (Core) and `2.0` (Adversarial Extensions, backward-compatible)

---

## 1. Purpose

The **Recovery Contract** is a versioned, machine-readable YAML specification defining the operational, dependency, functional, data-integrity, and security requirements an application must satisfy before a recovery is declared `ACCEPT`.

Contracts are validated strictly by JSON Schema + Pydantic before saving or execution, stored with full version history, and cryptographically signed (v2.0 / Add-On 2) so database tampering cannot weaken acceptance rules.

---

## 2. Schema Structure (v1.0 & v2.0)

| Section | Required | Description |
|---|---|---|
| `contract_version` | Yes | `"1.0"` or `"2.0"` |
| `application` | Yes | `name`, `description`, `criticality` (`critical`, `high`, `medium`, `low`) |
| `recovery_objectives` | Yes | `rto_seconds` (>0), `rpo_seconds` (>0) |
| `components` | Yes | List of components: `name`, `type`, `criticality`, `namespace`, `image_reference`, optional `image_digest`, `depends_on` list |
| `storage` | No | `required` PVC definitions (`name`, `namespace`, `required`) |
| `functional_checks` | No | Ordered workflows (`id`, `type`, `description`, `required`, endpoint/parameters) |
| `data_integrity` | No | `database_checks`, `repository_integrity`, minimum record counts, watermark assertions |
| `security` | No | `approved_image_required`, `enforce_non_root`, `require_network_policy`, `trivy_scan`, `cosign_verify`, `max_allowed_critical_cves` |
| `evidence` | No | `capture_restore_duration`, `capture_recovery_point`, `generate_signed_report` |
| `pvc_forensics` *(v2.0)* | No | `enabled`, `baseline` (`policy_id`, `signed_manifest_required`, `baseline_manifest_hash`), `inspection` flags, `artifact_rules`, `decision` mappings |
| `contract_attestation` *(v2.0)* | No | `signature_required`, `algorithm` (`Ed25519`), `approved_key_ids`, `anti_replay` (`nonce_ttl_seconds`, `bind_restore_uid`, `bind_namespace_uid`) |
| `network_containment` *(v2.0)* | No | `enabled`, `enforcement` (`required`, `allowed_cni`: `[calico, cilium]`), `isolation` flags, `probe_profile`, `positive_controls_required`, `decision` |
| `secret_lineage` *(v2.0)* | No | `enabled`, `required_references`, `fingerprint` (`HMAC-SHA256`, `key_id`), `tls` (`verify_expiration`, `verify_certificate_chain`, `minimum_rsa_bits`, `minimum_ecdsa_curve`), `configuration` (`detect_plaintext_credentials`), `kms`, `decision` |
| `blast_radius` *(v2.0)* | No | `enabled`, `inspect_service_accounts`, `inspect_secret_mounts`, `inspect_shared_volumes`, `inspect_network_relationships`, `quarantine_first`, `mark_post_compromise_backups` |

> **Rule:** A disabled extension (`enabled: false` or omitted) must be recorded explicitly as `SKIPPED_DISABLED` in reports — never as `PASS`.

---

## 3. Canonicalisation & Signing (`recoverygate-canonical-v1`)

To prevent formatting or key-order variations from breaking signatures while guaranteeing that changing any field invalidates the signature:

1. Parse YAML into validated Pydantic structure.
2. Convert to canonical JSON: UTF-8, sorted keys recursively (`sort_keys=True`), no extra whitespace (`separators=(",", ":")`), deterministic list ordering where unordered, stripping detached signature fields before hashing.
3. Compute `content_hash = "sha256:" + sha256(canonical_bytes).hexdigest()`.
4. Sign `canonical_bytes` with the **Contract Approval Ed25519 Private Key** (stored offline / outside PostgreSQL).
5. Store signature metadata alongside the version record:
   - `contract_id`, `version`, `algorithm` (`Ed25519`), `canonicalization` (`recoverygate-canonical-v1`), `content_hash`, `signer_key_id`, `signature` (base64), `approved_at`, `expires_at`, `is_revoked`.

### Worker-Side Independent Verification Rules
Before creating any Kubernetes namespace or starting any Velero restore:
1. Worker recomputes `canonical_bytes` and `content_hash` from the contract payload.
2. Worker looks up `signer_key_id` from trusted local public key registry (never trusts a `signature_valid` boolean from DB/API).
3. Outcomes:
   - Signature mismatch -> `CONTRACT_SIGNATURE_MISMATCH` -> **REJECT** immediately, log security audit event, abort execution.
   - Version revoked -> `CONTRACT_VERSION_REVOKED` -> **REJECT**.
   - Older version silently submitted over newer approved version without rollback approval -> `CONTRACT_VERSION_ROLLBACK` -> **REJECT**.
   - Contract expired -> `CONTRACT_EXPIRED` -> **REJECT**.
   - Public key unavailable -> `CONTRACT_PUBLIC_KEY_UNAVAILABLE` -> **MANUAL_REVIEW** (abort execution).

---

## 4. Anti-Replay Challenge Binding

For every post-restoration validation execution:
1. `challenge_manager` generates a 32-byte cryptographically random `nonce` bound to `(drill_id, contract_version_id, velero_restore_uid, namespace_uid, pvc_uids)` with short TTL (default 600s).
2. Nonce is single-use: consumed once when building/signing the evidence report.
3. Independent report verification validates:
   - Evidence Ed25519 signature (using separate Evidence Public Key).
   - Challenge nonce matches, was not previously replayed (`ATTESTATION_NONCE_REPLAYED`), and did not expire (`ATTESTATION_NONCE_EXPIRED`).
   - `velero_restore_uid` and `namespace_uid` match actual execution (`RESTORE_UID_MISMATCH`, `NAMESPACE_UID_MISMATCH`).

---

## 5. Validator Outcomes & Acceptance Decision Engine

Every individual check outputs strictly one of four states:

| Outcome | Meaning |
|---|---|
| `PASS` | Verified affirmatively (and positive control passed if negative test) |
| `FAIL` | Verified violation or failure condition |
| `UNKNOWN` | Inconclusive result, missing baseline, missing public key, or unreachable positive control |
| `ERROR` | Validator tool or probe execution crashed/timed out |

### Deterministic Decision Mapping

1. **REJECT** if ANY mandatory check returns `FAIL` (including signature mismatch, PVC forbidden artifact, prohibited network communication succeeded, expired TLS, excessive RBAC, DB inconsistency, mandatory functional workflow failure, or RTO/RPO violation if configured mandatory).
2. **MANUAL_REVIEW** if NO mandatory check returned `FAIL`, AND ANY mandatory check returned `UNKNOWN` or `ERROR` (or a non-critical discrepancy configured for review occurs, e.g., unexplained secret rotation or missing baseline).
3. **ACCEPT** ONLY if ALL mandatory checks returned `PASS`, contract signature verified (when required), anti-replay attestation bound and valid, and zero unresolved mandatory findings exist.

Every decision records the exact rule IDs and evidence references that triggered it.
