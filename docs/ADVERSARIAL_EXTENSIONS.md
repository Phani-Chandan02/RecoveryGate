# RecoveryGate — Advanced Adversarial Recovery Assurance Extensions

**Document:** `docs/ADVERSARIAL_EXTENSIONS.md`  
**Status:** Approved addendum to `docs/MASTER_SPECIFICATION.md`  
**Scope:** Five security-focused extensions integrated into the core RecoveryGate architecture.

---

## Purpose

Extend the existing RecoveryGate architecture with five security-focused capabilities that strengthen the original three-stage recovery lifecycle.

The extended platform investigates:

1. Persistent compromise artifacts inside restored application volumes.
2. Tampering with Recovery Contracts or replaying old recovery evidence.
3. Network isolation that appears configured but is not actually enforced.
4. Missing, replaced, expired or corrupted secrets and cryptographic dependencies.
5. Privilege and credential relationships that expand an incident's potential blast radius.

**These are five extensions to the core platform, not five separate applications.**

---

## Module Organisation

```
backend/app/
├── contracts/
│   ├── contract_engine.py
│   ├── contract_attestation.py
│   └── signature_verifier.py
│
├── security/
│   ├── pvc_forensics.py
│   ├── containment_prober.py
│   ├── secret_lineage.py
│   ├── network_probe.py
│   ├── image_verifier.py
│   └── rbac_auditor.py
│
├── validation/
│   ├── database_validator.py
│   ├── application_validator.py
│   ├── pvc_validator.py
│   ├── security_validator.py
│   └── recovery_assurance.py
│
├── planning/
│   ├── dependency_graph.py
│   ├── recovery_planner.py
│   └── blast_radius.py
│
├── evidence/
│   ├── evidence_builder.py
│   ├── report_signer.py
│   ├── challenge_manager.py
│   └── verification.py
│
└── workers/
    └── recovery_worker.py
```

Do not duplicate existing functionality. Inspect the repository before creating files.

---

## Add-On 1 — Cleanroom PVC Persistence and Dwell-Time Forensics

**File:** `backend/app/security/pvc_forensics.py`

**Lifecycle:** Stage 1 (recovery drills) and Stage 3 (before production promotion).

### Security Problem

A backup can contain unwanted persistent artifacts that existed before the backup was created (modified scripts, unexpected executables, modified Git hooks, SSH authorized keys, web shell-like scripts, altered configurations, unexpected permission changes).

A successful backup and restore does not independently establish that all restored persistent data is trustworthy.

### Approved Filesystem Baseline Creation

Workflow:
1. Identify application and PVC.
2. Mount a known-good volume snapshot into a controlled inspection environment.
3. Traverse the filesystem.
4. Record file metadata and calculate content hashes.
5. Generate a Merkle tree.
6. Sign and cryptographically protect the baseline.
7. Store version, scope, hash and approval information.

A baseline must not be automatically trusted merely because it was generated during a previous drill — require explicit approval.

### Merkle File-Tree Implementation

For each filesystem entry collect:
- Normalised relative path, file type, size, permissions, UID, GID.
- SHA-256 content hash for regular files.
- Symlink target for symbolic links.

```
Leaf:     SHA256("leaf" || canonical_file_record)
Internal: SHA256("node" || left_child_hash || right_child_hash)
Root:     Final Merkle root for complete selected filesystem scope.
```

Sort entries deterministically by normalised path. Handle empty directories, symlinks, special files, hard links, permission/ownership changes, added files, deleted files. Exclusions must be visible in the baseline manifest and Recovery Contract.

### Inspection Job Requirements

The Kubernetes Job must:
- Run only inside the designated recovery environment.
- Use an unprivileged container with a read-only root filesystem.
- Drop unnecessary Linux capabilities.
- Use a dedicated least-privilege ServiceAccount.
- Have CPU, memory and execution-time limits.
- Never modify the inspected data.
- Mount the restored PVC read-only.

Do not mount a production source PVC into the forensic scanner.

### Filesystem Comparison — Finding Categories

| Finding | Severity |
|---|---|
| `ADDED_FILE` | Variable |
| `DELETED_FILE` | Variable |
| `CONTENT_MODIFIED` | High |
| `PERMISSION_CHANGED` | Medium |
| `OWNERSHIP_CHANGED` | Medium |
| `SYMLINK_CHANGED` | High |
| `EXECUTABLE_ADDED` | High |
| `FORBIDDEN_ARTIFACT_FOUND` | Critical |
| `GIT_HOOK_MODIFIED` | Critical |
| `BASELINE_MISSING` | Manual Review |
| `BASELINE_SIGNATURE_INVALID` | Reject |

Each finding must include: Application ID, PVC ID, relative file path, finding category, expected value/hash, observed value/hash, severity, baseline version, inspection timestamp, evidence reference. Do not include secret contents.

### Forbidden-Artifact Detection

**WordPress upload storage:** detect PHP scripts in upload directories where scripts are forbidden, shell scripts, ELF binaries, new executables, security-sensitive path changes.

**Gitea storage:** compare `.git/hooks` against approved baseline, identify new/modified hooks, unexpected executables, SSH-related persistence artifacts.

**General volumes:** executable permission bits, ELF file magic, suspicious additions.

Do not globally flag every PHP or shell file. Use application-specific policies from the Recovery Contract. Do not automatically delete or execute suspicious files.

### Contract Extension (pvc_forensics section)

```yaml
pvc_forensics:
  enabled: true
  baseline:
    required: true
    policy_id: "gitea-data-v1"
    signed_manifest_required: true
    baseline_manifest_hash: "sha256:..."
  inspection:
    read_only_mount_required: true
    isolated_job_required: true
    scan_file_hashes: true
    scan_permissions: true
    scan_ownership: true
    detect_symlinks: true
  artifact_rules:
    forbid_unapproved_executables: true
    verify_git_hooks_integrity: true
    forbid_php_in_uploads: true
    forbid_shell_scripts_in_uploads: true
  decision:
    unknown_baseline_action: "MANUAL_REVIEW"
    invalid_baseline_action: "REJECT"
    modified_critical_file_action: "REJECT"
```

A successful Merkle comparison must not be described as proof that the application is malware-free.

---

## Add-On 2 — Cryptographically Signed Recovery Contracts and Anti-Replay Attestation

**Files:** `contract_attestation.py`, `signature_verifier.py`, `challenge_manager.py`, `verification.py`

**Lifecycle:** Before recovery execution, during every recovery drill, during post-restoration validation, during evidence verification.

### Security Problem

An attacker who can modify a contract in the database could weaken recovery requirements (disable non-root execution, change approved image digests, remove required PVCs, disable mandatory security checks, increase permitted RTO). Database access alone must not be sufficient to silently redefine an approved recovery policy.

### Detached Ed25519 Signatures

Split-trust design:
1. Contract author creates a draft.
2. Author submits for approval.
3. Authorised approval process produces the Ed25519 signature.
4. Signature is associated with the exact canonical contract content.
5. Recovery worker independently verifies before any execution.
6. Only verified contract versions may control recovery execution.

The private key must be held outside the application database. Use a locally managed offline signing utility initially; future: HSM/KMS.

### Canonical Contract Representation

Before signing:
1. Parse and validate the YAML.
2. Convert to a well-defined canonical representation.
3. Calculate SHA-256 hash.
4. Sign the canonical bytes.
5. Store as a detached artifact.

Changes in key order, whitespace or formatting must not create different signatures for semantically identical contracts.

### Signature Metadata Structure

```json
{
  "contract_id": "gitea-recovery",
  "version": 4,
  "algorithm": "Ed25519",
  "canonicalization": "recoverygate-canonical-v1",
  "content_hash": "sha256:...",
  "signer_key_id": "recoverygate-admin-2026",
  "signature": "...",
  "approved_at": "2026-11-26T10:00:00Z"
}
```

### Worker-Side Verification

The worker must independently calculate and verify the signature before:
- Creating a restoration job.
- Modifying a recovery namespace.
- Running application validation.
- Generating a final ACCEPT decision.

The worker must NOT trust a Boolean `signature_valid` field from the API.

On verification failure: stop, generate security audit event, record `CONTRACT_SIGNATURE_MISMATCH`, return REJECT.

### Anti-Replay Attestation

For each post-restoration validation run:
1. Create a unique cryptographically random nonce.
2. Bind to: assessment ID, verified contract ID and version, Velero Restore UID, Kubernetes recovery Namespace UID, PVC identities.
3. Set a short validity period.
4. Mark nonce as single-use.
5. Reject expired or previously consumed challenges.

Do not rely on namespace names alone — use immutable Kubernetes object UIDs.

### Failure Codes

`CONTRACT_SIGNATURE_MISMATCH` · `CONTRACT_VERSION_REVOKED` · `CONTRACT_VERSION_ROLLBACK` · `CONTRACT_PUBLIC_KEY_UNAVAILABLE` · `CONTRACT_EXPIRED` · `ATTESTATION_NONCE_EXPIRED` · `ATTESTATION_NONCE_REPLAYED` · `RESTORE_UID_MISMATCH` · `NAMESPACE_UID_MISMATCH` · `EVIDENCE_SIGNATURE_INVALID`

---

## Add-On 3 — Active Zero-Trust Network Containment Probing

**File:** `backend/app/security/containment_prober.py`

**Lifecycle:** Stage 1 (recovery drills) and Stage 3 (before acceptance).

### Security Problem

A Kubernetes NetworkPolicy resource existing in the cluster does not prove that traffic is being restricted — actual enforcement depends on the CNI plugin. RecoveryGate must verify effective network containment, not just configuration existence.

### CNI Requirement

Use Calico or Cilium as the initial tested CNI implementation. If the cluster CNI does not support required enforcement, report `NETWORK_POLICY_ENFORCEMENT_UNVERIFIED`. A cluster without supported enforcement must never be marked as having verified network containment.

### Probe Job Architecture

Runs inside the isolated recovery namespace. Requirements: unprivileged image, no privileged permissions, tightly restricted ServiceAccount, reproduces workload's pod labels, no unnecessary Secret mounts, strict execution timeouts, structured results, deleted after evidence collection.

Do not conduct general network scanning. Do not probe public organisations or external systems.

### Controlled Test Topology

- `prod-sim`: source simulation namespace.
- `recovery`: isolated restoration namespace.
- `containment-canary`: controlled destination services.
- `egress-test` (optional): controlled test sink.

Use controlled HTTP/TCP sink and controlled DNS test responder. Do not use arbitrary Internet destinations.

### Four Required Probe Types

| Probe | Objective |
|---|---|
| **A — Lateral communication** | Verify restored workload cannot communicate with unauthorised source or sibling workloads. |
| **B — Unauthorised external egress** | Verify recovered workload cannot communicate with prohibited egress destinations. |
| **C — Kubernetes API privilege assessment** | Check whether the restored workload's ServiceAccount has more Kubernetes API access than specified using SelfSubjectAccessReview. |
| **D — DNS containment** | Check whether the restored workload can resolve prohibited external DNS destinations through an unauthorised resolver. |

### Positive Controls

Every negative isolation test needs a valid test-path control (confirm the canary is reachable from an authorised test pod, etc.). Without positive controls, an unreachable target could create a false pass.

### Result Classification

| Result | Meaning |
|---|---|
| `PASS` | Expected access was blocked and test path was verified. |
| `FAIL` | Prohibited communication or authorisation succeeded. |
| `UNKNOWN` | Could not establish whether policy worked. |
| `ERROR` | Probe itself failed. |

Do not treat UNKNOWN or ERROR as PASS.

### Failure Codes

`CNI_UNSUPPORTED` · `NETWORK_POLICY_NOT_ENFORCED` · `LATERAL_ACCESS_ALLOWED` · `PROHIBITED_EGRESS_ALLOWED` · `DNS_RESTRICTION_FAILED` · `RBAC_EXCESSIVE_PERMISSION` · `PROBE_TARGET_UNAVAILABLE` · `PROBE_POSITIVE_CONTROL_FAILED` · `CONTAINMENT_RESULT_INCONCLUSIVE`

---

## Add-On 4 — Secrets and Encryption-Key Lineage Verification

**File:** `backend/app/security/secret_lineage.py`

**Lifecycle:** Stage 1 (readiness drills) and Stage 3 (before acceptance).

### Security Problem

Application recovery can silently fail or weaken security when required cryptographic and identity dependencies are missing, replaced, corrupted, expired, or inaccessible. The platform must verify that required secret references and cryptographic dependencies are available and consistent without exposing plaintext Secret values.

### Secret Inventory

Inspect: Deployments, StatefulSets, Pods, Jobs, CronJobs, Secret volume references, `secretKeyRef` env references, TLS Secrets, ConfigMaps, External secret references.

Build lineage mapping: `Application Component → Secret Reference → Secret Identity → Expected Fingerprint → Restored Fingerprint`.

Record references and metadata, not plaintext secret values.

### Keyed HMAC Fingerprinting

Use HMAC-SHA256. Do not use unkeyed SHA-256 of low-entropy passwords.

Design:
1. Trusted source-side collector reads required Secret references.
2. Canonicalises the selected key/value map.
3. Calculates HMAC-SHA256 fingerprint using a protected key.
4. Sends fingerprint, key ID and metadata to RecoveryGate.
5. Trusted recovery-side collector performs corresponding operation.
6. RecoveryGate compares fingerprints.
7. Records only comparison results and approved metadata.

HMAC key must not be stored alongside fingerprint records in PostgreSQL. Do not transfer raw Secret values to the backend. Do not log credentials, certificate private keys or encryption-key material.

### TLS Certificate Verification

Validate: availability, NotBefore/NotAfter, expiry status, issuer/subject, signature algorithm, public-key type, minimum key sizes (RSA ≥ 2048, ECDSA ≥ P-256), certificate chain validity, hostname/SAN matching, certificate-private-key correspondence.

Never send private-key bytes to the backend.

### Plaintext Credential Detection

Detect credential-like values assigned as plaintext literals in ConfigMaps and environment variable definitions. Distinguish between literal values and proper secretKeyRef references. Do not expose detected values in findings.

```
PLAINTEXT_CREDENTIAL_SUSPECTED
resource: deployment/api
field: spec.containers[0].env[2].value
matched_rule: credential-like literal assignment
```

### Failure Codes

`REQUIRED_SECRET_MISSING` · `SECRET_FINGERPRINT_MISMATCH` · `HMAC_KEY_UNAVAILABLE` · `KMS_REFERENCE_INVALID` · `KMS_DECRYPTION_TEST_FAILED` · `TLS_CERTIFICATE_EXPIRED` · `TLS_CERTIFICATE_CHAIN_INVALID` · `TLS_PRIVATE_KEY_MISMATCH` · `TLS_KEY_STRENGTH_INSUFFICIENT` · `PLAINTEXT_CREDENTIAL_SUSPECTED` · `SECRET_ROTATION_UNAPPROVED`

---

## Add-On 5 — Deterministic Attack-Path and Blast-Radius Analysis

**File:** `backend/app/planning/blast_radius.py`

**Lifecycle:** Stage 2 (incident impact and planning) and Stage 3 (recovery isolation).

### Security Problem

A basic dependency graph captures functional relationships (Gitea depends on PostgreSQL). But an incident may also affect the organisation through trust and access relationships: a compromised API may access database credentials; a ServiceAccount may have excess permissions; two workloads may share persistent storage; an exposed credential may permit access to a sibling application.

### Dual-Layer Dependency Graph

Use NetworkX MultiDiGraph or equivalent.

**A. Functional dependency edges**  
Represent operational dependencies (Gitea `DEPENDS_ON` PostgreSQL). Support restoration order and operational impact analysis.

**B. Trust and access edges**  
- `Workload MOUNTS Secret`
- `ServiceAccount AUTHORIZED_FOR Resource`
- `Workload CAN_REACH Service`
- `Workload MOUNTS Persistent Volume`
- `Workload SHARES_VOLUME_WITH Another Workload`
- `Secret CREDENTIAL_FOR Database`

Store edge source evidence and confidence for every edge.

### Evidence Sources

Build relationship information from: Kubernetes Deployments, StatefulSets, Pods, ServiceAccounts, RoleBindings, ClusterRoleBindings, Roles, ClusterRoles, Secret references, PVC mounts, NetworkPolicy resources, observed containment probe results.

Do not infer actual communication solely from the existence of a NetworkPolicy ingress rule.

### Potential Attack-Path Analysis

When an operator marks a component as compromised:
1. Identify Secrets it can access.
2. Identify ServiceAccount permissions.
3. Identify services it can potentially reach.
4. Identify shared volumes.
5. Identify dependent and downstream applications.
6. Traverse relevant trust/access relationships.
7. Record potential exposure paths.
8. Identify applications and credentials requiring containment or review.

Use evidence-confidence labels: `CONFIGURATION_DERIVED` · `AUTHORIZATION_VERIFIED` · `CONNECTIVITY_VERIFIED` · `INFERRED` · `UNKNOWN`.

Do not label a configuration-based path as a confirmed attacker movement path.

### Compromise-Window Taint Propagation

When an incident is registered, the operator provides: earliest known compromise time, estimated compromise window, affected components, known exposed credentials.

For every recovery point, compare creation time with the compromise window.

| State | Meaning |
|---|---|
| `PRE_INCIDENT_CANDIDATE` | Created before estimated compromise time |
| `TAINTED_CANDIDATE` | Created after estimated compromise time |
| `UNKNOWN` | Timing relationship cannot be established |
| `INVESTIGATION_REQUIRED` | Needs further analysis |
| `APPROVED_FOR_RECOVERY` | Explicitly authorised by an operator |

Do not automatically describe all later backups as infected. Only an authorised decision may approve a recovery point for use.

### Quarantine-First Recovery Planning

When a component is marked compromised:
1. Recommend isolation of the compromised component.
2. Identify potentially exposed Secrets and credentials.
3. Flag credential rotation requirements.
4. Identify affected shared storage.
5. Identify related recovery points.
6. Recommend clean-room validation.
7. Generate an ordered recovery plan with explanation for each step.

### Recovery Priority and Order

Combine business criticality, RTO/RPO, functional dependency, potential access exposure, credential exposure, recovery-point suitability, quarantine requirements. Make recommendations explainable.

**Important:** If the edge is `Gitea DEPENDS_ON PostgreSQL`, the restoration order must place PostgreSQL before Gitea. Test this explicitly.

---

## Extended Recovery Contract Example (v2.0)

```yaml
contract_version: "2.0"

application:
  name: "gitea-platform"
  criticality: "high"

recovery_objectives:
  rto_seconds: 900
  rpo_seconds: 300

pvc_forensics:
  enabled: true
  baseline:
    required: true
    policy_id: "gitea-data-v1"
    signed_manifest_required: true
  artifact_rules:
    forbid_unapproved_executables: true
    verify_git_hooks_integrity: true

contract_attestation:
  signature_required: true
  algorithm: "Ed25519"
  approved_key_ids:
    - "recoverygate-admin-2026"
  anti_replay:
    required: true
    nonce_ttl_seconds: 600
    bind_restore_uid: true
    bind_namespace_uid: true

network_containment:
  enabled: true
  enforcement:
    required: true
    allowed_cni:
      - "calico"
      - "cilium"
  isolation:
    block_source_namespace_access: true
    enforce_egress_restrictions: true
    restrict_dns: true
  positive_controls_required: true

secret_lineage:
  enabled: true
  fingerprint:
    algorithm: "HMAC-SHA256"
    key_id: "recoverygate-fingerprint-key-v1"
  tls:
    verify_expiration: true
    verify_certificate_chain: true
    minimum_rsa_bits: 2048

blast_radius:
  enabled: true
  inspect_service_accounts: true
  inspect_secret_mounts: true
  inspect_shared_volumes: true
  inspect_network_relationships: true
  quarantine_first: true
  mark_post_compromise_backups: true
```

The schema must be versioned and backward-compatible. Every feature must be individually configurable. A disabled feature must not silently claim its checks passed.

---

## Extended Evidence Report Fields

Every recovery assessment must extend the existing report with:

- Recovery Contract signature status, content hash, signing key ID, revocation status.
- Challenge and nonce status, Restore UID, Namespace UID.
- PVC forensic baseline version and Merkle root.
- Filesystem difference summary and suspicious artifact findings.
- HMAC key ID, Secret fingerprint comparison results.
- TLS validation results and KMS access/decryption test results.
- CNI implementation/version, NetworkPolicy enforcement status.
- Lateral, egress, DNS and API probe results.
- Dependency graph snapshot hash.
- Potential access paths, compromised-component details, recovery-point taint classifications.
- Credential rotation requirements.
- Final recovery decision and explanation.

Do not include plaintext Secrets, private keys, access tokens or confidential data.

---

## Updated Acceptance Engine

| Decision | Condition |
|---|---|
| **ACCEPT** | All mandatory contract requirements and security checks have passed, contract signature is valid, evidence is bound to current recovery execution, no unresolved mandatory finding remains. |
| **REJECT** | A verified mandatory condition has failed (signature mismatch, filesystem integrity failure, forbidden artifact, prohibited network communication, expired TLS, excessive access confirmed). |
| **MANUAL REVIEW** | A check is inconclusive, trusted baseline unavailable, test target unreachable, public key unavailable, unexplained Secret rotation, or essential evidence is missing. |

Never convert UNKNOWN or ERROR into PASS. Record the exact rule that caused every decision.

---

## 4 Adversarial Experimental Scenarios (Scenarios 15–18)

| Scenario | Injected Fault | Expected RecoveryGate Response |
|---|---|---|
| 15 | Dormant web-shell-like script or modified Git hook in restored PVC | Detect against approved baseline or volume policy |
| 16 | Recovery Contract modified in PostgreSQL to weaken a mandatory policy | Reject invalid signature before executing the contract |
| 17 | NetworkPolicy exists but CNI does not enforce isolation | Detect using positive-controlled active probes |
| 18 | Expired TLS certificate or changed required Secret fingerprint | Reject or require review according to failed validation |

These are experimental hypotheses. Run the experiments and record actual observations. Do not predeclare that Baselines A and B fail 100% of adversarial scenarios.

---

## Implementation Priority Order

**Priority 1 — Essential integrity and trust foundations:**
1. Contract signatures and worker-side signature verification.
2. Anti-replay challenge binding.
3. PVC baseline generation.
4. PVC forensic inspection and comparison.

**Priority 2 — Additional recovery security validation:**
5. Secret and TLS lineage checks.
6. Network containment probing with positive controls.
7. Expanded security evidence reporting.

**Priority 3 — Advanced incident intelligence:**
8. Dual-layer dependency graph.
9. RBAC and credential access relationships.
10. Potential attack-path analysis.
11. Compromise-window recovery-point tainting.
12. Quarantine-first recovery planning.

**The following must remain functional throughout:** application registration, Recovery Contract management, actual backup creation, isolated restoration, application validation, RTO/RPO measurement, evidence generation.

---

## Central Research Direction

*"An evidence-driven, contract-based framework for adversarially resilient application recovery, combining persistent-state integrity assessment, cryptographic recovery-policy attestation, active containment validation, secret lineage verification and dependency-aware blast-radius analysis."*

Identify overlaps with existing products and research. Specify which integration or evaluation contribution is genuinely distinctive. Do not claim novelty simply because these capabilities are combined.

---

*This document extends `docs/MASTER_SPECIFICATION.md`. All rules in `AGENTS.md` apply.*
