# RecoveryGate — Threat Model

**Document:** `docs/THREAT_MODEL.md`  
**Methodology:** STRIDE analysis across Control Plane, Worker, Kubernetes Recovery Target, and Evidence Pipeline  
**Scope:** Core platform (`MASTER_SPECIFICATION.md` Part P) + Adversarial Extensions (`ADVERSARIAL_EXTENSIONS.md`)

---

## 1. Assets to Protect

1. **Recovery Contract Integrity:** Approved policies governing allowed digests, non-root execution, RTO/RPO, and security checks.
2. **Evidence & Audit Integrity:** Signed drill reports, SHA-256 hashes, timestamps, and audit logs.
3. **Cryptographic Keys:** Ed25519 contract-signing key, Ed25519 evidence-signing key, HMAC-SHA256 Secret fingerprint key.
4. **Source & Production Clusters:** Workloads and persistent data being protected — must never suffer destructive operations from RecoveryGate.
5. **Kubernetes Secrets & Credentials:** Database passwords, TLS private keys, tokens, and cluster kubeconfigs.

---

## 2. Trust Boundaries

| Boundary | Description | Enforcement |
|---|---|---|
| **TB-1: Browser ↔ FastAPI** | Untrusted client input; no kubeconfig or private keys ever cross to browser | Pydantic validation, JWT/RBAC, CORS restrictions |
| **TB-2: FastAPI / PostgreSQL ↔ Recovery Worker** | Database compromise must not weaken recovery decisions | Worker independently verifies Ed25519 contract signatures; ignores unsigned DB flags |
| **TB-3: Control Plane ↔ Recovery Cluster** | Worker holds scoped kubeconfig for disposable recovery cluster only | Least-privilege ServiceAccount/RBAC; separate source vs recovery kubeconfigs |
| **TB-4: Source Cluster ↔ Recovery Cluster** | Compromised source workload must not pivot from or into recovery sandbox | Separate kind clusters (or strict NetworkPolicy + CNI active verification) |
| **TB-5: Untrusted Restored Workload ↔ Forensic / Validation Runners** | Restored PVCs or apps may contain hostile scripts or altered configs | Read-only PVC mount in unprivileged, capability-dropped Job; never execute discovered artifacts; never interpolate app strings into shell commands |

---

## 3. Threat Register (STRIDE)

| ID | Category | Threat | Impact | Mitigation | Verification / Failure Code |
|---|---|---|---|---|---|
| **T-01** | Tampering | Attacker with DB write access alters a Recovery Contract to disable `enforce_non_root` or change `image_digest` | Compromised workload accepted into production | Canonical JSON representation + detached Ed25519 signature verified independently by worker using offline public key | `CONTRACT_SIGNATURE_MISMATCH`, Scenario 16 |
| **T-02** | Spoofing / Replay | Valid signed evidence report from an older clean drill is replayed as proof for a newly restored compromised namespace | False `ACCEPT` on unverified restore | Single-use short-TTL challenge nonce bound to `drill_id`, `contract_version_id`, `velero_restore_uid`, and `namespace_uid` | `ATTESTATION_NONCE_REPLAYED`, `RESTORE_UID_MISMATCH`, `NAMESPACE_UID_MISMATCH` |
| **T-03** | Tampering | Backup restored cleanly as a Pod, but PVC contains persistent web shell or modified `.git/hooks/post-receive` | Persistent compromise survives recovery | Read-only unprivileged PVC inspection Job computes deterministic Merkle tree against signed baseline + application forbidden-artifact rules | `FORBIDDEN_ARTIFACT_FOUND`, `GIT_HOOK_MODIFIED`, Scenario 15 |
| **T-04** | Elevation / Bypass | `NetworkPolicy` YAML exists in restored namespace, but cluster CNI does not enforce policies or egress is unblocked | Restored workload communicates laterally or exfiltrates data | CNI inspection + active Probe Jobs (lateral, egress sink, DNS sink, API SSAR) with positive controls verifying test path | `CNI_UNSUPPORTED`, `LATERAL_ACCESS_ALLOWED`, `PROHIBITED_EGRESS_ALLOWED`, Scenario 17 |
| **T-05** | Info Disclosure | Plaintext Kubernetes Secrets, TLS private keys, or HMAC fingerprint keys leaked into PostgreSQL, logs, or reports | Credential compromise via RecoveryGate DB/reports | Collector computes keyed HMAC-SHA256 inside trusted cluster boundary; only HMAC digest + key ID sent; plaintext Secret scanning flags literal env values without logging values | `PLAINTEXT_CREDENTIAL_SUSPECTED`, Scenario 18 |
| **T-06** | Tampering / DoS | Restored Secret is expired, weak (RSA < 2048), mismatched, or missing | Silent functional failure or weak TLS post-recovery | TLS cert parser checks `NotAfter`, chain, SAN, public-key correspondence, and RSA/ECDSA strength locally without transmitting private key | `TLS_CERTIFICATE_EXPIRED`, `TLS_PRIVATE_KEY_MISMATCH` |
| **T-07** | Tampering / RCE | Worker runs shell commands containing unsanitised app/backup/repo names or executes scripts found inside restored PVCs | Code execution on RecoveryGate worker | Parameterised subprocess arrays (`shell=False`) or Kubernetes Python client; forensic scanner inspects file metadata/ELF magic/SHA-256 without executing any file | Bandit static check (`B602`/`B603`), code review |
| **T-08** | Elevation of Privilege | Compromised restored Pod uses over-privileged ServiceAccount to read cluster Secrets or escalate | Lateral compromise inside recovery/shared cluster | `rbac_auditor.py` + Probe C (`SelfSubjectAccessReview`) verifies least-privilege RBAC and non-root `SecurityContext` | `RBAC_EXCESSIVE_PERMISSION`, Scenario 10 |
| **T-09** | Destruction / Availability | Recovery drill or cleanup accidentally targets or deletes resources in the source/production cluster | Production outage | Explicit kubeconfig separation (`SOURCE_KUBECONFIG` read-only vs `RECOVERY_KUBECONFIG`), namespace allowlist prefix (`recovery-drill-`), human approval for destructive actions | Worker namespace guard unit tests |
| **T-10** | Repudiation | Operator overrides or alters incident decisions without traceability | Unaccountable promotion of unsafe environment | Immutable `audit_logs` on all state mutations; SHA-256 + separate Ed25519 key on evidence reports | Independent report `/verify` endpoint |
| **T-11** | Info Disclosure | Cross-user or unauthenticated API access exposes infrastructure topology or incident details | Reconnaissance of organisation weaknesses | JWT authentication + role-based authorisation checks on all `/api/v1/` routes | Auth integration tests |
| **T-12** | False Assurance | Missing evidence, unreachable target, or probe timeout silently falls back to `PASS` | Unsafe `ACCEPT` decision | Explicit 4-state validator outputs (`PASS`, `FAIL`, `UNKNOWN`, `ERROR`); mandatory rule: only `PASS` counts as satisfied; `UNKNOWN`/`ERROR` triggers `MANUAL_REVIEW` | Acceptance engine unit tests |

---

## 4. Residual Risks & Explicit Limitations

- **Approved baseline trust:** Merkle PVC forensics detects changes relative to an approved baseline; if the baseline itself was approved after a compromise, RecoveryGate cannot detect pre-baseline persistence.
- **Not a malware detector:** Trivy CVEs, Cosign signatures, and Merkle diffs cannot guarantee absence of zero-day or novel in-memory malware.
- **KMS simulation on local dev:** Without cloud KMS/HSM locally, key custody relies on local filesystem isolation (`./keys/`) outside PostgreSQL; production deployments require external KMS/HSM integration.
- **Single-cluster fallback:** If hardware limits execution to one `kind` cluster using isolated namespaces, kernel/node-level isolation between source and recovery is weaker than two separate clusters.
