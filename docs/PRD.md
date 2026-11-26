# RecoveryGate — Product Requirements Document (PRD)

**Document:** `docs/PRD.md`  
**Status:** Design Complete — Implementation in Foundation Phase  
**Source of Truth:** `docs/MASTER_SPECIFICATION.md`, `docs/ADVERSARIAL_EXTENSIONS.md`

---

## 1. Executive Summary

Backup infrastructure routinely reports job success while leaving applications unrecoverable or unsafe during an actual cyber disruption. Missing PersistentVolumeClaims, inconsistent database dumps, broken service wiring, compromised or unapproved images, unenforced `NetworkPolicy` objects, tampered recovery policies, and persistent artifacts inside volumes can all cause recovery to fail after restoration.

**RecoveryGate** is a dependency-aware cyber recovery readiness, planning, and assurance platform for Kubernetes workloads. It provides an automated verification and decision-support layer over existing backup engines (initially Velero + MinIO) across three lifecycle stages: before an incident, during an incident, and after restoration.

---

## 2. Target Users & Roles

| Role | Responsibilities | Permissions |
|---|---|---|
| **Platform Administrator** | Manage users, environments, signing keys configuration, audit logs, system settings | Full system access (except private signing keys remain offline/outside DB) |
| **Security Engineer** | Author/review Recovery Contracts, verify Ed25519 contract signatures, inspect security validation findings, approve PVC baselines | Contract approval workflow, security review, baseline approval, report verification |
| **Recovery Operator** | Register applications, trigger scheduled/manual recovery drills, manage incident cases, generate recovery plans, review drill outcomes | Trigger drills on disposable targets, manage incidents, request manual review decisions |
| **Auditor / Viewer** | Inspect readiness posture, verify evidence report signatures and hashes | Read-only access across dashboards, evidence reports, and verification endpoints |

---

## 3. Scope & Non-Goals

### In Scope
- Application and component inventory with directed dependency modeling.
- Versioned, cryptographically signed Recovery Contracts (v1.0 & v2.0).
- Asynchronous recovery drill orchestration against disposable Kubernetes clusters/namespaces via a `RecoveryProvider` abstraction (Velero adapter).
- Multi-layer post-restore validation: infrastructure, database integrity, real application workflows (Gitea + PostgreSQL; WordPress + MariaDB), and security checks (Trivy, Cosign, RBAC, SecurityContext, NetworkPolicy).
- All five adversarial assurance extensions (`docs/ADVERSARIAL_EXTENSIONS.md`):
  1. Cleanroom PVC persistence & Merkle dwell-time forensics.
  2. Cryptographically signed Recovery Contracts & anti-replay challenge attestation.
  3. Active zero-trust network containment probing with positive controls.
  4. Secrets & TLS/encryption-key lineage verification (keyed HMAC-SHA256).
  5. Deterministic dual-layer blast-radius analysis, taint propagation, and quarantine-first recovery planning.
- Reproducible experimental evaluation across 18 controlled fault-injection scenarios against Baselines A and B.
- Enterprise-grade React + TypeScript operations dashboard backed exclusively by real FastAPI APIs.

### Explicit Non-Goals
- Antivirus, malware reverse engineering, or arbitrary dormant malware detection.
- Endpoint Detection and Response (EDR) or SIEM platform.
- Replacement for Veeam, Commvault, AWS Backup, or Velero itself.
- Fully autonomous production cluster restoration controller without human approval.
- Microservices architecture or blockchain-based evidence storage.

---

## 4. Functional Requirements

### Stage 1: Before an Incident — Continuous Cyber Recovery Readiness
| ID | Requirement | Priority | Current Status |
|---|---|---|---|
| FR-1.1 | Register applications, components, criticality, and target namespaces | Must | API Stub only |
| FR-1.2 | Model directed functional dependencies and detect dependency cycles | Must | Not started |
| FR-1.3 | Create, validate (Pydantic + JSON Schema), version, and approve Recovery Contracts | Must | Schema drafted |
| FR-1.4 | Inventory Velero recovery points with timestamps and last test outcome (never mark untested backups as verified) | Must | API Stub only |
| FR-1.5 | Execute isolated restoration drills asynchronously via Redis + RQ with bounded retries, timeouts, and cleanup | Must | Not started |
| FR-1.6 | Measure true workflow-complete RTO and marker-based RPO | Must | Not started |

### Stage 2: During an Incident — Incident Impact & Recovery Intelligence
| ID | Requirement | Priority | Current Status |
|---|---|---|---|
| FR-2.1 | Register incident cases with category, compromised components, and estimated compromise window | Must | API Stub only |
| FR-2.2 | Propagate functional impact across downstream dependent components | Must | Not started |
| FR-2.3 | Compute deterministic, explainable topological recovery order and priority rankings | Must | Not started |
| FR-2.4 | Classify recovery points (`PRE_INCIDENT_CANDIDATE`, `TAINTED_CANDIDATE`, `UNKNOWN`, `INVESTIGATION_REQUIRED`, `APPROVED_FOR_RECOVERY`) | Must | Not started |
| FR-2.5 | Build dual-layer blast-radius graph (functional + RBAC/Secret/PVC/network edges) with quarantine-first steps | Must | Not started |

### Stage 3: After Restoration — Secure Recovery Assurance & Evidence
| ID | Requirement | Priority | Current Status |
|---|---|---|---|
| FR-3.1 | Infrastructure validation (Deployments, StatefulSets, Pods, PVCs, Services) | Must | Not started |
| FR-3.2 | Database integrity validation (startup, schema, expected records, transaction watermark) | Must | Not started |
| FR-3.3 | Real functional application testing (Gitea login/repo access/git clone/push; WordPress login/page/media upload) | Must | Not started |
| FR-3.4 | Security checks (approved digest, Cosign signature, Trivy scan, non-root SecurityContext, RBAC audit) | Must | Not started |
| FR-3.5 | PVC Merkle-tree baseline generation, read-only forensic inspection Job, forbidden artifact rules | Must | Not started |
| FR-3.6 | Worker-side Ed25519 contract signature verification & single-use anti-replay challenge binding | Must | Not started |
| FR-3.7 | Active CNI-aware network containment probing (lateral, egress, API SSAR, DNS) with positive controls | Must | Not started |
| FR-3.8 | Keyed HMAC-SHA256 Secret lineage, TLS chain/expiry/key-strength validation, plaintext literal credential check | Must | Not started |
| FR-3.9 | Deterministic `ACCEPT` / `REJECT` / `MANUAL_REVIEW` decision engine (never convert `UNKNOWN` or `ERROR` to `PASS`) | Must | Not started |
| FR-3.10 | Generate JSON and HTML evidence reports with SHA-256 hash, detached Ed25519 signature, and independent verify endpoint | Must | Not started |

---

## 5. Non-Functional Requirements

- **Security:** No plaintext Kubernetes Secret values, private signing keys, or HMAC keys stored in PostgreSQL; no cluster credentials exposed to browser; no arbitrary shell execution from application inputs.
- **Reliability:** Idempotent drill execution, per-cluster concurrency limits, automatic cleanup of disposable recovery namespaces/Jobs on completion, failure, or timeout.
- **Auditability:** All privileged actions (registrations, contract approvals, drill triggers, incident changes, manual overrides, report verifications) written to `audit_logs`.
- **Reproducibility:** All code formatted with `ruff`, type-checked with `mypy --strict`, security-scanned with `bandit`, and verified with automated `pytest` unit and integration suites.
