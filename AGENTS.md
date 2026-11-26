# RecoveryGate — Permanent Workspace Rules

> **Read this file completely before writing any application code.**
> Every agent, model and developer working in this repository must follow these rules.

---

## 1. Source of Truth

Always follow `docs/MASTER_SPECIFICATION.md` and `docs/ADVERSARIAL_EXTENSIONS.md`.
Never change the agreed project scope without explaining why and obtaining explicit approval.

---

## 2. Honesty and Accuracy

- Never invent completed features, test results or recovery metrics.
- Never describe a simulated feature as an operational capability.
- Distinguish clearly between: **Implemented**, **Partially implemented**, **Mocked/Simulated**, **Future work**.
- Never claim that RecoveryGate prevents all ransomware attacks or guarantees environments are completely clean.

---

## 3. Data and API Integrity

- Use real backend API integration. Do not use hardcoded frontend data for operational results.
- All dashboard information must come from backend APIs or clearly labelled test fixtures.
- Do not populate the production dashboard with invented operational metrics.

---

## 4. Architecture Boundaries

- Maintain separation between: `frontend/`, `backend/`, `infrastructure/`, `experiments/`.
- Follow modular Python architecture (modular monolith + independent recovery worker).
- Use typed TypeScript in the frontend.
- Do not introduce microservices, blockchain, or unnecessary AI components.

---

## 5. Data Validation

- Validate all inputs using Pydantic (backend) or Zod/equivalent (frontend TypeScript).
- Validate all Recovery Contract inputs before execution.
- JSON Schema or Pydantic must gate every contract before it is used.

---

## 6. Database Rules

- Use PostgreSQL with Alembic migrations — never apply schema changes directly.
- Use JSONB only where variable structured metadata is genuinely needed.
- Use foreign keys and appropriate indexes.

---

## 7. Async Workers and Job Reliability

- Use asynchronous workers (Redis + RQ) for all long-running recovery jobs.
- Implement bounded retries, timeouts, idempotency and per-cluster concurrency limits.
- A failed or incomplete job must never be recorded as successful.
- Implement safe cleanup of disposable recovery resources.

---

## 8. Recovery Safety Rules

- Never treat missing evidence as successful validation.
- Never run destructive operations against source or production environments.
- Use disposable Kubernetes test environments (kind or k3d) for all drills and experiments.
- Require explicit user approval for destructive or high-impact operations.
- All fault injection must run in authorised, disposable environments.

---

## 9. Kubernetes and Credential Security

- Never store actual Kubernetes Secret values in PostgreSQL unnecessarily.
- Never expose cluster credentials or kubeconfig to the browser or frontend.
- Do not keep contract signing private keys in PostgreSQL.
- Do not store HMAC fingerprint keys alongside fingerprint records.
- Use least-privilege Kubernetes RBAC for all workloads.
- Record privileged actions in audit logs.

---

## 10. Security Validation Rules

- Never assume a NetworkPolicy object proves effective enforcement — test it actively.
- Never treat a connection timeout alone as proof of network isolation — use positive controls.
- Do not describe a configuration-derived relationship as a confirmed attack path.
- Do not automatically classify all post-compromise backups as infected.
- Do not execute discovered suspicious scripts or binaries.
- Do not automatically delete suspicious artifacts — record and report them.

---

## 11. Evidence and Signing

- Implement SHA-256 report hashing and Ed25519 detached signatures.
- Keep contract approval keys and evidence-signing keys logically separate.
- Never include plaintext secrets, private keys, or tokens in reports or logs.
- Every finding must include an evidence reference.

---

## 12. Testing Requirements

- Add unit tests for every important backend service.
- Add integration tests for every recovery workflow.
- Add automated tests for each validator module.
- Run formatting (Ruff), static analysis (Mypy, Bandit) and tests before marking implementation complete.

---

## 13. Git and Development Workflow

- Use meaningful Git commits with clear, descriptive messages.
- Keep changes small and reviewable.
- Do not commit secrets, kubeconfig files, or `.env` files.
- Obtain approval before running operations that delete resources, reset databases, or modify clusters.

---

## 14. Documentation Rules

- Keep documentation updated — but do not overwhelm the `docs/` folder.
- Core docs only: `PRD.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `RECOVERY_CONTRACT.md`, `EXPERIMENTAL_METHODOLOGY.md`, `API_DESIGN.md`, `DEVELOPMENT_ROADMAP.md`, `MASTER_SPECIFICATION.md`, `ADVERSARIAL_EXTENSIONS.md`.
- Record actual implementation status — not aspirational status.

---

## 15. Priority Rule

**Prioritise the complete end-to-end recovery workflow over additional dashboard features.**

The minimum viable product must demonstrate a full backup → restore → validate → decide → report cycle before any cosmetic or exploratory feature is built.

---

## After Every Major Task — Report the Following

1. **Files changed** — list every file created, modified or deleted.
2. **Tests executed** — list test files and commands run.
3. **Actual results** — exact output, pass/fail counts, timings.
4. **Unresolved issues** — honest list of what remains incomplete or uncertain.
5. **Documentation updated** — which doc files were touched.

---

## Scope Limits (Do Not Build)

- Ransomware detection engine or antivirus software.
- EDR, SIEM or autonomous forensic platform.
- Universal enterprise backup engine (not a Veeam/Commvault replacement).
- Multi-cloud enterprise recovery system in the initial MVP.
- Fully autonomous production restoration controller.
- Complex microservice architecture without demonstrated need.

---

## Development Phases (Follow In Order)

1. **UNDERSTAND** — read the full specification; identify ambiguities.
2. **RESEARCH AND DESIGN** — produce PRD, architecture, ER diagram, API contract, threat model, roadmap.
3. **CRITICAL REVIEW** — challenge the architecture; identify MVP cuts.
4. **FOUNDATION** — project structure, Git, Docker Compose, service startup verification.
5. **RECOVERY PROOF OF CONCEPT** — Gitea + PostgreSQL + Velero + MinIO: real backup and restore before dashboard.
6. **FEATURE IMPLEMENTATION** — one module at a time: backend → frontend → tests → docs.
7. **INTEGRATION** — connect all modules through stable API contracts.
8. **EXPERIMENTAL VALIDATION** — run predefined scenarios, collect real measurements.
9. **DELIVERY** — complete source, setup instructions, test suite, documentation.
