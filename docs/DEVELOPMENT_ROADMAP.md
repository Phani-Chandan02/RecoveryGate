# RecoveryGate — 16-Week Development Roadmap

**Document:** `docs/DEVELOPMENT_ROADMAP.md`  
**Team:** Two undergraduate cybersecurity students (16 weeks, full core + all 5 adversarial extensions)

---

## 1. Team Responsibility Split

- **Student 1 — Infrastructure & Recovery Engineering:** Docker/kind clusters, Calico/Cilium CNI, MinIO, Velero integration (`RecoveryProvider`), Gitea & WordPress target workloads, RQ recovery orchestration worker, DB/functional validation, PVC forensic Job runner, RTO/RPO telemetry.
- **Student 2 — Security & Platform Engineering:** FastAPI backend, PostgreSQL + Alembic migrations, Recovery Contract engine + Ed25519 attestation, NetworkX dependency & blast-radius engine, Trivy/Cosign/RBAC/Secret HMAC/network probe logic, evidence signing, React + TypeScript UI, CI/CD.
- **Jointly Owned:** Architecture & threat model reviews, API contract alignment, end-to-end integration tests, 18-scenario experimental evaluation, thesis/report delivery.

---

## 2. Phase-by-Phase Schedule & Live Status

| Phase | Weeks | Deliverables | Current Status |
|---|---|---|---|
| **1. Understand** | 1 | Read specification & adversarial addendum; establish `AGENTS.md` | ✅ Done |
| **2. Design** | 1–2 | Complete `PRD.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `RECOVERY_CONTRACT.md`, `EXPERIMENTAL_METHODOLOGY.md`, `API_DESIGN.md`, `DEVELOPMENT_ROADMAP.md` | ✅ Done |
| **3. Foundation** | 2 | Git + GitHub CI, `docker-compose.yml`, backend FastAPI + Alembic skeleton, frontend React + TypeScript skeleton, lint/typecheck/tests passing | ✅ Done *(Docker Compose PostgreSQL 16 + Redis 7 + MinIO verified; backend migrations `0001` & `0002` applied)* |
| **4. Recovery PoC Gate** | 3–4 | Local `kind` source + recovery clusters, MinIO, Velero (with node-agent FS backup), deploy Gitea + PostgreSQL, create users/repos, backup & restore, verify `git clone`, record timings | ✅ Verified *(Cross-cluster Gitea + PostgreSQL backup `26.41s`, restore `31.25s`, Pods ready `96.31s`, workflow-complete RTO `98.84s`; see `experiments/reports/poc-velero-gitea-report.md`)* |
| **5. Backend Core** | 5–6 | 19-table SQLAlchemy models + Alembic migrations, JWT auth/RBAC, Applications API, Contract engine (YAML/Pydantic/JSON Schema + version history + Ed25519 attestation), NetworkX dependency graph, Velero recovery-point inventory | ✅ Done *(Live PostgreSQL `0001`–`0002` applied; Auth/RBAC, Apps/Deps API, Contract v1/v2 + Ed25519 attestation, and `/recovery-points` & `/applications/{id}/backups*` sync/create APIs verified)* |
| **6. Recovery Worker** | 7–8 | RQ worker, `VeleroProvider`, idempotency, per-cluster concurrency locks, bounded retries, timeouts, step tracking, namespace cleanup | ✅ Done *(31 unit/integration tests passing + live RQ drill into `recovery-drill-0b0a58c6` completed in `77s` RTO -> `MANUAL_REVIEW` pending Prompt 5 app/security validators)* |
| **7. Core Validators & Evidence** | 9–10 | Infrastructure, PostgreSQL/MariaDB integrity, Gitea & WordPress functional workflows, Trivy/Cosign/RBAC/SecurityContext checks, RTO/RPO, `ACCEPT/REJECT/MANUAL_REVIEW` engine, JSON+HTML reports, Ed25519 signing | 🔄 Gitea, K8s Security & Evidence Done *(Infra/config drift, PostgreSQL integrity, Gitea HTTP+`git clone`/`fsck`, digest/SecurityContext/RBAC/NetworkPolicy, Trivy/Cosign CLI wrappers, `AttestationChallenge` UID binding, `ACCEPT`/`REJECT`/`MANUAL_REVIEW` engine, and Ed25519 JSON/HTML reports verified in 41 tests + live drill `133s` RTO; WordPress/MariaDB app workload & host Trivy/Cosign binary install pending)* |
| **8. Adversarial Extensions (Part X)** | 11–12 | Priority 1: Contract attestation + anti-replay nonces + PVC Merkle forensics Job.<br>Priority 2: Secret HMAC lineage + TLS checks + Calico/Cilium active containment probes with positive controls.<br>Priority 3: Dual-layer blast-radius graph, compromise-window tainting, quarantine-first planning | ✅ Backend & Live Checks Done *(Add-On 1 PVC Merkle forensics, Add-On 2 Ed25519 contract attestation & `AttestationChallenge` UID binding, Add-On 3 CNI detection & positive-controlled Probes A–D, Add-On 4 keyed-HMAC Secret lineage & X.509/plaintext checks, and Add-On 5 dual-layer blast radius, tainting & quarantine-first planner verified across `60/60` backend tests + live cluster checks on `kindnet` and disposable `Calico v3.29.1`; React UI visualization & optional persistent Calico migration of `recoverygate-recovery` remain outside Part X backend)* |
| **9. Incident Workspace & Full UI** | 11–12 | All 10 enterprise React pages connected strictly to live backend APIs (no mock metrics) | ✅ Implemented & Build-Verified *(Liquid Glass design system + all 10 live FastAPI/Zod-backed pages including Dual-Layer `ReactFlow` Blast Radius, Contract Studio, Drill Centre, Forensics/CNI Assurance, Signed Report Verifier, `/overview`, `/audit-logs`; `tsc`, `eslint --max-warnings 0`, & `vite build` passing; live Chrome DevTools visual pass pending user enabling Chrome remote debugging)* |
| **10. Experimental Evaluation** | 13–14 | Automated execution of all 18 scenarios × ≥5 runs across Baselines A, B, C + ablation studies; raw outputs & statistical reports | 🔲 Pending |
| **11. Audit, Hardening & Delivery** | 15–16 | Security audit, Playwright E2E, clean-machine setup verification, complete docs, final demo & thesis | 🔲 Pending |

---

## 3. Hard Quality Gates

1. **Gate 1 (End of Phase 3):** Backend (`ruff`, `mypy --strict`, `bandit`, `pytest`) and Frontend (`tsc`, `eslint`, `vite build`) pass cleanly; Docker Compose core services (`postgres`, `redis`, `minio`) verified.
2. **Gate 2 (End of Phase 4 — Week 4):** Reproducible Gitea backup → restore → `git clone` verified on local Kubernetes clusters before any dashboard feature UI is built.
3. **Gate 3 (End of Phase 8):** Every validator and adversarial extension passes unit + integration tests in the disposable `kind` lab with explicit `PASS`/`FAIL`/`UNKNOWN`/`ERROR` handling.
4. **Gate 4 (End of Phase 11):** Clean environment setup test passes from `README.md` with zero fabricated metrics.
