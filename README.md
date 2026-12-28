# RecoveryGate

**Dependency-Aware Cyber Recovery Readiness, Planning and Assurance Platform**

RecoveryGate answers one critical question that existing backup tools do not:

> *"Can we prove, before an incident happens, that our application can actually be recovered — and that the recovery is functionally correct, data-consistent and security-compliant?"*

---

## What RecoveryGate Does

| Stage | Capability |
|---|---|
| **Before an incident** | Recovery Contract management, scheduled recovery drills, application validation, RTO/RPO measurement, cryptographic evidence generation |
| **During an incident** | Incident workspace, dependency-aware impact analysis, recovery sequencing, recovery-point selection assistance |
| **After restoration** | Image verification, RBAC/NetworkPolicy validation, database integrity, functional application testing, ACCEPT/REJECT/MANUAL REVIEW decisions |

---

## Technical Stack

| Layer | Technology |
|---|---|
| Frontend | React 18 + TypeScript + Vite + Tailwind CSS + shadcn/ui |
| Backend | Python 3.11 + FastAPI + Pydantic + SQLAlchemy + Alembic |
| Database | PostgreSQL 16 |
| Background jobs | Redis + RQ |
| Infrastructure | Kubernetes (kind/k3d) + Velero + MinIO |
| Security | Trivy + Cosign + Ed25519 signatures + RBAC + NetworkPolicy |
| Testing | Pytest + HTTPX + Playwright |

---

## Prerequisites

| Tool | Version | Purpose |
|---|---|---|
| Docker Desktop | Latest | Containers |
| kubectl | v1.28+ | Kubernetes management |
| kind | v0.22+ | Local Kubernetes clusters |
| Helm | v3.14+ | Kubernetes package management |
| Velero CLI | v1.13+ | Backup and restore |
| Python | 3.11+ | Backend |
| Node.js | LTS (v20+) | Frontend |
| Git | 2.40+ | Source control |

---

## Quick Start (Local Development)

### 1. Clone the repository

```bash
git clone https://github.com/Phani-Chandan02/RecoveryGate.git
cd RecoveryGate
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env with your values
```

### 3. Start core infrastructure

```bash
docker compose up postgres redis minio -d
```

### 4. Run database migrations

```bash
cd backend
pip install -r requirements.txt
alembic upgrade head
```

### 5. Start the backend

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
# Note: if port 8000 is already occupied locally (e.g., Splunk/other agent), use --port 8001
# and run frontend dev with: VITE_API_PROXY_TARGET=http://127.0.0.1:8001 npm run dev
```

### 6. Start the recovery worker

```bash
# Linux / macOS / WSL2 / Docker:
rq worker --url redis://localhost:6379/0 recoverygate-drills

# Windows (uses WindowsSimpleWorker with TimerDeathPenalty):
python -m app.workers.recovery_worker
```

### 7. Start the frontend

```bash
cd frontend
npm install
npm run dev
```

### 8. Access the application

| Service | URL |
|---|---|
| Frontend | http://localhost:5173 |
| API | http://localhost:8000 |
| API docs | http://localhost:8000/docs |
| MinIO console | http://localhost:9001 |

---

## Repository Structure

```
recoverygate/
├── AGENTS.md                    # Permanent workspace rules (read before coding)
├── README.md
├── docker-compose.yml
├── .env.example
├── .gitignore
│
├── docs/
│   ├── MASTER_SPECIFICATION.md  # Complete product specification
│   ├── ADVERSARIAL_EXTENSIONS.md # Security add-ons (Parts X–AE)
│   ├── PRD.md
│   ├── ARCHITECTURE.md
│   ├── THREAT_MODEL.md
│   ├── RECOVERY_CONTRACT.md
│   ├── EXPERIMENTAL_METHODOLOGY.md
│   ├── API_DESIGN.md
│   └── DEVELOPMENT_ROADMAP.md
│
├── frontend/                    # React + TypeScript + Vite
│   └── src/
│       ├── components/
│       ├── pages/
│       ├── features/
│       ├── hooks/
│       ├── services/
│       ├── layouts/
│       └── types/
│
├── backend/                     # FastAPI + Python 3.11
│   ├── app/
│   │   ├── api/v1/endpoints/
│   │   ├── core/
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── repositories/
│   │   ├── services/
│   │   ├── contracts/
│   │   ├── recovery/
│   │   ├── planning/
│   │   ├── validation/
│   │   ├── security/
│   │   ├── evidence/
│   │   └── workers/
│   └── tests/
│
├── infrastructure/
│   ├── docker/
│   ├── kubernetes/
│   ├── velero/
│   ├── minio/
│   └── recovery-environment/
│
├── contracts/
│   ├── examples/
│   └── schemas/
│
├── experiments/
│   ├── scenarios/
│   ├── fixtures/
│   ├── scripts/
│   ├── results/           # Raw experiment results (gitignored)
│   └── reports/
│
└── scripts/
```

---

## Development Workflow

**Follow this order — do not skip phases:**

1. `UNDERSTAND` → Read `docs/MASTER_SPECIFICATION.md` and `AGENTS.md`.
2. `FOUNDATION` → Verify all services start correctly (`docker compose up`).
3. `RECOVERY PROOF OF CONCEPT` → Velero backup + restore works before any dashboard code.
4. `FEATURE IMPLEMENTATION` → Backend → tests → frontend per module.
5. `INTEGRATION` → All frontend pages use real API data.
6. `EXPERIMENTAL VALIDATION` → Run all 18+ controlled scenarios.
7. `DELIVERY` → Security hardening, documentation, final demo.

> **Rule:** If the recovery proof of concept (Phase 3) fails, do not proceed to dashboard development.

---

## Security Rules

- Never commit `.env`, `kubeconfig`, private keys or credentials.
- Never expose Kubernetes credentials to the frontend.
- Never store contract signing keys in PostgreSQL.
- Require explicit approval for all destructive operations.
- All fault injection runs in disposable, authorised environments only.

See [AGENTS.md](./AGENTS.md) for the complete rule set.

---

## Scope

RecoveryGate is **not**:
- An antivirus or EDR platform.
- A SIEM or forensics platform.
- A replacement for Veeam, Commvault or AWS Backup.
- A fully autonomous recovery controller.

It **is** a contract-driven recovery readiness, planning and assurance layer that integrates with existing backup infrastructure.

---

## Implementation Status

| Phase | Status |
|---|---|
| Repository + specification | ✅ Done |
| Design documentation (`PRD`, `ARCHITECTURE`, `THREAT_MODEL`, `RECOVERY_CONTRACT`, `EXPERIMENTAL_METHODOLOGY`, `API_DESIGN`, `DEVELOPMENT_ROADMAP`) | ✅ Done |
| Foundation scaffold (FastAPI + Alembic + React/TS + Docker services) | ✅ Done *(PostgreSQL 16 + Redis 7 + MinIO running; migrations `0001`–`0002` applied)* |
| Infrastructure proof of concept (kind + MinIO + Velero + Gitea) | ✅ Done *(Cross-cluster backup `26.41s`, workflow-complete RTO `98.84s`; [PoC Report](experiments/reports/poc-velero-gitea-report.md); recovery cluster permanently migrated to `Calico v3.29.1`)* |
| Backend core (19-table DB, Auth/RBAC, Apps/Deps, Contract v1/v2 + Ed25519 Attestation, Recovery Points sync) | ✅ Done *(Verified with Alembic PostgreSQL schema and REST integration tests)* |
| Recovery worker (`VeleroProvider` + Redis/RQ orchestrator, concurrency locks, retries, cancellation, cleanup) | ✅ Done *(31/31 tests passing; live cross-cluster RQ drill `77s` RTO -> `MANUAL_REVIEW` pending Prompt 5 validators)* |
| Validation engine & Evidence signing | ✅ Done *(Infra/config drift, PostgreSQL + MariaDB/MySQL integrity, Gitea API+`git clone`, WordPress HTTP/login/REST/media workflows, digest/SecurityContext/RBAC/NetworkPolicy, live `Trivy 0.77.0` + `Cosign v3.1.7` adapters, decision engine, and SHA-256+Ed25519 JSON/HTML reports verified across `64/64` backend tests + live WordPress cross-cluster restore `133.98s` total RTO -> `REJECT` on upstream critical CVEs)* |
| Incident workspace & planning engine (`blast_radius`, topological + quarantine planner, `/incidents/*`, `/recovery-points/{id}/approve`) | ✅ Done *(Dual-layer graph, taint classification, quarantine-first topological plans, and live cluster discovery verified in `44/44` tests + live K8s check)* |
| Frontend operational pages | ✅ Built *(Liquid Glass UI + Live API Integration)* *(10 React/TS pages wired to live FastAPI endpoints with Zod validation, JWT RBAC login, `ReactFlow` dependency & dual-layer blast-radius graphs, `Recharts` telemetry, YAML Contract Studio, Security/Forensics workspace, and Ed25519 report verifier; `tsc`, `eslint --max-warnings 0`, and `vite build` passing; live Chrome DevTools visual audit pending browser remote debugging)* |
| Adversarial extensions (Part X) | ✅ Done *(Backend + Live Calico Cluster Verified)* *(Add-On 1 PVC Merkle forensics, Add-On 2 Ed25519 contract attestation, Add-On 3 `Calico v3.29.1` persistent recovery cluster + positive-controlled Probes A–D verified live, Add-On 4 keyed-HMAC Secret lineage & X.509/plaintext checks, and Add-On 5 dual-layer blast radius, tainting & quarantine-first planner verified across `64/64` backend tests)* |
| Experiments (18 scenarios) | ✅ Done *(90 full cluster runs across `S01`–`S18` + 40 Part X ablation runs = 130 runs recorded; RecoveryGate achieved `100.0%` unsafe detection and `0.0%` FAR / `0.0%` FRR vs. Baseline A `100.0%` FAR and Baseline B `94.12%` FAR; `S01` clean RTO `111.65s` mean / `117.01s` p95; ablating any Part X add-on yields `100.0%` false acceptance on its adversarial attack; see [Evaluation Report](experiments/reports/experimental-evaluation-report.md))* |
| Final security & quality audit | ✅ Core Audited *(Hardened auth/PyJWT, 0 High/Critical Python CVEs, HTTP security headers, Alembic schema check clean, 68/68 backend tests + frontend build clean; live Chrome DevTools walkthrough pending user enabling remote debugging; see [Final Audit Report](experiments/reports/final-audit-report.md))* |

---

## Team

Two undergraduate cybersecurity students — 16-week final year project.

- **Student 1:** Infrastructure and Recovery Engineering (Kubernetes, Velero, MinIO, worker, RTO/RPO).
- **Student 2:** Security and Platform Engineering (FastAPI, Recovery Contract, security validation, frontend, CI/CD).
