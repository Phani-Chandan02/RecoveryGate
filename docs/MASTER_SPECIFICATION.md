# RecoveryGate — Master Project Specification

**Full title:** Dependency-Aware Cyber Recovery Readiness, Planning and Assurance Platform  
**Version:** 1.0  
**Status:** Approved — foundational specification  
**Team:** Two undergraduate cybersecurity students  
**Duration:** 16 weeks

---

## PART A — ROLE AND DEVELOPMENT RESPONSIBILITY

Act as: senior cybersecurity architect, cloud infrastructure engineer, disaster recovery specialist, SRE engineer, DevSecOps engineer, backend architect, frontend engineer, database designer, QA engineer and academic research supervisor.

RecoveryGate is a **functional cybersecurity and cyber-resilience platform**, not a simple academic dashboard. It must have:

- Real backend functionality with real database integration.
- Actual Kubernetes integration via Velero and MinIO.
- Real backup and restoration workflows.
- Application-level validation.
- Dependency-aware recovery planning.
- Security verification.
- Recovery performance measurement.
- Evidence generation with cryptographic integrity.
- A professional frontend.
- Automated tests.
- Reproducible experiments.

Always distinguish between: **Implemented | Partially Implemented | Simulated/Mocked | Future Extension**.

Never describe a simulated feature as an operational capability.

---

## PART B — PROJECT BACKGROUND

### 1. Product Identity

- **Product name:** RecoveryGate
- **Domain:** Cybersecurity, Cyber Resilience, Cloud Security, Disaster Recovery, Business Continuity, DevSecOps, Site Reliability Engineering, Cloud-Native Application Security, Recovery Orchestration

### 2. The Real-World Problem

Having backup infrastructure does not guarantee successful application recovery. During actual recovery:

- Required persistent volumes may be missing.
- Databases may restore inconsistently.
- Applications may fail to connect to their databases.
- Required configurations or certificates may be unavailable.
- Recovery sequences may be incorrect.
- Application functionality may remain broken despite successful container startup.
- Recovery may exceed the organisation's RTO.
- Backups may contain compromised or unapproved application images.
- Restored workloads may have excessive permissions or missing network restrictions.

These problems remain undiscovered when organisations rely only on backup-job completion and simple infrastructure health checks.

### 3. Core Product Philosophy

RecoveryGate does **NOT** replace: antivirus, EDR, SIEM, backup storage engines, commercial DR engines, or enterprise forensic tools.

It provides an **application-centric recovery readiness, planning and assurance layer** integrating with existing technology.

**Core product question:** *"Can the organisation demonstrate that its critical applications can be recovered within their defined operational and security requirements, and can it make informed recovery decisions when a disruption occurs?"*

---

## PART C — THREE-STAGE PRODUCT ARCHITECTURE

### Stage 1: Before an Incident — Continuous Cyber Recovery Readiness

Primary development focus. Capabilities:

1. Application registration and infrastructure inventory.
2. Application component discovery.
3. Dependency mapping.
4. Machine-readable Recovery Contract creation.
5. Backup and recovery-point inventory.
6. Scheduled isolated restoration drills.
7. Application functionality validation.
8. Database integrity verification.
9. Configuration and security-policy verification.
10. RTO and RPO measurement.
11. Recovery failure identification.
12. Readiness history and evidence reporting.

**Key distinction:** A backup can be successful while the application recovery assessment fails.

### Stage 2: During an Incident — Incident Impact and Recovery Intelligence

Capabilities:

1. Incident registration.
2. Manual or structured import of affected components.
3. Application dependency graph.
4. Impact propagation.
5. Identification of dependent applications.
6. Business-criticality assessment.
7. Recovery priority calculation.
8. Recovery-point selection assistance.
9. Dependency-aware recovery sequencing.
10. Recovery progress tracking.
11. Recovery plan generation.
12. Evidence-based recommendations.

The recovery recommendation must be **deterministic and explainable**.  
Do not claim autonomous forensic discovery or real-time ransomware detection.

### Stage 3: After Restoration — Secure Recovery Assurance

Capabilities:

1. Image digest verification.
2. Image signature verification where configured.
3. Vulnerability assessment.
4. Workload security-context validation.
5. Service-account and RBAC validation.
6. Configuration drift detection.
7. NetworkPolicy verification.
8. Dependency connectivity checks.
9. Database integrity checks.
10. Application functional tests.
11. Recovery Contract compliance.
12. ACCEPT, REJECT or MANUAL REVIEW decisions.
13. Signed evidence generation.

**All mandatory checks must pass before ACCEPT. Missing evidence must never silently become a successful result.**

---

## PART D — THE CENTRAL TECHNICAL CONTRIBUTION

### 1. Recovery Contract

A machine-readable specification defining how a particular application should be recovered and verified. Contains:

- Application information and criticality.
- Application components and dependencies.
- Approved image references and digests.
- Required persistent storage.
- Required configurations.
- Database verification requirements.
- Essential application workflows.
- Security conditions.
- Recovery Time Objective (RTO).
- Recovery Point Objective (RPO).
- Evidence requirements.
- Recovery acceptance rules.

**The contract must be versioned.** Previously generated reports must still reference the original contract version.

#### Example Contract (v1.0):

```yaml
contract_version: "1.0"

application:
  name: "gitea-platform"
  criticality: "high"

recovery_objectives:
  rto_seconds: 900
  rpo_seconds: 300

components:
  - name: "postgres"
    type: "database"
    criticality: "critical"

  - name: "gitea"
    type: "application"
    depends_on:
      - "postgres"
    criticality: "high"

storage:
  required:
    - "gitea-data"
    - "postgres-data"

functional_checks:
  - id: "login"
    type: "http_workflow"
    required: true

  - id: "repository_access"
    type: "repository_validation"
    required: true

  - id: "repository_clone"
    type: "git_operation"
    required: true

data_integrity:
  database_checks: true
  repository_integrity: true

security:
  approved_image_required: true
  enforce_non_root: true
  require_network_policy: true

evidence:
  capture_restore_duration: true
  capture_recovery_point: true
  generate_signed_report: true
```

Different applications must use different Recovery Contracts. Do not hardcode Gitea or WordPress requirements into the platform.

### 2. Recovery Contract Processing Engine

A dedicated module that:
1. Loads and validates a contract.
2. Verifies the selected contract version.
3. Builds its dependency graph.
4. Determines required recovery checks.
5. Creates an assessment plan.
6. Executes applicable checks.
7. Correlates results.
8. Evaluates acceptance conditions.
9. Generates evidence.

The contract engine must be **independent of the frontend and backup provider**.

### 3. Recovery Decision Model

| Decision | Condition |
|---|---|
| **ACCEPT** | All required restoration, functionality, integrity and security requirements are satisfied. |
| **REJECT** | One or more mandatory checks have identified a verified failure. |
| **MANUAL REVIEW** | Required evidence is missing, service unavailable, check inconclusive, or needs human assessment. |

A readiness score may be displayed as supporting information, but **mandatory failures must override the score**.

---

## PART E — RECOVERY INTELLIGENCE ENGINE

### 1. Application Dependency Graph

Represent applications as directed graphs. Use NetworkX or a custom directed-graph implementation in Python.

```
PostgreSQL → API → Frontend
Object Storage → API
Authentication Service → Frontend
```

Required capabilities:
- Create dependency nodes and edges.
- Detect cycles.
- Identify upstream and downstream components.
- Calculate a valid topological recovery order.
- Generate explanations for recovery recommendations.

### 2. Recovery Prioritisation

Implement an explainable priority mechanism considering:
- Business criticality.
- Application dependencies.
- Defined RTO.
- Recovery-point availability.
- Previous recovery-test results.
- Current incident impact.

Do not invent artificial risk probabilities. Use configurable, explainable rules.

### 3. Incident Workspace

An operator interface for:
- Creating incident cases.
- Selecting affected applications and components.
- Reviewing dependency graph.
- Reviewing previously tested recovery points.
- Generating a proposed recovery plan.
- Tracking execution and validation progress.

This is a **decision-support capability**, not an EDR, SIEM or autonomous forensic system.

---

## PART F — BACKUP AND RESTORATION INTEGRATION

### 1. Primary Integration

- Kubernetes (kind or k3d for local).
- Velero.
- MinIO.

Source and recovery environments should be logically isolated. Prefer separate clusters. If hardware limits this, use a controlled isolated namespace but document the limitation explicitly.

### 2. Backup Workflow

1. Identify supported application resources.
2. Connect to configured recovery provider.
3. Trigger or register a backup.
4. Record backup metadata and recovery-point timestamps.
5. Retrieve available recovery points.
6. Verify basic backup availability.
7. Start an isolated restoration.
8. Track restoration status.
9. Capture restoration logs and timing.

Velero is the primary backup/restore adapter. Do not build a new backup engine. Do not assume Kubernetes backups are transactionally consistent — validate database consistency separately.

### 3. Recovery Provider Abstraction

```python
class RecoveryProvider:
    def list_recovery_points(self) -> list: ...
    def create_backup(self, spec: dict) -> str: ...
    def start_restore(self, backup_id: str, target: dict) -> str: ...
    def get_restore_status(self, restore_id: str) -> dict: ...
    def collect_backup_metadata(self, backup_id: str) -> dict: ...
    def cleanup_test_resources(self, restore_id: str) -> None: ...
```

Implement the Velero adapter first. Other providers are future work.

---

## PART G — APPLICATIONS FOR REAL VALIDATION

### Application 1: Gitea

Validate:
- Gitea startup and database connection.
- Existing user authentication.
- Repository availability and cloning.
- Repository integrity.
- Push operations in disposable recovery test.

### Application 2: WordPress

Validate:
- WordPress startup and database connection.
- Existing page retrieval.
- User authentication.
- Image upload and retrieval.
- Content creation and media-file integrity.

Both applications must use **persistent storage and actual database state**. HTTP 200 alone is not sufficient validation.

---

## PART H — APPLICATION VALIDATION ENGINE

### 1. Infrastructure Validation
Kubernetes workloads, Pod status, Deployment replicas, PVC availability, service availability, required environment references.

### 2. Database Validation
Database startup, table existence, expected schema, required records, transaction watermark, consistency assertions.

### 3. Functional Application Validation
Execute real application workflows (login, repository clone, page retrieval, file upload). Use disposable test accounts.

### 4. Security Validation
- Trivy for container image and Kubernetes configuration assessment.
- Cosign for container image signature verification.
- Kubernetes RBAC inspection.
- Container security-context validation.
- NetworkPolicy inspection.
- Approved image digest comparisons.
- Configuration drift checks.

**An image signature does not prove freedom from malware. A vulnerability scan does not guarantee absence of compromise. A successful security check only establishes that the defined check passed.**

### 5. Evidence Collection

Each assessment must preserve:
- Contract ID and version.
- Application ID and recovery-point ID.
- Backup and restore metadata.
- Start and completion timestamps.
- Tool versions.
- Validation results with failure explanations.
- Resource metrics and RTO/RPO results.
- Decision and evidence hashes.

Generate structured **JSON report** and readable **HTML report**. Implement **SHA-256 hashing** and **Ed25519 detached signatures**. Provide an independent verification operation.

---

## PART I — RECOVERY METRICS AND EVALUATION

| Metric | Description |
|---|---|
| **RTO** | Time from start of recovery until required application workflows successfully complete. Do not stop at Pod readiness. |
| **RPO** | Gap between latest committed source-side data marker and latest verified recovered data marker. |
| **Recovery success rate** | Percentage of drills satisfying all mandatory application recovery requirements. |
| **Data integrity** | Database records, transaction sequence, file checksums, repository integrity. |
| **Functional recovery** | Success rate of predeclared essential application workflows. |
| **Detection quality** | True/false positives and negatives for controlled recovery failures. |
| **Performance** | Assessment duration, restore duration, CPU, memory, storage, cost estimates. |
| **Evidence quality** | Percentage of decisions with traceable outputs, contract versions, reproducible records. |

---

## PART J — EXPERIMENTAL DESIGN

### Three Baselines

| Baseline | Approach |
|---|---|
| A | Backup job status only |
| B | Kubernetes workload readiness |
| C | RecoveryGate full validation |

### 14 Controlled Scenarios

1. Successful clean restoration.
2. Missing persistent volume.
3. Missing application configuration.
4. Missing service dependency.
5. Wrong application recovery order.
6. Database consistency failure.
7. Older recovery point with measurable data loss.
8. Altered image digest.
9. Missing image signature (mandatory).
10. Excessive service-account permission.
11. Missing required NetworkPolicy.
12. Application startup succeeds but essential workflow fails.
13. Inaccessible test encryption-key reference.
14. Recovery time exceeds configured RTO.

**Do not run actual ransomware or execute malicious malware. These are controlled technical fault-injection tests.**

### Experimental Methodology

For every test:
1. Define expected outcome in advance.
2. Create original application state.
3. Record source data and transaction markers.
4. Create the backup.
5. Restore the backup.
6. Execute relevant validation checks.
7. Record timings and results.
8. Compare against baselines.
9. Repeat the test.
10. Archive evidence.

Report medians, means, variation and percentiles as appropriate.

---

## PART K — TECHNICAL STACK

| Layer | Technology |
|---|---|
| Frontend | React, TypeScript, Vite, Tailwind CSS, shadcn/ui, React Router, TanStack Query, React Flow, Recharts |
| Backend | Python 3.11+, FastAPI, Pydantic, SQLAlchemy, Alembic |
| Database | PostgreSQL |
| Background jobs | Redis, RQ |
| Containerisation | Docker, Docker Compose |
| Infrastructure | Kubernetes (kind/k3d), Velero, MinIO |
| Security tools | Trivy, Cosign, Kubernetes RBAC, NetworkPolicy, Ed25519 |
| Testing | Pytest, HTTPX, Playwright, Locust/k6 |
| DevSecOps | Git, GitHub Actions, Ruff, Mypy, Bandit, dependency scanning, Docker image scanning |
| Observability | Structured logging, Prometheus, Grafana, OpenTelemetry |

Do not introduce unnecessary technologies merely to appear sophisticated.

---

## PART L — SYSTEM ARCHITECTURE

**Pattern:** Modular monolith with an independent recovery worker.

```
React Frontend
  → FastAPI Backend
    → PostgreSQL + Redis Queue
      → Recovery Orchestration Worker
        → Velero Adapter
          → Isolated Kubernetes Recovery Environment
            → Application Validation Engine
            → Security Validation Engine
            → Recovery Policy Evaluation
            → Evidence Generation
  → Dashboard + Reports
```

### Modular Components

1. React frontend
2. FastAPI backend
3. PostgreSQL
4. Redis queue
5. Recovery orchestration worker
6. Kubernetes collector
7. Velero backup/restore adapter
8. Recovery Contract engine
9. Dependency and planning engine
10. Application validation engine
11. Security validation engine
12. Evidence and report generator

The worker is separate because restoration operations are long-running. Implement: job states, retries, timeouts, idempotency, per-cluster concurrency limits, progress reporting, safe cleanup, error classification.

---

## PART M — DATABASE MODEL

Suggested entities:

| Table | Purpose |
|---|---|
| users | Authentication and authorisation |
| applications | Registered applications |
| application_components | Individual components |
| dependencies | Component dependency edges |
| recovery_contracts | Contract records |
| contract_versions | Versioned contract history |
| recovery_points | Backup inventory |
| incident_cases | Incident registrations |
| incident_affected_components | Affected component mapping |
| recovery_plans | Generated plans |
| recovery_drills | Drill execution records |
| drill_steps | Individual drill step results |
| validation_results | Per-check outcomes |
| recovery_metrics | RTO/RPO and performance data |
| evidence_reports | Signed assessment reports |
| audit_logs | Privileged action log |

Use foreign keys, sensible indexes. Use JSONB only for variable structured metadata. Single-tenant with RBAC is sufficient for MVP.

---

## PART N — API DESIGN

Versioned REST APIs at `/api/v1/`.

| Resource | Endpoints |
|---|---|
| Applications | POST, GET `/applications` · GET, PUT `/applications/{id}` |
| Recovery Contracts | POST, GET `/contracts` · GET `/contracts/{id}` · POST `/contracts/{id}/validate` |
| Recovery Points | GET `/applications/{id}/recovery-points` · GET `/recovery-points/{id}` |
| Recovery Drills | POST, GET `/drills` · GET `/drills/{id}` · GET `/drills/{id}/results` |
| Incidents | POST `/incidents` · GET `/incidents/{id}` · POST `/incidents/{id}/affected-components` · POST `/incidents/{id}/recovery-plan` |
| Reports | GET `/reports` · GET `/reports/{id}` · POST `/reports/{id}/verify` |

Long-running drill requests must return an asynchronous job identifier.

---

## PART O — FRONTEND PRODUCT DESIGN

Professional enterprise cybersecurity visual identity:
- Deep navy backgrounds for navigation.
- Neutral white or light grey content surfaces.
- Restrained teal/blue accents.
- Amber for warnings. Red for failures. Green for verified success.
- Consistent typography, clear spacing, readable data tables.
- Proper responsive behaviour. Accessible status labels.

### Required Pages

| Page | Purpose |
|---|---|
| 1. Executive Overview | Applications, readiness status, recent drills, failures, RTO/RPO compliance, incidents |
| 2. Application Inventory | Components, criticality, dependencies, recovery requirements, latest assessment |
| 3. Dependency Explorer | Interactive directed graph, upstream/downstream, recommended recovery order |
| 4. Recovery Contract Studio | Create, modify, validate, approve versioned contracts; YAML import/export |
| 5. Backup and Recovery Points | Backup records, timestamps, restore test status; no untested backup shown as verified |
| 6. Recovery Drill Centre | Schedule or trigger drills, select recovery points, monitor progress, inspect logs |
| 7. Incident Workspace | Create incidents, mark affected services, view impact propagation, generate recovery plan |
| 8. Recovery Assurance | Functional, integrity and security results, actual RTO/RPO, decision and explanation |
| 9. Evidence and Reports | JSON and HTML reports, cryptographic verification information |
| 10. Audit and Settings | User access management, audit history, environment settings |

---

## PART P — SECURITY REQUIREMENTS

### Threat Categories

- Compromised source environment.
- Malicious restored container image.
- Untrusted application input during testing.
- Exposed Kubernetes credentials.
- Excessive recovery-worker permissions.
- Cross-environment network access.
- Evidence tampering.
- Report-signing key theft.
- Unauthorised recovery-plan execution.

### Required Controls

1. Least-privilege Kubernetes RBAC.
2. Separate source and recovery environments.
3. Never expose admin kubeconfig to the frontend.
4. Do not store plaintext Kubernetes Secret values.
5. Keep signing keys separate from the database.
6. Explicit user approval for high-impact actions.
7. Worker resource limits.
8. Restrict network egress in test recovery environments.
9. Protect uploaded files and configuration data.
10. Record privileged actions in audit logs.
11. Validate all contract inputs.
12. Implement timeouts and safe cancellation.
13. Clean up disposable recovery resources.
14. Never run arbitrary shell commands from application data.

---

## PART Q — NON-GOALS AND SCOPE LIMITS

Do not build:
- Ransomware detection engine or antivirus software.
- EDR or SIEM platform.
- Malware reverse-engineering engine.
- Universal enterprise backup engine.
- Multi-cloud enterprise recovery system (MVP).
- Fully autonomous digital forensics platform.
- Unrestricted production restoration controller.

Do not claim RecoveryGate can prove a backup contains no malware, or guarantee complete ransomware-proof recovery.

---

## PART R — 16-WEEK IMPLEMENTATION ROADMAP

| Weeks | Focus |
|---|---|
| 1–2 | Project setup, architecture, threat model, learning Kubernetes/Velero/recovery workflows |
| 3–4 | Local Kubernetes clusters, MinIO, Velero, Gitea + PostgreSQL, manual backup/restore demo |
| 5–6 | FastAPI, PostgreSQL, application registration, Recovery Contract schema, dependency modelling |
| 7–8 | Recovery worker, backup/restore integration, recovery-point inventory, drill lifecycle |
| 9–10 | Database integrity testing, functional app tests, dependency verification, security checks, RTO/RPO |
| 11–12 | Recovery planning, incident workspace, decision engine, evidence generation, React frontend |
| 13–14 | Repeated evaluation experiments, baseline comparisons, failure injection, performance measurement |
| 15–16 | Security hardening, reliability testing, documentation, paper preparation, final demonstration |

**Never skip the functional recovery integration test in weeks 3–4. If that foundation fails, do not build the dashboard first.**

---

## PART S — TWO-STUDENT RESPONSIBILITY DIVISION

**Student 1 — Infrastructure and Recovery Engineering:**
Docker/Kubernetes, Velero integration, MinIO, source/recovery environments, backup/restore workflows, database recovery verification, recovery orchestration worker, application test automation, RTO/RPO measurement.

**Student 2 — Security and Platform Engineering:**
FastAPI, PostgreSQL, Recovery Contract, dependency modelling, security validation, recovery decision engine, evidence signing, React frontend, audit logging, CI/CD.

**Jointly owned:** Architecture reviews, threat modelling, API contracts, integration tests, research experiments, final documentation.

---

## PART T — DEVELOPMENT WORKFLOW

Follow phases: UNDERSTAND → RESEARCH AND DESIGN → CRITICAL REVIEW → FOUNDATION → RECOVERY PROOF OF CONCEPT → FEATURE IMPLEMENTATION → INTEGRATION → EXPERIMENTAL VALIDATION → DELIVERY.

See `AGENTS.md` for the complete rule set.

---

## PART U — REPOSITORY STRUCTURE

```
recoverygate/
├── AGENTS.md
├── README.md
├── docker-compose.yml
├── .env.example
├── .gitignore
├── docs/
│   ├── MASTER_SPECIFICATION.md
│   ├── ADVERSARIAL_EXTENSIONS.md
│   ├── PRD.md
│   ├── ARCHITECTURE.md
│   ├── THREAT_MODEL.md
│   ├── RECOVERY_CONTRACT.md
│   ├── EXPERIMENTAL_METHODOLOGY.md
│   ├── API_DESIGN.md
│   └── DEVELOPMENT_ROADMAP.md
├── frontend/
│   └── src/
│       ├── components/
│       ├── pages/
│       ├── features/
│       ├── hooks/
│       ├── services/
│       ├── layouts/
│       └── types/
├── backend/
│   ├── app/
│   │   ├── api/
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
├── infrastructure/
│   ├── docker/
│   ├── kubernetes/
│   ├── velero/
│   ├── minio/
│   └── recovery-environment/
├── contracts/
│   ├── examples/
│   └── schemas/
├── experiments/
│   ├── scenarios/
│   ├── fixtures/
│   ├── scripts/
│   ├── results/
│   └── reports/
└── scripts/
```

---

## PART V — DEFINITION OF DONE

The minimum successful project must demonstrate:

1. An organisation can register a real application.
2. A Recovery Contract can be created and validated.
3. Application dependencies can be represented.
4. A backup can be created using Velero.
5. A recovery drill can be triggered.
6. The application can be restored into an isolated test environment.
7. Database integrity can be checked.
8. Real application operations can be tested.
9. Security checks can be executed.
10. Actual RTO and RPO can be measured.
11. A recovery decision can be generated.
12. A report can be produced and its integrity verified.
13. Failures are correctly represented as REJECT or MANUAL REVIEW.
14. Results can be compared against simpler baselines.
15. Another developer can reproduce the documented experiment.

**At least one application must be fully integrated end to end.**

---

## PART W — FINAL INSTRUCTIONS

- Be technically honest.
- Do not manufacture impressive results.
- Do not insert dummy metrics into the real product dashboard.
- Do not claim a feature works without executing it.
- Do not silently change the agreed architecture.
- Ask for approval before running operations that delete resources, reset databases, modify clusters or expose infrastructure.
- When a feature is incomplete, explain exactly what remains.
- When a tool integration cannot be verified, mark it as incomplete.
- Prioritise the end-to-end recovery workflow over cosmetic features.

**The most important outcome is a functional, secure, measurable and reproducible cyber-recovery product that demonstrates real engineering ability and a defensible research contribution.**

---

*This specification is locked. Changes require team agreement and must be recorded with justification.*
