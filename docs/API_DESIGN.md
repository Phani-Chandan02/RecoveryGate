# RecoveryGate — REST API Design (v1)

**Document:** `docs/API_DESIGN.md`  
**Base Prefix:** `/api/v1`  
**Status:** Endpoints stubbed in `backend/app/api/v1/endpoints/`; full implementation begins in Phase 3 (Backend Core)

---

## 1. Conventions

- **Auth:** Bearer JWT (`Authorization: Bearer <token>`) with RBAC roles (`admin`, `security_engineer`, `operator`, `viewer`).
- **Validation:** Every request body validated by Pydantic v2 schemas; invalid contracts return `422 Unprocessable Entity` with structured field-level error details.
- **Error Envelope:**
  ```json
  {
    "error": {
      "code": "CONTRACT_VALIDATION_FAILED",
      "message": "Human-readable explanation",
      "details": []
    }
  }
  ```
- **Async Long-Running Operations:** Drill executions return `202 Accepted` with `{ "drill_id": "...", "rq_job_id": "...", "status": "queued" }`.
- **Security Guarantee:** No endpoint ever returns Kubernetes kubeconfigs, plaintext Kubernetes Secret values, private signing keys, or HMAC keys.

---

## 2. Endpoint Catalogue

### Health & Auth
| Method | Path | Description | Auth |
|---|---|---|---|
| `GET` | `/health` | Liveness check (backend + DB/Redis status) | Public |
| `POST` | `/api/v1/auth/login` | Issue JWT access token | Public |
| `GET` | `/api/v1/auth/me` | Current user profile and role | Authenticated |
| `GET/POST` | `/api/v1/users` | Manage users & roles | `admin` |

### Applications & Dependencies
| Method | Path | Description | Auth |
|---|---|---|---|
| `POST` | `/api/v1/applications` | Register an application + components | `operator`, `admin` |
| `GET` | `/api/v1/applications` | List registered applications with latest drill status | `viewer`+ |
| `GET` | `/api/v1/applications/{id}` | Application detail, components, dependencies, objectives | `viewer`+ |
| `PUT` | `/api/v1/applications/{id}` | Update application metadata/components | `operator`, `admin` |
| `POST` | `/api/v1/applications/{id}/dependencies` | Create/update directed dependency edges (rejects cycles) | `operator`, `admin` |
| `GET` | `/api/v1/applications/{id}/dependency-graph` | Dual-layer graph (functional + trust/access edges) | `viewer`+ |

### Recovery Contracts & Attestation (Add-On 2)
| Method | Path | Description | Auth |
|---|---|---|---|
| `POST` | `/api/v1/contracts` | Create a new contract (YAML or JSON) | `security_engineer`, `admin` |
| `GET` | `/api/v1/contracts` | List all contracts and active versions | `viewer`+ |
| `GET` | `/api/v1/contracts/{id}` | Contract details & version history | `viewer`+ |
| `POST` | `/api/v1/contracts/{id}/validate` | Validate contract YAML against JSON Schema + Pydantic | `operator`+ |
| `POST` | `/api/v1/contracts/{id}/versions/{ver}/canonical` | Return canonical bytes + SHA-256 for offline signing | `security_engineer`, `admin` |
| `POST` | `/api/v1/contracts/{id}/versions/{ver}/approve` | Attach detached Ed25519 signature & mark approved | `security_engineer`, `admin` |
| `POST` | `/api/v1/contracts/{id}/versions/{ver}/revoke` | Revoke compromised/superseded contract version | `security_engineer`, `admin` |

### Backup & Recovery Points
| Method | Path | Description | Auth |
|---|---|---|---|
| `POST` | `/api/v1/applications/{id}/backups/sync` | Sync recovery points from Velero adapter | `operator`+ |
| `POST` | `/api/v1/applications/{id}/backups` | Trigger a source backup via Velero | `operator`, `admin` |
| `GET` | `/api/v1/applications/{id}/recovery-points` | List recovery points for application | `viewer`+ |
| `GET` | `/api/v1/recovery-points/{id}` | Recovery point metadata, taint status & last drill outcome | `viewer`+ |
| `POST` | `/api/v1/recovery-points/{id}/approve` | Explicitly approve a recovery point post-review | `security_engineer`, `admin` |

### PVC Forensics Baselines (Add-On 1)
| Method | Path | Description | Auth |
|---|---|---|---|
| `POST` | `/api/v1/applications/{id}/pvc-baselines` | Generate Merkle tree baseline from approved snapshot | `security_engineer`, `admin` |
| `GET` | `/api/v1/applications/{id}/pvc-baselines` | List baselines and approval status | `viewer`+ |
| `POST` | `/api/v1/pvc-baselines/{id}/approve` | Attach signature & approve baseline | `security_engineer`, `admin` |

### Recovery Drills (Orchestration & Assurance)
| Method | Path | Description | Auth |
|---|---|---|---|
| `POST` | `/api/v1/drills` | Enqueue asynchronous recovery drill (202 Accepted) | `operator`, `admin` |
| `GET` | `/api/v1/drills` | List drills with filters (app, decision, status) | `viewer`+ |
| `GET` | `/api/v1/drills/{id}` | Drill status, progress, step timeline, RTO/RPO | `viewer`+ |
| `GET` | `/api/v1/drills/{id}/results` | Detailed validator findings (infra, DB, functional, security, PVC, network, secrets) | `viewer`+ |
| `POST` | `/api/v1/drills/{id}/cancel` | Safely cancel running drill and trigger resource cleanup | `operator`, `admin` |

### Incidents & Recovery Planning (Stage 2 + Add-On 5)
| Method | Path | Description | Auth |
|---|---|---|---|
| `POST` | `/api/v1/incidents` | Register an incident case (category, compromise window) | `operator`, `admin` |
| `GET` | `/api/v1/incidents` | List incident cases | `viewer`+ |
| `GET` | `/api/v1/incidents/{id}` | Incident details + tainted recovery points | `viewer`+ |
| `POST` | `/api/v1/incidents/{id}/affected-components` | Mark affected/compromised components | `operator`, `admin` |
| `GET` | `/api/v1/incidents/{id}/blast-radius` | Compute potential exposure paths with confidence labels | `viewer`+ |
| `POST` | `/api/v1/incidents/{id}/recovery-plan` | Generate explainable topological & quarantine-first plan | `operator`, `admin` |

### Evidence Reports & Audit Logs
| Method | Path | Description | Auth |
|---|---|---|---|
| `GET` | `/api/v1/reports` | List evidence reports | `viewer`+ |
| `GET` | `/api/v1/reports/{id}` | Download JSON or HTML evidence report | `viewer`+ |
| `POST` | `/api/v1/reports/{id}/verify` | Independently verify SHA-256, Ed25519 signature, & challenge binding | `viewer`+ |
| `GET` | `/api/v1/audit-logs` | Paginated audit trail | `security_engineer`, `admin` |
