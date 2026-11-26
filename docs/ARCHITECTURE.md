# RecoveryGate — System Architecture

**Document:** `docs/ARCHITECTURE.md`  
**Status:** Design Complete — Implementation in Foundation Phase

---

## 1. Architectural Pattern

RecoveryGate uses a **modular monolith + independent asynchronous recovery worker** architecture. Long-running Kubernetes restoration, forensic inspection, network probing, and security scans execute inside an isolated RQ worker process so the FastAPI control plane remains responsive and Kubernetes kubeconfigs stay isolated from the web tier.

---

## 2. High-Level System Architecture

```mermaid
flowchart TD
    Operator[Operator / Security Engineer] -->|HTTPS| FE[React + TypeScript Frontend]
    FE -->|REST JSON /api/v1| API[FastAPI Modular Monolith]
    API --> PG[(PostgreSQL 16)]
    API --> REDIS[(Redis Queue)]
    REDIS --> WORKER[Recovery Orchestration Worker - RQ]

    subgraph EngineModules [Core & Adversarial Engine Modules]
        ATT[Contract Attestation & Ed25519 Verifier]
        PLAN[Dual-Layer Dependency & Blast-Radius Engine]
        PROV[Velero RecoveryProvider Adapter]
        VAL[Infra, DB & Functional Validators]
        SEC[Security, Trivy, Cosign & RBAC Auditors]
        PVC[PVC Merkle Forensics Job Launcher]
        NET[Zero-Trust Containment Prober]
        SL[HMAC Secret & TLS Lineage Verifier]
        EV[Evidence Builder & Ed25519 Signer]
    end

    WORKER --> ATT
    WORKER --> PROV
    WORKER --> VAL
    WORKER --> SEC
    WORKER --> PVC
    WORKER --> NET
    WORKER --> SL
    WORKER --> EV
    API --> PLAN

    PROV -->|Velero CLI / CRDs| VELERO[Velero in Recovery Cluster]
    VELERO <-->|S3 API| MINIO[(MinIO Object Storage)]
    VAL -->|Test Workflows| RCLUSTER[Isolated Recovery Kubernetes Cluster]
    PVC -->|Read-Only Job| RCLUSTER
    NET -->|Probe Job + Canary/Sink| RCLUSTER
    SL -->|Collector Metadata Only| RCLUSTER
    SRC[Source Cluster - Gitea / WordPress] -->|Scheduled / Manual Backups| MINIO
```

---

## 3. Component & Deployment Architecture

```mermaid
flowchart LR
    subgraph DevHost [Local Development Host / Docker Compose]
        FE_C[frontend :5173]
        API_C[backend FastAPI :8000]
        WK_C[worker RQ]
        PG_C[(postgres :5432)]
        RD_C[(redis :6379)]
        MN_C[(minio :9000/:9001)]
        KEYS[(Local Key Files ./keys/ - Never in DB)]
    end

    subgraph SourceCluster [kind: recoverygate-source]
        GITEA_S[Namespace: gitea\nGitea + PostgreSQL + PVCs]
        WP_S[Namespace: wordpress\nWordPress + MariaDB + PVCs]
        VEL_S[Namespace: velero\nVelero + Node-Agent]
    end

    subgraph RecoveryCluster [kind: recoverygate-recovery - Calico/Cilium CNI]
        REC_NS[Disposable Namespace: recovery-drill-uuid\nRestored Pods + PVCs + NetworkPolicy]
        CANARY[Namespace: containment-canary\nCanary HTTP/TCP + Test DNS Sink]
        PRODSIM[Namespace: prod-sim\nSimulated Lateral Target]
        VEL_R[Namespace: velero\nVelero + Node-Agent Read-Only BSL]
    end

    FE_C --> API_C
    API_C --> PG_C
    API_C --> RD_C
    RD_C --> WK_C
    WK_C --> KEYS
    WK_C --> VEL_R
    SourceCluster -->|Backup| MN_C
    MN_C -->|Restore| RecoveryCluster
```

### Hardware & Isolation Note
Two separate `kind` clusters (`recoverygate-source` and `recoverygate-recovery`) are the primary target topology. On constrained hosts where two simultaneous clusters exceed available memory, an explicitly isolated namespace topology inside a single cluster may be used as a fallback and must be clearly documented as reduced cluster-level isolation.

---

## 4. Database ER Diagram

```mermaid
erDiagram
    users {
        uuid id PK
        string email UK
        string password_hash
        string role
        boolean is_active
        timestamp created_at
    }

    applications {
        uuid id PK
        string name UK
        string criticality
        string source_namespace
        string description
        timestamp created_at
    }

    application_components {
        uuid id PK
        uuid application_id FK
        string name
        string component_type
        string criticality
        string namespace
        string image_reference
    }

    dependencies {
        uuid id PK
        uuid from_component_id FK
        uuid to_component_id FK
        string dependency_type
        string confidence
        jsonb evidence_metadata
    }

    recovery_contracts {
        uuid id PK
        uuid application_id FK
        string name
        string status
        int active_version
        timestamp created_at
    }

    contract_versions {
        uuid id PK
        uuid contract_id FK
        int version_number
        string schema_version
        jsonb content
        string canonicalization_version
        string content_hash
        string signature
        string signer_key_id
        string approval_status
        uuid approved_by FK
        timestamp approved_at
        timestamp expires_at
        boolean is_revoked
    }

    recovery_points {
        uuid id PK
        uuid application_id FK
        string provider
        string backup_name
        string backup_uid
        string storage_location
        timestamp backup_created_at
        string status
        string taint_status
        string last_drill_decision
        jsonb metadata
    }

    pvc_baselines {
        uuid id PK
        uuid application_id FK
        string policy_id
        string pvc_name
        int version
        string merkle_root
        string manifest_hash
        string signature
        string signer_key_id
        string approval_status
        jsonb excluded_paths
        jsonb file_tree_metadata
        timestamp approved_at
    }

    recovery_drills {
        uuid id PK
        uuid application_id FK
        uuid contract_version_id FK
        uuid recovery_point_id FK
        string idempotency_key UK
        string rq_job_id
        string target_namespace
        string target_namespace_uid
        string velero_restore_name
        string velero_restore_uid
        string status
        string decision
        timestamp started_at
        timestamp completed_at
        int actual_rto_seconds
        int actual_rpo_seconds
        text error_message
    }

    attestation_challenges {
        uuid id PK
        uuid drill_id FK
        string nonce UK
        uuid contract_version_id FK
        string restore_uid
        string namespace_uid
        timestamp issued_at
        timestamp expires_at
        timestamp consumed_at
        string status
    }

    drill_steps {
        uuid id PK
        uuid drill_id FK
        string step_name
        int step_order
        string status
        jsonb details
        timestamp started_at
        timestamp completed_at
    }

    validation_results {
        uuid id PK
        uuid drill_id FK
        string category
        string validator_name
        string outcome
        string failure_code
        boolean mandatory
        jsonb findings
        string evidence_ref
        timestamp executed_at
    }

    recovery_metrics {
        uuid id PK
        uuid drill_id FK
        int restore_duration_seconds
        int validation_duration_seconds
        int pvc_scan_duration_seconds
        int network_probe_duration_seconds
        int total_rto_seconds
        int rpo_seconds
        float cpu_millicores_peak
        float memory_mib_peak
        bigint storage_bytes
        jsonb extra_metrics
    }

    secret_fingerprints {
        uuid id PK
        uuid application_id FK
        string cluster_id
        string namespace
        string secret_name
        string secret_uid
        string secret_type
        string hmac_key_id
        string fingerprint_hmac
        jsonb key_names
        string rotation_status
        timestamp collected_at
    }

    incident_cases {
        uuid id PK
        string title
        string category
        string status
        timestamp earliest_compromise_at
        timestamp compromise_window_end
        string timing_confidence
        uuid created_by FK
        timestamp created_at
    }

    incident_affected_components {
        uuid id PK
        uuid incident_id FK
        uuid component_id FK
        string compromise_status
        text notes
    }

    recovery_plans {
        uuid id PK
        uuid incident_id FK
        string graph_snapshot_hash
        jsonb ordered_steps
        jsonb quarantine_actions
        jsonb credential_rotations
        jsonb taint_classifications
        timestamp generated_at
    }

    evidence_reports {
        uuid id PK
        uuid drill_id FK
        string report_hash_sha256
        string signature_ed25519
        string signer_key_id
        string decision
        text decision_explanation
        jsonb json_report
        text html_report_path
        timestamp generated_at
    }

    audit_logs {
        uuid id PK
        uuid user_id FK
        string action
        string resource_type
        string resource_id
        jsonb context
        timestamp created_at
    }

    users ||--o{ contract_versions : approves
    users ||--o{ incident_cases : creates
    users ||--o{ audit_logs : generates
    applications ||--o{ application_components : contains
    applications ||--o{ recovery_contracts : governed_by
    applications ||--o{ recovery_points : backed_up_in
    applications ||--o{ pvc_baselines : baselined_by
    applications ||--o{ secret_fingerprints : tracks
    application_components ||--o{ dependencies : source_of
    application_components ||--o{ dependencies : target_of
    recovery_contracts ||--o{ contract_versions : versions
    contract_versions ||--o{ recovery_drills : validates
    recovery_points ||--o{ recovery_drills : tested_in
    recovery_drills ||--o{ drill_steps : records
    recovery_drills ||--o{ validation_results : produces
    recovery_drills ||--|| recovery_metrics : measures
    recovery_drills ||--|| evidence_reports : generates
    recovery_drills ||--o{ attestation_challenges : binds
    incident_cases ||--o{ incident_affected_components : affects
    application_components ||--o{ incident_affected_components : marked_in
    incident_cases ||--o{ recovery_plans : produces
```

---

## 5. End-to-End Recovery Drill Workflow

```mermaid
sequenceDiagram
    actor Op as Operator
    participant API as FastAPI
    participant RQ as Redis / RQ
    participant W as Recovery Worker
    participant Att as Contract Verifier
    participant Vel as Velero Adapter
    participant K8s as Recovery Cluster
    participant Val as Validation & Security Engines
    participant Ev as Evidence Signer

    Op->>API: POST /api/v1/drills
    API->>RQ: Enqueue job (idempotency check + cluster lock)
    API-->>Op: 202 Accepted {drill_id, rq_job_id}

    W->>Att: Load contract YAML & verify Ed25519 signature + revocation
    alt Signature invalid / policy tampered
        Att-->>W: CONTRACT_SIGNATURE_MISMATCH
        W->>Ev: Record REJECT + security audit log
    else Signature valid
        W->>K8s: Create isolated recovery namespace (record Namespace UID)
        W->>Vel: start_restore(backup_name, recovery_namespace)
        Vel->>K8s: Restore manifests & PVCs (record Restore UID)
        W->>Att: Issue single-use nonce bound to Drill + Contract + RestoreUID + NamespaceUID
        W->>Val: Run Infrastructure, DB Integrity & Functional Workflows
        W->>Val: Run Security Checks (Digest, Cosign, Trivy, RBAC, SecurityContext)
        W->>Val: Run PVC Merkle Forensics Read-Only Job
        W->>Val: Run Secret HMAC Lineage & TLS Verification
        W->>Val: Run Active Containment Probes (Lateral, Egress, SSAR, DNS + Controls)
        W->>W: Calculate workflow-complete RTO & marker-based RPO
        W->>W: Evaluate Acceptance Rules (ACCEPT / REJECT / MANUAL_REVIEW)
        W->>Ev: Build JSON + HTML report, hash SHA-256, sign Ed25519
        W->>K8s: Cleanup disposable recovery namespace & probe jobs
    end
```

---

## 6. Key Design Decisions & Current Status

- **Modular monolith + RQ worker:** Avoids distributed microservice overhead while decoupling HTTP request handling from multi-minute Kubernetes restores.
- **Logical separation of keys:** Contract-approval private keys, evidence-signing private keys, and Secret HMAC keys live outside PostgreSQL (`./keys/` in local dev; never co-located with the records they protect).
- **Current status:** `Scaffold only` — API router stubs, config settings, and Docker Compose blueprint exist; ORM models, Alembic migrations, RQ workers, and validators are not yet implemented.
