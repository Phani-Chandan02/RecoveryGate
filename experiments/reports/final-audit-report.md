# RecoveryGate — Final Engineering, Security & Evaluation Audit Report (Prompt 9)

**Date:** 2026-12-28 / 2026-12-29  
**Target Commit Baseline Evaluated:** `main` (`3249e3f` + Prompt 9 audit remediations)  
**Scope:** End-to-end engineering, security, dependency, infrastructure, CI/CD, and experimental quality audit per `AGENTS.md` and `docs/MASTER_SPECIFICATION.md`.

---

## 1. Security & Architecture Audit Checklist

| Domain | Outcome | Verified Implementation & Controls |
|---|---|---|
| **Authentication & RBAC** | Verified | Every protected `/api/v1/*` route enforces `ViewerUser`, `OperatorUser`, `SecurityEngineerUser`, or `AdminUser` (`401` anonymous, `403` insufficient privilege, inactive user blocked). `PyJWT==2.15.1` (`HS256`) replaces `python-jose`; failed logins audit `auth.login_failed` without logging plaintext credentials (`test_security_audit_boundaries.py`). |
| **Configuration & Secrets** | Hardened | `Settings.validate_production_secret_key` rejects weak/placeholder `SECRET_KEY` values and `<32`-char keys when `API_ENV=production`. SQLAlchemy `SQL_ECHO` defaults to `False`. Trivy secret scan detected `0` secrets across `backend/app/` and `frontend/src/`. |
| **HTTP Hardening & XSS** | Hardened | `main.py` middleware injects `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, and `Cache-Control: no-store` on `/api/*` routes; `/docs` & `/redoc` disable when `API_ENV=production`. Evidence HTML escapes untrusted strings via `html.escape` and previews inside a `<iframe sandbox="" srcDoc={...}>`. |
| **Kubernetes Isolation** | Verified | `validate_disposable_recovery_target` restricts restore/cleanup targets to `recovery-drill-*` namespaces, rejects forbidden/source namespaces, and refuses identical source/recovery kubeconfigs. Probe & PVC forensic Jobs enforce non-root, `allowPrivilegeEscalation: false`, dropped capabilities, `readOnlyRootFilesystem`, and read-only PVC mounts. Cluster credentials never leave the worker/API host. |
| **Cryptographic Key Separation** | Verified Live | Disk keys (`keys/contract_signing.{key,pub}`, `keys/evidence_signing.{key,pub}`, `keys/hmac_fingerprint.key`) are distinct and gitignored. Live PostgreSQL `EvidenceReport` `b7755fcd-8d1f-4007-84c7-607f3af797a1` verifies under `evidence_signing.pub` and fails under `contract_signing.pub`; `SecretFingerprint` rows store `hmac-sha256:...` digests only. |
| **Database Schema & Integrity** | Fixed & Verified | Aligned `Application` (`applications_name_key`) and `User` (`users_email_key`) `UniqueConstraint` metadata with `0001_initial_schema.py`; `alembic check` passes (`No new upgrade operations detected.`). |
| **Overview Telemetry Accuracy** | Fixed | `overview_service.py` now restricts `latest_verified_rto_seconds` and `latest_verified_rpo_seconds` exclusively to `ACCEPT` drills instead of counting `REJECT` drills as verified RTO. |
| **Job Reliability & Concurrency** | Verified | Redis/RQ worker (`recovery_worker.py`) implements slot-based cluster concurrency locks with owner tokens, bounded retries, wall-clock timeouts, idempotency keys, Redis+DB cancellation, and disposable namespace cleanup. |
| **Clean Setup & CI Alignment** | Fixed | `frontend/vite.config.ts` proxy aligned to port `8000` (with documented `VITE_API_PROXY_TARGET` override when port `8000` is occupied locally); `scripts/setup-clusters.sh` uses `kind-config-calico.yaml`; `docker-compose.yml` mounts `./infrastructure:ro` on `backend`; `.github/workflows/ci.yml` adds strict `mypy` + `vite build`. |

---

## 2. Dependency & Static Security Scans

| Scanner / Target | Result Before Fix | Result After Fix | Notes |
|---|---|---|---|
| **Trivy `fs --scanners vuln`** (`backend/requirements.txt`, HIGH/CRITICAL) | `9` (`2` CRITICAL, `7` HIGH) | **`0`** (`0` CRITICAL, `0` HIGH) | Replaced `python-jose==3.3.0` (`CVE-2024-33663`, `CVE-2026-85394`) and removed unused `passlib` (`ecdsa`/`rsa` removed); upgraded to `PyJWT==2.15.1`, `cryptography==51.0.1`, `python-multipart==0.0.37`. |
| **Trivy `fs --scanners vuln`** (`frontend/package-lock.json`, HIGH/CRITICAL) | `1` HIGH (`react-router 6.30.6`) | `1` HIGH (`CVE-2026-139998`, mitigated) | ReDoS advisory affects regex route matching in React Router v6 (`fixed` in major v7.18.3/v8.3.1); `src/App.tsx` defines static literal routes only, monitored rather than performing an unrequested v7 major rewrite. |
| **Bandit** (`-r app/ scripts/ ../experiments/scripts/ -ll`) | `0` Medium/High | **`0` Medium/High** | `18,531` lines scanned cleanly. |
| **Ruff + Strict Mypy** | Clean (`91` files) | **Clean** | Enforced across `app/`, `tests/`, `scripts/`, and `experiments/scripts/`. |
| **Frontend `tsc`, `eslint`, `vite build`** | Clean | **Clean** | Zero TypeScript errors, `eslint --max-warnings 0` clean, Vite bundle built. |

---

## 3. Experimental & Test Verification Summary

- **Backend Automated Tests (`pytest tests/ -v --tb=short`):** All unit and integration suites (`68 passed` before report finalization; re-verified at final commit) with `80%` statement coverage across `app/`.
- **Live 18-Scenario Evaluation (`experiments/reports/experimental-evaluation-report.md`):**
  - `90` full runs (`S01`–`S18`, `N = 5` each) + `40` Part X ablation runs (`-AddOn1`..`-AddOn4`, `N = 5` each) = **`130` live cluster trials** on `kind v1.37.0` + `Calico v3.29.1` + `Velero v1.19.0` + `WordPress (wordpress:apache) + MariaDB 10.11`.
  - Baseline A (`100.0%` FAR) and Baseline B (`94.12%` FAR) vs. **RecoveryGate Baseline C (`100.0%` unsafe detection, `0.0%` FAR, `0.0%` FRR)**; `S01` clean RTO **`111.65s` mean / `109.73s` median / `117.01s` p95**.
  - Removing any single Part X extension yields **`5/5` (`100.0%`) false acceptance** on its targeted adversarial scenario (`S15`–`S18`).

---

## 4. Honest Unresolved Limitations & Open Items

1. **Interactive Chrome DevTools UI Walkthrough:** Automated browser connection to `http://localhost:5173` failed immediately (`DevToolsActivePort` missing because Chrome remote debugging via `chrome://inspect/#remote-debugging` is disabled on the host). Visual UI verification against running Vite + Uvicorn requires enabling Chrome remote debugging interactively.
2. **Local Host Port `8000` Conflict:** On this development workstation, `splunkd` (PID `5324`) listens on `0.0.0.0:8000`, so running Uvicorn locally requires `--port 8001` with `VITE_API_PROXY_TARGET=http://127.0.0.1:8001`.
3. **Host `kind load` Multi-Arch Containerd Quirk:** Loading multi-arch Docker Desktop images via `kind load docker-image` fails under Windows containerd store (`ctr: content digest ... not found`); `kind` worker nodes pull `linux/amd64` images directly using `imagePullPolicy: IfNotPresent`.
4. **React Router v7 Upgrade Deferred:** `react-router 6.30.6` carries `CVE-2026-139998` (ReDoS on regex matching; fixed in v7.18.3/v8.3.1), tracked as a future major dependency upgrade.
5. **Scope Honesty:** RecoveryGate verifies contract parity, integrity, and controlled containment heuristics; as documented in `AGENTS.md`, it is not antivirus/EDR and does not guarantee restored environments are completely malware-free.
