# RecoveryGate — Kubernetes Cross-Cluster Backup & Restore Proof of Concept Report

**Date:** 2026-12-11  
**Gate:** Prompt 2 / Phase 5 (`REC-12`, `REC-13`)  
**Status:** ✅ **VERIFIED END-TO-END** (after diagnosing and resolving two real infrastructure failure modes in Run 1)

---

## 1. Environment Configuration

| Component | Verified Version / Configuration |
|---|---|
| Host OS | Windows 11 Home (Build 26200), 12 CPUs, Docker Desktop Engine `29.8.2` (`7.62 GiB` allocated) |
| Kubernetes Clusters | Two isolated `kind` (`v0.33.0`) clusters (`v1.37.0`, 1 control-plane + 1 worker each): `recoverygate-source` and `recoverygate-recovery` |
| Object Storage | `cgr.dev/chainguard/minio:latest` (`RELEASE.2026-12-10T19-06-49Z`) attached to `kind` Docker network (`http://recoverygate-minio:9000`, `publicUrl: http://127.0.0.1:9000`) |
| MinIO Access Control | Scoped private buckets (`velero`, `recoverygate-evidence`); `velero-source-rw` limited to `velero/*`, `velero-recovery-ro` limited to `GetObject` on `velero/*` + `PutObject` on `velero/restores/*` only |
| Backup Engine | `Velero v1.19.0` + `velero-plugin-for-aws:v1.14.5` + `node-agent` DaemonSet (`--default-volumes-to-fs-backup`, Kopia uploader) |
| Target Application | `gitea-charts/gitea` (`docker.gitea.com/gitea:1.27.0-rootless` + `bitnamilegacy/postgresql:17.6.0-debian-12-r4`), `2Gi` PVCs (`gitea-shared-storage`, `data-gitea-postgresql-0`) |

> **Container Distribution Note:** `minio/minio:latest` on Docker Hub, `quay.io/minio/minio`, and legacy `dl.min.io` binary paths are retired (`pull access denied` / `401` / `410 Gone`). Using `cgr.dev/chainguard/minio:latest` resolved this cleanly.

---

## 2. Run 1 — Honest Failures Caught & Root Causes

Run 1 demonstrated RecoveryGate's central thesis in practice: **backup job completion and Pod readiness alone failed to detect complete PVC data loss**.

| Observation in Run 1 | Root Cause | Resolution Applied for Run 2 |
|---|---|---|
| `gitea-poc-backup-01` completed (`exit 0`, 2 warnings) and restored Pods reached `1/1 Running`, **but `gitea-postgresql-0` had `users=1` (admin only) and `repos=0`** (`pocuser` and `recoverygate-poc-repo` were lost) | `kind`'s `rancher.io/local-path` (`standard` StorageClass) creates `spec.hostPath` PVs by default; Velero PodVolumeBackup skips `hostPath` volumes (`Volume data ... is a hostPath volume which is not supported for pod volume backup, skipping`) | Annotated `StorageClass/standard` with `defaultVolumeType=local` on both clusters so PVCs provision `spec.local` PVs backed up by Kopia |
| `gitea-poc-restore-01` stuck in `FinalizingPartiallyFailed` (`403 Access Denied` on `PutObject restores/.../restore-results.gz`) | Even with `accessMode: ReadOnly`, Velero `restore_finalizer_controller` writes restore result objects to `velero/restores/*` | Updated `velero-recovery` MinIO IAM policy to permit `s3:PutObject` strictly on `arn:aws:s3:::velero/restores/*` while keeping `backups/*` and `kopia/*` immutable read-only |
| `velero describe --details` from host failed with `dial tcp: lookup recoverygate-minio: no such host` | Presigned S3 URLs used internal Docker DNS `recoverygate-minio` instead of host-reachable URL | Added `publicUrl=http://127.0.0.1:9000` to both BackupStorageLocations |

---

## 3. Run 2 — Verified End-to-End Results

### Source State Seeded (`kind-recoverygate-source`)
- Created user `pocuser`, repository `recoverygate-poc-repo`, and `recovery-marker.txt` via Gitea API.
- Source PostgreSQL query: `user_count = 2` (`rgadmin,pocuser`), `repo_count = 1` (`recoverygate-poc-repo`).
- Source commit SHA: `ece4b462a4cc89dfae6bfd80c14c9f302540caca`.

### Backup & Cross-Cluster Restore Timings (`gitea-poc-backup-02` → `gitea-poc-restore-02`)

| Phase / Metric | Observed Value |
|---|---|
| Velero Backup (`gitea-poc-backup-02`) | `Completed` — `0` errors, `0` warnings, `65 / 65` items, duration **`26.41s`** |
| Kopia `PodVolumeBackups` | `data-gitea-postgresql-0`: `55,700,299` bytes; `gitea-shared-storage`: `42,754` bytes |
| Velero Restore (`gitea-poc-restore-02`) | `Completed` — `0` errors, `1` warning (`kube-root-ca.crt` already exists), `33 / 33` items, Velero CLI wait **`31.25s`** |
| Kopia `PodVolumeRestores` | `data-gitea-postgresql-0`: `55,700,299` bytes restored; `gitea-shared-storage`: `42,754` bytes restored |
| Recovery Pods Ready Duration | `gitea-7775bdf7f6-6j25g` (`1/1 Running`) + `gitea-postgresql-0` (`1/1 Running`), both PVCs `Bound` — **`96.31s`** |
| **True Workflow-Complete RTO** | Restore start → DB query + API login + Web login + Repo API + `git clone` SHA match — **`98.84s`** |

### Post-Restore Functional & Data Verification (`kind-recoverygate-recovery`)
1. **PostgreSQL Connectivity & State (`psql` inside `gitea-postgresql-0`):** `user_count = 2` (`pocuser,rgadmin`), `repo_count = 1` (`recoverygate-poc-repo`).
2. **Gitea API Authentication (`GET /api/v1/user` as `pocuser`):** `HTTP 200`.
3. **Gitea Web Form Login (`POST /user/login` with CSRF + session cookie):** `True` (`HTTP 200`, redirected to `/`).
4. **Repository API Access (`GET /api/v1/repos/pocuser/recoverygate-poc-repo`):** `HTTP 200`.
5. **Real `git clone` & Content Integrity:** Cloned from restored Gitea service; `git rev-parse HEAD` returned `ece4b462a4cc89dfae6bfd80c14c9f302540caca` (exact match with source), and `recovery-marker.txt` matched byte-for-byte.
