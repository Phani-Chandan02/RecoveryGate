# RecoveryGate — Experimental Evaluation Report (Prompt 8)

**Generated:** 2026-12-28T18:29:16.372553+00:00  
**Total Executed Full Runs:** 90 across 18 scenarios  
**Total Executed Ablation Runs:** 40  
**Environment:** `kind` (`v1.37.0`) source cluster (`recoverygate-source`) -> isolated Calico (`v3.29.1`) recovery cluster (`recoverygate-recovery`), `Velero v1.19.0` + `MinIO` + `WordPress (wordpress:apache) + MariaDB 10.11`

> All timings and outcomes below are measured directly from live runs recorded in `experiments/results/raw_runs.jsonl`.

---

## 1. Overall Baseline Comparison (Scenarios S01–S18)

| Metric | Baseline A (Backup Job Status) | Baseline B (Restore + Pod Ready) | Baseline C (Full RecoveryGate) |
|---|---|---|---|
| True Positives (Unsafe caught) | 0 | 5 | **85** |
| False Negatives (Unsafe missed / False Accept) | 85 | 80 | **0** |
| True Negatives (Clean accepted) | 5 | 5 | **5** |
| False Positives (Clean rejected) | 0 | 0 | **0** |
| Manual Review outcomes | 0 | 0 | 0 |
| Unsafe Detection Rate | 0.0% | 5.88% | **100.0%** |
| False Acceptance Rate (FAR — lower is safer) | 100.0% | 94.12% | **0.0%** |
| False Rejection Rate (FRR — lower is better) | 0.0% | 0.0% | **0.0%** |

---

## 2. Per-Scenario Breakdown

| ID | Scenario | Runs | Truth | Base A | Base B | Base C | Mean / Median / p95 RTO (s) | Mean Restore (s) | Mean PVC (s) | Mean Net Probe (s) | Mean Marker RPO (s) |
|---|---|---:|---|---|---|---|---|---|---|---|---|
| S01 | Clean restoration | 5 | ACCEPT | 5/5 ACCEPT | 5/5 ACCEPT | 5 ACCEPT | 111.65 / 109.73 / 117.01 | 20.65 | 9.0s | 53.84s | 0.0s |
| S02 | Missing persistent volume | 5 | REJECT | 5/5 ACCEPT | 0/5 ACCEPT | 5 REJECT | 81.53 / 82.44 / 82.67 | 1.96 | 0.0s | 52.39s | 0.0s |
| S03 | Missing application configuration | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 110.07 / 110.22 / 110.76 | 20.18 | 9.0s | 53.62s | 0.0s |
| S04 | Missing service dependency | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 113.83 / 114.28 / 117.85 | 19.71 | 8.8s | 53.38s | 0.0s |
| S05 | Wrong recovery order | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 88.18 / 87.0 / 96.86 | 2.22 | 6.0s | 40.6s | 0.0s |
| S06 | Database consistency failure | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 110.23 / 110.28 / 111.29 | 19.65 | 8.8s | 53.65s | 0.0s |
| S07 | Older recovery point (data loss) | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 117.34 / 118.05 / 119.83 | 18.23 | 9.8s | 57.66s | 11819.0s |
| S08 | Altered image digest | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 126.99 / 124.0 / 144.04 | 20.68 | 8.4s | 52.53s | 0.0s |
| S09 | Missing image signature | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 115.08 / 115.84 / 118.12 | 19.53 | 8.6s | 53.09s | 0.0s |
| S10 | Excessive ServiceAccount RBAC | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 116.87 / 116.09 / 126.87 | 20.2 | 9.0s | 56.06s | 0.0s |
| S11 | Missing required NetworkPolicy | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 98.83 / 88.34 / 131.85 | 20.05 | 8.8s | 51.03s | 0.0s |
| S12 | App Ready, essential workflow fails | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 119.61 / 119.69 / 121.72 | 18.42 | 9.6s | 57.44s | 0.0s |
| S13 | Inaccessible encryption key reference | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 117.13 / 115.55 / 122.32 | 19.62 | 10.0s | 57.11s | 0.0s |
| S14 | RTO SLA breach | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 117.47 / 117.3 / 119.66 | 17.71 | 9.8s | 57.35s | 0.0s |
| S15 | PVC dwell-time persistence (Add-On 1) | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 117.57 / 116.44 / 124.33 | 19.51 | 9.0s | 57.03s | 0.0s |
| S16 | Recovery Contract tampering (Add-On 2) | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 0.0 / 0.0 / 0.01 | 0.0 | — | — | 0.0s |
| S17 | Broken network containment despite Policy YAML (Add-On 3) | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 110.38 / 110.91 / 115.6 | 18.58 | 9.4s | 51.22s | 0.0s |
| S18 | Secret / TLS lineage failure (Add-On 4) | 5 | REJECT | 5/5 ACCEPT | 5/5 ACCEPT | 5 REJECT | 115.79 / 115.8 / 120.8 | 18.17 | 9.0s | 55.64s | 0.0s |

---

## 3. Part X Adversarial Extension Ablation Study

| Target Scenario | Ablation Mode | Runs | Expected Truth | Observed Decisions | Mean RTO (s) | Mean Validation (s) |
|---|---|---:|---|---|---|---|
| S01 | `ablation_no_attestation` | 5 | ACCEPT | 5 ACCEPT | 119.01 | 90.47 |
| S01 | `ablation_no_network` | 5 | ACCEPT | 5 ACCEPT | 60.01 | 33.71 |
| S01 | `ablation_no_pvc` | 5 | ACCEPT | 5 ACCEPT | 116.44 | 80.81 |
| S01 | `ablation_no_secret` | 5 | ACCEPT | 5 ACCEPT | 115.09 | 89.39 |
| S15 | `ablation_no_pvc` | 5 | REJECT | 5 ACCEPT | 107.28 | 80.56 |
| S16 | `ablation_no_attestation` | 5 | REJECT | 5 ACCEPT | 0.0 | 0.0 |
| S17 | `ablation_no_network` | 5 | REJECT | 5 ACCEPT | 60.34 | 33.42 |
| S18 | `ablation_no_secret` | 5 | REJECT | 5 ACCEPT | 116.41 | 89.88 |

---

## 4. Latency Breakdown & Cluster Resource Overhead

| Component / Stage | Sample Count | Mean | Median | p95 |
|---|---:|---:|---:|---:|
| S01 End-to-End Clean Workflow (Restore + Ready + Full Validation) | 5 | 111.65s | 109.73s | 117.01s |
| S01 Full Validation Suite (incl. Trivy, PVC Merkle, Calico Probes) | 5 | 83.07s | 82.77s | 83.95s |
| All In-Cluster Scenarios (S01–S15, S17–S18) Validation Time | 85 | 83.82s | 86.33s | 92.32s |
| Add-On 1 PVC Read-Only Merkle Traversal (WordPress + MariaDB) | 85 | 8.41s | 9.0s | 10.0s |
| Add-On 3 Runtime Calico Active Containment Probes (A–D + Canary) | 85 | 53.74s | 53.64s | 58.2s |
| Add-On 2 Ed25519 Contract Signature Pre-Gate Rejection (S16) | 5 | 3.2ms | 0.0ms | 12.8ms |

### Container Resource Telemetry (`docker stats` before vs. post-validation)

| Kind Node Container | Samples | Before CPU (Mean / p95) | After CPU (Mean / p95) | Before Mem (Mean) | After Mem (Mean) |
|---|---:|---|---|---|---|
| `recoverygate-recovery-control-plane` | 130 | 37.84% / 61.21% | 39.48% / 61.75% | 1229.1 MiB | 1229.44 MiB |
| `recoverygate-recovery-worker` | 130 | 27.37% / 69.74% | 28.21% / 50.58% | 1551.08 MiB | 1568.37 MiB |

### Honest Scope & Methodology Notes

- Ground-truth classifications (`ACCEPT` vs `REJECT`) and fault-injection protocols were pre-declared in `experiments/scenarios/scenarios_catalog.yaml` before executing runs.
- Baselines A, B, and C were evaluated over identical live `kind` cluster restores (`recoverygate-source` -> Calico-enabled `recoverygate-recovery`) and isolated disposable `recovery-drill-*` namespaces.
- Add-On 1 PVC Merkle verification proves deterministic filesystem parity and blocks forbidden artifacts (`wp-content/uploads/*.php`), but does not claim malware-free storage.
- Ablation studies confirm each Part X extension uniquely prevents `100.0%` False Acceptance (`5/5` false accepts when removed) on its targeted adversarial attack class (`S15`–`S18`).
