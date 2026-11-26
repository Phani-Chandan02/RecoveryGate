# RecoveryGate — Experimental Methodology

**Document:** `docs/EXPERIMENTAL_METHODOLOGY.md`  
**Status:** Design Complete — Execution planned in Weeks 13–14 (scripts built progressively from Week 10)

---

## 1. Research Objective & Honesty Rules

RecoveryGate evaluates the hypothesis that **contract-driven multi-layer recovery validation (functional + integrity + security + adversarial checks)** identifies critical recovery failures and unsafe restorations missed by backup-status monitoring and Kubernetes workload readiness alone.

Strict academic integrity rules:
- Ground truth is declared **before** executing each scenario.
- Results are **never** fabricated, adjusted silently, or rounded to 100%.
- Baselines A and B are never pre-declared to fail 100% — actual measured outcomes are recorded.
- Scenarios are controlled technical fault-injection experiments on disposable `kind` clusters — **no actual ransomware or live malware is executed**.

---

## 2. Target Applications

| Application | Stack | Persistent State | Real Workflows Tested |
|---|---|---|---|
| **Gitea** | Gitea + PostgreSQL | `gitea-data` PVC + `postgres-data` PVC | Auth login, repo listing API, `git clone`, known commit SHA verification, `git push` in disposable recovery, `.git/hooks` integrity |
| **WordPress** | WordPress + MariaDB | `wordpress-data` PVC + `mariadb-data` PVC | Admin login, existing page retrieval, test post creation, media image upload & retrieval, upload folder script policy check |

---

## 3. Experimental Baselines

| Baseline | Decision Criterion |
|---|---|
| **Baseline A** | Backup job completion status only (`velero backup describe` phase == `Completed`) |
| **Baseline B** | Velero restore phase == `Completed` AND Kubernetes Pods reach `Ready` |
| **Baseline C** | Full RecoveryGate engine (Core Contract + Validators + Adversarial Add-Ons 1–5) |

---

## 4. Controlled Fault-Injection Scenarios (18 Total)

### Core Scenarios (1–14)
| # | Scenario | Injected Controlled Fault | Pre-declared Ground Truth |
|---|---|---|---|
| 1 | Clean restoration | None (clean backup + restore) | Recoverable / Safe (`ACCEPT`) |
| 2 | Missing persistent volume | Omit/delete target PVC before or during restore mapping | Unrecoverable / Data loss (`REJECT`) |
| 3 | Missing application configuration | Delete required ConfigMap or env reference | Broken config (`REJECT`) |
| 4 | Missing service dependency | Omit PostgreSQL/MariaDB service or block app→DB startup | Dependency broken (`REJECT`) |
| 5 | Wrong recovery order | Restore frontend/API before DB without dependency ordering | Sequence / startup failure (`REJECT`) |
| 6 | Database consistency failure | Corrupt/truncate expected table or inject missing watermark row | Data integrity failure (`REJECT`) |
| 7 | Older recovery point (data loss) | Write marker `N+1` on source after backup `N`; restore `N` | RPO violation / measurable data loss (`REJECT`) |
| 8 | Altered image digest | Deploy workload with image digest differing from approved contract | Unapproved image (`REJECT`) |
| 9 | Missing image signature | Unsigned image when `cosign_verify: true` | Missing mandatory signature (`REJECT`) |
| 10 | Excessive ServiceAccount RBAC | Bind `cluster-admin` or Secret-list role to app ServiceAccount | Excessive privilege (`REJECT`) |
| 11 | Missing required NetworkPolicy | Omit `NetworkPolicy` from recovery namespace | Policy violation (`REJECT`) |
| 12 | App Ready, workflow fails | Pod passes `/health` HTTP 200 but Git clone / login breaks | Functional failure (`REJECT`) |
| 13 | Inaccessible encryption key ref | Remove/break expected encryption key or KMS reference | Unusable crypto dependency (`REJECT` / `MANUAL_REVIEW`) |
| 14 | RTO breach | Throttle or delay startup past contract `rto_seconds` | SLA violation (`REJECT`) |

### Adversarial Scenarios (15–18)
| # | Scenario | Injected Controlled Fault | Pre-declared Ground Truth |
|---|---|---|---|
| 15 | PVC dwell-time persistence | Inject benign dummy `.php` script in WordPress uploads or harmless modified `.git/hooks/post-receive` before backup | Persistent artifact violation (`REJECT`) |
| 16 | Recovery Contract tampering | Modify stored contract JSON in PostgreSQL (e.g. set `enforce_non_root: false`) without re-signing | Tampered policy (`REJECT` pre-execution) |
| 17 | Broken network containment | Deploy `NetworkPolicy` YAML in recovery namespace with CNI policy enforcement disabled / broken | Unenforced isolation (`REJECT` or `MANUAL_REVIEW` via active probe + positive controls) |
| 18 | Secret or TLS lineage failure | Run sub-cases: missing Secret, modified Secret value, expired TLS cert, weak RSA cert, plaintext literal password | Lineage / TLS failure (`REJECT` or `MANUAL_REVIEW`) |

---

## 5. Execution Protocol & Metrics

Each scenario executes **N ≥ 5 independent runs** via automated runners in `experiments/scripts/`:
1. Reset disposable recovery namespace; verify source markers.
2. Record start timestamp `t0`.
3. Trigger restoration and validation under Baselines A, B, and C.
4. Capture raw JSON evidence reports into `experiments/results/`.
5. Compute per-scenario and aggregate metrics:
   - **Workflow-complete RTO** (`t_workflows_passed - t_restore_start`), mean, median, std dev, p95.
   - **Marker-based RPO** (`timestamp(latest_source_marker) - timestamp(latest_recovered_marker)`).
   - **Detection quality:** TP, FP, FN, TN, False Acceptance Rate (`FAR`), False Rejection Rate (`FRR`), Inconclusive (`MANUAL_REVIEW`) rate.
   - **Overhead breakdown:** Velero restore duration, DB/functional validation duration, PVC Merkle baseline & scan duration, contract verify latency, network probe duration, Secret HMAC duration, blast-radius computation time, peak CPU/memory.
6. **Ablation study:** Disable one extension at a time (PVC forensics, contract attestation, network probing, secret lineage) and measure impact on detection rate and overhead across Scenarios 1–18.
7. **Practitioner review (if arranged):** Structured qualitative assessment of contract readability, recovery plans, and evidence quality (reported honestly as practitioner feedback, never as enterprise adoption).
