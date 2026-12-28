"""Idempotent live workload registration, cryptographic signing, and baseline capture.

Registers `wordpress-platform` (WordPress + MariaDB) and ensures live `gitea`
components/dependencies/contracts/recovery-points/secret-lineage/PVC baselines exist in
PostgreSQL, then optionally triggers one live end-to-end Redis/RQ drill.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import os
import sys
import time
import uuid
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import selectinload

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.contracts.contract_attestation import sign_canonical_bytes  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.database import AsyncSessionLocal  # noqa: E402
from app.models.application import (  # noqa: E402
    Application,
    ApplicationComponent,
    ComponentDependency,
)
from app.models.contract import RecoveryContract  # noqa: E402
from app.models.recovery import RecoveryDrill  # noqa: E402
from app.models.security import PvcBaseline  # noqa: E402
from app.models.user import User  # noqa: E402
from app.recovery.velero_provider import VeleroProvider  # noqa: E402
from app.schemas.application import (  # noqa: E402
    ApplicationCreate,
    ComponentCreate,
    DependencyCreate,
)
from app.schemas.contract import ContractApproveRequest, ContractCreateRequest  # noqa: E402
from app.schemas.pvc_forensics import (  # noqa: E402
    FileEntryIn,
    PvcBaselineApproveRequest,
    PvcBaselineCreateRequest,
)
from app.schemas.recovery import DrillCreateRequest  # noqa: E402
from app.schemas.secret_lineage import SecretFingerprintSyncRequest  # noqa: E402
from app.security.pvc_forensics import inspect_pvc_readonly  # noqa: E402
from app.services.application_service import add_dependency_edge, create_application  # noqa: E402
from app.services.contract_service import (  # noqa: E402
    approve_contract_version,
    create_or_add_contract_version,
    get_canonical_payload,
)
from app.services.pvc_forensics_service import (  # noqa: E402
    approve_pvc_baseline,
    create_pvc_baseline,
    get_baseline_canonical_payload,
)
from app.services.recovery_service import (  # noqa: E402
    enqueue_recovery_drill,
    get_drill_queue,
    sync_recovery_points,
)
from app.services.secret_lineage_service import sync_source_secret_fingerprints  # noqa: E402
from app.validation.base import K8sClusterClient  # noqa: E402
from app.workers.recovery_worker import create_rq_worker  # noqa: E402

GITEA_LIVE_CONTRACT_YAML = """contract_version: "2.0"

application:
  name: "gitea"
  description: "Live Gitea Git hosting with PostgreSQL backend"
  criticality: "high"

recovery_objectives:
  rto_seconds: 900
  rpo_seconds: 600

components:
  - name: "postgres"
    type: "database"
    criticality: "critical"
    namespace: "gitea"
    image_reference: "bitnamilegacy/postgresql:17.6.0-debian-12-r4"

  - name: "gitea"
    type: "application"
    criticality: "high"
    namespace: "gitea"
    image_reference: "docker.gitea.com/gitea:1.27.0-rootless"
    depends_on:
      - "postgres"

storage:
  required:
    - name: "gitea-shared-storage"
      namespace: "gitea"
      required: true
    - name: "data-gitea-postgresql-0"
      namespace: "gitea"
      required: true

functional_checks:
  - id: "repository_access"
    type: "repository_validation"
    description: "List user repositories via Gitea API"
    required: true

  - id: "repository_clone"
    type: "git_operation"
    description: "Clone known test repository"
    required: true
    parameters:
      repo: "pocuser/recoverygate-poc-repo"
      expected_file: "recovery-marker.txt"
      expected_commit_sha: "ece4b462a4cc89dfae6bfd80c14c9f302540caca"

data_integrity:
  database_checks: true
  repository_integrity: true
  expected_min_repositories: 1

security:
  approved_image_required: true
  enforce_non_root: false
  require_network_policy: false
  trivy_scan: true
  cosign_verify: false
  max_allowed_critical_cves: 25

evidence:
  capture_restore_duration: true
  capture_recovery_point: true
  generate_signed_report: true

pvc_forensics:
  enabled: false

contract_attestation:
  signature_required: true
  algorithm: "Ed25519"
  approved_key_ids:
    - "recoverygate-contract-v1"
  anti_replay:
    required: true
    nonce_ttl_seconds: 600
    bind_restore_uid: true
    bind_namespace_uid: true

network_containment:
  enabled: false

secret_lineage:
  enabled: true
  fingerprint:
    algorithm: "HMAC-SHA256"
    key_id: "recoverygate-fingerprint-key-v1"
  tls:
    verify_expiration: false
    verify_certificate_chain: false
    require_matching_private_key: false

blast_radius:
  enabled: true
"""


def _read_signing_key() -> bytes:
    key_path = REPO_ROOT / "keys" / "contract_signing.key"
    if not key_path.is_file():
        raise FileNotFoundError(f"Contract signing private key not found at {key_path}")
    return key_path.read_bytes()


def _load_wp_test_password() -> str | None:
    if os.environ.get("RECOVERYGATE_WORDPRESS_TEST_PASSWORD"):
        return os.environ["RECOVERYGATE_WORDPRESS_TEST_PASSWORD"]
    client = K8sClusterClient(settings.SOURCE_KUBECONFIG)
    try:
        sec = client.get_json("secret", namespace="wordpress", name="wordpress-admin-test-ref")
        b64 = str((sec.get("data") or {}).get("password") or "")
        if b64:
            return base64.b64decode(b64).decode("utf-8")
    except Exception:
        return None
    return None


async def _get_admin_actor(db: object) -> User:
    from sqlalchemy.ext.asyncio import AsyncSession

    assert isinstance(db, AsyncSession)
    res = await db.execute(select(User).where(User.email == "admin@recoverygate.org"))
    user = res.scalar_one_or_none()
    if user is None:
        res = await db.execute(select(User).where(User.role == "admin"))
        user = res.scalars().first()
    if user is None:
        raise RuntimeError("No admin user found; run scripts/seed_users.py first.")
    return user


async def _ensure_signed_contract(
    db: object,
    *,
    app_id: uuid.UUID,
    contract_name: str,
    raw_yaml: str,
    actor_id: uuid.UUID,
    priv_pem: bytes,
) -> uuid.UUID:
    from sqlalchemy.ext.asyncio import AsyncSession

    assert isinstance(db, AsyncSession)
    contract = await create_or_add_contract_version(
        db,
        ContractCreateRequest(application_id=app_id, name=contract_name, raw_yaml=raw_yaml),
        actor_id=actor_id,
    )
    latest = max(contract.versions, key=lambda v: v.version_number)
    canon = await get_canonical_payload(db, contract.id, latest.version_number)
    sig_b64 = sign_canonical_bytes(canon.canonical_payload_utf8.encode("utf-8"), priv_pem)
    approved = await approve_contract_version(
        db,
        contract.id,
        latest.version_number,
        ContractApproveRequest(
            signer_key_id=settings.CONTRACT_SIGNING_KEY_ID,
            signature_b64=sig_b64,
        ),
        actor_id=actor_id,
    )
    print(
        f"[CONTRACT] {contract_name} v{approved.version_number} signed & approved ({approved.id})"
    )
    return approved.id


async def _capture_wp_pvc_baselines(
    db: object,
    *,
    app_id: uuid.UUID,
    actor_id: uuid.UUID,
    priv_pem: bytes,
    backup_name: str,
) -> None:
    from sqlalchemy.ext.asyncio import AsyncSession

    assert isinstance(db, AsyncSession)
    existing = (
        await db.execute(
            select(PvcBaseline).where(
                PvcBaseline.application_id == app_id,
                PvcBaseline.policy_id == "wordpress-data-v1",
                PvcBaseline.approval_status == "approved",
            )
        )
    ).scalars().all()
    if {b.pvc_name for b in existing} >= {"wordpress-data", "mariadb-data"}:
        print("[SKIP] Approved WordPress & MariaDB PVC baselines already present.")
        return

    provider = VeleroProvider()
    rec_client = K8sClusterClient(settings.RECOVERY_KUBECONFIG)
    target_ns = "recovery-drill-wpbase-seed"
    restore_name = "rg-wpbase-seed-01"
    try:
        provider.start_restore(
            backup_name=backup_name,
            source_namespace="wordpress",
            target_namespace=target_ns,
            restore_name=restore_name,
            drill_id="wpbase-seed",
        )
        while True:
            st = provider.get_restore_status(restore_name)
            if st.phase in ("Completed", "PartiallyFailed", "Failed", "FailedValidation"):
                break
            time.sleep(2)
        rd = provider.wait_for_workloads_ready(target_ns, timeout_seconds=180)
        if not rd.ready:
            raise RuntimeError(f"WordPress baseline restore pods not ready: {rd.error}")

        pvc_specs = [
            (
                "wordpress-data",
                [".velero/**", "wp-html/wp-content/cache/**", "wp-html/wp-content/upgrade/**"],
            ),
            ("mariadb-data", [".velero/**", "mysql-data/**"]),
        ]
        for pvc_name, excl in pvc_specs:
            snap = inspect_pvc_readonly(
                rec_client,
                target_ns,
                pvc_name,
                excl,
                timeout_seconds=120,
                source_namespace="wordpress",
            )
            entries_in = [
                FileEntryIn(
                    path=e.path,
                    file_type=e.file_type,
                    size=e.size,
                    mode=e.mode,
                    uid=e.uid,
                    gid=e.gid,
                    sha256=e.sha256,
                    symlink_target=e.symlink_target,
                    is_elf=e.is_elf,
                    hardlink_group=e.hardlink_group,
                )
                for e in snap.entries
            ]
            row = await create_pvc_baseline(
                db,
                app_id,
                PvcBaselineCreateRequest(
                    policy_id="wordpress-data-v1",
                    pvc_name=pvc_name,
                    excluded_paths=excl,
                    entries=entries_in,
                    capture_from_cluster=False,
                ),
                actor_id=actor_id,
            )
            canon = await get_baseline_canonical_payload(db, row.id)
            sig = sign_canonical_bytes(canon.canonical_payload_utf8.encode("utf-8"), priv_pem)
            approved = await approve_pvc_baseline(
                db,
                row.id,
                PvcBaselineApproveRequest(
                    signer_key_id=settings.CONTRACT_SIGNING_KEY_ID,
                    signature_b64=sig,
                ),
                actor_id=actor_id,
            )
            print(
                f"[PVC_BASELINE] {pvc_name} v{approved.version} "
                f"entries={len(entries_in)} merkle={approved.merkle_root[:24]}..."
            )
    finally:
        provider.cleanup_test_resources(target_ns, restore_name)


async def register_and_verify(*, run_live_drill: bool) -> None:
    priv_pem = _read_signing_key()
    wp_yaml = (REPO_ROOT / "contracts" / "examples" / "wordpress-contract-v2.yaml").read_text(
        encoding="utf-8"
    )

    async with AsyncSessionLocal() as db:
        actor = await _get_admin_actor(db)

        # 1. Register or load wordpress-platform
        wp_app = (
            await db.execute(
                select(Application)
                .options(selectinload(Application.components))
                .where(Application.name == "wordpress-platform")
            )
        ).scalar_one_or_none()
        if wp_app is None:
            wp_app = await create_application(
                db,
                ApplicationCreate(
                    name="wordpress-platform",
                    criticality="medium",
                    source_namespace="wordpress",
                    description="WordPress CMS (wordpress:apache) + MariaDB 10.11 workload",
                    components=[
                        ComponentCreate(
                            name="mariadb",
                            component_type="database",
                            criticality="critical",
                            namespace="wordpress",
                            image_reference="mariadb:10.11",
                        ),
                        ComponentCreate(
                            name="wordpress",
                            component_type="application",
                            criticality="high",
                            namespace="wordpress",
                            image_reference="wordpress:apache",
                        ),
                    ],
                ),
                actor_id=actor.id,
            )
            await add_dependency_edge(
                db,
                wp_app.id,
                DependencyCreate(
                    from_component_name="wordpress",
                    to_component_name="mariadb",
                    dependency_type="DEPENDS_ON",
                    confidence="CONFIGURATION_DERIVED",
                ),
                actor_id=actor.id,
            )
            print(f"[CREATED] Application wordpress-platform ({wp_app.id})")
        else:
            print(f"[SKIP] Application wordpress-platform already exists ({wp_app.id})")

        # Ensure signed active wordpress-contract-v2
        existing_wp_contract = (
            await db.execute(
                select(RecoveryContract)
                .options(selectinload(RecoveryContract.versions))
                .where(
                    RecoveryContract.application_id == wp_app.id,
                    RecoveryContract.name == "wordpress-live-v2",
                )
            )
        ).scalar_one_or_none()
        if (
            existing_wp_contract is not None
            and existing_wp_contract.active_version is not None
            and any(
                v.version_number == existing_wp_contract.active_version
                and v.approval_status == "approved"
                and v.raw_yaml.strip() == wp_yaml.strip()
                for v in existing_wp_contract.versions
            )
        ):
            active_ver = next(
                v
                for v in existing_wp_contract.versions
                if v.version_number == existing_wp_contract.active_version
            )
            wp_cv_id = active_ver.id
            print(f"[SKIP] wordpress-live-v2 v{active_ver.version_number} already signed & active")
        else:
            wp_cv_id = await _ensure_signed_contract(
                db,
                app_id=wp_app.id,
                contract_name="wordpress-live-v2",
                raw_yaml=wp_yaml,
                actor_id=actor.id,
                priv_pem=priv_pem,
            )

        wp_rps = await sync_recovery_points(db, wp_app.id, actor_id=actor.id)
        print(f"[SYNC] wordpress-platform recovery_points={len(wp_rps)}")
        wp_rp = next((r for r in wp_rps if r.backup_name == "wp-baseline-03"), wp_rps[0])
        await sync_source_secret_fingerprints(
            db,
            wp_app.id,
            SecretFingerprintSyncRequest(cluster_id="kind-recoverygate-source"),
            actor_id=actor.id,
        )
        await _capture_wp_pvc_baselines(
            db,
            app_id=wp_app.id,
            actor_id=actor.id,
            priv_pem=priv_pem,
            backup_name=wp_rp.backup_name,
        )

        # 2. Ensure gitea application has components, dependencies, live contract, and secrets
        gitea_app = (
            await db.execute(
                select(Application)
                .options(selectinload(Application.components))
                .where(Application.name == "gitea")
            )
        ).scalar_one_or_none()
        if gitea_app is not None:
            comp_names = {c.name for c in gitea_app.components}
            if "postgres" not in comp_names:
                db.add(
                    ApplicationComponent(
                        application_id=gitea_app.id,
                        name="postgres",
                        component_type="database",
                        criticality="critical",
                        namespace="gitea",
                        image_reference="bitnamilegacy/postgresql:17.6.0-debian-12-r4",
                    )
                )
            if "gitea" not in comp_names:
                db.add(
                    ApplicationComponent(
                        application_id=gitea_app.id,
                        name="gitea",
                        component_type="application",
                        criticality="high",
                        namespace="gitea",
                        image_reference="docker.gitea.com/gitea:1.27.0-rootless",
                    )
                )
            await db.flush()
            comp_ids = [c.id for c in gitea_app.components]
            existing_deps = (
                (
                    await db.execute(
                        select(ComponentDependency).where(
                            ComponentDependency.from_component_id.in_(comp_ids)
                        )
                    )
                )
                .scalars()
                .all()
                if comp_ids
                else []
            )
            if not existing_deps:
                await add_dependency_edge(
                    db,
                    gitea_app.id,
                    DependencyCreate(
                        from_component_name="gitea",
                        to_component_name="postgres",
                        dependency_type="DEPENDS_ON",
                        confidence="CONFIGURATION_DERIVED",
                    ),
                    actor_id=actor.id,
                )
            await _ensure_signed_contract(
                db,
                app_id=gitea_app.id,
                contract_name="gitea-live-full-v2",
                raw_yaml=GITEA_LIVE_CONTRACT_YAML,
                actor_id=actor.id,
                priv_pem=priv_pem,
            )
            await sync_recovery_points(db, gitea_app.id, actor_id=actor.id)
            await sync_source_secret_fingerprints(
                db,
                gitea_app.id,
                SecretFingerprintSyncRequest(cluster_id="kind-recoverygate-source"),
                actor_id=actor.id,
            )
            print(f"[SYNCED] gitea ({gitea_app.id}) components, contract, secrets, recovery points")

        if run_live_drill:
            drill = await enqueue_recovery_drill(
                db,
                DrillCreateRequest(
                    application_id=wp_app.id,
                    contract_version_id=wp_cv_id,
                    recovery_point_id=wp_rp.id,
                    idempotency_key=f"live-wp-verify-{uuid.uuid4().hex[:8]}",
                    timeout_seconds=600,
                    max_retries=0,
                    cleanup_after_drill=True,
                ),
                actor_id=actor.id,
                queue=get_drill_queue(),
            )
            drill_id = drill.id
            print(f"[ENQUEUED] Live RQ drill {drill_id} -> {drill.target_namespace}")
        else:
            drill_id = None

    if drill_id is not None:
        os.environ["RECOVERYGATE_WORDPRESS_TEST_USER"] = "wpadmin"
        wp_pw = _load_wp_test_password()
        if wp_pw:
            os.environ["RECOVERYGATE_WORDPRESS_TEST_PASSWORD"] = wp_pw
        worker = create_rq_worker()
        worker.work(burst=True)

        async with AsyncSessionLocal() as db:
            final_drill = await db.get(RecoveryDrill, drill_id)
            assert final_drill is not None
            print(
                f"[RQ_DRILL_RESULT] id={final_drill.id} status={final_drill.status} "
                f"decision={final_drill.decision} rto={final_drill.actual_rto_seconds}s "
                f"rpo={final_drill.actual_rpo_seconds}s "
                f"explanation={final_drill.decision_explanation}"
            )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Register live WordPress + Gitea workloads, baselines, and optional RQ drill"
    )
    parser.add_argument("--no-drill", action="store_true", help="Skip triggering live RQ drill")
    args = parser.parse_args()
    asyncio.run(register_and_verify(run_live_drill=not args.no_drill))


if __name__ == "__main__":
    main()
