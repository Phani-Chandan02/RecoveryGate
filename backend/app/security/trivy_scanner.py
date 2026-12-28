"""Trivy vulnerability scanner integration for recovered container images."""
from __future__ import annotations

import json
import os
import shutil
import subprocess  # noqa: S404  # nosec B404
from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.recovery.velero_provider import resolve_binary
from app.validation.base import ValidatorFinding

TrivyRunner = Callable[[list[str], int], subprocess.CompletedProcess[str]]


def _resolve_trivy_binary(binary: str) -> str | None:
    found = shutil.which(binary)
    if found:
        return found
    if Path(binary).name.lower() in {"trivy", "trivy.exe"}:
        local_appdata = Path(os.environ.get("LOCALAPPDATA", ""))
        fallbacks = [
            local_appdata
            / "Microsoft"
            / "WinGet"
            / "Packages"
            / "AquaSecurity.Trivy_Microsoft.Winget.Source_8wekyb3d8bbwe"
            / "trivy.exe",
            local_appdata / "Programs" / "trivy" / "trivy.exe",
        ]
        resolved = resolve_binary(binary, fallbacks)
        if Path(resolved).is_file():
            return resolved
    return None


def default_trivy_runner(cmd: list[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    """Execute Trivy CLI safely with shell=False."""
    return subprocess.run(  # nosec B603
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        shell=False,  # noqa: S603
        check=False,
    )


def scan_images_with_trivy(
    images: list[str],
    *,
    enabled: bool,
    max_allowed_critical_cves: int | None = None,
    trivy_binary: str | None = None,
    timeout_seconds: int | None = None,
    runner: TrivyRunner | None = None,
) -> ValidatorFinding:
    """Scan container images with Trivy and classify PASS / FAIL / UNKNOWN / ERROR cleanly."""
    evidence_ref = "trivy://images"
    if not enabled:
        return ValidatorFinding(
            category="security",
            validator_name="trivy_vulnerability_scan",
            outcome="SKIPPED_DISABLED",
            mandatory=False,
            evidence_ref=evidence_ref,
            explanation="trivy_scan is disabled in Recovery Contract.",
        )

    unique_images = sorted({img for img in images if img})
    if not unique_images:
        return ValidatorFinding(
            category="security",
            validator_name="trivy_vulnerability_scan",
            outcome="UNKNOWN",
            mandatory=True,
            failure_code="NO_IMAGES_FOR_TRIVY",
            evidence_ref=evidence_ref,
            explanation="No container images available to scan with Trivy.",
        )

    binary = trivy_binary or settings.TRIVY_BINARY
    resolved_bin = _resolve_trivy_binary(binary) if runner is None else binary
    if resolved_bin is None:
        return ValidatorFinding(
            category="security",
            validator_name="trivy_vulnerability_scan",
            outcome="UNKNOWN",
            mandatory=True,
            failure_code="TRIVY_BINARY_UNAVAILABLE",
            evidence_ref=evidence_ref,
            explanation=f"Trivy binary '{binary}' is not installed on the worker host.",
            findings={"images": unique_images, "binary": binary},
        )

    active_runner = runner or default_trivy_runner
    timeout = timeout_seconds or settings.TRIVY_TIMEOUT
    critical_limit = 0 if max_allowed_critical_cves is None else max_allowed_critical_cves

    per_image: list[dict[str, Any]] = []
    total_critical = 0
    total_high = 0

    for image in unique_images:
        cmd = [resolved_bin, "image", "--format", "json", "--quiet", image]
        try:
            proc = active_runner(cmd, timeout)
        except FileNotFoundError:
            return ValidatorFinding(
                category="security",
                validator_name="trivy_vulnerability_scan",
                outcome="UNKNOWN",
                mandatory=True,
                failure_code="TRIVY_BINARY_UNAVAILABLE",
                evidence_ref=evidence_ref,
                explanation=f"Trivy binary '{resolved_bin}' could not be found.",
                findings={"images": unique_images},
            )
        except subprocess.TimeoutExpired:
            return ValidatorFinding(
                category="security",
                validator_name="trivy_vulnerability_scan",
                outcome="ERROR",
                mandatory=True,
                failure_code="TRIVY_EXECUTION_ERROR",
                evidence_ref=evidence_ref,
                explanation=f"Trivy scan timed out after {timeout}s for '{image}'.",
                findings={"image": image},
            )

        if proc.returncode != 0:
            return ValidatorFinding(
                category="security",
                validator_name="trivy_vulnerability_scan",
                outcome="ERROR",
                mandatory=True,
                failure_code="TRIVY_EXECUTION_ERROR",
                evidence_ref=evidence_ref,
                explanation=(
                    f"Trivy exited {proc.returncode} scanning '{image}': "
                    f"{(proc.stderr or proc.stdout).strip()}"
                ),
                findings={"image": image, "returncode": proc.returncode},
            )

        try:
            report = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            return ValidatorFinding(
                category="security",
                validator_name="trivy_vulnerability_scan",
                outcome="ERROR",
                mandatory=True,
                failure_code="TRIVY_OUTPUT_PARSE_ERROR",
                evidence_ref=evidence_ref,
                explanation=f"Invalid JSON from Trivy for '{image}': {exc}",
            )

        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for target_result in report.get("Results") or []:
            for vuln in target_result.get("Vulnerabilities") or []:
                sev = str(vuln.get("Severity", "")).upper()
                if sev in counts:
                    counts[sev] += 1
        total_critical += counts["CRITICAL"]
        total_high += counts["HIGH"]
        per_image.append({"image": image, **counts})

    ok = total_critical <= critical_limit
    return ValidatorFinding(
        category="security",
        validator_name="trivy_vulnerability_scan",
        outcome="PASS" if ok else "FAIL",
        mandatory=True,
        failure_code=None if ok else "TRIVY_CRITICAL_CVES_EXCEEDED",
        evidence_ref=evidence_ref,
        explanation=(
            f"Trivy scanned {len(unique_images)} image(s): {total_critical} CRITICAL "
            f"(limit {critical_limit}), {total_high} HIGH."
        ),
        findings={
            "critical_limit": critical_limit,
            "total_critical": total_critical,
            "total_high": total_high,
            "per_image": per_image,
        },
    )
