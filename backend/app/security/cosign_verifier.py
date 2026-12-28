"""Cosign container image signature verification validator."""
from __future__ import annotations

import os
import shutil
import subprocess  # noqa: S404  # nosec B404
from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.recovery.velero_provider import resolve_binary, resolve_repo_path
from app.validation.base import ValidatorFinding

CosignRunner = Callable[[list[str], int], subprocess.CompletedProcess[str]]


def _resolve_cosign_binary(binary: str) -> str | None:
    found = shutil.which(binary)
    if found:
        return found
    if Path(binary).name.lower() in {"cosign", "cosign.exe", "cosign-windows-amd64"}:
        local_appdata = Path(os.environ.get("LOCALAPPDATA", ""))
        pkg_dir = (
            local_appdata
            / "Microsoft"
            / "WinGet"
            / "Packages"
            / "Sigstore.Cosign_Microsoft.Winget.Source_8wekyb3d8bbwe"
        )
        fallbacks = [
            pkg_dir / "cosign.exe",
            pkg_dir / "cosign-windows-amd64.exe",
            local_appdata / "Programs" / "cosign" / "cosign.exe",
        ]
        resolved = resolve_binary(binary, fallbacks)
        if Path(resolved).is_file():
            return resolved
    return None


def default_cosign_runner(cmd: list[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    """Execute Cosign CLI safely without shell interpolation."""
    return subprocess.run(  # nosec B603
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        shell=False,  # noqa: S603
        check=False,
    )


def verify_images_with_cosign(
    image_refs: list[str],
    *,
    enabled: bool,
    public_key_path: str | None = None,
    certificate_identity_regexp: str | None = None,
    certificate_oidc_issuer: str | None = None,
    cosign_binary: str | None = None,
    timeout_seconds: int = 60,
    runner: CosignRunner | None = None,
) -> ValidatorFinding:
    """Verify container image signatures using Cosign when configured in Recovery Contract."""
    evidence_ref = "cosign://images"
    if not enabled:
        return ValidatorFinding(
            category="security",
            validator_name="cosign_signature_verify",
            outcome="SKIPPED_DISABLED",
            mandatory=False,
            evidence_ref=evidence_ref,
            explanation="cosign_verify is disabled in Recovery Contract.",
        )

    unique_refs = sorted({ref for ref in image_refs if ref})
    if not unique_refs:
        return ValidatorFinding(
            category="security",
            validator_name="cosign_signature_verify",
            outcome="UNKNOWN",
            mandatory=True,
            failure_code="NO_IMAGES_FOR_COSIGN",
            evidence_ref=evidence_ref,
            explanation="cosign_verify enabled, but no container image digests were collected.",
        )

    binary = cosign_binary or settings.COSIGN_BINARY
    resolved_bin = _resolve_cosign_binary(binary) if runner is None else binary
    if resolved_bin is None:
        return ValidatorFinding(
            category="security",
            validator_name="cosign_signature_verify",
            outcome="UNKNOWN",
            mandatory=True,
            failure_code="COSIGN_BINARY_UNAVAILABLE",
            evidence_ref=evidence_ref,
            explanation=f"Cosign binary '{binary}' is not installed on the worker host.",
            findings={"images": unique_refs, "binary": binary},
        )

    resolved_key: str | None = None
    if public_key_path:
        candidate = Path(resolve_repo_path(public_key_path))
        if not candidate.is_file():
            return ValidatorFinding(
                category="security",
                validator_name="cosign_signature_verify",
                outcome="UNKNOWN",
                mandatory=True,
                failure_code="COSIGN_PUBLIC_KEY_UNAVAILABLE",
                evidence_ref=evidence_ref,
                explanation=f"Configured Cosign public key '{public_key_path}' was not found.",
            )
        resolved_key = str(candidate)
    elif not (certificate_identity_regexp and certificate_oidc_issuer):
        return ValidatorFinding(
            category="security",
            validator_name="cosign_signature_verify",
            outcome="UNKNOWN",
            mandatory=True,
            failure_code="COSIGN_POLICY_KEY_UNAVAILABLE",
            evidence_ref=evidence_ref,
            explanation="Neither a Cosign public key nor OIDC identity/issuer is configured.",
        )

    active_runner = runner or default_cosign_runner
    results: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []

    for image_ref in unique_refs:
        cmd = [resolved_bin, "verify"]
        if resolved_key is not None:
            cmd.extend(["--key", resolved_key])
        else:
            cmd.extend(
                [
                    "--certificate-identity-regexp",
                    str(certificate_identity_regexp),
                    "--certificate-oidc-issuer",
                    str(certificate_oidc_issuer),
                ]
            )
        cmd.append(image_ref)

        try:
            proc = active_runner(cmd, timeout_seconds)
        except FileNotFoundError:
            return ValidatorFinding(
                category="security",
                validator_name="cosign_signature_verify",
                outcome="UNKNOWN",
                mandatory=True,
                failure_code="COSIGN_BINARY_UNAVAILABLE",
                evidence_ref=evidence_ref,
                explanation=f"Cosign binary '{resolved_bin}' could not be found.",
            )
        except subprocess.TimeoutExpired:
            return ValidatorFinding(
                category="security",
                validator_name="cosign_signature_verify",
                outcome="ERROR",
                mandatory=True,
                failure_code="COSIGN_EXECUTION_ERROR",
                evidence_ref=evidence_ref,
                explanation=f"Cosign timed out verifying '{image_ref}'.",
            )

        err_text = (proc.stderr or proc.stdout or "").strip()
        if proc.returncode == 0:
            results.append({"image": image_ref, "verified": True})
        else:
            lowered = err_text.lower()
            is_sig_fail = any(
                hint in lowered
                for hint in ("no matching signatures", "signature", "verify", "unauthorized")
            )
            if not is_sig_fail and any(
                err_hint in lowered for err_hint in ("dial tcp", "timeout", "connection refused")
            ):
                return ValidatorFinding(
                    category="security",
                    validator_name="cosign_signature_verify",
                    outcome="ERROR",
                    mandatory=True,
                    failure_code="COSIGN_EXECUTION_ERROR",
                    evidence_ref=evidence_ref,
                    explanation=f"Cosign registry error for '{image_ref}': {err_text}",
                )
            failed.append({"image": image_ref, "error": err_text})
            results.append({"image": image_ref, "verified": False, "error": err_text})

    if failed:
        return ValidatorFinding(
            category="security",
            validator_name="cosign_signature_verify",
            outcome="FAIL",
            mandatory=True,
            failure_code="COSIGN_VERIFICATION_FAILED",
            evidence_ref=evidence_ref,
            explanation=f"Cosign verification failed for {len(failed)} image(s).",
            findings={"results": results, "failed": failed},
        )

    return ValidatorFinding(
        category="security",
        validator_name="cosign_signature_verify",
        outcome="PASS",
        mandatory=True,
        evidence_ref=evidence_ref,
        explanation=f"Cosign verified signatures for {len(results)} image(s).",
        findings={"results": results},
    )
