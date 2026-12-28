import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, FileCode2, KeyRound, ShieldAlert } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { applicationsApi, contractsApi } from "../services/apiClient";
import type { ContractCanonicalResponse, ContractValidateResponse } from "../types/api";
import { GlassCard } from "../components/ui/GlassCard";
import { GlassButton } from "../components/ui/GlassButton";
import { StatusBadge } from "../components/ui/StatusBadge";
import { ConfirmActionDialog } from "../components/ui/ConfirmActionDialog";
import { EmptyState, ErrorAlert, SkeletonPanel } from "../components/ui/StateViews";

const SAMPLE_V2_CONTRACT = `contract_version: "2.0"
application:
  name: "gitea"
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
    criticality: "high"
    depends_on: ["postgres"]
security:
  approved_image_required: true
  enforce_non_root: true
  require_network_policy: true
  trivy_scan: false
  cosign_verify: false
`;

export function ContractStudioPage() {
  const { hasRole } = useAuth();
  const queryClient = useQueryClient();
  const canEdit = hasRole("admin", "security_engineer");

  const appsQuery = useQuery({ queryKey: ["applications"], queryFn: applicationsApi.list });
  const contractsQuery = useQuery({ queryKey: ["contracts"], queryFn: contractsApi.list });

  const [selectedAppId, setSelectedAppId] = useState("");
  const [contractName, setContractName] = useState("gitea-recovery-contract");
  const [yamlText, setYamlText] = useState(SAMPLE_V2_CONTRACT);
  const [validationResult, setValidationResult] = useState<ContractValidateResponse | null>(null);
  const [canonicalInfo, setCanonicalInfo] = useState<ContractCanonicalResponse | null>(null);
  const [signerKeyId, setSignerKeyId] = useState("recoverygate-contract-v1");
  const [signatureB64, setSignatureB64] = useState("");
  const [revokeTarget, setRevokeTarget] = useState<{ id: string; ver: number } | null>(null);
  const [opMsg, setOpMsg] = useState<string | null>(null);
  const [opErr, setOpErr] = useState<unknown>(null);

  useEffect(() => {
    if (!selectedAppId && appsQuery.data && appsQuery.data.length > 0) {
      setSelectedAppId(appsQuery.data[0].id);
    }
  }, [appsQuery.data, selectedAppId]);

  const validateMutation = useMutation({
    mutationFn: () => contractsApi.validateYaml(yamlText),
    onSuccess: (res) => {
      setOpErr(null);
      setValidationResult(res);
    },
    onError: (err) => setOpErr(err),
  });

  const saveMutation = useMutation({
    mutationFn: () =>
      contractsApi.createVersion({
        application_id: selectedAppId,
        name: contractName.trim(),
        raw_yaml: yamlText,
      }),
    onSuccess: async (saved) => {
      setOpErr(null);
      setOpMsg(`Saved contract '${saved.name}' cleanly (versions: ${saved.versions.length}).`);
      await queryClient.invalidateQueries({ queryKey: ["contracts"] });
      await queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (err) => setOpErr(err),
  });

  const handleExportCanonical = async (contractId: string, versionNumber: number) => {
    setOpErr(null);
    try {
      const payload = await contractsApi.getCanonical(contractId, versionNumber);
      setCanonicalInfo(payload);
    } catch (err) {
      setOpErr(err);
    }
  };

  const handleApprove = async (contractId: string, versionNumber: number) => {
    setOpErr(null);
    setOpMsg(null);
    try {
      const updated = await contractsApi.approveVersion(contractId, versionNumber, {
        signer_key_id: signerKeyId.trim(),
        signature_b64: signatureB64.trim(),
      });
      setOpMsg(
        `Version v${updated.version_number} approved with Ed25519 key '${updated.signer_key_id ?? ""}'.`
      );
      setSignatureB64("");
      await queryClient.invalidateQueries({ queryKey: ["contracts"] });
      await queryClient.invalidateQueries({ queryKey: ["overview"] });
    } catch (err) {
      setOpErr(err);
    }
  };

  const handleRevokeConfirmed = async () => {
    if (!revokeTarget) return;
    setOpErr(null);
    try {
      await contractsApi.revokeVersion(
        revokeTarget.id,
        revokeTarget.ver,
        "Revoked from Recovery Contract Studio"
      );
      setOpMsg(`Revoked contract version v${revokeTarget.ver}.`);
      setRevokeTarget(null);
      await queryClient.invalidateQueries({ queryKey: ["contracts"] });
    } catch (err) {
      setRevokeTarget(null);
      setOpErr(err);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold tracking-tight text-white">Recovery Contract Studio</h2>
        <p className="text-sm text-slate-400 mt-1">
          Author, validate, version, and attach detached Ed25519 approval signatures.
        </p>
      </div>

      {opMsg && (
        <div className="rg-confirm-pulse rounded-xl bg-emerald-500/15 border border-emerald-400/35 px-4 py-3 text-sm text-emerald-100">
          {opMsg}
        </div>
      )}
      {opErr !== null && <ErrorAlert error={opErr} context="Recovery Contract" />}

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <GlassCard
          title="YAML Contract Editor"
          subtitle="Pydantic & JSON Schema gate execution before saving"
          variant="elevated"
        >
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-300 mb-1">Application</label>
                <select
                  value={selectedAppId}
                  onChange={(e) => setSelectedAppId(e.target.value)}
                  className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
                >
                  {appsQuery.data?.map((app) => (
                    <option key={app.id} value={app.id}>
                      {app.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Contract Name</label>
                <input
                  value={contractName}
                  onChange={(e) => setContractName(e.target.value)}
                  className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
                />
              </div>
            </div>

            <textarea
              aria-label="Recovery Contract YAML"
              rows={13}
              value={yamlText}
              onChange={(e) => setYamlText(e.target.value)}
              className="rg-focus-ring w-full rounded-xl bg-slate-950/80 border border-slate-700/80 p-3.5 text-xs font-mono-tech text-slate-100 leading-relaxed"
            />

            <div className="flex flex-wrap gap-2.5">
              <GlassButton
                icon={<FileCode2 className="h-4 w-4" />}
                isLoading={validateMutation.isPending}
                onClick={() => validateMutation.mutate()}
              >
                Validate YAML (Dry-Run)
              </GlassButton>
              {canEdit && selectedAppId && (
                <GlassButton
                  variant="primary"
                  icon={<CheckCircle2 className="h-4 w-4" />}
                  isLoading={saveMutation.isPending}
                  onClick={() => saveMutation.mutate()}
                >
                  Save New Version
                </GlassButton>
              )}
            </div>
          </div>
        </GlassCard>

        <GlassCard
          title="Validation Diagnostics & Check Plan"
          subtitle="Live schema, dependency cycle, and SLA output from backend contract engine"
        >
          {!validationResult ? (
            <EmptyState
              title="Run YAML validation to inspect planned checks"
              description="Click 'Validate YAML (Dry-Run)' to inspect canonical SHA-256 digest, dependency order, and enabled checks."
            />
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <StatusBadge status={validationResult.valid ? "PASS" : "FAIL"} size="md" />
                {validationResult.content_hash && (
                  <span className="font-mono-tech text-xs text-slate-300 break-all">
                    {validationResult.content_hash}
                  </span>
                )}
              </div>

              {validationResult.errors.length > 0 && (
                <div className="space-y-2">
                  {validationResult.errors.map((err, i) => (
                    <div
                      key={i}
                      className="rounded-xl bg-rose-500/15 border border-rose-400/35 p-3 text-xs text-rose-100"
                    >
                      <span className="font-mono-tech font-semibold">{err.field_path}:</span>{" "}
                      {err.message}
                    </div>
                  ))}
                </div>
              )}

              {validationResult.recovery_order.length > 0 && (
                <div>
                  <p className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                    Derived Recovery Order
                  </p>
                  <p className="font-mono-tech text-xs text-teal-200">
                    {validationResult.recovery_order.join(" → ")}
                  </p>
                </div>
              )}

              {validationResult.planned_checks.length > 0 && (
                <div className="max-h-56 overflow-y-auto space-y-1.5 pr-1">
                  {validationResult.planned_checks.map((chk) => (
                    <div
                      key={`${chk.category}:${chk.check_name}`}
                      className="flex items-center justify-between gap-2 rounded-lg bg-slate-950/50 px-3 py-2 text-xs"
                    >
                      <span className="font-mono-tech text-slate-200">
                        {chk.category} / {chk.check_name}
                      </span>
                      <StatusBadge
                        status={chk.enabled ? (chk.mandatory ? "PASS" : "QUEUED") : "SKIPPED_DISABLED"}
                      />
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </GlassCard>
      </div>

      {/* Stored contracts & offline Ed25519 signature approval */}
      <GlassCard title="Stored Contracts & Version History" subtitle="Immutable versions & Ed25519 attestation">
        {contractsQuery.isLoading ? (
          <SkeletonPanel rows={3} />
        ) : contractsQuery.isError ? (
          <ErrorAlert error={contractsQuery.error} context="Load Contracts" />
        ) : (contractsQuery.data?.length ?? 0) === 0 ? (
          <EmptyState
            title="No Recovery Contracts stored yet"
            description="Validate and save a Recovery Contract above to build versioned recovery assurance policy."
          />
        ) : (
          <div className="space-y-4">
            {contractsQuery.data?.map((contract) => (
              <div
                key={contract.id}
                className="rounded-xl bg-slate-950/45 border border-slate-800/80 p-4 space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-semibold text-white">{contract.name}</h3>
                    <p className="font-mono-tech text-xs text-slate-400">
                      ID: {contract.id} · Active: {contract.active_version ? `v${contract.active_version}` : "none"}
                    </p>
                  </div>
                  <StatusBadge status={contract.status} />
                </div>

                <div className="space-y-2">
                  {contract.versions.map((ver) => (
                    <div
                      key={ver.id}
                      className="rounded-xl bg-slate-900/60 p-3 flex flex-wrap items-center justify-between gap-3 text-xs"
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono-tech font-bold text-slate-100">
                            v{ver.version_number}
                          </span>
                          <StatusBadge
                            status={ver.is_revoked ? "REVOKED" : ver.approval_status}
                          />
                          {ver.signer_key_id && (
                            <span className="font-mono-tech text-teal-300">
                              key:{ver.signer_key_id}
                            </span>
                          )}
                        </div>
                        <p className="font-mono-tech text-[11px] text-slate-400 truncate">
                          hash: {ver.content_hash}
                        </p>
                      </div>

                      {canEdit && !ver.is_revoked && (
                        <div className="flex flex-wrap items-center gap-2">
                          <GlassButton
                            size="sm"
                            icon={<KeyRound className="h-3.5 w-3.5" />}
                            onClick={() => void handleExportCanonical(contract.id, ver.version_number)}
                          >
                            Canonical Payload
                          </GlassButton>
                          {ver.approval_status !== "approved" && (
                            <GlassButton
                              size="sm"
                              variant="primary"
                              disabled={!signatureB64.trim()}
                              onClick={() => void handleApprove(contract.id, ver.version_number)}
                            >
                              Attach Ed25519 Sig
                            </GlassButton>
                          )}
                          <GlassButton
                            size="sm"
                            variant="danger"
                            icon={<ShieldAlert className="h-3.5 w-3.5" />}
                            onClick={() =>
                              setRevokeTarget({ id: contract.id, ver: ver.version_number })
                            }
                          >
                            Revoke
                          </GlassButton>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            ))}

            {canEdit && (
              <div className="rounded-xl bg-slate-900/60 border border-slate-800 p-4 space-y-3">
                <p className="text-xs font-semibold text-slate-200">
                  Offline Ed25519 Approval Inputs (used when clicking &ldquo;Attach Ed25519 Sig&rdquo;)
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <input
                    value={signerKeyId}
                    onChange={(e) => setSignerKeyId(e.target.value)}
                    placeholder="signer_key_id"
                    className="rg-focus-ring rounded-xl bg-slate-950/70 border border-slate-700 px-3 py-2 text-xs font-mono-tech text-slate-100"
                  />
                  <input
                    value={signatureB64}
                    onChange={(e) => setSignatureB64(e.target.value)}
                    placeholder="Paste base64 detached Ed25519 signature over canonical bytes"
                    className="rg-focus-ring sm:col-span-2 rounded-xl bg-slate-950/70 border border-slate-700 px-3 py-2 text-xs font-mono-tech text-slate-100"
                  />
                </div>
                {canonicalInfo && (
                  <div className="rounded-xl bg-slate-950/80 p-3 text-[11px] font-mono-tech text-slate-300 space-y-1">
                    <p className="text-teal-300">
                      Canonical v{canonicalInfo.version_number} SHA-256: {canonicalInfo.content_hash}
                    </p>
                    <pre className="max-h-28 overflow-y-auto whitespace-pre-wrap break-all">
                      {canonicalInfo.canonical_payload_utf8}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </GlassCard>

      <ConfirmActionDialog
        open={Boolean(revokeTarget)}
        title="Revoke Recovery Contract Version?"
        description="Revoking this version prevents any new drill from using it until a newly signed version is approved."
        confirmLabel="Revoke Version"
        requireHold
        onConfirm={handleRevokeConfirmed}
        onCancel={() => setRevokeTarget(null)}
      />
    </div>
  );
}
