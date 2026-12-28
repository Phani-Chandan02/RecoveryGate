import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { HardDrive, KeyRound, Network, ShieldCheck } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { applicationsApi, drillsApi, securityExtensionsApi } from "../services/apiClient";
import type { NetworkContainmentProbeResponse } from "../types/api";
import { GlassCard } from "../components/ui/GlassCard";
import { GlassButton } from "../components/ui/GlassButton";
import { StatusBadge } from "../components/ui/StatusBadge";
import { EmptyState, ErrorAlert, MetricStat, SkeletonPanel } from "../components/ui/StateViews";

export function RecoveryAssurancePage() {
  const { hasRole } = useAuth();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const canSecure = hasRole("admin", "security_engineer");
  const canOperate = hasRole("admin", "operator");

  const drillsQuery = useQuery({ queryKey: ["drills"], queryFn: () => drillsApi.list() });
  const appsQuery = useQuery({ queryKey: ["applications"], queryFn: applicationsApi.list });

  const [selectedDrillId, setSelectedDrillId] = useState(() => searchParams.get("drill") ?? "");
  const [selectedAppId, setSelectedAppId] = useState("");
  const [probeNs, setProbeNs] = useState("recovery-drill-nettest");
  const [probeResult, setProbeResult] = useState<NetworkContainmentProbeResponse | null>(null);
  const [sigKeyId, setSigKeyId] = useState("recoverygate-contract-v1");
  const [pvcSigB64, setPvcSigB64] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);

  useEffect(() => {
    if (!selectedDrillId && drillsQuery.data && drillsQuery.data.length > 0) {
      setSelectedDrillId(drillsQuery.data[0].id);
    }
  }, [drillsQuery.data, selectedDrillId]);

  useEffect(() => {
    if (!selectedAppId && appsQuery.data && appsQuery.data.length > 0) {
      setSelectedAppId(appsQuery.data[0].id);
    }
  }, [appsQuery.data, selectedAppId]);

  const drillResultsQuery = useQuery({
    queryKey: ["drill-results", selectedDrillId],
    queryFn: () => drillsApi.getResults(selectedDrillId),
    enabled: Boolean(selectedDrillId),
  });

  const pvcQuery = useQuery({
    queryKey: ["pvc-baselines", selectedAppId],
    queryFn: () => applicationsApi.listPvcBaselines(selectedAppId),
    enabled: Boolean(selectedAppId),
  });

  const secretQuery = useQuery({
    queryKey: ["secret-fingerprints", selectedAppId],
    queryFn: () => applicationsApi.listSecretFingerprints(selectedAppId),
    enabled: Boolean(selectedAppId),
  });

  const probeMutation = useMutation({
    mutationFn: () =>
      applicationsApi.probeNetworkContainment(selectedAppId, {
        target_namespace: probeNs.trim(),
        allowed_cni: ["calico", "cilium"],
        positive_controls_required: true,
      }),
    onSuccess: (res) => {
      setErr(null);
      setProbeResult(res);
    },
    onError: (e) => setErr(e),
  });

  const approvePvc = async (baselineId: string) => {
    setErr(null);
    setMsg(null);
    try {
      const updated = await securityExtensionsApi.approvePvcBaseline(baselineId, {
        signer_key_id: sigKeyId.trim(),
        signature_b64: pvcSigB64.trim(),
      });
      setMsg(`Approved PVC Merkle baseline v${updated.version} for '${updated.pvc_name}'.`);
      setPvcSigB64("");
      await queryClient.invalidateQueries({ queryKey: ["pvc-baselines", selectedAppId] });
    } catch (e) {
      setErr(e);
    }
  };

  const approveRotation = async (fpId: string, secretName: string) => {
    setErr(null);
    setMsg(null);
    try {
      await securityExtensionsApi.approveSecretRotation(
        fpId,
        "Authorized Secret rotation approved from Recovery Assurance console"
      );
      setMsg(`Approved rotation state for Secret '${secretName}'.`);
      await queryClient.invalidateQueries({ queryKey: ["secret-fingerprints", selectedAppId] });
    } catch (e) {
      setErr(e);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-white">
            Recovery Assurance &amp; Security Forensics
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Core functional validators, PVC Merkle integrity, keyed-HMAC Secret lineage, and positive-controlled network probes.
          </p>
        </div>

        <div className="flex flex-wrap gap-2.5">
          {(drillsQuery.data?.length ?? 0) > 0 && (
            <select
              aria-label="Select drill"
              value={selectedDrillId}
              onChange={(e) => {
                setSelectedDrillId(e.target.value);
                setSearchParams({ drill: e.target.value });
              }}
              className="rg-focus-ring rounded-xl bg-slate-900/80 border border-slate-700 px-3 py-2 text-xs font-mono-tech text-slate-100"
            >
              {drillsQuery.data?.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.target_namespace} ({d.decision ?? d.status})
                </option>
              ))}
            </select>
          )}
          {(appsQuery.data?.length ?? 0) > 0 && (
            <select
              aria-label="Select application for Part X inspection"
              value={selectedAppId}
              onChange={(e) => setSelectedAppId(e.target.value)}
              className="rg-focus-ring rounded-xl bg-slate-900/80 border border-slate-700 px-3 py-2 text-xs text-slate-100"
            >
              {appsQuery.data?.map((a) => (
                <option key={a.id} value={a.id}>
                  App: {a.name}
                </option>
              ))}
            </select>
          )}
        </div>
      </div>

      {msg && (
        <div className="rg-confirm-pulse rounded-xl bg-emerald-500/15 border border-emerald-400/35 px-4 py-3 text-sm text-emerald-100">
          {msg}
        </div>
      )}
      {err !== null && <ErrorAlert error={err} context="Assurance Check" />}

      {/* Drill Assurance Results */}
      <GlassCard
        variant="elevated"
        title="Drill Validation Breakdown"
        subtitle="Mandatory failures trigger REJECT; missing evidence, UNKNOWN, or ERROR triggers MANUAL_REVIEW"
        action={
          drillResultsQuery.data ? (
            <StatusBadge
              status={drillResultsQuery.data.drill.decision ?? drillResultsQuery.data.drill.status}
              size="md"
            />
          ) : undefined
        }
      >
        {!selectedDrillId ? (
          <EmptyState
            title="No drills available to inspect"
            description="Run a recovery drill in Recovery Drills to examine per-check PASS / FAIL / UNKNOWN / ERROR telemetry."
          />
        ) : drillResultsQuery.isLoading ? (
          <SkeletonPanel rows={4} />
        ) : drillResultsQuery.isError ? (
          <ErrorAlert error={drillResultsQuery.error} context="Drill Results" />
        ) : drillResultsQuery.data ? (
          <div className="space-y-4">
            {drillResultsQuery.data.metrics && (
              <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
                <MetricStat
                  label="Total RTO"
                  value={
                    drillResultsQuery.data.metrics.total_rto_seconds !== null
                      ? `${drillResultsQuery.data.metrics.total_rto_seconds}s`
                      : "—"
                  }
                />
                <MetricStat
                  label="Measured RPO"
                  value={
                    drillResultsQuery.data.metrics.rpo_seconds !== null
                      ? `${drillResultsQuery.data.metrics.rpo_seconds}s`
                      : "—"
                  }
                />
                <MetricStat
                  label="Restore Time"
                  value={
                    drillResultsQuery.data.metrics.restore_duration_seconds !== null
                      ? `${drillResultsQuery.data.metrics.restore_duration_seconds}s`
                      : "—"
                  }
                />
                <MetricStat
                  label="PVC Merkle Scan"
                  value={
                    drillResultsQuery.data.metrics.pvc_scan_duration_seconds !== null
                      ? `${drillResultsQuery.data.metrics.pvc_scan_duration_seconds}s`
                      : "—"
                  }
                />
                <MetricStat
                  label="Network Probe"
                  value={
                    drillResultsQuery.data.metrics.network_probe_duration_seconds !== null
                      ? `${drillResultsQuery.data.metrics.network_probe_duration_seconds}s`
                      : "—"
                  }
                />
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {drillResultsQuery.data.validations.map((val) => (
                <div
                  key={val.id}
                  className="rounded-xl bg-slate-950/55 border border-slate-800/80 p-3.5 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono-tech text-xs font-semibold text-white">
                      {val.category} / {val.validator_name}
                    </span>
                    <StatusBadge status={val.outcome} />
                  </div>
                  {val.failure_code && (
                    <p className="font-mono-tech text-[11px] text-rose-300">
                      code: {val.failure_code}
                    </p>
                  )}
                  <p className="font-mono-tech text-[11px] text-slate-400 truncate">
                    evidence: {val.evidence_ref}
                  </p>
                </div>
              ))}
            </div>
          </div>
        ) : null}
      </GlassCard>

      {/* Part X Workspaces */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <GlassCard
          title="PVC Forensics & Merkle Baselines"
          subtitle="Read-only unprivileged PVC inspection snapshots with detached Ed25519 approval"
          action={<HardDrive className="h-4 w-4 text-teal-300" />}
        >
          {pvcQuery.isLoading ? (
            <SkeletonPanel rows={3} />
          ) : (pvcQuery.data?.length ?? 0) === 0 ? (
            <EmptyState
              title="No PVC baselines recorded"
              description="Capture a PVC Merkle baseline from Application Inventory to enable dwell-time integrity checks."
            />
          ) : (
            <div className="space-y-3">
              {pvcQuery.data?.map((bl) => (
                <div key={bl.id} className="rounded-xl bg-slate-950/50 p-3.5 space-y-2 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-tech font-semibold text-slate-100">
                      {bl.pvc_name} (v{bl.version})
                    </span>
                    <StatusBadge status={bl.approval_status} />
                  </div>
                  <p className="font-mono-tech text-[11px] text-teal-300 break-all">
                    merkle_root: {bl.merkle_root}
                  </p>
                  {canSecure && bl.approval_status !== "approved" && (
                    <GlassButton
                      size="sm"
                      variant="primary"
                      disabled={!pvcSigB64.trim()}
                      onClick={() => void approvePvc(bl.id)}
                    >
                      Attach Signature &amp; Approve
                    </GlassButton>
                  )}
                </div>
              ))}
              {canSecure && (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-2">
                  <input
                    value={sigKeyId}
                    onChange={(e) => setSigKeyId(e.target.value)}
                    placeholder="signer_key_id"
                    className="rg-focus-ring rounded-xl bg-slate-950/70 border border-slate-700 px-3 py-2 text-xs font-mono-tech text-slate-100"
                  />
                  <input
                    value={pvcSigB64}
                    onChange={(e) => setPvcSigB64(e.target.value)}
                    placeholder="Base64 Ed25519 signature over manifest_hash"
                    className="rg-focus-ring sm:col-span-2 rounded-xl bg-slate-950/70 border border-slate-700 px-3 py-2 text-xs font-mono-tech text-slate-100"
                  />
                </div>
              )}
            </div>
          )}
        </GlassCard>

        <GlassCard
          title="Secret HMAC Lineage (Zero-Plaintext)"
          subtitle="Keyed HMAC-SHA256 digests verified strictly in memory; plaintext Secrets never stored"
          action={<KeyRound className="h-4 w-4 text-amber-300" />}
        >
          {secretQuery.isLoading ? (
            <SkeletonPanel rows={3} />
          ) : (secretQuery.data?.length ?? 0) === 0 ? (
            <EmptyState
              title="No Secret fingerprints collected"
              description="Click 'Sync Secret HMACs' in Application Inventory to compute keyed HMAC fingerprints safely."
            />
          ) : (
            <div className="space-y-2.5">
              {secretQuery.data?.map((fp) => (
                <div key={fp.id} className="rounded-xl bg-slate-950/50 p-3.5 space-y-1.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-tech font-semibold text-white">
                      {fp.namespace}/{fp.secret_name}
                    </span>
                    <StatusBadge status={fp.rotation_status} />
                  </div>
                  <p className="font-mono-tech text-[11px] text-slate-400 break-all">
                    {fp.fingerprint_hmac}
                  </p>
                  <p className="text-[11px] text-slate-400">
                    Keys present: {fp.key_names.join(", ") || "none"}
                  </p>
                  {canSecure && fp.rotation_status !== "rotation_approved" && (
                    <GlassButton
                      size="sm"
                      icon={<ShieldCheck className="h-3.5 w-3.5" />}
                      onClick={() => void approveRotation(fp.id, fp.secret_name)}
                    >
                      Approve Authorized Rotation
                    </GlassButton>
                  )}
                </div>
              ))}
            </div>
          )}
        </GlassCard>
      </div>

      {/* Live Network Containment Probe Panel */}
      <GlassCard
        title="Active Network Containment Probes (A–D)"
        subtitle="Verifies CNI capability + positive controls across lateral, egress, Kubernetes API SSAR, and unauthorized DNS sinks"
        action={
          canOperate && selectedAppId ? (
            <div className="flex flex-wrap items-center gap-2">
              <input
                aria-label="Target recovery namespace"
                value={probeNs}
                onChange={(e) => setProbeNs(e.target.value)}
                className="rg-focus-ring rounded-xl bg-slate-950/70 border border-slate-700 px-3 py-1.5 text-xs font-mono-tech text-slate-100"
              />
              <GlassButton
                size="sm"
                variant="primary"
                icon={<Network className="h-3.5 w-3.5" />}
                isLoading={probeMutation.isPending}
                onClick={() => probeMutation.mutate()}
              >
                Run Containment Probe
              </GlassButton>
            </div>
          ) : undefined
        }
      >
        {!probeResult ? (
          <EmptyState
            title="Run a live network containment probe"
            description="Requires a running disposable recovery cluster namespace starting with 'recovery-drill-'."
          />
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <StatusBadge status={probeResult.outcome} size="md" />
              <span className="font-mono-tech text-xs text-slate-300">
                CNI: {probeResult.cni.cni_name} ({probeResult.cni.cni_version ?? "unknown"}) &middot;{" "}
                {probeResult.duration_seconds}s
              </span>
            </div>
            <p className="text-xs text-slate-300">{probeResult.explanation}</p>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {probeResult.probes.map((p) => (
                <div key={p.probe_id} className="rounded-xl bg-slate-950/55 p-3.5 space-y-1.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-white">
                      Probe {p.probe_id}: {p.name}
                    </span>
                    <StatusBadge status={p.outcome} />
                  </div>
                  <p className="text-slate-400">{p.explanation}</p>
                  <p className="font-mono-tech text-[11px] text-teal-300">
                    positive_control_passed: {String(p.positive_control_passed)}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}
      </GlassCard>
    </div>
  );
}
