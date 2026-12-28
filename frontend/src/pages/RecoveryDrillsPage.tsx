import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Play, StopCircle } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import {
  applicationsApi,
  contractsApi,
  drillsApi,
  recoveryPointsApi,
} from "../services/apiClient";
import type { DrillResponse } from "../types/api";
import { GlassCard } from "../components/ui/GlassCard";
import { GlassButton } from "../components/ui/GlassButton";
import { StatusBadge } from "../components/ui/StatusBadge";
import { ConfirmActionDialog } from "../components/ui/ConfirmActionDialog";
import { DataTable, type ColumnDef } from "../components/ui/DataTable";
import { EmptyState, ErrorAlert, SkeletonPanel } from "../components/ui/StateViews";

export function RecoveryDrillsPage() {
  const { hasRole } = useAuth();
  const queryClient = useQueryClient();
  const canOperate = hasRole("admin", "operator");

  const appsQuery = useQuery({ queryKey: ["applications"], queryFn: applicationsApi.list });
  const contractsQuery = useQuery({ queryKey: ["contracts"], queryFn: contractsApi.list });
  const rpsQuery = useQuery({
    queryKey: ["recovery-points"],
    queryFn: () => recoveryPointsApi.list(),
  });
  const drillsQuery = useQuery({
    queryKey: ["drills"],
    queryFn: () => drillsApi.list(),
    refetchInterval: 8_000,
  });

  const [appId, setAppId] = useState("");
  const [contractVersionId, setContractVersionId] = useState("");
  const [rpId, setRpId] = useState("");
  const [timeoutSec, setTimeoutSec] = useState(600);
  const [cleanupAfter, setCleanupAfter] = useState(true);
  const [selectedDrill, setSelectedDrill] = useState<DrillResponse | null>(null);
  const [cancelTarget, setCancelTarget] = useState<DrillResponse | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);

  useEffect(() => {
    if (!appId && appsQuery.data && appsQuery.data.length > 0) {
      setAppId(appsQuery.data[0].id);
    }
  }, [appsQuery.data, appId]);

  const matchingVersions = (contractsQuery.data ?? [])
    .filter((c) => !appId || c.application_id === appId)
    .flatMap((c) =>
      c.versions.map((v) => ({
        id: v.id,
        label: `${c.name} v${v.version_number} (${v.is_revoked ? "REVOKED" : v.approval_status})`,
      }))
    );

  const matchingRps = (rpsQuery.data ?? []).filter((r) => !appId || r.application_id === appId);

  useEffect(() => {
    if (matchingVersions.length > 0 && !matchingVersions.some((v) => v.id === contractVersionId)) {
      setContractVersionId(matchingVersions[0].id);
    }
  }, [matchingVersions, contractVersionId]);

  useEffect(() => {
    if (matchingRps.length > 0 && !matchingRps.some((r) => r.id === rpId)) {
      setRpId(matchingRps[0].id);
    }
  }, [matchingRps, rpId]);

  const launchMutation = useMutation({
    mutationFn: drillsApi.create,
    onSuccess: async (drill) => {
      setErr(null);
      setMsg(
        `Queued isolated drill '${drill.id}' targeting disposable namespace '${drill.target_namespace}'.`
      );
      setSelectedDrill(drill);
      await queryClient.invalidateQueries({ queryKey: ["drills"] });
      await queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setErr(e),
  });

  const cancelMutation = useMutation({
    mutationFn: (drillId: string) => drillsApi.cancel(drillId),
    onSuccess: async (d) => {
      setCancelTarget(null);
      setMsg(`Drill '${d.id}' cancellation requested.`);
      await queryClient.invalidateQueries({ queryKey: ["drills"] });
    },
    onError: (e) => {
      setCancelTarget(null);
      setErr(e);
    },
  });

  const handleLaunch = (e: FormEvent) => {
    e.preventDefault();
    if (!appId || !contractVersionId || !rpId) return;
    launchMutation.mutate({
      application_id: appId,
      contract_version_id: contractVersionId,
      recovery_point_id: rpId,
      timeout_seconds: timeoutSec,
      cleanup_after_drill: cleanupAfter,
    });
  };

  const appNameMap = new Map((appsQuery.data ?? []).map((a) => [a.id, a.name]));

  const cols: Array<ColumnDef<DrillResponse>> = [
    {
      key: "ns",
      header: "Target Namespace / App",
      render: (d) => (
        <div>
          <p className="font-mono-tech font-medium text-slate-100">{d.target_namespace}</p>
          <p className="text-xs text-slate-400">
            {appNameMap.get(d.application_id) ?? d.application_id}
          </p>
        </div>
      ),
    },
    {
      key: "state",
      header: "Job State",
      render: (d) => <StatusBadge status={d.status} />,
    },
    {
      key: "decision",
      header: "Decision",
      render: (d) => <StatusBadge status={d.decision ?? "PENDING"} />,
    },
    {
      key: "rto",
      header: "RTO / RPO",
      align: "right",
      render: (d) => (
        <span className="font-mono-tech text-xs tabular-metrics">
          {d.actual_rto_seconds !== null ? `${d.actual_rto_seconds}s` : "—"} /{" "}
          {d.actual_rpo_seconds !== null ? `${d.actual_rpo_seconds}s` : "—"}
        </span>
      ),
    },
    {
      key: "actions",
      header: "",
      align: "right",
      render: (d) => (
        <div className="inline-flex items-center gap-2">
          {canOperate && (d.status === "queued" || d.status === "running") && (
            <GlassButton
              size="sm"
              variant="danger"
              icon={<StopCircle className="h-3.5 w-3.5" />}
              onClick={(ev) => {
                ev.stopPropagation();
                setCancelTarget(d);
              }}
            >
              Cancel
            </GlassButton>
          )}
          <Link
            to={`/assurance?drill=${d.id}`}
            onClick={(ev) => ev.stopPropagation()}
            className="rg-focus-ring inline-flex items-center gap-1 text-xs font-medium text-teal-300 hover:text-teal-200 whitespace-nowrap"
          >
            <span>Assurance</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold tracking-tight text-white">Recovery Drill Centre</h2>
        <p className="text-sm text-slate-400 mt-1">
          Trigger Redis/RQ isolated restoration drills via Velero against the disposable recovery cluster.
        </p>
      </div>

      {msg && (
        <div className="rg-confirm-pulse rounded-xl bg-teal-500/15 border border-teal-400/35 px-4 py-3 text-sm text-teal-100">
          {msg}
        </div>
      )}
      {err !== null && <ErrorAlert error={err} context="Recovery Drill" />}

      {canOperate && (
        <GlassCard
          variant="elevated"
          title="Enqueue Isolated Recovery Drill"
          subtitle="Always restores into an ephemeral recovery-drill-* namespace on the recovery cluster"
        >
          <form onSubmit={handleLaunch} className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <div>
              <label className="block text-xs text-slate-300 mb-1">Application</label>
              <select
                value={appId}
                onChange={(e) => setAppId(e.target.value)}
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
              <label className="block text-xs text-slate-300 mb-1">Contract Version</label>
              <select
                value={contractVersionId}
                onChange={(e) => setContractVersionId(e.target.value)}
                className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
              >
                {matchingVersions.length === 0 ? (
                  <option value="">No contract versions</option>
                ) : (
                  matchingVersions.map((v) => (
                    <option key={v.id} value={v.id}>
                      {v.label}
                    </option>
                  ))
                )}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Recovery Point</label>
              <select
                value={rpId}
                onChange={(e) => setRpId(e.target.value)}
                className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
              >
                {matchingRps.length === 0 ? (
                  <option value="">No synced backups</option>
                ) : (
                  matchingRps.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.backup_name} ({r.status})
                    </option>
                  ))
                )}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Timeout (seconds)</label>
              <input
                type="number"
                min={30}
                max={3600}
                value={timeoutSec}
                onChange={(e) => setTimeoutSec(Number(e.target.value))}
                className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm font-mono-tech text-slate-100"
              />
            </div>

            <div className="md:col-span-2 lg:col-span-4 flex flex-wrap items-center justify-between gap-3 pt-2">
              <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={cleanupAfter}
                  onChange={(e) => setCleanupAfter(e.target.checked)}
                  className="rounded border-slate-600 bg-slate-900 text-teal-400"
                />
                <span>Clean up disposable recovery namespace automatically after completion</span>
              </label>

              <GlassButton
                type="submit"
                variant="primary"
                icon={<Play className="h-4 w-4" />}
                isLoading={launchMutation.isPending}
                disabled={!appId || !contractVersionId || !rpId}
              >
                Trigger Recovery Drill
              </GlassButton>
            </div>
          </form>
        </GlassCard>
      )}

      <GlassCard
        title="Drill Execution History"
        subtitle="Click any drill row to inspect granular execution step logs"
      >
        {drillsQuery.isLoading ? (
          <SkeletonPanel rows={4} />
        ) : drillsQuery.isError ? (
          <ErrorAlert error={drillsQuery.error} context="Recovery Drills" />
        ) : (
          <DataTable
            columns={cols}
            rows={drillsQuery.data ?? []}
            rowKey={(d) => d.id}
            onRowClick={(d) => setSelectedDrill(d)}
            emptyState={
              <EmptyState
                title="No drills executed yet"
                description="Select an approved Recovery Contract version and synced Velero backup above to launch an isolated drill."
              />
            }
          />
        )}
      </GlassCard>

      {selectedDrill && (
        <GlassCard
          title={`Step Timeline — ${selectedDrill.target_namespace}`}
          subtitle={selectedDrill.decision_explanation ?? "Worker lifecycle execution steps"}
          action={<StatusBadge status={selectedDrill.decision ?? selectedDrill.status} size="md" />}
        >
          {selectedDrill.steps.length === 0 ? (
            <p className="text-xs text-slate-400">Waiting for RQ worker to claim and record steps...</p>
          ) : (
            <div className="space-y-2">
              {selectedDrill.steps.map((step) => (
                <div
                  key={step.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-slate-950/50 px-3.5 py-2.5 text-xs"
                >
                  <span className="font-mono-tech text-slate-200">
                    #{step.step_order} &middot; {step.step_name}
                  </span>
                  <StatusBadge status={step.status} />
                </div>
              ))}
            </div>
          )}
        </GlassCard>
      )}

      <ConfirmActionDialog
        open={Boolean(cancelTarget)}
        title="Cancel Active Recovery Drill?"
        description="Marks the queued or running drill as cancelled and preserves safe cleanup of disposable namespaces."
        confirmLabel="Cancel Drill"
        isBusy={cancelMutation.isPending}
        onConfirm={() => {
          if (cancelTarget) cancelMutation.mutate(cancelTarget.id);
        }}
        onCancel={() => setCancelTarget(null)}
      />
    </div>
  );
}
