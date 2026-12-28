import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, RefreshCw } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { applicationsApi, recoveryPointsApi } from "../services/apiClient";
import type { RecoveryPointResponse } from "../types/api";
import { GlassCard } from "../components/ui/GlassCard";
import { GlassButton } from "../components/ui/GlassButton";
import { StatusBadge } from "../components/ui/StatusBadge";
import { ConfirmActionDialog } from "../components/ui/ConfirmActionDialog";
import { DataTable, type ColumnDef } from "../components/ui/DataTable";
import { EmptyState, ErrorAlert, SkeletonPanel } from "../components/ui/StateViews";

export function RecoveryPointsPage() {
  const { hasRole } = useAuth();
  const queryClient = useQueryClient();
  const canApprove = hasRole("admin", "security_engineer");
  const canSync = hasRole("admin", "operator");

  const appsQuery = useQuery({ queryKey: ["applications"], queryFn: applicationsApi.list });
  const rpsQuery = useQuery({
    queryKey: ["recovery-points"],
    queryFn: () => recoveryPointsApi.list(),
  });

  const [approveTarget, setApproveTarget] = useState<RecoveryPointResponse | null>(null);
  const [approveReason, setApproveReason] = useState(
    "Verified clean-room drill telemetry and pre-incident cutoff"
  );
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);

  const approveMutation = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) =>
      recoveryPointsApi.approve(id, reason),
    onSuccess: async (rp) => {
      setApproveTarget(null);
      setErr(null);
      setMsg(`Recovery point '${rp.backup_name}' marked APPROVED_FOR_RECOVERY.`);
      await queryClient.invalidateQueries({ queryKey: ["recovery-points"] });
      await queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => {
      setApproveTarget(null);
      setErr(e);
    },
  });

  const handleSyncAll = async () => {
    setErr(null);
    setMsg(null);
    try {
      const apps = appsQuery.data ?? [];
      let total = 0;
      for (const app of apps) {
        const res = await applicationsApi.syncBackups(app.id);
        total += res.length;
      }
      setMsg(`Synchronized ${total} recovery point record(s) from Velero.`);
      await queryClient.invalidateQueries({ queryKey: ["recovery-points"] });
    } catch (e) {
      setErr(e);
    }
  };

  const appNameMap = new Map((appsQuery.data ?? []).map((a) => [a.id, a.name]));

  const cols: Array<ColumnDef<RecoveryPointResponse>> = [
    {
      key: "backup",
      header: "Backup Name",
      render: (rp) => (
        <div>
          <p className="font-mono-tech font-semibold text-slate-100">{rp.backup_name}</p>
          <p className="text-xs text-slate-400">
            {appNameMap.get(rp.application_id) ?? rp.application_id} &middot; {rp.provider} (
            {rp.storage_location})
          </p>
        </div>
      ),
    },
    {
      key: "created",
      header: "Snapshot Time",
      render: (rp) => (
        <span className="font-mono-tech text-xs text-slate-300 tabular-metrics">
          {new Date(rp.backup_created_at).toLocaleString()}
        </span>
      ),
    },
    {
      key: "providerStatus",
      header: "Provider State",
      render: (rp) => <StatusBadge status={rp.status} />,
    },
    {
      key: "taint",
      header: "Taint Classification",
      render: (rp) => <StatusBadge status={rp.taint_status} />,
    },
    {
      key: "drill",
      header: "Last Drill Verdict",
      render: (rp) => <StatusBadge status={rp.last_drill_decision ?? "UNTESTED"} />,
    },
    {
      key: "action",
      header: "",
      align: "right",
      render: (rp) =>
        canApprove && rp.taint_status !== "APPROVED_FOR_RECOVERY" ? (
          <GlassButton
            size="sm"
            variant="primary"
            icon={<CheckCircle2 className="h-3.5 w-3.5" />}
            onClick={() => setApproveTarget(rp)}
          >
            Approve
          </GlassButton>
        ) : null,
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-white">Backup &amp; Recovery Points</h2>
          <p className="text-sm text-slate-400 mt-1">
            Velero recovery inventory, compromise-window taint classification, and manual promotion approvals.
          </p>
        </div>
        {canSync && (appsQuery.data?.length ?? 0) > 0 && (
          <GlassButton
            size="sm"
            icon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => void handleSyncAll()}
          >
            Sync From Velero
          </GlassButton>
        )}
      </div>

      {msg && (
        <div className="rg-confirm-pulse rounded-xl bg-emerald-500/15 border border-emerald-400/35 px-4 py-3 text-sm text-emerald-100">
          {msg}
        </div>
      )}
      {err !== null && <ErrorAlert error={err} context="Recovery Points" />}

      {canApprove && (
        <GlassCard
          title="Approval Justification"
          subtitle="Recorded immutably in audit logs when approving a recovery point"
        >
          <input
            aria-label="Approval justification"
            value={approveReason}
            onChange={(e) => setApproveReason(e.target.value)}
            className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3.5 py-2 text-sm text-slate-100"
          />
        </GlassCard>
      )}

      <GlassCard title="Catalogued Recovery Points" subtitle="Untested backups are never marked verified">
        {rpsQuery.isLoading ? (
          <SkeletonPanel rows={4} />
        ) : rpsQuery.isError ? (
          <ErrorAlert error={rpsQuery.error} context="Recovery Points" />
        ) : (
          <DataTable
            columns={cols}
            rows={rpsQuery.data ?? []}
            rowKey={(rp) => rp.id}
            emptyState={
              <EmptyState
                title="No recovery points catalogued"
                description="Register an application and click 'Sync From Velero' to pull MinIO/Velero backup metadata."
              />
            }
          />
        )}
      </GlassCard>

      <ConfirmActionDialog
        open={Boolean(approveTarget)}
        title={`Approve '${approveTarget?.backup_name ?? ""}' for Recovery?`}
        description="Only promote recovery points that passed isolated clean-room validation and predate known compromise windows."
        confirmLabel="Approve Recovery Point"
        isBusy={approveMutation.isPending}
        onConfirm={() => {
          if (approveTarget) {
            approveMutation.mutate({ id: approveTarget.id, reason: approveReason });
          }
        }}
        onCancel={() => setApproveTarget(null)}
      />
    </div>
  );
}
