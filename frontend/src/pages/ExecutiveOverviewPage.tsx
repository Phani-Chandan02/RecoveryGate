import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { ArrowRight, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { overviewApi, securityExtensionsApi } from "../services/apiClient";
import type { OverviewApplicationSummary, OverviewDrillSummary } from "../types/api";
import { GlassCard } from "../components/ui/GlassCard";
import { GlassButton } from "../components/ui/GlassButton";
import { StatusBadge } from "../components/ui/StatusBadge";
import { DataTable, type ColumnDef } from "../components/ui/DataTable";
import { EmptyState, ErrorAlert, MetricStat, SkeletonPanel } from "../components/ui/StateViews";

const DECISION_COLORS: Record<string, string> = {
  ACCEPT: "#10B981",
  REJECT: "#F43F5E",
  MANUAL_REVIEW: "#F59E0B",
  PENDING: "#38BDF8",
};

export function ExecutiveOverviewPage() {
  const overviewQuery = useQuery({
    queryKey: ["overview"],
    queryFn: overviewApi.getSummary,
    refetchInterval: 20_000,
  });

  const cniQuery = useQuery({
    queryKey: ["cluster-cni-capabilities"],
    queryFn: () => securityExtensionsApi.getClusterCapabilities(["calico", "cilium"]),
    retry: 0,
  });

  if (overviewQuery.isLoading) {
    return (
      <div className="space-y-6">
        <SkeletonPanel rows={4} />
        <SkeletonPanel rows={4} />
      </div>
    );
  }

  if (overviewQuery.isError) {
    return <ErrorAlert error={overviewQuery.error} context="Executive Overview" />;
  }

  const data = overviewQuery.data;
  if (!data) return null;

  const decisionChartData = Object.entries(data.drills_by_decision).map(([name, count]) => ({
    name,
    count,
  }));

  const appCols: Array<ColumnDef<OverviewApplicationSummary>> = [
    {
      key: "name",
      header: "Application",
      render: (r) => (
        <div>
          <span className="font-semibold text-slate-100">{r.name}</span>
          <p className="text-xs font-mono-tech text-slate-400">
            ns/{r.source_namespace} &middot; {r.component_count} components
          </p>
        </div>
      ),
    },
    {
      key: "contract",
      header: "Contract",
      render: (r) =>
        r.active_contract_version ? (
          <div className="flex items-center gap-2">
            <span className="font-mono-tech text-xs text-slate-200">
              v{r.active_contract_version}
            </span>
            <StatusBadge status={r.contract_approval_status} />
          </div>
        ) : (
          <span className="text-xs text-slate-400">No contract</span>
        ),
    },
    {
      key: "rp",
      header: "Latest Recovery Point",
      render: (r) =>
        r.latest_backup_name ? (
          <div className="space-y-1">
            <p className="font-mono-tech text-xs text-slate-200">{r.latest_backup_name}</p>
            <StatusBadge status={r.latest_taint_status} />
          </div>
        ) : (
          <span className="text-xs text-slate-400">No backups synced</span>
        ),
    },
    {
      key: "decision",
      header: "Last Drill Verdict",
      render: (r) =>
        r.latest_drill_id ? (
          <Link to={`/assurance?drill=${r.latest_drill_id}`} className="rg-focus-ring inline-block rounded-lg">
            <StatusBadge status={r.latest_drill_decision ?? r.latest_drill_status} />
          </Link>
        ) : (
          <StatusBadge status="UNTESTED" />
        ),
    },
    {
      key: "rto",
      header: "Verified RTO / RPO",
      align: "right",
      render: (r) => (
        <span className="font-mono-tech text-xs text-slate-300 tabular-metrics">
          {r.latest_rto_seconds !== null ? `${r.latest_rto_seconds}s` : "—"} /{" "}
          {r.latest_rpo_seconds !== null ? `${r.latest_rpo_seconds}s` : "—"}
        </span>
      ),
    },
  ];

  const drillCols: Array<ColumnDef<OverviewDrillSummary>> = [
    {
      key: "app",
      header: "Application / Backup",
      render: (d) => (
        <div>
          <span className="font-medium text-slate-100">{d.application_name}</span>
          <p className="text-xs font-mono-tech text-slate-400">{d.backup_name ?? d.target_namespace}</p>
        </div>
      ),
    },
    {
      key: "verdict",
      header: "Decision",
      render: (d) => <StatusBadge status={d.decision ?? d.status} />,
    },
    {
      key: "rto",
      header: "RTO",
      align: "right",
      render: (d) => (
        <span className="font-mono-tech text-xs tabular-metrics">
          {d.actual_rto_seconds !== null ? `${d.actual_rto_seconds}s` : "—"}
        </span>
      ),
    },
    {
      key: "action",
      header: "",
      align: "right",
      render: (d) => (
        <Link
          to={`/assurance?drill=${d.drill_id}`}
          className="rg-focus-ring inline-flex items-center gap-1 text-xs font-medium text-teal-300 hover:text-teal-200 whitespace-nowrap"
        >
          <span>Inspect</span>
          <ArrowRight className="h-3.5 w-3.5" />
        </Link>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-white">Executive Overview</h2>
          <p className="text-sm text-slate-400 mt-1">
            Live database-backed cyber-recovery readiness posture across Kubernetes applications.
          </p>
        </div>
        <GlassButton
          size="sm"
          icon={<RefreshCw className="h-3.5 w-3.5" />}
          onClick={() => {
            void overviewQuery.refetch();
            void cniQuery.refetch();
          }}
        >
          Refresh Telemetry
        </GlassButton>
      </div>

      {/* Primary KPIs strictly from PostgreSQL */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <MetricStat
          label="Protected Applications"
          value={data.total_applications}
          hint={`${data.approved_contract_versions} signed contract version(s)`}
          accent="teal"
        />
        <MetricStat
          label="Latest Verified RTO / RPO"
          value={
            data.latest_verified_rto_seconds !== null
              ? `${data.latest_verified_rto_seconds}s`
              : "Not Tested"
          }
          hint={
            data.latest_verified_rpo_seconds !== null
              ? `Measured RPO: ${data.latest_verified_rpo_seconds}s`
              : "Run an isolated drill to measure RTO/RPO"
          }
        />
        <MetricStat
          label="Failed Mandatory Findings"
          value={data.critical_or_failed_findings}
          hint={`${data.total_drills} total drill(s) & ${data.total_evidence_reports} signed report(s)`}
          accent={data.critical_or_failed_findings > 0 ? "rose" : "default"}
        />
        <MetricStat
          label="Open Incident Cases"
          value={data.open_incidents}
          hint={`${data.total_recovery_points} catalogued recovery point(s)`}
          accent={data.open_incidents > 0 ? "amber" : "default"}
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <GlassCard
          title="Drill Decision Distribution"
          subtitle="Observed counts across completed and queued drills"
          className="lg:col-span-2"
        >
          {data.total_drills === 0 ? (
            <EmptyState
              title="No recovery drills executed yet"
              description="Register an application, approve a signed Recovery Contract, sync Velero recovery points, and trigger an isolated drill to populate verified decision metrics."
              action={
                <Link
                  to="/drills"
                  className="rg-focus-ring inline-flex items-center gap-1.5 rounded-xl bg-teal-400/20 border border-teal-300/35 px-3.5 py-2 text-xs font-medium text-teal-100"
                >
                  Open Drill Centre
                </Link>
              }
            />
          ) : (
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={decisionChartData} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
                  <XAxis dataKey="name" stroke="#94A3B8" fontSize={12} tickLine={false} />
                  <YAxis stroke="#94A3B8" fontSize={12} allowDecimals={false} tickLine={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "rgba(15, 23, 42, 0.94)",
                      border: "1px solid rgba(148, 163, 184, 0.25)",
                      borderRadius: "12px",
                      color: "#F8FAFC",
                      fontSize: "12px",
                    }}
                  />
                  <Bar dataKey="count" radius={[8, 8, 0, 0]}>
                    {decisionChartData.map((entry) => (
                      <Cell
                        key={entry.name}
                        fill={DECISION_COLORS[entry.name] ?? "#64748B"}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </GlassCard>

        <GlassCard
          title="Recovery Cluster CNI Posture"
          subtitle="Live CNI capability (never inferred from YAML)"
          variant="elevated"
        >
          {cniQuery.isLoading ? (
            <SkeletonPanel rows={2} />
          ) : cniQuery.isError ? (
            <div className="space-y-3 text-xs text-slate-300">
              <div className="flex items-center gap-2 text-amber-300 font-semibold">
                <ShieldAlert className="h-4 w-4 shrink-0" />
                <span>Live recovery cluster unreachable</span>
              </div>
              <p className="text-slate-400 leading-relaxed">
                Start Docker Desktop and your kind recovery cluster to inspect runtime CNI
                enforcement status.
              </p>
            </div>
          ) : cniQuery.data ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs text-slate-400">Detected CNI</span>
                <span className="font-mono-tech text-sm font-semibold text-white">
                  {cniQuery.data.cni_name} {cniQuery.data.cni_version ?? ""}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-xs text-slate-400">NetworkPolicy Enforced</span>
                <StatusBadge
                  status={cniQuery.data.enforcement_supported ? "PASS" : "UNKNOWN"}
                />
              </div>
              <div className="flex items-center justify-between">
                <span className="text-xs text-slate-400">Cluster Nodes</span>
                <span className="font-mono-tech text-xs text-slate-200 tabular-metrics">
                  {cniQuery.data.node_count}
                </span>
              </div>
              <p className="hanging-quote text-xs text-slate-300 leading-relaxed pt-2 border-t border-slate-800/80">
                “{cniQuery.data.explanation}”
              </p>
              <Link
                to="/assurance"
                className="rg-focus-ring inline-flex items-center gap-1.5 text-xs font-medium text-teal-300 hover:text-teal-200"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>Run active containment probe</span>
              </Link>
            </div>
          ) : null}
        </GlassCard>
      </div>

      <GlassCard
        title="Application Recovery Readiness"
        subtitle="Latest contract approval, recovery point taint status, and verified drill outcomes"
      >
        <DataTable
          columns={appCols}
          rows={data.application_readiness}
          rowKey={(r) => r.application_id}
          emptyState={
            <EmptyState
              title="No applications registered yet"
              description="Add a Kubernetes application (e.g. Gitea + PostgreSQL) in Application Inventory to start contract-driven drills."
              action={
                <Link
                  to="/applications"
                  className="rg-focus-ring inline-flex items-center rounded-xl bg-teal-400/20 border border-teal-300/35 px-3.5 py-2 text-xs font-medium text-teal-100"
                >
                  Register Application
                </Link>
              }
            />
          }
        />
      </GlassCard>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <GlassCard title="Recent Recovery Drills" subtitle="Latest isolated test executions">
          <DataTable
            columns={drillCols}
            rows={data.recent_drills}
            rowKey={(d) => d.drill_id}
            emptyState={
              <EmptyState
                title="No drills recorded"
                description="Trigger a drill from Recovery Drills to generate validation telemetry and signed reports."
              />
            }
          />
        </GlassCard>

        <GlassCard title="Recent Incident Cases" subtitle="Active and closed compromise investigations">
          {data.recent_incidents.length === 0 ? (
            <EmptyState
              title="No incident cases registered"
              description="Create an incident in Incident Workspace to analyze dual-layer blast radius and backup taint."
            />
          ) : (
            <div className="space-y-2.5">
              {data.recent_incidents.map((inc) => (
                <Link
                  key={inc.incident_id}
                  to={`/incidents?id=${inc.incident_id}`}
                  className="rg-focus-ring flex items-center justify-between gap-3 rounded-xl bg-slate-950/45 p-3.5 hover:bg-slate-800/50 transition-colors"
                >
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-100 truncate">{inc.title}</p>
                    <p className="text-xs text-slate-400 mt-0.5">
                      {inc.category} &middot; {inc.affected_component_count} affected component(s)
                    </p>
                  </div>
                  <StatusBadge status={inc.timing_confidence} />
                </Link>
              ))}
            </div>
          )}
        </GlassCard>
      </div>
    </div>
  );
}
