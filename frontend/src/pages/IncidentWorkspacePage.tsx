import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import ReactFlow, { Background, Controls, MarkerType, type Edge, type Node } from "reactflow";
import "reactflow/dist/style.css";
import { AlertTriangle, Network, Plus, ShieldCheck } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { applicationsApi, incidentsApi } from "../services/apiClient";
import { GlassCard } from "../components/ui/GlassCard";
import { GlassButton } from "../components/ui/GlassButton";
import { StatusBadge } from "../components/ui/StatusBadge";
import { EmptyState, ErrorAlert, SkeletonPanel } from "../components/ui/StateViews";

export function IncidentWorkspacePage() {
  const { hasRole } = useAuth();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const canOperate = hasRole("admin", "operator");

  const appsQuery = useQuery({ queryKey: ["applications"], queryFn: applicationsApi.list });
  const incidentsQuery = useQuery({ queryKey: ["incidents"], queryFn: incidentsApi.list });

  const [selectedId, setSelectedId] = useState<string>(() => searchParams.get("id") ?? "");
  const [discoverCluster, setDiscoverCluster] = useState(false);

  // Create form state
  const [showCreate, setShowCreate] = useState(false);
  const [title, setTitle] = useState("");
  const [category, setCategory] = useState("persistence_tampering");
  const [timingConfidence, setTimingConfidence] = useState<"CONFIRMED" | "ESTIMATED" | "UNKNOWN">(
    "ESTIMATED"
  );
  const [compromiseStart, setCompromiseStart] = useState("");
  const [selectedCompIds, setSelectedCompIds] = useState<string[]>([]);
  const [opErr, setErr] = useState<unknown>(null);

  useEffect(() => {
    if (!selectedId && incidentsQuery.data && incidentsQuery.data.length > 0) {
      const firstId = incidentsQuery.data[0].id;
      setSelectedId(firstId);
      setSearchParams({ id: firstId }, { replace: true });
    }
  }, [incidentsQuery.data, selectedId, setSearchParams]);

  const detailQuery = useQuery({
    queryKey: ["incident-detail", selectedId],
    queryFn: () => incidentsApi.getDetail(selectedId),
    enabled: Boolean(selectedId),
  });

  const blastQuery = useQuery({
    queryKey: ["incident-blast-radius", selectedId, discoverCluster],
    queryFn: () => incidentsApi.getBlastRadius(selectedId, discoverCluster),
    enabled: Boolean(selectedId),
  });

  const createMutation = useMutation({
    mutationFn: incidentsApi.create,
    onSuccess: async (inc) => {
      setShowCreate(false);
      setTitle("");
      setSelectedCompIds([]);
      setSelectedId(inc.id);
      setSearchParams({ id: inc.id });
      setErr(null);
      await queryClient.invalidateQueries({ queryKey: ["incidents"] });
      await queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => setErr(e),
  });

  const planMutation = useMutation({
    mutationFn: () => incidentsApi.generatePlan(selectedId, discoverCluster),
    onSuccess: async () => {
      setErr(null);
      await queryClient.invalidateQueries({ queryKey: ["incident-detail", selectedId] });
    },
    onError: (e) => setErr(e),
  });

  const { nodes, edges } = useMemo<{ nodes: Node[]; edges: Edge[] }>(() => {
    const br = blastQuery.data;
    if (!br) return { nodes: [], edges: [] };
    const compromisedSet = new Set(br.compromised_node_ids);

    const rfNodes: Node[] = br.nodes.map((n, idx) => {
      const isComp = compromisedSet.has(n.node_id);
      const col =
        n.node_kind === "component"
          ? 0
          : n.node_kind === "service_account" || n.node_kind === "rbac_role"
            ? 1
            : 2;
      const bg = isComp
        ? "rgba(244, 63, 94, 0.25)"
        : n.node_kind === "secret"
          ? "rgba(245, 158, 11, 0.16)"
          : n.node_kind === "volume"
            ? "rgba(167, 139, 250, 0.18)"
            : "rgba(15, 23, 42, 0.88)";
      const border = isComp ? "rgba(251, 113, 133, 0.85)" : "rgba(56, 189, 248, 0.45)";

      return {
        id: n.node_id,
        position: { x: 60 + col * 280, y: 40 + (idx % 6) * 76 },
        data: { label: `${n.label} [${n.node_kind}]` },
        style: {
          background: bg,
          color: "#F8FAFC",
          border: `1.5px solid ${border}`,
          borderRadius: "12px",
          padding: "8px 12px",
          fontSize: "11px",
          fontWeight: 600,
        },
      };
    });

    const rfEdges: Edge[] = br.edges.map((e, idx) => {
      const isTrust = e.layer === "trust_access";
      return {
        id: `e-${idx}-${e.source}-${e.target}`,
        source: e.source,
        target: e.target,
        label: `${e.relation} (${e.confidence})`,
        animated: !isTrust,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isTrust ? "#F59E0B" : "#2DD4BF",
        },
        style: {
          stroke: isTrust ? "#F59E0B" : "#2DD4BF",
          strokeDasharray: isTrust ? "5 4" : undefined,
          strokeWidth: 1.75,
        },
        labelStyle: { fill: "#CBD5E1", fontSize: 9 },
      };
    });

    return { nodes: rfNodes, edges: rfEdges };
  }, [blastQuery.data]);

  const allComponents = (appsQuery.data ?? []).flatMap((a) =>
    a.components.map((c) => ({ ...c, appName: a.name }))
  );

  const toggleComponentSelection = (id: string) => {
    setSelectedCompIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const handleCreate = (e: FormEvent) => {
    e.preventDefault();
    createMutation.mutate({
      title: title.trim(),
      category,
      timing_confidence: timingConfidence,
      earliest_compromise_at: compromiseStart ? new Date(compromiseStart).toISOString() : null,
      affected_components: selectedCompIds.map((id) => ({
        component_id: id,
        compromise_status: "compromised",
      })),
    });
  };

  const latestPlan = detailQuery.data?.recovery_plans[0] ?? null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-white">Incident Workspace</h2>
          <p className="text-sm text-slate-400 mt-1">
            Dual-layer functional + trust/access blast radius, compromise-window backup tainting, and quarantine-first plans.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {(incidentsQuery.data?.length ?? 0) > 0 && (
            <select
              aria-label="Select incident case"
              value={selectedId}
              onChange={(e) => {
                setSelectedId(e.target.value);
                setSearchParams({ id: e.target.value });
              }}
              className="rg-focus-ring rounded-xl bg-slate-900/80 border border-slate-700 px-3 py-2 text-sm text-slate-100"
            >
              {incidentsQuery.data?.map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.title}
                </option>
              ))}
            </select>
          )}
          {canOperate && (
            <GlassButton
              variant="primary"
              icon={<Plus className="h-4 w-4" />}
              onClick={() => setShowCreate((prev) => !prev)}
            >
              {showCreate ? "Hide Form" : "Register Incident"}
            </GlassButton>
          )}
        </div>
      </div>

      {opErr !== null && <ErrorAlert error={opErr} context="Incident Operation" />}

      {showCreate && (
        <GlassCard
          variant="elevated"
          title="Register Incident Case"
          subtitle="Tracks suspected compromise window and affected components without auto-classifying backups as infected"
        >
          <form onSubmit={handleCreate} className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <label className="block text-xs text-slate-300 mb-1">Incident Title</label>
                <input
                  required
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="Suspicious Git hook modification"
                  className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Category</label>
                <input
                  value={category}
                  onChange={(e) => setCategory(e.target.value)}
                  className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Timing Confidence</label>
                <select
                  value={timingConfidence}
                  onChange={(e) =>
                    setTimingConfidence(e.target.value as "CONFIRMED" | "ESTIMATED" | "UNKNOWN")
                  }
                  className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
                >
                  <option value="CONFIRMED">CONFIRMED</option>
                  <option value="ESTIMATED">ESTIMATED</option>
                  <option value="UNKNOWN">UNKNOWN</option>
                </select>
              </div>
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">
                Earliest Suspected Compromise Time (optional local)
              </label>
              <input
                type="datetime-local"
                value={compromiseStart}
                onChange={(e) => setCompromiseStart(e.target.value)}
                className="rg-focus-ring rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm font-mono-tech text-slate-100"
              />
            </div>

            {allComponents.length > 0 && (
              <div>
                <p className="text-xs text-slate-300 mb-2">Mark Compromised Components:</p>
                <div className="flex flex-wrap gap-2">
                  {allComponents.map((comp) => {
                    const checked = selectedCompIds.includes(comp.id);
                    return (
                      <button
                        key={comp.id}
                        type="button"
                        onClick={() => toggleComponentSelection(comp.id)}
                        className={`rg-focus-ring rounded-xl px-3 py-1.5 text-xs border transition-colors ${
                          checked
                            ? "bg-rose-500/20 border-rose-400/50 text-rose-100"
                            : "bg-slate-900/60 border-slate-700 text-slate-300"
                        }`}
                      >
                        {comp.appName}/{comp.name}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="flex justify-end">
              <GlassButton
                type="submit"
                variant="primary"
                isLoading={createMutation.isPending}
              >
                Create Incident Case
              </GlassButton>
            </div>
          </form>
        </GlassCard>
      )}

      {!selectedId ? (
        <GlassCard>
          <EmptyState
            title="No incidents registered yet"
            description="Register an incident case to compute dual-layer blast radius, compromise-window backup classification, and quarantine-first recovery sequencing."
          />
        </GlassCard>
      ) : detailQuery.isLoading || blastQuery.isLoading ? (
        <SkeletonPanel rows={4} />
      ) : detailQuery.isError ? (
        <ErrorAlert error={detailQuery.error} context="Incident Detail" />
      ) : detailQuery.data && blastQuery.data ? (
        <>
          <GlassCard
            title="Dual-Layer Blast Radius Explorer"
            subtitle="Solid Teal = functional dependency | Dashed Amber = configuration-derived trust/access relationship (never claimed as confirmed attacker movement)"
            action={
              <div className="flex flex-wrap items-center gap-2.5">
                <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={discoverCluster}
                    onChange={(e) => setDiscoverCluster(e.target.checked)}
                    className="rounded border-slate-600 bg-slate-900 text-teal-400"
                  />
                  <span>Discover live source K8s RBAC/Secrets</span>
                </label>
                {canOperate && (
                  <GlassButton
                    size="sm"
                    variant="primary"
                    icon={<Network className="h-3.5 w-3.5" />}
                    isLoading={planMutation.isPending}
                    onClick={() => planMutation.mutate()}
                  >
                    Generate Recovery Plan
                  </GlassButton>
                )}
              </div>
            }
          >
            {nodes.length === 0 ? (
              <EmptyState
                title="No graph nodes available"
                description="Mark affected components or register application components to visualize potential exposure paths."
              />
            ) : (
              <div className="h-[360px] w-full rounded-xl overflow-hidden bg-slate-950/60 border border-slate-800">
                <ReactFlow nodes={nodes} edges={edges} fitView>
                  <Background color="#1E293B" gap={20} />
                  <Controls />
                </ReactFlow>
              </div>
            )}
          </GlassCard>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <GlassCard
              title="Recovery Point Taint Matrix"
              subtitle="Evaluated strictly against incident timing & confidence"
            >
              {detailQuery.data.tainted_recovery_points.length === 0 ? (
                <EmptyState
                  title="No recovery points evaluated"
                  description="Sync Velero backups for applications linked to this incident."
                />
              ) : (
                <div className="space-y-2.5">
                  {detailQuery.data.tainted_recovery_points.map((rp) => (
                    <div
                      key={rp.recovery_point_id}
                      className="rounded-xl bg-slate-950/50 p-3.5 space-y-1.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono-tech text-xs font-semibold text-white">
                          {rp.backup_name}
                        </span>
                        <StatusBadge status={rp.taint_status} />
                      </div>
                      <p className="text-xs text-slate-400 leading-relaxed">{rp.reason}</p>
                    </div>
                  ))}
                </div>
              )}
            </GlassCard>

            <GlassCard
              title="Quarantine-First Explainable Recovery Plan"
              subtitle={
                latestPlan
                  ? `Snapshot ${latestPlan.graph_snapshot_hash.slice(0, 18)}...`
                  : "Generate a recovery plan to sequence containment, credential rotation, and topological restore"
              }
            >
              {!latestPlan ? (
                <EmptyState
                  title="No recovery plan generated yet"
                  description="Click 'Generate Recovery Plan' above to produce ordered quarantine and restoration steps."
                />
              ) : (
                <div className="space-y-4">
                  {latestPlan.quarantine_actions.length > 0 && (
                    <div className="space-y-1.5">
                      <p className="text-xs font-semibold uppercase tracking-wider text-rose-300 flex items-center gap-1.5">
                        <AlertTriangle className="h-3.5 w-3.5" />
                        <span>Phase 0: Quarantine &amp; Credential Rotation</span>
                      </p>
                      {latestPlan.quarantine_actions.map((q, idx) => (
                        <div
                          key={idx}
                          className="rounded-xl bg-rose-500/12 border border-rose-400/30 p-3 text-xs text-rose-100"
                        >
                          <p className="font-semibold">
                            {String(q.action ?? "ISOLATE")} &middot;{" "}
                            {String(q.target_component ?? "")}
                          </p>
                          <p className="text-slate-300 mt-1">{String(q.reason ?? "")}</p>
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="space-y-1.5">
                    <p className="text-xs font-semibold uppercase tracking-wider text-teal-300 flex items-center gap-1.5">
                      <ShieldCheck className="h-3.5 w-3.5" />
                      <span>Phase 1+: Ordered Topological Restoration</span>
                    </p>
                    {latestPlan.ordered_steps.map((step, idx) => (
                      <div
                        key={idx}
                        className="rounded-xl bg-slate-950/55 p-3 text-xs space-y-1"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-white">
                            Step {String(step.step_order ?? idx + 1)}: {String(step.component ?? "")}{" "}
                            ({String(step.application ?? "")})
                          </span>
                          <span className="font-mono-tech text-teal-300 tabular-metrics">
                            Score {String(step.priority_score ?? "—")}
                          </span>
                        </div>
                        <p className="text-slate-400">{String(step.reason ?? "")}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </GlassCard>
          </div>
        </>
      ) : null}
    </div>
  );
}
