import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import ReactFlow, {
  Background,
  Controls,
  MarkerType,
  type Edge,
  type Node,
} from "reactflow";
import "reactflow/dist/style.css";
import { GitFork, Plus } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { applicationsApi } from "../services/apiClient";
import { GlassCard } from "../components/ui/GlassCard";
import { GlassButton } from "../components/ui/GlassButton";
import { EmptyState, ErrorAlert, SkeletonPanel } from "../components/ui/StateViews";

export function DependencyExplorerPage() {
  const { hasRole } = useAuth();
  const queryClient = useQueryClient();
  const canEdit = hasRole("admin", "operator");

  const appsQuery = useQuery({
    queryKey: ["applications"],
    queryFn: applicationsApi.list,
  });

  const [selectedAppId, setSelectedAppId] = useState<string>("");
  const [fromComp, setFromComp] = useState("");
  const [toComp, setToComp] = useState("");
  const [edgeError, setEdgeError] = useState<unknown>(null);

  useEffect(() => {
    if (!selectedAppId && appsQuery.data && appsQuery.data.length > 0) {
      setSelectedAppId(appsQuery.data[0].id);
    }
  }, [appsQuery.data, selectedAppId]);

  const graphQuery = useQuery({
    queryKey: ["dependency-graph", selectedAppId],
    queryFn: () => applicationsApi.getDependencyGraph(selectedAppId),
    enabled: Boolean(selectedAppId),
  });

  const addDepMutation = useMutation({
    mutationFn: (payload: { from_component_name: string; to_component_name: string }) =>
      applicationsApi.addDependency(selectedAppId, payload),
    onSuccess: async () => {
      setEdgeError(null);
      await queryClient.invalidateQueries({ queryKey: ["dependency-graph", selectedAppId] });
    },
    onError: (err) => setEdgeError(err),
  });

  const { nodes, edges } = useMemo<{ nodes: Node[]; edges: Edge[] }>(() => {
    const graph = graphQuery.data;
    if (!graph) return { nodes: [], edges: [] };

    const orderIdx = new Map(graph.recommended_recovery_order.map((n, i) => [n, i]));
    const rfNodes: Node[] = graph.nodes.map((comp, idx) => {
      const rank = orderIdx.get(comp.name) ?? idx;
      return {
        id: comp.name,
        position: { x: 80 + rank * 260, y: 110 + (idx % 2) * 110 },
        data: {
          label: `${rank + 1}. ${comp.name} (${comp.component_type})`,
        },
        style: {
          background: "rgba(15, 23, 42, 0.9)",
          color: "#F1F5F9",
          border: "1px solid rgba(45, 212, 191, 0.45)",
          borderRadius: "14px",
          padding: "10px 14px",
          fontSize: "12px",
          fontWeight: 600,
          boxShadow: "0 10px 24px -10px rgba(20, 184, 166, 0.35)",
        },
      };
    });

    const rfEdges: Edge[] = graph.edges.map((e) => ({
      id: e.id,
      source: e.from_component_name,
      target: e.to_component_name,
      label: e.dependency_type,
      animated: true,
      markerEnd: { type: MarkerType.ArrowClosed, color: "#38BDF8" },
      style: { stroke: "#38BDF8", strokeWidth: 2 },
      labelStyle: { fill: "#CBD5E1", fontSize: 10 },
    }));

    return { nodes: rfNodes, edges: rfEdges };
  }, [graphQuery.data]);

  const handleAddEdge = (e: FormEvent) => {
    e.preventDefault();
    if (!fromComp || !toComp) return;
    addDepMutation.mutate({ from_component_name: fromComp, to_component_name: toComp });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-white">Dependency Explorer</h2>
          <p className="text-sm text-slate-400 mt-1">
            Directed component graph and deterministic Kahn topological restoration ordering.
          </p>
        </div>

        {(appsQuery.data?.length ?? 0) > 0 && (
          <select
            aria-label="Select application"
            value={selectedAppId}
            onChange={(e) => setSelectedAppId(e.target.value)}
            className="rg-focus-ring rounded-xl bg-slate-900/80 border border-slate-700 px-3.5 py-2 text-sm text-slate-100"
          >
            {appsQuery.data?.map((app) => (
              <option key={app.id} value={app.id}>
                {app.name}
              </option>
            ))}
          </select>
        )}
      </div>

      {!selectedAppId ? (
        <GlassCard>
          <EmptyState
            title="Select or register an application"
            description="Register an application with two or more components in Application Inventory to explore directed dependency chains."
          />
        </GlassCard>
      ) : graphQuery.isLoading ? (
        <SkeletonPanel rows={4} />
      ) : graphQuery.isError ? (
        <ErrorAlert error={graphQuery.error} context="Dependency Graph" />
      ) : graphQuery.data ? (
        <>
          <GlassCard
            title="Topological Recovery Order"
            subtitle="Dependencies are always restored and verified before downstream consumers"
          >
            <div className="flex flex-wrap items-center gap-2.5">
              {graphQuery.data.recommended_recovery_order.map((name, idx) => (
                <div
                  key={name}
                  className="inline-flex items-center gap-2 rounded-xl bg-teal-400/12 border border-teal-400/35 px-3 py-1.5 text-xs"
                >
                  <span className="font-mono-tech font-bold text-teal-300">#{idx + 1}</span>
                  <span className="font-medium text-slate-100">{name}</span>
                </div>
              ))}
            </div>
          </GlassCard>

          <GlassCard
            title="Interactive Functional Dependency Map"
            subtitle="Edge A → B indicates component A depends functionally on component B"
          >
            {nodes.length === 0 ? (
              <EmptyState
                title="No components found"
                description="Add components to visualize functional dependency edges."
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

          {canEdit && graphQuery.data.nodes.length >= 2 && (
            <GlassCard title="Add Directed Dependency Edge" subtitle="Cycle checks enforced automatically">
              {edgeError !== null && (
                <div className="mb-3">
                  <ErrorAlert error={edgeError} context="Add Dependency" />
                </div>
              )}
              <form onSubmit={handleAddEdge} className="flex flex-wrap items-end gap-3">
                <div>
                  <label className="block text-xs text-slate-300 mb-1">Dependent Component (From)</label>
                  <select
                    required
                    value={fromComp}
                    onChange={(e) => setFromComp(e.target.value)}
                    className="rg-focus-ring rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
                  >
                    <option value="">Select component...</option>
                    {graphQuery.data.nodes.map((n) => (
                      <option key={n.id} value={n.name}>
                        {n.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="pb-2 text-slate-400">
                  <GitFork className="h-4 w-4" aria-hidden="true" />
                </div>
                <div>
                  <label className="block text-xs text-slate-300 mb-1">Required Dependency (To)</label>
                  <select
                    required
                    value={toComp}
                    onChange={(e) => setToComp(e.target.value)}
                    className="rg-focus-ring rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
                  >
                    <option value="">Select dependency...</option>
                    {graphQuery.data.nodes.map((n) => (
                      <option key={n.id} value={n.name}>
                        {n.name}
                      </option>
                    ))}
                  </select>
                </div>
                <GlassButton
                  type="submit"
                  variant="primary"
                  icon={<Plus className="h-4 w-4" />}
                  isLoading={addDepMutation.isPending}
                >
                  Add Edge
                </GlassButton>
              </form>
            </GlassCard>
          )}
        </>
      ) : null}
    </div>
  );
}
