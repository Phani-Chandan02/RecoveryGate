import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Boxes, HardDriveDownload, KeyRound, Plus, ShieldCheck } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { applicationsApi } from "../services/apiClient";
import { GlassCard } from "../components/ui/GlassCard";
import { GlassButton } from "../components/ui/GlassButton";
import { StatusBadge } from "../components/ui/StatusBadge";
import { EmptyState, ErrorAlert, SkeletonPanel } from "../components/ui/StateViews";

export function ApplicationInventoryPage() {
  const { hasRole } = useAuth();
  const queryClient = useQueryClient();
  const canOperate = hasRole("admin", "operator");
  const canSecure = hasRole("admin", "security_engineer");

  const appsQuery = useQuery({
    queryKey: ["applications"],
    queryFn: applicationsApi.list,
  });

  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState("");
  const [namespace, setNamespace] = useState("gitea");
  const [criticality, setCriticality] = useState<"critical" | "high" | "medium" | "low">("high");
  const [description, setDescription] = useState("");
  const [compName, setCompName] = useState("postgres");
  const [compType, setCompType] = useState<"database" | "application">("database");
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<unknown>(null);

  const createMutation = useMutation({
    mutationFn: applicationsApi.create,
    onSuccess: async () => {
      setShowCreate(false);
      setName("");
      setDescription("");
      setActionErr(null);
      setActionMsg("Application registered cleanly in PostgreSQL.");
      await queryClient.invalidateQueries({ queryKey: ["applications"] });
      await queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (err) => setActionErr(err),
  });

  const handleCreate = (e: FormEvent) => {
    e.preventDefault();
    createMutation.mutate({
      name: name.trim(),
      source_namespace: namespace.trim(),
      criticality,
      description: description.trim() || null,
      components: compName.trim()
        ? [
            {
              name: compName.trim(),
              component_type: compType,
              criticality,
              namespace: namespace.trim(),
            },
          ]
        : [],
    });
  };

  const runSyncBackups = async (appId: string, appName: string) => {
    setActionErr(null);
    setActionMsg(null);
    try {
      const synced = await applicationsApi.syncBackups(appId);
      setActionMsg(`Synced ${synced.length} Velero recovery point(s) for '${appName}'.`);
      await queryClient.invalidateQueries({ queryKey: ["recovery-points"] });
      await queryClient.invalidateQueries({ queryKey: ["overview"] });
    } catch (err) {
      setActionErr(err);
    }
  };

  const runSyncSecrets = async (appId: string, appName: string) => {
    setActionErr(null);
    setActionMsg(null);
    try {
      const fps = await applicationsApi.syncSecretFingerprints(appId);
      setActionMsg(
        `Collected ${fps.length} non-secret HMAC-SHA256 Secret fingerprint(s) for '${appName}'.`
      );
    } catch (err) {
      setActionErr(err);
    }
  };

  const runCreateBaseline = async (appId: string, appName: string, ns: string) => {
    setActionErr(null);
    setActionMsg(null);
    try {
      const pvcName = ns === "gitea" ? "gitea-shared-storage" : `${appName}-data`;
      const bl = await applicationsApi.createPvcBaseline(appId, {
        policy_id: `${appName}-data-v1`,
        pvc_name: pvcName,
        capture_from_cluster: true,
        inspection_namespace: ns,
        excluded_paths: [".velero/**"],
      });
      setActionMsg(
        `Captured cleanroom Merkle baseline v${bl.version} (${bl.merkle_root.slice(0, 22)}...) for '${pvcName}'.`
      );
    } catch (err) {
      setActionErr(err);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-white">Application Inventory</h2>
          <p className="text-sm text-slate-400 mt-1">
            Protected workloads, components, Velero recovery-point sync, PVC baselines, and Secret HMAC lineage.
          </p>
        </div>
        {canOperate && (
          <GlassButton
            variant="primary"
            icon={<Plus className="h-4 w-4" />}
            onClick={() => setShowCreate((prev) => !prev)}
          >
            {showCreate ? "Hide Form" : "Register Application"}
          </GlassButton>
        )}
      </div>

      {actionMsg && (
        <div className="rg-confirm-pulse rounded-xl bg-emerald-500/15 border border-emerald-400/35 px-4 py-3 text-sm text-emerald-100">
          {actionMsg}
        </div>
      )}
      {actionErr !== null && <ErrorAlert error={actionErr} context="Inventory Operation" />}

      {showCreate && (
        <GlassCard
          variant="elevated"
          title="Register Application & Initial Component"
          subtitle="Stores workload topology in PostgreSQL without touching source Kubernetes resources"
        >
          <form onSubmit={handleCreate} className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Application Name</label>
              <input
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="gitea-platform"
                className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Source Namespace</label>
              <input
                required
                value={namespace}
                onChange={(e) => setNamespace(e.target.value)}
                placeholder="gitea"
                className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm font-mono-tech text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Criticality</label>
              <select
                value={criticality}
                onChange={(e) =>
                  setCriticality(e.target.value as "critical" | "high" | "medium" | "low")
                }
                className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
              >
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
                <option value="low">low</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Initial Component</label>
              <div className="flex gap-2">
                <input
                  value={compName}
                  onChange={(e) => setCompName(e.target.value)}
                  placeholder="postgres"
                  className="rg-focus-ring flex-1 rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
                />
                <select
                  value={compType}
                  onChange={(e) => setCompType(e.target.value as "database" | "application")}
                  className="rg-focus-ring rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
                >
                  <option value="database">database</option>
                  <option value="application">application</option>
                </select>
              </div>
            </div>
            <div className="md:col-span-2">
              <label className="block text-xs font-medium text-slate-300 mb-1">Description</label>
              <input
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Primary Git hosting workload backed by PostgreSQL PVCs"
                className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
              />
            </div>
            <div className="md:col-span-2 flex justify-end">
              <GlassButton
                type="submit"
                variant="primary"
                isLoading={createMutation.isPending}
                loadingText="Registering..."
              >
                Save Application
              </GlassButton>
            </div>
          </form>
        </GlassCard>
      )}

      {appsQuery.isLoading ? (
        <SkeletonPanel rows={4} />
      ) : appsQuery.isError ? (
        <ErrorAlert error={appsQuery.error} context="Application Inventory" />
      ) : (appsQuery.data?.length ?? 0) === 0 ? (
        <GlassCard>
          <EmptyState
            title="No applications registered"
            description="Register your first Kubernetes application above to map dependencies, attach signed contracts, and run recovery drills."
          />
        </GlassCard>
      ) : (
        <div className="grid grid-cols-1 gap-4">
          {appsQuery.data?.map((app) => (
            <GlassCard
              key={app.id}
              title={app.name}
              subtitle={app.description ?? `Source namespace: ${app.source_namespace}`}
              action={<StatusBadge status={app.criticality} />}
            >
              <div className="space-y-4">
                <div className="flex flex-wrap gap-2">
                  {app.components.length === 0 ? (
                    <span className="text-xs text-slate-400">No components registered.</span>
                  ) : (
                    app.components.map((comp) => (
                      <div
                        key={comp.id}
                        className="rounded-xl bg-slate-950/50 border border-slate-800 px-3 py-2 text-xs"
                      >
                        <div className="flex items-center gap-2">
                          <Boxes className="h-3.5 w-3.5 text-teal-300" />
                          <span className="font-semibold text-slate-100">{comp.name}</span>
                          <span className="text-slate-400">({comp.component_type})</span>
                        </div>
                        <p className="font-mono-tech text-[11px] text-slate-400 mt-1">
                          ns/{comp.namespace} {comp.image_reference ? `· ${comp.image_reference}` : ""}
                        </p>
                      </div>
                    ))
                  )}
                </div>

                <div className="flex flex-wrap gap-2.5 pt-2 border-t border-slate-800/80">
                  {canOperate && (
                    <GlassButton
                      size="sm"
                      icon={<HardDriveDownload className="h-3.5 w-3.5" />}
                      onClick={() => void runSyncBackups(app.id, app.name)}
                    >
                      Sync Velero Backups
                    </GlassButton>
                  )}
                  {canSecure && (
                    <>
                      <GlassButton
                        size="sm"
                        icon={<KeyRound className="h-3.5 w-3.5" />}
                        onClick={() => void runSyncSecrets(app.id, app.name)}
                      >
                        Sync Secret HMACs
                      </GlassButton>
                      <GlassButton
                        size="sm"
                        icon={<ShieldCheck className="h-3.5 w-3.5" />}
                        onClick={() =>
                          void runCreateBaseline(app.id, app.name, app.source_namespace)
                        }
                      >
                        Capture PVC Merkle Baseline
                      </GlassButton>
                    </>
                  )}
                </div>
              </div>
            </GlassCard>
          ))}
        </div>
      )}
    </div>
  );
}
