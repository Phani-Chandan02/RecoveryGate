import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Lock, Shield, UserPlus } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { authApi, overviewApi } from "../services/apiClient";
import type { AuditLogResponse, UserResponse, UserRole } from "../types/api";
import { GlassCard } from "../components/ui/GlassCard";
import { GlassButton } from "../components/ui/GlassButton";
import { StatusBadge } from "../components/ui/StatusBadge";
import { DataTable, type ColumnDef } from "../components/ui/DataTable";
import { EmptyState, ErrorAlert, SkeletonPanel } from "../components/ui/StateViews";

export function AuditSettingsPage() {
  const { user, hasRole } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = hasRole("admin");

  const [actionFilter, setActionFilter] = useState("");
  const logsQuery = useQuery({
    queryKey: ["audit-logs", actionFilter],
    queryFn: () => overviewApi.listAuditLogs(100, actionFilter || undefined),
  });
  const usersQuery = useQuery({
    queryKey: ["auth-users"],
    queryFn: authApi.listUsers,
    enabled: isAdmin,
  });

  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<UserRole>("viewer");
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);

  const createUserMutation = useMutation({
    mutationFn: authApi.createUser,
    onSuccess: async (created) => {
      setEmail("");
      setFullName("");
      setPassword("");
      setErr(null);
      setMsg(`Created RBAC user '${created.email}' with role '${created.role}'.`);
      await queryClient.invalidateQueries({ queryKey: ["auth-users"] });
      await queryClient.invalidateQueries({ queryKey: ["audit-logs"] });
    },
    onError: (e) => setErr(e),
  });

  const handleCreateUser = (e: FormEvent) => {
    e.preventDefault();
    createUserMutation.mutate({
      email: email.trim(),
      full_name: fullName.trim(),
      password,
      role,
    });
  };

  const logCols: Array<ColumnDef<AuditLogResponse>> = [
    {
      key: "time",
      header: "Timestamp",
      render: (l) => (
        <span className="font-mono-tech text-xs text-slate-300 tabular-metrics">
          {new Date(l.created_at).toLocaleString()}
        </span>
      ),
    },
    {
      key: "action",
      header: "Action",
      render: (l) => (
        <span className="font-mono-tech text-xs font-semibold text-teal-300">{l.action}</span>
      ),
    },
    {
      key: "actor",
      header: "Actor",
      render: (l) => (
        <span className="text-xs text-slate-200">{l.user_email ?? l.user_id ?? "system"}</span>
      ),
    },
    {
      key: "resource",
      header: "Resource",
      render: (l) => (
        <span className="font-mono-tech text-xs text-slate-400">
          {l.resource_type} {l.resource_id ? `(${l.resource_id.slice(0, 14)}...)` : ""}
        </span>
      ),
    },
  ];

  const userCols: Array<ColumnDef<UserResponse>> = [
    {
      key: "email",
      header: "User",
      render: (u) => (
        <div>
          <p className="font-medium text-white">{u.full_name}</p>
          <p className="font-mono-tech text-xs text-slate-400">{u.email}</p>
        </div>
      ),
    },
    {
      key: "role",
      header: "Role",
      render: (u) => <span className="font-mono-tech text-xs text-teal-300">{u.role}</span>,
    },
    {
      key: "active",
      header: "Status",
      render: (u) => <StatusBadge status={u.is_active ? "VERIFIED" : "REVOKED"} />,
    },
  ];

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold tracking-tight text-white">Audit &amp; Settings</h2>
        <p className="text-sm text-slate-400 mt-1">
          Immutable privileged audit trail, RBAC user administration, and key-custody security posture.
        </p>
      </div>

      {msg && (
        <div className="rg-confirm-pulse rounded-xl bg-emerald-500/15 border border-emerald-400/35 px-4 py-3 text-sm text-emerald-100">
          {msg}
        </div>
      )}
      {err !== null && <ErrorAlert error={err} context="RBAC Management" />}

      <GlassCard
        variant="elevated"
        title="Key Custody & Security Boundary Posture"
        subtitle={`Signed in as ${user?.email ?? ""} (${user?.role ?? ""})`}
        action={<Shield className="h-4 w-4 text-teal-300" />}
      >
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs text-slate-300">
          <div className="rounded-xl bg-slate-950/55 p-3.5">
            <p className="font-semibold text-white">Cluster Credentials</p>
            <p className="mt-1 text-slate-400">
              Kubeconfigs remain isolated on the worker host and are never served to the browser.
            </p>
          </div>
          <div className="rounded-xl bg-slate-950/55 p-3.5">
            <p className="font-semibold text-white">Ed25519 Key Separation</p>
            <p className="mt-1 text-slate-400">
              Contract-approval keys and Evidence-signing keys remain separated from PostgreSQL.
            </p>
          </div>
          <div className="rounded-xl bg-slate-950/55 p-3.5">
            <p className="font-semibold text-white">Zero Plaintext Secrets</p>
            <p className="mt-1 text-slate-400">
              Secret lineage stores keyed HMAC-SHA256 digests only; HMAC keys stay outside the database.
            </p>
          </div>
        </div>
      </GlassCard>

      {isAdmin ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <GlassCard title="Create RBAC User" subtitle="Admin-only account provisioning">
            <form onSubmit={handleCreateUser} className="space-y-3">
              <input
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Full name"
                className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
              />
              <input
                required
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="engineer@recoverygate.org"
                className="rg-focus-ring w-full rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
              />
              <div className="grid grid-cols-2 gap-3">
                <input
                  required
                  type="password"
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Min 8 chars"
                  className="rg-focus-ring rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
                />
                <select
                  value={role}
                  onChange={(e) => setRole(e.target.value as UserRole)}
                  className="rg-focus-ring rounded-xl bg-slate-950/60 border border-slate-700 px-3 py-2 text-sm text-slate-100"
                >
                  <option value="viewer">viewer</option>
                  <option value="operator">operator</option>
                  <option value="security_engineer">security_engineer</option>
                  <option value="admin">admin</option>
                </select>
              </div>
              <GlassButton
                type="submit"
                variant="primary"
                icon={<UserPlus className="h-4 w-4" />}
                isLoading={createUserMutation.isPending}
              >
                Create User
              </GlassButton>
            </form>
          </GlassCard>

          <GlassCard title="Registered Platform Users" subtitle="Active RBAC accounts">
            {usersQuery.isLoading ? (
              <SkeletonPanel rows={3} />
            ) : (
              <DataTable
                columns={userCols}
                rows={usersQuery.data ?? []}
                rowKey={(u) => u.id}
                emptyState={<EmptyState title="No users found" description="Seed RBAC users first." />}
              />
            )}
          </GlassCard>
        </div>
      ) : (
        <div className="rounded-xl bg-amber-500/12 border border-amber-400/30 p-4 flex items-center gap-3 text-xs text-amber-100">
          <Lock className="h-4 w-4 shrink-0 text-amber-300" />
          <span>User directory &amp; provisioning require the &ldquo;admin&rdquo; RBAC role.</span>
        </div>
      )}

      <GlassCard
        title="Immutable Audit Trail"
        subtitle="Privileged platform operations recorded in PostgreSQL"
        action={
          <input
            aria-label="Filter audit actions"
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            placeholder="Filter prefix (e.g. contract.)"
            className="rg-focus-ring rounded-xl bg-slate-950/70 border border-slate-700 px-3 py-1.5 text-xs text-slate-100"
          />
        }
      >
        {logsQuery.isLoading ? (
          <SkeletonPanel rows={4} />
        ) : logsQuery.isError ? (
          <ErrorAlert error={logsQuery.error} context="Audit Logs" />
        ) : (
          <DataTable
            columns={logCols}
            rows={logsQuery.data ?? []}
            rowKey={(l) => l.id}
            emptyState={
              <EmptyState
                title="No audit events recorded"
                description="Sign-ins, contract approvals, drill triggers, and verifications are logged here."
              />
            }
          />
        )}
      </GlassCard>
    </div>
  );
}
