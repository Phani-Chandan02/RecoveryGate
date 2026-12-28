import type { ReactNode } from "react";
import { AlertOctagon, Inbox, Lock } from "lucide-react";
import { ApiError } from "../../services/apiClient";

export function SkeletonPanel({ rows = 3 }: { rows?: number }) {
  return (
    <div className="space-y-3 animate-pulse" aria-busy="true" aria-label="Loading panel">
      <div className="h-4 w-44 rounded bg-slate-700/50" />
      {Array.from({ length: rows }).map((_, idx) => (
        <div key={idx} className="h-11 w-full rounded-xl bg-slate-800/45" />
      ))}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="rounded-xl bg-slate-950/35 p-6 text-center flex flex-col items-center justify-center gap-2">
      <div className="h-10 w-10 rounded-full bg-slate-800/70 flex items-center justify-center text-slate-400">
        <Inbox className="h-5 w-5" aria-hidden="true" />
      </div>
      <p className="text-sm font-medium text-slate-200">{title}</p>
      <p className="text-xs text-slate-400 max-w-md leading-relaxed">{description}</p>
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function ErrorAlert({ error, context }: { error: unknown; context?: string }) {
  const isForbidden = error instanceof ApiError && error.status === 403;
  const message =
    error instanceof Error ? error.message : "An unexpected backend request error occurred.";

  return (
    <div
      role="alert"
      className={`rounded-xl p-4 flex items-start gap-3 text-sm ${
        isForbidden
          ? "bg-amber-500/15 border border-amber-400/35 text-amber-100"
          : "bg-rose-500/15 border border-rose-400/35 text-rose-100"
      }`}
    >
      {isForbidden ? (
        <Lock className="h-5 w-5 shrink-0 text-amber-300 mt-0.5" aria-hidden="true" />
      ) : (
        <AlertOctagon className="h-5 w-5 shrink-0 text-rose-300 mt-0.5" aria-hidden="true" />
      )}
      <div className="min-w-0">
        <p className="font-semibold">
          {isForbidden
            ? "Permission Required"
            : context
              ? `${context} Failed`
              : "Request Error"}
        </p>
        <p className="text-xs mt-1 opacity-90 break-words">{message}</p>
      </div>
    </div>
  );
}

export function MetricStat({
  label,
  value,
  hint,
  accent = "default",
}: {
  label: string;
  value: string | number;
  hint?: string;
  accent?: "default" | "teal" | "rose" | "amber";
}) {
  const accentMap = {
    default: "text-slate-50",
    teal: "text-teal-300",
    rose: "text-rose-300",
    amber: "text-amber-300",
  };
  return (
    <div className="rg-glass-surface rounded-2xl p-4">
      <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
        {label}
      </p>
      <p className={`mt-2 text-2xl font-bold tabular-metrics tracking-tight ${accentMap[accent]}`}>
        {value}
      </p>
      {hint && <p className="mt-1 text-xs text-slate-400">{hint}</p>}
    </div>
  );
}
