import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Clock,
  MinusCircle,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";

interface StatusBadgeProps {
  status: string | null | undefined;
  size?: "sm" | "md";
}

interface BadgeStyle {
  classes: string;
  icon: typeof CheckCircle2;
  label: string;
}

const STYLE_MAP: Record<string, BadgeStyle> = {
  ACCEPT: {
    classes: "bg-emerald-500/18 text-emerald-200 border-emerald-400/40",
    icon: ShieldCheck,
    label: "ACCEPT",
  },
  PASS: {
    classes: "bg-emerald-500/18 text-emerald-200 border-emerald-400/40",
    icon: CheckCircle2,
    label: "PASS",
  },
  APPROVED: {
    classes: "bg-emerald-500/18 text-emerald-200 border-emerald-400/40",
    icon: CheckCircle2,
    label: "APPROVED",
  },
  APPROVED_FOR_RECOVERY: {
    classes: "bg-emerald-500/18 text-emerald-200 border-emerald-400/40",
    icon: ShieldCheck,
    label: "APPROVED FOR RECOVERY",
  },
  VERIFIED: {
    classes: "bg-emerald-500/18 text-emerald-200 border-emerald-400/40",
    icon: CheckCircle2,
    label: "VERIFIED",
  },
  COMPLETED: {
    classes: "bg-emerald-500/16 text-emerald-200 border-emerald-400/35",
    icon: CheckCircle2,
    label: "COMPLETED",
  },
  PRE_INCIDENT_CANDIDATE: {
    classes: "bg-teal-500/18 text-teal-200 border-teal-400/35",
    icon: ShieldCheck,
    label: "PRE-INCIDENT CANDIDATE",
  },
  REJECT: {
    classes: "bg-rose-500/20 text-rose-200 border-rose-400/45",
    icon: ShieldAlert,
    label: "REJECT",
  },
  FAIL: {
    classes: "bg-rose-500/20 text-rose-200 border-rose-400/45",
    icon: XCircle,
    label: "FAIL",
  },
  FAILED: {
    classes: "bg-rose-500/20 text-rose-200 border-rose-400/45",
    icon: XCircle,
    label: "FAILED",
  },
  COMPROMISED: {
    classes: "bg-rose-500/20 text-rose-200 border-rose-400/45",
    icon: ShieldAlert,
    label: "COMPROMISED",
  },
  REVOKED: {
    classes: "bg-rose-500/20 text-rose-200 border-rose-400/45",
    icon: XCircle,
    label: "REVOKED",
  },
  MANUAL_REVIEW: {
    classes: "bg-amber-500/18 text-amber-200 border-amber-400/40",
    icon: AlertTriangle,
    label: "MANUAL REVIEW",
  },
  TAINTED_CANDIDATE: {
    classes: "bg-amber-500/18 text-amber-200 border-amber-400/40",
    icon: AlertTriangle,
    label: "TAINTED CANDIDATE",
  },
  INVESTIGATION_REQUIRED: {
    classes: "bg-orange-500/20 text-orange-200 border-orange-400/40",
    icon: AlertOctagon,
    label: "INVESTIGATION REQUIRED",
  },
  UNKNOWN: {
    classes: "bg-amber-500/15 text-amber-200 border-amber-400/35",
    icon: AlertTriangle,
    label: "UNKNOWN",
  },
  ERROR: {
    classes: "bg-orange-500/20 text-orange-200 border-orange-400/45",
    icon: AlertOctagon,
    label: "ERROR",
  },
  QUEUED: {
    classes: "bg-sky-500/18 text-sky-200 border-sky-400/35",
    icon: Clock,
    label: "QUEUED",
  },
  RUNNING: {
    classes: "bg-sky-500/20 text-sky-200 border-sky-400/40",
    icon: Clock,
    label: "RUNNING",
  },
  SKIPPED_DISABLED: {
    classes: "bg-slate-600/25 text-slate-300 border-slate-400/30",
    icon: MinusCircle,
    label: "SKIPPED (DISABLED)",
  },
};

export function StatusBadge({ status, size = "sm" }: StatusBadgeProps) {
  const raw = (status ?? "UNTESTED").toUpperCase();
  const entry = STYLE_MAP[raw] ?? {
    classes: "bg-slate-700/40 text-slate-200 border-slate-400/30",
    icon: MinusCircle,
    label: raw.replace(/_/g, " "),
  };
  const Icon = entry.icon;
  const sizing = size === "md" ? "px-3 py-1 text-xs gap-1.5" : "px-2.5 py-0.5 text-[11px] gap-1";

  return (
    <span
      className={`inline-flex items-center font-semibold tracking-wide rounded-full border whitespace-nowrap ${entry.classes} ${sizing}`}
    >
      <Icon className={size === "md" ? "h-3.5 w-3.5 shrink-0" : "h-3 w-3 shrink-0"} aria-hidden="true" />
      <span>{entry.label}</span>
    </span>
  );
}
