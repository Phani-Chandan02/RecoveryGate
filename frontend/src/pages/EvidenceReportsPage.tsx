import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Download, Eye, ShieldCheck } from "lucide-react";
import { reportsApi } from "../services/apiClient";
import type { EvidenceReportResponse, EvidenceReportVerifyResponse } from "../types/api";
import { GlassCard } from "../components/ui/GlassCard";
import { GlassButton } from "../components/ui/GlassButton";
import { StatusBadge } from "../components/ui/StatusBadge";
import { DataTable, type ColumnDef } from "../components/ui/DataTable";
import { EmptyState, ErrorAlert, SkeletonPanel } from "../components/ui/StateViews";

export function EvidenceReportsPage() {
  const [decisionFilter, setDecisionFilter] = useState("");
  const reportsQuery = useQuery({
    queryKey: ["reports", decisionFilter],
    queryFn: () => reportsApi.list(decisionFilter || undefined),
  });

  const [verifyResult, setVerifyResult] = useState<EvidenceReportVerifyResponse | null>(null);
  const [previewHtml, setPreviewHtml] = useState<string | null>(null);
  const [err, setErr] = useState<unknown>(null);

  const verifyMutation = useMutation({
    mutationFn: reportsApi.verify,
    onSuccess: (res) => {
      setErr(null);
      setVerifyResult(res);
    },
    onError: (e) => setErr(e),
  });

  const openPreview = async (reportId: string) => {
    setErr(null);
    try {
      const html = await reportsApi.fetchHtml(reportId);
      setPreviewHtml(html);
    } catch (e) {
      setErr(e);
    }
  };

  const downloadJson = (report: EvidenceReportResponse) => {
    const blob = new Blob([JSON.stringify(report.json_report, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `recoverygate-report-${report.id}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const cols: Array<ColumnDef<EvidenceReportResponse>> = [
    {
      key: "id",
      header: "Report / SHA-256 Digest",
      render: (r) => (
        <div>
          <p className="font-mono-tech text-xs font-semibold text-white">{r.id}</p>
          <p className="font-mono-tech text-[11px] text-slate-400">
            {r.report_hash_sha256.slice(0, 28)}... &middot; key:{r.signer_key_id}
          </p>
        </div>
      ),
    },
    {
      key: "decision",
      header: "Decision",
      render: (r) => <StatusBadge status={r.decision} />,
    },
    {
      key: "generated",
      header: "Generated",
      render: (r) => (
        <span className="font-mono-tech text-xs text-slate-300 tabular-metrics">
          {new Date(r.generated_at).toLocaleString()}
        </span>
      ),
    },
    {
      key: "actions",
      header: "",
      align: "right",
      render: (r) => (
        <div className="inline-flex flex-wrap items-center gap-2">
          <GlassButton
            size="sm"
            variant="primary"
            icon={<ShieldCheck className="h-3.5 w-3.5" />}
            isLoading={verifyMutation.isPending}
            onClick={() => verifyMutation.mutate(r.id)}
          >
            Verify Signature
          </GlassButton>
          <GlassButton
            size="sm"
            icon={<Eye className="h-3.5 w-3.5" />}
            onClick={() => void openPreview(r.id)}
          >
            HTML
          </GlassButton>
          <GlassButton
            size="sm"
            icon={<Download className="h-3.5 w-3.5" />}
            onClick={() => downloadJson(r)}
          >
            JSON
          </GlassButton>
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-white">Evidence &amp; Reports</h2>
          <p className="text-sm text-slate-400 mt-1">
            Cryptographically hashed (SHA-256) and Ed25519 signed assurance reports with live verification.
          </p>
        </div>
        <select
          aria-label="Filter by decision"
          value={decisionFilter}
          onChange={(e) => setDecisionFilter(e.target.value)}
          className="rg-focus-ring rounded-xl bg-slate-900/80 border border-slate-700 px-3 py-2 text-sm text-slate-100"
        >
          <option value="">All Decisions</option>
          <option value="ACCEPT">ACCEPT</option>
          <option value="REJECT">REJECT</option>
          <option value="MANUAL_REVIEW">MANUAL_REVIEW</option>
        </select>
      </div>

      {err !== null && <ErrorAlert error={err} context="Evidence Report" />}

      {verifyResult && (
        <GlassCard
          variant="elevated"
          title="Cryptographic Integrity Verification"
          subtitle={`Report ${verifyResult.report_id}`}
          action={<StatusBadge status={verifyResult.verified ? "PASS" : "FAIL"} size="md" />}
        >
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
            <div className="rounded-xl bg-slate-950/55 p-3">
              <p className="text-slate-400">SHA-256 Digest Match</p>
              <div className="mt-1">
                <StatusBadge status={verifyResult.hash_valid ? "PASS" : "FAIL"} />
              </div>
            </div>
            <div className="rounded-xl bg-slate-950/55 p-3">
              <p className="text-slate-400">Ed25519 Signature Match</p>
              <div className="mt-1">
                <StatusBadge status={verifyResult.signature_valid ? "PASS" : "FAIL"} />
              </div>
            </div>
            <div className="rounded-xl bg-slate-950/55 p-3">
              <p className="text-slate-400">Signer Key ID</p>
              <p className="font-mono-tech text-teal-300 mt-1">{verifyResult.signer_key_id}</p>
            </div>
          </div>
          <p className="mt-3 text-xs text-slate-300">{verifyResult.message}</p>
        </GlassCard>
      )}

      <GlassCard title="Signed Evidence Archive" subtitle="Audit-ready outputs generated after drill completion">
        {reportsQuery.isLoading ? (
          <SkeletonPanel rows={3} />
        ) : reportsQuery.isError ? (
          <ErrorAlert error={reportsQuery.error} context="Load Reports" />
        ) : (
          <DataTable
            columns={cols}
            rows={reportsQuery.data ?? []}
            rowKey={(r) => r.id}
            emptyState={
              <EmptyState
                title="No signed evidence reports yet"
                description="Execute a recovery drill to generate SHA-256 + Ed25519 signed JSON and HTML reports."
              />
            }
          />
        )}
      </GlassCard>

      {previewHtml && (
        <GlassCard
          title="HTML Evidence Report Preview"
          subtitle="Rendered inside a sandboxed iframe without JavaScript execution"
          action={
            <GlassButton size="sm" variant="ghost" onClick={() => setPreviewHtml(null)}>
              Close Preview
            </GlassButton>
          }
        >
          <iframe
            title="Signed Evidence Report Preview"
            sandbox=""
            srcDoc={previewHtml}
            className="w-full h-[460px] rounded-xl bg-white border border-slate-700"
          />
        </GlassCard>
      )}
    </div>
  );
}
