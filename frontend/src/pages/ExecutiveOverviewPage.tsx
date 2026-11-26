import { useQuery } from "@tanstack/react-query";
import { fetchApiHealth } from "../services/apiClient";

export function ExecutiveOverviewPage() {
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["api-health"],
    queryFn: fetchApiHealth,
    retry: 1,
  });

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-slate-900">
          Executive Overview
        </h2>
        <p className="text-sm text-slate-600 mt-1">
          Live operational readiness metrics will populate here as applications,
          Recovery Contracts, and recovery drills are executed against the
          backend API.
        </p>
      </div>

      <div className="bg-white border border-slate-200 rounded p-5">
        <h3 className="text-sm font-semibold text-slate-800 mb-3">
          Control Plane Connectivity
        </h3>
        {isLoading && (
          <p className="text-sm text-slate-600">Checking FastAPI backend...</p>
        )}
        {isError && (
          <div className="text-sm text-red-700 bg-red-50 border border-red-200 rounded p-3">
            Backend API unavailable:{" "}
            {error instanceof Error ? error.message : "Unknown error"}
          </div>
        )}
        {data && (
          <div className="flex items-center gap-3 text-sm">
            <span className="inline-block px-2 py-0.5 text-xs font-medium bg-emerald-50 text-emerald-700 border border-emerald-200 rounded">
              CONNECTED
            </span>
            <span className="text-slate-700 font-mono">
              service={data.service ?? "recoverygate-api"} status={data.status}
            </span>
          </div>
        )}
      </div>

      <div className="bg-white border border-slate-200 rounded p-5">
        <h3 className="text-sm font-semibold text-slate-800 mb-2">
          Operational Data Notice
        </h3>
        <p className="text-sm text-slate-600">
          No applications or recovery drills have been recorded yet. Per
          RecoveryGate integrity rules, zero placeholder readiness scores or
          simulated metrics are displayed.
        </p>
      </div>
    </div>
  );
}
