import { z } from "zod";
import {
  ApplicationResponseSchema,
  AuditLogResponseSchema,
  BlastRadiusResponseSchema,
  ClusterNetworkCapabilitiesResponseSchema,
  ContractCanonicalResponseSchema,
  ContractResponseSchema,
  ContractValidateResponseSchema,
  ContractVersionResponseSchema,
  DependencyEdgeResponseSchema,
  DependencyGraphResponseSchema,
  DrillResponseSchema,
  DrillResultsResponseSchema,
  EvidenceReportResponseSchema,
  EvidenceReportVerifyResponseSchema,
  HealthResponse,
  HealthResponseSchema,
  IncidentDetailResponseSchema,
  IncidentResponseSchema,
  NetworkContainmentProbeResponseSchema,
  OverviewSummaryResponseSchema,
  PvcBaselineCanonicalResponseSchema,
  PvcBaselineResponseSchema,
  RecoveryPlanResponseSchema,
  RecoveryPointResponseSchema,
  SecretFingerprintResponseSchema,
  TokenResponseSchema,
  UserResponseSchema,
  type UserRole,
} from "../types/api";

const TOKEN_STORAGE_KEY = "recoverygate_jwt";

// Uses same-origin proxy in dev by default unless VITE_API_BASE_URL is explicitly provided
const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/$/, "");

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

export function getStoredToken(): string | null {
  try {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) {
      window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // ignore storage errors
  }
}

async function requestJson<T>(
  path: string,
  schema: z.ZodType<T, z.ZodTypeDef, unknown>,
  options: {
    method?: string;
    body?: unknown;
    auth?: boolean;
  } = {}
): Promise<T> {
  const { method = "GET", body, auth = true } = options;
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (auth) {
    const token = getStoredToken();
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const errJson = (await response.json()) as { detail?: unknown };
      if (typeof errJson.detail === "string") {
        detail = errJson.detail;
      } else if (Array.isArray(errJson.detail)) {
        detail = errJson.detail
          .map((item) =>
            typeof item === "object" && item !== null && "msg" in item
              ? String((item as { msg: unknown }).msg)
              : JSON.stringify(item)
          )
          .join("; ");
      }
    } catch {
      detail = response.statusText || detail;
    }
    throw new ApiError(response.status, detail);
  }

  const json: unknown = await response.json();
  return schema.parse(json);
}

export async function fetchApiHealth(): Promise<HealthResponse> {
  return requestJson("/health", HealthResponseSchema, { auth: false });
}

export const authApi = {
  login: async (email: string, password: string) => {
    const tok = await requestJson("/api/v1/auth/login", TokenResponseSchema, {
      method: "POST",
      body: { email, password },
      auth: false,
    });
    setStoredToken(tok.access_token);
    return tok;
  },
  me: () => requestJson("/api/v1/auth/me", UserResponseSchema),
  listUsers: () => requestJson("/api/v1/auth/users", z.array(UserResponseSchema)),
  createUser: (payload: {
    email: string;
    password: string;
    full_name: string;
    role: UserRole;
  }) =>
    requestJson("/api/v1/auth/users", UserResponseSchema, {
      method: "POST",
      body: payload,
    }),
};

export const overviewApi = {
  getSummary: () => requestJson("/api/v1/overview", OverviewSummaryResponseSchema),
  listAuditLogs: (limit = 100, action?: string) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (action) params.set("action", action);
    return requestJson(`/api/v1/audit-logs?${params.toString()}`, z.array(AuditLogResponseSchema));
  },
};

export const applicationsApi = {
  list: () => requestJson("/api/v1/applications", z.array(ApplicationResponseSchema)),
  get: (appId: string) => requestJson(`/api/v1/applications/${appId}`, ApplicationResponseSchema),
  create: (payload: {
    name: string;
    criticality: "critical" | "high" | "medium" | "low";
    source_namespace: string;
    description?: string | null;
    components: Array<{
      name: string;
      component_type: "database" | "application" | "cache" | "storage" | "proxy" | "queue" | "other";
      criticality: "critical" | "high" | "medium" | "low";
      namespace: string;
      image_reference?: string | null;
    }>;
  }) =>
    requestJson("/api/v1/applications", ApplicationResponseSchema, {
      method: "POST",
      body: payload,
    }),
  getDependencyGraph: (appId: string) =>
    requestJson(`/api/v1/applications/${appId}/dependency-graph`, DependencyGraphResponseSchema),
  addDependency: (
    appId: string,
    payload: {
      from_component_name: string;
      to_component_name: string;
      dependency_type?: string;
    }
  ) =>
    requestJson(`/api/v1/applications/${appId}/dependencies`, DependencyEdgeResponseSchema, {
      method: "POST",
      body: payload,
    }),
  syncBackups: (appId: string) =>
    requestJson(
      `/api/v1/applications/${appId}/backups/sync`,
      z.array(RecoveryPointResponseSchema),
      { method: "POST" }
    ),
  createBackup: (appId: string, payload: { backup_name: string; wait: boolean }) =>
    requestJson(`/api/v1/applications/${appId}/backups`, RecoveryPointResponseSchema, {
      method: "POST",
      body: payload,
    }),
  listPvcBaselines: (appId: string) =>
    requestJson(`/api/v1/applications/${appId}/pvc-baselines`, z.array(PvcBaselineResponseSchema)),
  createPvcBaseline: (
    appId: string,
    payload: {
      policy_id: string;
      pvc_name: string;
      excluded_paths?: string[];
      capture_from_cluster: boolean;
      inspection_namespace?: string;
      entries?: Array<{
        path: string;
        file_type: "file" | "dir" | "symlink" | "other";
        size: number;
        mode: string;
        uid: number;
        gid: number;
        sha256?: string;
      }>;
    }
  ) =>
    requestJson(`/api/v1/applications/${appId}/pvc-baselines`, PvcBaselineResponseSchema, {
      method: "POST",
      body: payload,
    }),
  listSecretFingerprints: (appId: string) =>
    requestJson(
      `/api/v1/applications/${appId}/secret-fingerprints`,
      z.array(SecretFingerprintResponseSchema)
    ),
  syncSecretFingerprints: (appId: string, clusterId = "kind-recoverygate-source") =>
    requestJson(
      `/api/v1/applications/${appId}/secret-fingerprints/sync`,
      z.array(SecretFingerprintResponseSchema),
      {
        method: "POST",
        body: { cluster_id: clusterId },
      }
    ),
  probeNetworkContainment: (
    appId: string,
    payload: {
      target_namespace: string;
      allowed_cni?: string[];
      positive_controls_required?: boolean;
    }
  ) =>
    requestJson(
      `/api/v1/applications/${appId}/network-containment/probe`,
      NetworkContainmentProbeResponseSchema,
      { method: "POST", body: payload }
    ),
};

export const contractsApi = {
  list: () => requestJson("/api/v1/contracts", z.array(ContractResponseSchema)),
  validateYaml: (rawYaml: string) =>
    requestJson("/api/v1/contracts/validate", ContractValidateResponseSchema, {
      method: "POST",
      body: { raw_yaml: rawYaml },
    }),
  createVersion: (payload: { application_id: string; name: string; raw_yaml: string }) =>
    requestJson("/api/v1/contracts", ContractResponseSchema, {
      method: "POST",
      body: payload,
    }),
  getCanonical: (contractId: string, versionNumber: number) =>
    requestJson(
      `/api/v1/contracts/${contractId}/versions/${versionNumber}/canonical`,
      ContractCanonicalResponseSchema,
      { method: "POST" }
    ),
  approveVersion: (
    contractId: string,
    versionNumber: number,
    payload: { signer_key_id: string; signature_b64: string }
  ) =>
    requestJson(
      `/api/v1/contracts/${contractId}/versions/${versionNumber}/approve`,
      ContractVersionResponseSchema,
      { method: "POST", body: payload }
    ),
  revokeVersion: (contractId: string, versionNumber: number, reason: string) =>
    requestJson(
      `/api/v1/contracts/${contractId}/versions/${versionNumber}/revoke`,
      ContractVersionResponseSchema,
      { method: "POST", body: { reason } }
    ),
};

export const recoveryPointsApi = {
  list: (applicationId?: string) => {
    const query = applicationId ? `?application_id=${applicationId}` : "";
    return requestJson(`/api/v1/recovery-points${query}`, z.array(RecoveryPointResponseSchema));
  },
  approve: (rpId: string, reason: string) =>
    requestJson(`/api/v1/recovery-points/${rpId}/approve`, RecoveryPointResponseSchema, {
      method: "POST",
      body: { reason },
    }),
};

export const drillsApi = {
  list: (applicationId?: string) => {
    const query = applicationId ? `?application_id=${applicationId}` : "";
    return requestJson(`/api/v1/drills${query}`, z.array(DrillResponseSchema));
  },
  get: (drillId: string) => requestJson(`/api/v1/drills/${drillId}`, DrillResponseSchema),
  getResults: (drillId: string) =>
    requestJson(`/api/v1/drills/${drillId}/results`, DrillResultsResponseSchema),
  create: (payload: {
    application_id: string;
    contract_version_id: string;
    recovery_point_id: string;
    timeout_seconds?: number;
    max_retries?: number;
    cleanup_after_drill?: boolean;
  }) =>
    requestJson("/api/v1/drills", DrillResponseSchema, {
      method: "POST",
      body: payload,
    }),
  cancel: (drillId: string) =>
    requestJson(`/api/v1/drills/${drillId}/cancel`, DrillResponseSchema, {
      method: "POST",
    }),
};

export const incidentsApi = {
  list: () => requestJson("/api/v1/incidents", z.array(IncidentResponseSchema)),
  getDetail: (incidentId: string) =>
    requestJson(`/api/v1/incidents/${incidentId}`, IncidentDetailResponseSchema),
  create: (payload: {
    title: string;
    category: string;
    earliest_compromise_at?: string | null;
    compromise_window_end?: string | null;
    timing_confidence: "CONFIRMED" | "ESTIMATED" | "UNKNOWN";
    affected_components: Array<{
      component_id: string;
      compromise_status: "affected" | "compromised" | "suspected" | "contained";
      notes?: string;
    }>;
  }) =>
    requestJson("/api/v1/incidents", IncidentResponseSchema, {
      method: "POST",
      body: payload,
    }),
  updateAffected: (
    incidentId: string,
    components: Array<{
      component_id: string;
      compromise_status: "affected" | "compromised" | "suspected" | "contained";
      notes?: string;
    }>
  ) =>
    requestJson(`/api/v1/incidents/${incidentId}/affected-components`, IncidentResponseSchema, {
      method: "POST",
      body: { components },
    }),
  getBlastRadius: (incidentId: string, discoverCluster = false) =>
    requestJson(
      `/api/v1/incidents/${incidentId}/blast-radius?discover_cluster=${discoverCluster}`,
      BlastRadiusResponseSchema
    ),
  generatePlan: (incidentId: string, discoverCluster = false) =>
    requestJson(
      `/api/v1/incidents/${incidentId}/recovery-plan?discover_cluster=${discoverCluster}`,
      RecoveryPlanResponseSchema,
      { method: "POST" }
    ),
};

export const securityExtensionsApi = {
  getClusterCapabilities: (allowedCni?: string[]) => {
    const params = new URLSearchParams();
    for (const cni of allowedCni ?? []) params.append("allowed_cni", cni);
    const suffix = params.toString() ? `?${params.toString()}` : "";
    return requestJson(
      `/api/v1/network-containment/clusters/recovery/capabilities${suffix}`,
      ClusterNetworkCapabilitiesResponseSchema
    );
  },
  getPvcCanonical: (baselineId: string) =>
    requestJson(
      `/api/v1/pvc-baselines/${baselineId}/canonical`,
      PvcBaselineCanonicalResponseSchema,
      { method: "POST" }
    ),
  approvePvcBaseline: (
    baselineId: string,
    payload: { signer_key_id: string; signature_b64: string }
  ) =>
    requestJson(`/api/v1/pvc-baselines/${baselineId}/approve`, PvcBaselineResponseSchema, {
      method: "POST",
      body: payload,
    }),
  approveSecretRotation: (fingerprintId: string, reason: string) =>
    requestJson(
      `/api/v1/secret-fingerprints/${fingerprintId}/approve-rotation`,
      SecretFingerprintResponseSchema,
      { method: "POST", body: { reason } }
    ),
};

export const reportsApi = {
  list: (decision?: string) => {
    const query = decision ? `?decision=${encodeURIComponent(decision)}` : "";
    return requestJson(`/api/v1/reports${query}`, z.array(EvidenceReportResponseSchema));
  },
  verify: (reportId: string) =>
    requestJson(`/api/v1/reports/${reportId}/verify`, EvidenceReportVerifyResponseSchema, {
      method: "POST",
    }),
  fetchHtml: async (reportId: string): Promise<string> => {
    const token = getStoredToken();
    const res = await fetch(`${API_BASE_URL}/api/v1/reports/${reportId}?format=html`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      throw new ApiError(res.status, `Failed to load HTML report (HTTP ${res.status})`);
    }
    return res.text();
  },
};
