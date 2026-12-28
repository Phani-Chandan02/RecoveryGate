import { z } from "zod";

export const HealthResponseSchema = z.object({
  status: z.string(),
  service: z.string().optional(),
});
export type HealthResponse = z.infer<typeof HealthResponseSchema>;

export const ApiHealthResponseSchema = z.object({
  status: z.string(),
});

export type DecisionType = "ACCEPT" | "REJECT" | "MANUAL_REVIEW";
export type CheckOutcome = "PASS" | "FAIL" | "UNKNOWN" | "ERROR" | "SKIPPED_DISABLED";
export type UserRole = "admin" | "security_engineer" | "operator" | "viewer";

export const TokenResponseSchema = z.object({
  access_token: z.string(),
  token_type: z.string().default("bearer"),
});
export type TokenResponse = z.infer<typeof TokenResponseSchema>;

export const UserResponseSchema = z.object({
  id: z.string().uuid(),
  email: z.string().email(),
  full_name: z.string(),
  role: z.string(),
  is_active: z.boolean(),
  created_at: z.string(),
});
export type UserResponse = z.infer<typeof UserResponseSchema>;

export const ComponentResponseSchema = z.object({
  id: z.string().uuid(),
  application_id: z.string().uuid(),
  name: z.string(),
  component_type: z.string(),
  criticality: z.string(),
  namespace: z.string(),
  image_reference: z.string().nullable(),
  image_digest: z.string().nullable(),
});
export type ComponentResponse = z.infer<typeof ComponentResponseSchema>;

export const ApplicationResponseSchema = z.object({
  id: z.string().uuid(),
  name: z.string(),
  criticality: z.string(),
  source_namespace: z.string(),
  description: z.string().nullable(),
  created_at: z.string(),
  components: z.array(ComponentResponseSchema).default([]),
});
export type ApplicationResponse = z.infer<typeof ApplicationResponseSchema>;

export const DependencyEdgeResponseSchema = z.object({
  id: z.string().uuid(),
  from_component_id: z.string().uuid(),
  to_component_id: z.string().uuid(),
  from_component_name: z.string(),
  to_component_name: z.string(),
  dependency_type: z.string(),
  confidence: z.string(),
  evidence_metadata: z.record(z.unknown()),
});
export type DependencyEdgeResponse = z.infer<typeof DependencyEdgeResponseSchema>;

export const DependencyGraphResponseSchema = z.object({
  application_id: z.string().uuid(),
  application_name: z.string(),
  nodes: z.array(ComponentResponseSchema),
  edges: z.array(DependencyEdgeResponseSchema),
  recommended_recovery_order: z.array(z.string()),
});
export type DependencyGraphResponse = z.infer<typeof DependencyGraphResponseSchema>;

export const ContractValidationErrorOutSchema = z.object({
  field_path: z.string(),
  message: z.string(),
  error_type: z.string(),
});

export const PlannedCheckOutSchema = z.object({
  category: z.string(),
  check_name: z.string(),
  mandatory: z.boolean(),
  enabled: z.boolean(),
  status_hint: z.string(),
});

export const ContractValidateResponseSchema = z.object({
  valid: z.boolean(),
  schema_version: z.string().nullable().optional(),
  content_hash: z.string().nullable().optional(),
  canonicalization_version: z.string(),
  recovery_order: z.array(z.string()).default([]),
  planned_checks: z.array(PlannedCheckOutSchema).default([]),
  errors: z.array(ContractValidationErrorOutSchema).default([]),
});
export type ContractValidateResponse = z.infer<typeof ContractValidateResponseSchema>;

export const ContractCanonicalResponseSchema = z.object({
  contract_id: z.string().uuid(),
  version_number: z.number(),
  canonicalization_version: z.string(),
  content_hash: z.string(),
  canonical_payload_utf8: z.string(),
});
export type ContractCanonicalResponse = z.infer<typeof ContractCanonicalResponseSchema>;

export const ContractVersionResponseSchema = z.object({
  id: z.string().uuid(),
  contract_id: z.string().uuid(),
  version_number: z.number(),
  schema_version: z.string(),
  raw_yaml: z.string(),
  content: z.record(z.unknown()),
  canonicalization_version: z.string(),
  content_hash: z.string(),
  signature: z.string().nullable(),
  signer_key_id: z.string().nullable(),
  approval_status: z.string(),
  approved_by: z.string().uuid().nullable(),
  approved_at: z.string().nullable(),
  expires_at: z.string().nullable(),
  is_revoked: z.boolean(),
  created_at: z.string(),
});
export type ContractVersionResponse = z.infer<typeof ContractVersionResponseSchema>;

export const ContractResponseSchema = z.object({
  id: z.string().uuid(),
  application_id: z.string().uuid(),
  name: z.string(),
  status: z.string(),
  active_version: z.number().nullable(),
  created_at: z.string(),
  versions: z.array(ContractVersionResponseSchema).default([]),
});
export type ContractResponse = z.infer<typeof ContractResponseSchema>;

export const RecoveryPointResponseSchema = z.object({
  id: z.string().uuid(),
  application_id: z.string().uuid(),
  provider: z.string(),
  backup_name: z.string(),
  backup_uid: z.string().nullable(),
  storage_location: z.string(),
  backup_created_at: z.string(),
  status: z.string(),
  taint_status: z.string(),
  last_drill_decision: z.string().nullable(),
  last_tested_at: z.string().nullable(),
  metadata_json: z.record(z.unknown()),
});
export type RecoveryPointResponse = z.infer<typeof RecoveryPointResponseSchema>;

export const DrillStepResponseSchema = z.object({
  id: z.string().uuid(),
  drill_id: z.string().uuid(),
  step_name: z.string(),
  step_order: z.number(),
  status: z.string(),
  details: z.record(z.unknown()),
  started_at: z.string().nullable(),
  completed_at: z.string().nullable(),
});
export type DrillStepResponse = z.infer<typeof DrillStepResponseSchema>;

export const ValidationResultResponseSchema = z.object({
  id: z.string().uuid(),
  drill_id: z.string().uuid(),
  category: z.string(),
  validator_name: z.string(),
  outcome: z.string(),
  failure_code: z.string().nullable(),
  mandatory: z.boolean(),
  findings: z.record(z.unknown()),
  evidence_ref: z.string(),
  executed_at: z.string(),
});
export type ValidationResultResponse = z.infer<typeof ValidationResultResponseSchema>;

export const RecoveryMetricResponseSchema = z.object({
  id: z.string().uuid(),
  drill_id: z.string().uuid(),
  restore_duration_seconds: z.number().nullable(),
  validation_duration_seconds: z.number().nullable(),
  pvc_scan_duration_seconds: z.number().nullable(),
  network_probe_duration_seconds: z.number().nullable(),
  total_rto_seconds: z.number().nullable(),
  rpo_seconds: z.number().nullable(),
  cpu_millicores_peak: z.number().nullable(),
  memory_mib_peak: z.number().nullable(),
  storage_bytes: z.number().nullable(),
  extra_metrics: z.record(z.unknown()),
});
export type RecoveryMetricResponse = z.infer<typeof RecoveryMetricResponseSchema>;

export const DrillResponseSchema = z.object({
  id: z.string().uuid(),
  application_id: z.string().uuid(),
  contract_version_id: z.string().uuid(),
  recovery_point_id: z.string().uuid(),
  idempotency_key: z.string(),
  rq_job_id: z.string().nullable(),
  target_namespace: z.string(),
  target_namespace_uid: z.string().nullable(),
  velero_restore_name: z.string().nullable(),
  velero_restore_uid: z.string().nullable(),
  status: z.string(),
  timeout_seconds: z.number(),
  max_retries: z.number(),
  retry_count: z.number(),
  cleanup_after_drill: z.boolean(),
  decision: z.string().nullable(),
  decision_explanation: z.string().nullable(),
  started_at: z.string().nullable(),
  completed_at: z.string().nullable(),
  actual_rto_seconds: z.number().nullable(),
  actual_rpo_seconds: z.number().nullable(),
  error_message: z.string().nullable(),
  created_at: z.string(),
  steps: z.array(DrillStepResponseSchema).default([]),
});
export type DrillResponse = z.infer<typeof DrillResponseSchema>;

export const DrillResultsResponseSchema = z.object({
  drill: DrillResponseSchema,
  validations: z.array(ValidationResultResponseSchema).default([]),
  metrics: RecoveryMetricResponseSchema.nullable(),
});
export type DrillResultsResponse = z.infer<typeof DrillResultsResponseSchema>;

export const AffectedComponentResponseSchema = z.object({
  id: z.string().uuid(),
  incident_id: z.string().uuid(),
  component_id: z.string().uuid(),
  component_name: z.string(),
  application_id: z.string().uuid(),
  application_name: z.string(),
  compromise_status: z.string(),
  notes: z.string().nullable(),
});

export const IncidentResponseSchema = z.object({
  id: z.string().uuid(),
  title: z.string(),
  category: z.string(),
  status: z.string(),
  earliest_compromise_at: z.string().nullable(),
  compromise_window_end: z.string().nullable(),
  timing_confidence: z.string(),
  created_by: z.string().uuid().nullable(),
  created_at: z.string(),
  affected_components: z.array(AffectedComponentResponseSchema).default([]),
});
export type IncidentResponse = z.infer<typeof IncidentResponseSchema>;

export const RecoveryPlanResponseSchema = z.object({
  id: z.string().uuid(),
  incident_id: z.string().uuid(),
  graph_snapshot_hash: z.string(),
  ordered_steps: z.array(z.record(z.unknown())),
  quarantine_actions: z.array(z.record(z.unknown())),
  credential_rotations: z.array(z.record(z.unknown())),
  taint_classifications: z.record(z.unknown()),
  generated_at: z.string(),
});
export type RecoveryPlanResponse = z.infer<typeof RecoveryPlanResponseSchema>;

export const TaintAssessmentOutSchema = z.object({
  recovery_point_id: z.string(),
  application_id: z.string(),
  backup_name: z.string(),
  backup_created_at: z.string(),
  taint_status: z.string(),
  last_drill_decision: z.string().nullable(),
  reason: z.string(),
});

export const IncidentDetailResponseSchema = z.object({
  incident: IncidentResponseSchema,
  tainted_recovery_points: z.array(TaintAssessmentOutSchema).default([]),
  recovery_plans: z.array(RecoveryPlanResponseSchema).default([]),
});
export type IncidentDetailResponse = z.infer<typeof IncidentDetailResponseSchema>;

export const GraphNodeOutSchema = z.object({
  node_id: z.string(),
  label: z.string(),
  node_kind: z.string(),
  application_id: z.string().nullable().optional(),
  application_name: z.string().nullable().optional(),
  criticality: z.string().nullable().optional(),
  component_type: z.string().nullable().optional(),
  namespace: z.string().nullable().optional(),
  metadata: z.record(z.unknown()).default({}),
});
export type GraphNodeOut = z.infer<typeof GraphNodeOutSchema>;

export const GraphEdgeOutSchema = z.object({
  source: z.string(),
  target: z.string(),
  relation: z.string(),
  layer: z.string(),
  confidence: z.string(),
  evidence_ref: z.string(),
  metadata: z.record(z.unknown()).default({}),
});
export type GraphEdgeOut = z.infer<typeof GraphEdgeOutSchema>;

export const ExposurePathOutSchema = z.object({
  source_node: z.string(),
  target_node: z.string(),
  target_label: z.string(),
  target_kind: z.string(),
  hops: z.array(z.record(z.string())),
  overall_confidence: z.string(),
  path_nature: z.string(),
  reason: z.string(),
});

export const BlastRadiusResponseSchema = z.object({
  incident_id: z.string().uuid(),
  graph_snapshot_hash: z.string(),
  nodes: z.array(GraphNodeOutSchema),
  edges: z.array(GraphEdgeOutSchema),
  compromised_node_ids: z.array(z.string()),
  downstream_impacted_components: z.array(z.record(z.unknown())),
  exposure_paths: z.array(ExposurePathOutSchema),
  secrets_to_rotate: z.array(z.record(z.unknown())),
  shared_volumes: z.array(z.record(z.unknown())),
  service_account_findings: z.array(z.record(z.unknown())),
  recovery_point_classifications: z.array(TaintAssessmentOutSchema),
});
export type BlastRadiusResponse = z.infer<typeof BlastRadiusResponseSchema>;

export const PvcBaselineResponseSchema = z.object({
  id: z.string().uuid(),
  application_id: z.string().uuid(),
  policy_id: z.string(),
  pvc_name: z.string(),
  version: z.number(),
  merkle_root: z.string(),
  manifest_hash: z.string(),
  signature: z.string().nullable(),
  signer_key_id: z.string().nullable(),
  approval_status: z.string(),
  excluded_paths: z.array(z.string()),
  file_tree_metadata: z.record(z.unknown()),
  approved_by: z.string().uuid().nullable(),
  approved_at: z.string().nullable(),
  created_at: z.string(),
});
export type PvcBaselineResponse = z.infer<typeof PvcBaselineResponseSchema>;

export const PvcBaselineCanonicalResponseSchema = z.object({
  baseline_id: z.string().uuid(),
  policy_id: z.string(),
  pvc_name: z.string(),
  version: z.number(),
  canonicalization_version: z.string(),
  merkle_root: z.string(),
  manifest_hash: z.string(),
  canonical_payload_utf8: z.string(),
});
export type PvcBaselineCanonicalResponse = z.infer<typeof PvcBaselineCanonicalResponseSchema>;

export const SecretFingerprintResponseSchema = z.object({
  id: z.string().uuid(),
  application_id: z.string().uuid(),
  cluster_id: z.string(),
  namespace: z.string(),
  secret_name: z.string(),
  secret_uid: z.string().nullable(),
  secret_type: z.string(),
  hmac_key_id: z.string(),
  fingerprint_hmac: z.string(),
  key_names: z.array(z.string()),
  rotation_status: z.string(),
  collected_at: z.string(),
});
export type SecretFingerprintResponse = z.infer<typeof SecretFingerprintResponseSchema>;

export const ClusterNetworkCapabilitiesResponseSchema = z.object({
  cluster_id: z.string(),
  cni_name: z.string(),
  cni_version: z.string().nullable(),
  enforcement_supported: z.boolean(),
  allowed_by_contract: z.boolean(),
  cni_pods: z.array(z.string()),
  daemonset_names: z.array(z.string()),
  node_count: z.number(),
  explanation: z.string(),
});
export type ClusterNetworkCapabilitiesResponse = z.infer<
  typeof ClusterNetworkCapabilitiesResponseSchema
>;

export const ProbeResultOutSchema = z.object({
  probe_id: z.string(),
  name: z.string(),
  outcome: z.string(),
  failure_code: z.string().nullable(),
  positive_control_passed: z.boolean().nullable(),
  target: z.string(),
  explanation: z.string(),
  details: z.record(z.unknown()),
});

export const NetworkContainmentProbeResponseSchema = z.object({
  application_id: z.string().uuid(),
  target_namespace: z.string(),
  outcome: z.string(),
  failure_code: z.string().nullable(),
  explanation: z.string(),
  duration_seconds: z.number(),
  cni: ClusterNetworkCapabilitiesResponseSchema,
  probes: z.array(ProbeResultOutSchema),
});
export type NetworkContainmentProbeResponse = z.infer<
  typeof NetworkContainmentProbeResponseSchema
>;

export const EvidenceReportResponseSchema = z.object({
  id: z.string().uuid(),
  drill_id: z.string().uuid(),
  report_hash_sha256: z.string(),
  signature_ed25519: z.string(),
  signer_key_id: z.string(),
  decision: z.string(),
  decision_explanation: z.string(),
  json_report: z.record(z.unknown()),
  html_report_path: z.string().nullable(),
  generated_at: z.string(),
});
export type EvidenceReportResponse = z.infer<typeof EvidenceReportResponseSchema>;

export const EvidenceReportVerifyResponseSchema = z.object({
  report_id: z.string().uuid(),
  drill_id: z.string().uuid(),
  verified: z.boolean(),
  hash_valid: z.boolean(),
  signature_valid: z.boolean(),
  recomputed_hash_sha256: z.string(),
  signer_key_id: z.string(),
  decision: z.string(),
  message: z.string(),
});
export type EvidenceReportVerifyResponse = z.infer<typeof EvidenceReportVerifyResponseSchema>;

export const AuditLogResponseSchema = z.object({
  id: z.string().uuid(),
  user_id: z.string().uuid().nullable(),
  user_email: z.string().nullable().optional(),
  action: z.string(),
  resource_type: z.string(),
  resource_id: z.string().nullable(),
  context: z.record(z.unknown()),
  created_at: z.string(),
});
export type AuditLogResponse = z.infer<typeof AuditLogResponseSchema>;

export const OverviewApplicationSummarySchema = z.object({
  application_id: z.string().uuid(),
  name: z.string(),
  criticality: z.string(),
  source_namespace: z.string(),
  component_count: z.number(),
  active_contract_version: z.number().nullable(),
  contract_approval_status: z.string().nullable(),
  recovery_point_count: z.number(),
  latest_backup_name: z.string().nullable(),
  latest_backup_at: z.string().nullable(),
  latest_taint_status: z.string().nullable(),
  latest_drill_id: z.string().uuid().nullable(),
  latest_drill_status: z.string().nullable(),
  latest_drill_decision: z.string().nullable(),
  latest_rto_seconds: z.number().nullable(),
  latest_rpo_seconds: z.number().nullable(),
  last_tested_at: z.string().nullable(),
});
export type OverviewApplicationSummary = z.infer<typeof OverviewApplicationSummarySchema>;

export const OverviewDrillSummarySchema = z.object({
  drill_id: z.string().uuid(),
  application_id: z.string().uuid(),
  application_name: z.string(),
  backup_name: z.string().nullable(),
  status: z.string(),
  decision: z.string().nullable(),
  actual_rto_seconds: z.number().nullable(),
  actual_rpo_seconds: z.number().nullable(),
  target_namespace: z.string(),
  created_at: z.string(),
  completed_at: z.string().nullable(),
});
export type OverviewDrillSummary = z.infer<typeof OverviewDrillSummarySchema>;

export const OverviewIncidentSummarySchema = z.object({
  incident_id: z.string().uuid(),
  title: z.string(),
  category: z.string(),
  status: z.string(),
  timing_confidence: z.string(),
  affected_component_count: z.number(),
  created_at: z.string(),
});
export type OverviewIncidentSummary = z.infer<typeof OverviewIncidentSummarySchema>;

export const OverviewSummaryResponseSchema = z.object({
  total_applications: z.number(),
  total_contracts: z.number(),
  approved_contract_versions: z.number(),
  total_recovery_points: z.number(),
  recovery_points_by_taint: z.record(z.number()),
  total_drills: z.number(),
  drills_by_decision: z.record(z.number()),
  open_incidents: z.number(),
  total_evidence_reports: z.number(),
  latest_verified_rto_seconds: z.number().nullable(),
  latest_verified_rpo_seconds: z.number().nullable(),
  critical_or_failed_findings: z.number(),
  application_readiness: z.array(OverviewApplicationSummarySchema),
  recent_drills: z.array(OverviewDrillSummarySchema),
  recent_incidents: z.array(OverviewIncidentSummarySchema),
});
export type OverviewSummaryResponse = z.infer<typeof OverviewSummaryResponseSchema>;
