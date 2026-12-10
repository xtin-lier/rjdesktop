export type NavSection = "tasks" | "roles" | "knowledge" | "market" | "settings";
export type SettingsTab = "account" | "gitlab" | "runtime" | "browser" | "about";

export type BrowserControlMode = "role_browsing" | "user_takeover" | "ended" | "user_stopped";

export interface BrowserReadingFocus {
  label: string;
  excerpt: string;
  x_pct: number;
  y_pct: number;
  width_pct: number;
  height_pct: number;
}

export interface BrowserPageRecord {
  page_id: string;
  timestamp: string;
  url: string;
  title: string;
  method: string;
  status: number;
  body_preview: string;
  snapshot_png_base64?: string | null;
  reading_focus?: BrowserReadingFocus | null;
}

export interface BrowserBlockedRecord {
  event_id: string;
  timestamp: string;
  kind: string;
  target: string;
  reason: string;
}

export interface BrowserSubmitApprovalRecord {
  approval_id: string;
  run_id: string;
  timestamp: string;
  title: string;
  method: string;
  domain: string;
  url: string;
  fields: [string, string][];
  payload_sha256: string;
  status: "pending" | "allowed_once" | "denied";
  initiated_by: "role" | "user_takeover";
  sensitive_blocked_reason?: string | null;
}

export interface BrowserSessionView {
  run_id: string;
  task_id: string;
  project_id: string;
  role_id: string;
  role_name: string;
  cli: string;
  engine_label: string;
  control_mode: BrowserControlMode;
  cdp_attached: boolean;
  started_at: string;
  ended_at?: string | null;
  current_page_index: number;
  reading_focus?: BrowserReadingFocus | null;
  pages: BrowserPageRecord[];
  blocked_events: BrowserBlockedRecord[];
  submit_requests: BrowserSubmitApprovalRecord[];
}

export interface SessionIdentity {
  user_id: string;
  account_id: string;
  display_name: string;
  capabilities: string[];
}

export interface RuntimeComponentCheckStatus {
  component_id: string;
  display_name: string;
  version: string;
  license: string;
  install_path: string;
  entrypoint: string;
  expected_sha256: string;
  actual_sha256: string | null;
  exists: boolean;
  sha256_verified: boolean;
  status: string;
  detail: string;
}

export interface RuntimeSelfCheckReport {
  target: string;
  runtime_root: string | null;
  manifest_version: string;
  check_state?: string;
  overall_ok: boolean;
  missing_count: number;
  failed_count: number;
  summary: string;
  components: RuntimeComponentCheckStatus[];
}

export interface RuntimeStatus {
  version: string;
  is_release_build?: boolean;
  authenticated: boolean;
  identity: SessionIdentity | null;
  cloud_base_url: string;
  ca_cert_path?: string | null;
  deployment_config_error?: string | null;
  market_monitor_running: boolean;
  market_monitor_error: string | null;
  startup_recovery_status?: string | null;
  runtime_self_check: RuntimeSelfCheckReport;
}

export interface NetworkDiagnostics {
  ok: boolean;
  cloud_base_url: string;
  issuer: string | null;
  authorization_endpoint: string | null;
  error: string | null;
}

export interface LoginStartResult {
  authorize_url: string;
  browser_opened: boolean;
}

export interface WorkspaceOwner {
  schema_version: number;
  account_id: string;
  bound_at: string;
}

export interface WorkspaceBinding {
  root_path: string;
  owner: WorkspaceOwner;
  account_state_dir: string;
}

export interface LocalProjectDir {
  project_id: string;
  name: string;
  project_dir: string;
  materials_dir: string;
  artifacts_dir: string;
  tasks_dir: string;
  knowledge_cache_dir: string;
}

export interface WorkspaceStateView {
  binding: WorkspaceBinding | null;
  active_project: LocalProjectDir | null;
}

export interface AuthorizedProject {
  project_id: string;
  name: string;
  capabilities: string[];
  approval_mode_ceiling: string;
  external_network_enabled: boolean;
}

export interface GitLabTokenStatus {
  gitlab_instance_id: string;
  canonical_https_host: string;
  port: number;
  configured: boolean;
  invalidated: boolean;
  invalidated_reason: string | null;
  updated_at: string | null;
  storage_backend: string;
  os_boundary_note: string;
  remote_revocation_note: string;
}

export interface LocalDeleteOutcome {
  gitlab_instance_id: string;
  deleted_from_os_store: boolean;
  remotely_revoked_on_gitlab: boolean;
  notice: string;
}

export interface ArtifactRegistryStatus {
  registry_id: string;
  kind: string;
  canonical_base_url: string;
  auth_scheme: string;
  configured: boolean;
  updated_at: string | null;
  storage_backend: string;
}

export interface CliPlatformCapabilities {
  codex_os_sandbox_verified: boolean;
  codex_writable_dev_ops_admitted: boolean;
  opencode_writable_dev_ops_admitted: boolean;
  hermes_writable_dev_ops_admitted: boolean;
  codex_stage_c_passed: boolean;
  opencode_stage_c_passed: boolean;
  hermes_stage_c_passed: boolean;
  stage_c_block_reasons: Record<string, string>;
}

export interface ReleaseArtifactSpec {
  platform: string;
  filename: string;
  sha256: string;
  size_bytes: number;
  signing_status: string;
  signature?: string | null;
  download_url: string;
}

export interface ReleaseManifest {
  version: string;
  min_compatible_version: string;
  target_schema_version: number;
  min_compatible_schema_version: number;
  rollback_compatible_schema_version: number;
  min_rollback_app_version: string;
  required_free_bytes: number;
  runtime_manifest_sha256?: string | null;
  platforms: string[];
  artifacts: Record<string, ReleaseArtifactSpec>;
}

export interface ReleaseVerificationOutcome {
  version: string;
  platform: string;
  filename: string;
  sha256: string;
  size_bytes: number;
  signing_status: string;
  saved_path: string;
  extracted_files: string[];
}
