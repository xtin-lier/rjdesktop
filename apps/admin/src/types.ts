export type AdminTab =
  | "modes"
  | "models"
  | "providers"
  | "users"
  | "projects"
  | "gitlab"
  | "usage"
  | "market"
  | "archive";

export type CliKind = "hermes" | "opencode" | "codex";

export interface ProviderKeyItem {
  key_id: string;
  provider_id: string;
  label: string;
  last4: string;
  fingerprint: string;
  status: "ok" | "quota_exhausted" | "invalid";
  enabled: boolean;
  priority: number;
  last_used_at: string | null;
  last_checked_at: string | null;
  created_at: string | null;
}

export interface ProviderItem {
  provider_id: string;
  name: string;
  kind: string;
  protocol_mode: "openai" | "anthropic" | "both";
  anthropic_base_url: string;
  openai_base_url: string;
  api_key_env_var: string;
  api_key_configured: boolean;
  key_strategy: "rr" | "primary";
  last_synced_at: string | null;
  sync_status: string;
  sync_error: string | null;
  validation_model: string | null;
  models_endpoint_supported: boolean | null;
  keys: ProviderKeyItem[];
  active: boolean;
}

export interface ModelItem {
  model_id: string;
  provider_id: string;
  provider_name: string;
  provider_active: boolean;
  upstream_model: string;
  aliases: string[];
  supports_tool_calling: boolean;
  context_window: number;
  supports_vision: boolean;
  supports_reasoning: boolean;
  supports_responses_api: boolean;
  source: "manual" | "auto_discovered";
  is_new: boolean;
  codex_protocol_status: "verified" | "pending_verification" | "unsupported";
  available: boolean;
  effective_available: boolean;
  emergency_disabled: boolean;
  unavailable_reason: string | null;
  catalog_revision: string;
}

export interface RoleItem {
  role_version_id: string;
  role_id: string;
  role_name: string;
  is_research_class: boolean;
  requires_os_sandbox: boolean;
  allowed_clis: CliKind[];
  max_capabilities: string[];
  status: string;
}

export interface ModeAssignment {
  role_id: string;
  role_version_id: string;
  role_name: string;
  cli: CliKind;
  model_id: string;
  available: boolean;
  unavailable_reason: string | null;
  position: string;
  optional: boolean;
}

export interface ModeConfigData {
  project_id: string;
  mode_config_revision: string;
  modes: Record<string, ModeAssignment[]>;
  custom_cli_defaults: Record<string, string>;
  diversity_warnings: string[];
}

export interface UserItem {
  account_id: string;
  user_id: string;
  employee_no: string;
  display_name: string;
  email: string;
  actor_type: string;
  is_admin: boolean;
  active: boolean;
  status: "pending" | "invited" | "active" | "disabled";
  project_count: number;
  invite_sent_at: string | null;
  last_login_at: string | null;
  created_at: string | null;
}

export interface ProjectRoleTemplate {
  role_key: "pm" | "tm" | "tc" | "bc";
  name: string;
  capabilities: string[];
}

export interface ProjectMember {
  account_id: string;
  employee_no: string;
  display_name: string;
  status: string;
  actor_type: string;
  project_role: "pm" | "tm" | "tc" | "bc" | null;
  capabilities: string[];
  revoked_capabilities: string[];
  effective_capabilities: string[];
  approval_mode_ceiling: string;
}

export interface RegisteredRepoItem {
  repo_id: string;
  name: string;
  path_with_namespace: string;
  http_url_to_repo: string;
  default_branch: string;
}

export interface ProjectItem {
  project_id: string;
  name: string;
  approval_mode_ceiling: string;
  external_network_enabled: boolean;
  gitlab_instance_id: string | null;
  canonical_repo_https_url: string | null;
  gitlab_group_url: string | null;
  gitlab_group_path: string | null;
  default_branch: string;
  code_index_status: string;
  code_indexed_at: string | null;
  code_index_commit: string | null;
  registered_repos: RegisteredRepoItem[];
  members: ProjectMember[];
}

export interface GitLabProductGroupItem {
  group_id: string;
  name: string;
  group_path: string;
  group_url: string;
  repo_count: number;
  registered_repos: RegisteredRepoItem[];
  index_status: string;
  last_indexed_at: string | null;
  last_commit: string | null;
}

export interface GitLabConnectionData {
  instance_url: string;
  gitlab_instance_id: string;
  sync_description: string;
  token: {
    configured: boolean;
    last4: string;
    fingerprint: string;
    username: string;
    scopes: string[];
    status: "ok" | "invalid" | "unconfigured";
    last_checked_at: string | null;
  } | null;
  product_groups: GitLabProductGroupItem[];
}

export interface UsageUserRow {
  account_id: string;
  employee_no: string;
  display_name: string;
  status: string;
  today_tokens: number;
  week_tokens: number;
  month_tokens: number;
  total_tokens: number;
  month_runs: number;
  month_by_model: Array<{
    model_id: string;
    provider_name: string;
    input_tokens: number;
    output_tokens: number;
    total_tokens: number;
  }>;
  month_by_project: Array<{
    project_id: string;
    project_name: string;
    total_tokens: number;
  }>;
}

export interface UsageSummaryData {
  timezone: string;
  week_starts_on: string;
  project_id: string;
  totals: {
    today_tokens: number;
    week_tokens: number;
    month_tokens: number;
    total_tokens: number;
  };
  users: UsageUserRow[];
}

export interface RetentionPolicy {
  resource_category: string;
  retention_days: number | null;
  retention_note: string;
  updated_by_account_id: string;
}

export interface ArchivedChatSummary {
  archive_chat_id: string;
  project_id: string;
  title: string;
  author_account_id: string;
  author_display_name: string;
  created_at_original: string;
  attachment_count: number;
}

export interface ArchivedChatDetail extends ArchivedChatSummary {
  messages: Array<{ role?: string; author?: string; text?: string; content?: string; time?: string }>;
  attachments: Array<{ archive_artifact_id: string; filename: string; title: string; byte_size: number }>;
}

export interface BootstrapInfo {
  user_id: string;
  account_id: string;
  display_name: string;
  is_admin: boolean;
  capabilities: string[];
}

export interface AccountItem {
  account_id: string;
  display_name: string;
  actor_type: string;
}

export type ApiFetcher = <T>(path: string, init?: RequestInit) => Promise<T>;
