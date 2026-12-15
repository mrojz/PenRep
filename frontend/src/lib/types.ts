export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingStatus = "open" | "in_remediation" | "ready_for_retest" | "closed" | "risk_accepted" | "false_positive";
export type ProjectStatus = "planned" | "in_progress" | "reporting" | "completed" | "on_hold" | "cancelled";
export type ProjectRole = "lead" | "tester" | "viewer" | "developer";
export type ProjectType =
  | "web"
  | "api"
  | "mobile"
  | "network_internal"
  | "network_external"
  | "cloud"
  | "wireless"
  | "red_team"
  | "other";

export interface ApiToken {
  id: string;
  name: string;
  scope: "read" | "read_write";
  prefix: string;
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  expired: boolean;
  token?: string; // plaintext, only returned once on creation
}

export type GlobalRole = "admin" | "manager" | "pentester" | "developer";

export interface User {
  id: string;
  username: string;
  full_name: string;
  active: boolean;
  email?: string | null;
  role?: GlobalRole;
  company_id?: string | null;
  company_name?: string | null;
  employee_id?: string | null;
  phone?: string | null;
  organization?: string | null;
  created_at?: string;
}

export interface Company {
  id: string;
  name: string;
  code: string;
  active: boolean;
}

export interface Access {
  role: ProjectRole | null;
  is_pm: boolean;
  is_admin: boolean;
  is_manager?: boolean;
  is_pentester?: boolean;
  can_manage: boolean;
  can_edit_meta: boolean;
  can_test: boolean;
  is_developer: boolean;
  can_retest: boolean;
}

export interface Member {
  user_id: string;
  role: ProjectRole;
  name: string;
}

export interface DistributionEntry {
  name: string;
  department?: string | null;
  organization?: string | null;
  contact?: string | null;
}

export interface Project {
  id: string;
  name: string;
  code?: string | null;
  business_unit?: string | null;
  project_type: ProjectType;
  status: ProjectStatus;
  start_date?: string | null;
  end_date?: string | null;
  description?: string | null;
  scope?: string | null;
  out_of_scope?: string | null;
  methodology?: string | null;
  executive_summary?: string | null;
  conclusion?: string | null;
  report_version?: string | null;
  report_title?: string | null;
  report_description?: string | null;
  distribution_list?: DistributionEntry[];
  company_id?: string | null;
  company?: Company | null;
  reviewer?: { id: string; name: string } | null;
  reviewer_id?: string | null;
  project_manager: { id: string; name: string } | null;
  project_manager_id?: string | null;
  members: Member[];
  access: Access;
  stats?: { total: number; open: number; by_severity: Partial<Record<Severity, number>> };
  updated_at?: string;
}

export type AssetType = "web" | "android" | "ios" | "api" | "other";

export interface Retest {
  id: string;
  date: string;
  result: "fixed" | "not_fixed" | "partially_fixed";
  poc?: string;
  notes: string;
  tester_name: string;
  by_developer?: boolean;
}

export interface Finding {
  id: string;
  project_id: string;
  project_name: string;
  ref: string;
  title: string;
  severity: Severity;
  cvss_vector: string | null;
  cvss_score: number | null;
  status: FindingStatus;
  asset_type?: AssetType | null;
  category?: string | null;
  exploitability?: string | null;
  affected_assets?: string[];
  description?: string | null;
  impact?: string | null;
  steps_to_reproduce?: string | null;
  recommendation?: string | null;
  references?: string[];
  due_date?: string | null;
  retests: Retest[];
  fixed_marked_at?: string | null;
  overdue: boolean;
  evidence_count?: number;
  can_delete?: boolean;
  access?: Access;
}

export interface Evidence {
  id: string;
  kind: "image" | "text";
  caption: string;
  content?: string;
  url?: string;
  width?: number;
  height?: number;
  order: number;
}

export interface Template {
  id: string;
  title: string;
  category?: string | null;
  severity: Severity;
  cvss_vector?: string | null;
  cvss_score?: number | null;
  description?: string | null;
  impact?: string | null;
  recommendation?: string | null;
  references?: string[];
  tags?: string[];
  ai_draft?: boolean;
  can_edit: boolean;
  created_by_name?: string;
}

export interface Settings {
  organization_name: string;
  organization_short: string;
  team_name: string;
  report_style: "standard" | "generic";
  report_classification: string;
  report_disclaimer: string;
  sla_days: Record<Severity, number | null>;
  has_report_template: boolean;
  report_template_name: string | null;
  ai_style_guide: string;
  retest_proxy: string;
  ai_provider: "" | "copilot" | "openai" | "anthropic";
  ai_base_url: string;
  ai_model: string;
  has_ai_api_key: boolean;
}

export interface Dashboard {
  open_by_severity: Record<Severity, number>;
  finding_status: Record<string, number>;
  overdue: number;
  due_soon: number;
  ready_for_retest: number;
  project_status: Record<string, number>;
  project_count: number;
  active_projects: { id: string; name: string; code?: string; status: ProjectStatus; start_date?: string; end_date?: string; late: boolean }[];
  client_summary?: { totals: ClientOverview["totals"]; companies: Omit<ClientStats, "projects" | "recurring">[] };
}

export interface ClientStats {
  id: string | null;
  name: string;
  code: string;
  active: boolean;
  project_count: number;
  active_project_count: number;
  findings_total: number;
  open_total: number;
  open_by_severity: Record<Severity, number>;
  overdue: number;
  overdue_by_severity: Record<Severity, number>;
  pending_verification: number;
  recurring: { category: string; findings: number; projects: number }[];
  risk: ClientRisk;
  status: ClientStatus;
  fixed_with_due: number;
  fixed_on_time: number;
  avg_days_to_fix: number | null;
  found_recent: number;
  fixed_recent: number;
  oldest_overdue_days: number;
  projects: ClientProject[];
}

export type ClientRisk = "critical" | "high" | "medium" | "low" | "none";
/** Traffic light: action = critical open or critical/high past due; watch = high open or anything past due. */
export type ClientStatus = "action" | "watch" | "ok";

export interface ClientProject {
  id: string;
  name: string;
  code: string;
  status: ProjectStatus;
  start_date?: string | null;
  end_date?: string | null;
  open_total: number;
  overdue: number;
}

export interface ClientDetail extends ClientStats {
  id: string;
  trend_days: number;
  asset_count: number;
}

export type AssetEnvironment = "production" | "staging" | "development" | "other";

export interface Asset {
  id: string;
  client_id: string;
  name: string;
  asset_type: AssetType;
  environment: AssetEnvironment | null;
  notes: string;
  open_total: number;
  findings_total: number;
  open_by_severity: Record<Severity, number>;
  last_tested: string | null;
  projects: { id: string; name: string }[];
}

export interface AssetSuggestion {
  name: string;
  asset_type: AssetType;
  findings_total: number;
  open_total: number;
}

export interface ClientAssets {
  assets: Asset[];
  suggestions: AssetSuggestion[];
}

export interface ClientOverview {
  companies: ClientStats[];
  totals: {
    companies: number;
    projects: number;
    open_total: number;
    overdue: number;
    pending_verification: number;
    fixed_with_due: number;
    fixed_on_time: number;
    found_recent: number;
    fixed_recent: number;
    needs_attention: number;
    clients_by_status: Record<ClientStatus, number>;
    trend_days: number;
  };
}

export type ControlStatus = "not_tested" | "pass" | "fail" | "na";
export type ControlSafety = "passive" | "active" | "intrusive";

export interface ChecklistControl {
  id: string;
  section: string;
  title: string;
  category: string;
  objective: string;
  applies_when: string;
  preconditions: string;
  steps: string;
  pass_criteria: string;
  fail_criteria: string;
  evidence: string;
  safety: ControlSafety;
  ai: { mode: "passive" | "active" | "manual"; how: string };
  tools: string[];
  commands: string[];
  references: string[];
  template_ids: string[];
  templates: { id: string; title: string; severity: Severity; ai_draft: boolean }[];
  reviewed: boolean;
  result?: {
    status: ControlStatus;
    note: string;
    auto?: boolean;
    findings?: LinkedFinding[];
    updated_by_name?: string;
    updated_at?: string;
  };
  suggested_findings?: LinkedFinding[];
}

export interface LinkedFinding {
  id: string;
  ref: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
}

export interface ChecklistSummary {
  id: string;
  key: string;
  name: string;
  asset_type: string;
  description: string;
  version: string;
  builtin: boolean;
  sections: string[];
  control_count: number;
  unreviewed: number;
}

export interface Checklist extends ChecklistSummary {
  controls: ChecklistControl[];
  can_edit?: boolean;
}

export interface ProjectChecklists {
  checklist_ids: string[];
  suggested: boolean;
  available: ChecklistSummary[];
  checklists: Checklist[];
  findings: LinkedFinding[];
  can_test: boolean;
}