import type { AssetEnvironment, AssetType, FindingStatus, GlobalRole, ProjectRole, ProjectStatus, ProjectType, Severity } from "./types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

// Keep in sync with backend/app/reporting/data.py SEVERITY_COLORS
export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#7F1D1D",
  high: "#DC2626",
  medium: "#EA580C",
  low: "#CA8A04",
  info: "#2563EB",
};

export const FINDING_STATUS_LABEL: Record<FindingStatus, string> = {
  open: "Open",
  in_remediation: "In remediation",
  ready_for_retest: "Pending verification",
  closed: "Closed",
  risk_accepted: "Risk accepted",
  false_positive: "False positive",
};

export const FINDING_STATUS_STYLE: Record<FindingStatus, string> = {
  open: "bg-red-50 text-red-700 ring-red-200",
  in_remediation: "bg-amber-50 text-amber-800 ring-amber-200",
  ready_for_retest: "bg-blue-50 text-blue-700 ring-blue-200",
  closed: "bg-emerald-50 text-emerald-700 ring-emerald-200",
  risk_accepted: "bg-purple-50 text-purple-700 ring-purple-200",
  false_positive: "bg-slate-100 text-slate-600 ring-slate-200",
};

export const PROJECT_STATUS_LABEL: Record<ProjectStatus, string> = {
  planned: "Planned",
  in_progress: "In progress",
  reporting: "Reporting",
  completed: "Completed",
  on_hold: "On hold",
  cancelled: "Cancelled",
};

export const PROJECT_STATUS_STYLE: Record<ProjectStatus, string> = {
  planned: "bg-slate-100 text-slate-700 ring-slate-200",
  in_progress: "bg-blue-50 text-blue-700 ring-blue-200",
  reporting: "bg-amber-50 text-amber-700 ring-amber-200",
  completed: "bg-green-50 text-green-700 ring-green-200",
  on_hold: "bg-purple-50 text-purple-700 ring-purple-200",
  cancelled: "bg-slate-100 text-slate-500 ring-slate-200",
};

export const PROJECT_TYPE_LABEL: Record<ProjectType, string> = {
  web: "Web application",
  api: "API",
  mobile: "Mobile application",
  network_internal: "Internal network",
  network_external: "External network",
  cloud: "Cloud",
  wireless: "Wireless",
  red_team: "Red team",
  other: "Other",
};

export const PROJECT_ROLE_LABEL: Record<ProjectRole, string> = {
  lead: "Lead",
  tester: "Tester",
  viewer: "Viewer",
  developer: "Developer",
};

export const PROJECT_ROLE_HELP: Record<ProjectRole, string> = {
  lead: "Manages the project & team, full edit rights",
  tester: "Adds/edits findings, evidence, retests and report text",
  viewer: "Read-only access and report download",
  developer: "Reads all findings in the project and marks fixes as ready for verification; no retests or edits",
};

export const GLOBAL_ROLE_LABEL: Record<GlobalRole, string> = {
  admin: "Admin",
  manager: "Manager",
  pentester: "Pentester",
  developer: "Developer",
};

export const GLOBAL_ROLE_HELP: Record<GlobalRole, string> = {
  admin: "Full access: users, companies, settings, all projects",
  manager: "All projects and clients, including client asset inventories",
  pentester: "All projects; creates and edits findings, evidence and retests; views clients",
  developer: "Only assigned projects: reads all findings and marks fixes as ready for verification",
};

/** Client pages and the dashboard's client summary. The backend enforces the same rule. */
export const canViewClients = (role?: GlobalRole) => role === "admin" || role === "manager" || role === "pentester";
/** Add, edit and remove client assets. */
export const canEditClientAssets = (role?: GlobalRole) => role === "admin" || role === "manager";

export const MARKUP_HINT = "Supports **bold**, `code`, - bullets, 1. numbered lists and ``` code blocks";

/** OWASP Top 10:2025 – used as category suggestions; the Word report maps findings to its OWASP compliance table. */
export const OWASP_2025 = [
  "A01:2025 – Broken Access Control",
  "A02:2025 – Security Misconfiguration",
  "A03:2025 – Software Supply Chain Failures",
  "A04:2025 – Cryptographic Failures",
  "A05:2025 – Injection",
  "A06:2025 – Insecure Design",
  "A07:2025 – Authentication Failures",
  "A08:2025 – Software or Data Integrity Failures",
  "A09:2025 – Logging and Alerting Failures",
  "A10:2025 – Mishandling of Exceptional Conditions",
];

/** OWASP Mobile Top 10 (2024) – category list for Android / iOS findings. */
export const OWASP_MOBILE_2024 = [
  "M1:2024 – Improper Credential Usage",
  "M2:2024 – Inadequate Supply Chain Security",
  "M3:2024 – Insecure Authentication/Authorization",
  "M4:2024 – Insufficient Input/Output Validation",
  "M5:2024 – Insecure Communication",
  "M6:2024 – Inadequate Privacy Controls",
  "M7:2024 – Insufficient Binary Protections",
  "M8:2024 – Security Misconfiguration",
  "M9:2024 – Insecure Data Storage",
  "M10:2024 – Insufficient Cryptography",
];

/** OWASP API Security Top 10 (2023) – category list for API findings. */
export const OWASP_API_2023 = [
  "API1:2023 – Broken Object Level Authorization",
  "API2:2023 – Broken Authentication",
  "API3:2023 – Broken Object Property Level Authorization",
  "API4:2023 – Unrestricted Resource Consumption",
  "API5:2023 – Broken Function Level Authorization",
  "API6:2023 – Unrestricted Access to Sensitive Business Flows",
  "API7:2023 – Server Side Request Forgery",
  "API8:2023 – Security Misconfiguration",
  "API9:2023 – Improper Inventory Management",
  "API10:2023 – Unsafe Consumption of APIs",
];

// Keep in sync with backend/app/models.py (AssetType, CATEGORIES_BY_ASSET, PROJECT_ASSET_TYPE)
export const ASSET_TYPES: AssetType[] = ["web", "android", "ios", "api", "other"];

export const ASSET_TYPE_LABEL: Record<AssetType, string> = {
  web: "Web application",
  android: "Mobile – Android (APK)",
  ios: "Mobile – iOS (IPA)",
  api: "API",
  other: "Other",
};

export const CATEGORIES_BY_ASSET: Record<AssetType, string[]> = {
  web: OWASP_2025,
  android: OWASP_MOBILE_2024,
  ios: OWASP_MOBILE_2024,
  api: OWASP_API_2023,
  other: [],
};

export const CATEGORY_LIST_NAME: Record<AssetType, string> = {
  web: "OWASP Top 10:2025",
  android: "OWASP Mobile Top 10 (2024)",
  ios: "OWASP Mobile Top 10 (2024)",
  api: "OWASP API Security Top 10 (2023)",
  other: "",
};

export function assetTypeForProject(projectType: ProjectType | undefined): AssetType {
  return projectType === "web" ? "web" : projectType === "api" ? "api" : projectType === "mobile" ? "android" : "other";
}

// Keep in sync with backend/app/models.py (AssetEnvironment)
export const ASSET_ENVIRONMENT_LABEL: Record<AssetEnvironment, string> = {
  production: "Production",
  staging: "Staging / UAT",
  development: "Development",
  other: "Other",
};
