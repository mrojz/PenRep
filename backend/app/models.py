from datetime import date
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITIES = list(SEVERITY_RANK)

FindingStatus = Literal["open", "in_remediation", "ready_for_retest", "closed", "risk_accepted", "false_positive"]
OPEN_STATUSES = ["open", "in_remediation", "ready_for_retest"]

ProjectStatus = Literal["planned", "in_progress", "reporting", "completed", "on_hold", "cancelled"]
ProjectType = Literal["web", "api", "mobile", "network_internal", "network_external", "cloud", "wireless", "red_team", "other"]
ProjectRole = Literal["lead", "tester", "viewer", "developer"]
# admin: everything; manager: all projects + clients (incl. editing assets); pentester: all projects + read-only clients;
# developer: only the projects they are assigned to, read-only plus "mark as fixed".
GlobalRole = Literal["admin", "manager", "pentester", "developer"]
RetestResult = Literal["fixed", "not_fixed", "partially_fixed"]
AssetType = Literal["web", "android", "ios", "api", "other"]
# Default asset type for new findings, derived from the project type.
PROJECT_ASSET_TYPE = {"web": "web", "api": "api", "mobile": "android"}
# Category lists offered per asset type (kept in sync with frontend/src/lib/constants.ts).
OWASP_WEB = [
    "A01:2025 – Broken Access Control", "A02:2025 – Security Misconfiguration", "A03:2025 – Software Supply Chain Failures",
    "A04:2025 – Cryptographic Failures", "A05:2025 – Injection", "A06:2025 – Insecure Design",
    "A07:2025 – Authentication Failures", "A08:2025 – Software or Data Integrity Failures",
    "A09:2025 – Logging and Alerting Failures", "A10:2025 – Mishandling of Exceptional Conditions",
]
OWASP_MOBILE = [
    "M1:2024 – Improper Credential Usage", "M2:2024 – Inadequate Supply Chain Security",
    "M3:2024 – Insecure Authentication/Authorization", "M4:2024 – Insufficient Input/Output Validation",
    "M5:2024 – Insecure Communication", "M6:2024 – Inadequate Privacy Controls", "M7:2024 – Insufficient Binary Protections",
    "M8:2024 – Security Misconfiguration", "M9:2024 – Insecure Data Storage", "M10:2024 – Insufficient Cryptography",
]
OWASP_API = [
    "API1:2023 – Broken Object Level Authorization", "API2:2023 – Broken Authentication",
    "API3:2023 – Broken Object Property Level Authorization", "API4:2023 – Unrestricted Resource Consumption",
    "API5:2023 – Broken Function Level Authorization", "API6:2023 – Unrestricted Access to Sensitive Business Flows",
    "API7:2023 – Server Side Request Forgery", "API8:2023 – Security Misconfiguration",
    "API9:2023 – Improper Inventory Management", "API10:2023 – Unsafe Consumption of APIs",
]
CATEGORIES_BY_ASSET = {"web": OWASP_WEB, "android": OWASP_MOBILE, "ios": OWASP_MOBILE, "api": OWASP_API}

LongText = str
DEFAULT_USER_ORGANIZATION = ""


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ---------- auth / users ----------
class LoginIn(Strict):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class PasswordChange(Strict):
    current_password: str = Field(max_length=256)
    new_password: str = Field(min_length=10, max_length=256)


class UserCreate(Strict):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    full_name: str = Field(min_length=1, max_length=120)
    email: str | None = Field(default=None, max_length=200)
    employee_id: str | None = Field(default=None, max_length=50)
    phone: str | None = Field(default=None, max_length=50)
    organization: str | None = Field(default=DEFAULT_USER_ORGANIZATION, max_length=200)
    company_id: str | None = None
    role: GlobalRole = "pentester"
    password: str = Field(min_length=10, max_length=256)


class UserUpdate(Strict):
    full_name: str | None = Field(default=None, min_length=1, max_length=120)
    email: str | None = Field(default=None, max_length=200)
    employee_id: str | None = Field(default=None, max_length=50)
    phone: str | None = Field(default=None, max_length=50)
    organization: str | None = Field(default=None, max_length=200)
    company_id: str | None = None
    role: GlobalRole | None = None
    active: bool | None = None
    password: str | None = Field(default=None, min_length=10, max_length=256)


class ProfileUpdate(Strict):
    """Fields a user may change on their own account."""

    full_name: str | None = Field(default=None, min_length=1, max_length=120)
    email: str | None = Field(default=None, max_length=200)
    employee_id: str | None = Field(default=None, max_length=50)
    phone: str | None = Field(default=None, max_length=50)
    organization: str | None = Field(default=None, max_length=200)


TokenScope = Literal["read", "read_write"]


class ApiTokenCreate(Strict):
    name: str = Field(min_length=1, max_length=100)
    scope: TokenScope = "read"
    expires_in_days: int | None = Field(default=90, ge=1, le=365)  # None = never expires


# ---------- companies (clients) ----------
class CompanyBase(Strict):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    code: str | None = Field(default=None, max_length=20, pattern=r"^[A-Za-z0-9_-]*$")
    active: bool | None = None


class CompanyCreate(CompanyBase):
    name: str = Field(min_length=1, max_length=200)


class CompanyUpdate(CompanyBase):
    pass


# ---------- client assets ----------
AssetEnvironment = Literal["production", "staging", "development", "other"]


class AssetBase(Strict):
    name: str | None = Field(default=None, min_length=1, max_length=500)
    asset_type: AssetType | None = None
    environment: AssetEnvironment | None = None
    notes: str | None = Field(default=None, max_length=2000)


class AssetCreate(AssetBase):
    name: str = Field(min_length=1, max_length=500)
    asset_type: AssetType = "web"


class AssetUpdate(AssetBase):
    pass


# ---------- projects ----------
class Member(Strict):
    user_id: str
    role: ProjectRole


class DistributionEntry(Strict):
    name: str = Field(default="", max_length=200)
    department: str = Field(default="", max_length=200)
    organization: str = Field(default="", max_length=200)
    contact: str = Field(default="", max_length=200)


class ProjectBase(Strict):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    code: str | None = Field(default=None, max_length=20, pattern=r"^[A-Za-z0-9_-]*$")
    business_unit: str | None = Field(default=None, max_length=200)
    project_type: ProjectType | None = None
    status: ProjectStatus | None = None
    start_date: date | None = None
    end_date: date | None = None
    description: LongText | None = Field(default=None, max_length=20000)
    scope: LongText | None = Field(default=None, max_length=20000)
    out_of_scope: LongText | None = Field(default=None, max_length=20000)
    methodology: LongText | None = Field(default=None, max_length=20000)
    executive_summary: LongText | None = Field(default=None, max_length=50000)
    conclusion: LongText | None = Field(default=None, max_length=50000)
    report_version: str | None = Field(default=None, max_length=20)
    report_title: str | None = Field(default=None, max_length=300)
    report_description: str | None = Field(default=None, max_length=200)
    distribution_list: list[DistributionEntry] | None = Field(default=None, max_length=100)
    company_id: str | None = None
    project_manager_id: str | None = None
    reviewer_id: str | None = None
    members: list[Member] | None = None


class ProjectCreate(ProjectBase):
    name: str = Field(min_length=1, max_length=200)


class ProjectUpdate(ProjectBase):
    pass


# Fields and who may change them.
PROJECT_FIELDS_MANAGE = {"name", "code", "company_id", "project_manager_id", "reviewer_id", "members"}
PROJECT_FIELDS_META = {"business_unit", "project_type", "status", "start_date", "end_date", "description", "scope", "out_of_scope", "methodology"}
PROJECT_FIELDS_REPORT = {"executive_summary", "conclusion", "report_version", "report_title", "report_description", "distribution_list"}


# ---------- findings ----------
def _clean_list(values: list[str] | None) -> list[str] | None:
    if values is None:
        return None
    return [v.strip() for v in values if v and v.strip()]


class FindingBase(Strict):
    title: str | None = Field(default=None, min_length=1, max_length=300)
    severity: Severity | None = None
    cvss_vector: str | None = Field(default=None, max_length=200)
    status: FindingStatus | None = None
    asset_type: AssetType | None = None
    category: str | None = Field(default=None, max_length=120)
    exploitability: str | None = Field(default=None, max_length=200)
    affected_assets: list[str] | None = Field(default=None, max_length=500)
    description: LongText | None = Field(default=None, max_length=50000)
    impact: LongText | None = Field(default=None, max_length=50000)
    steps_to_reproduce: LongText | None = Field(default=None, max_length=50000)
    recommendation: LongText | None = Field(default=None, max_length=50000)
    references: list[str] | None = Field(default=None, max_length=100)
    due_date: date | None = None
    template_id: str | None = None

    @field_validator("affected_assets", "references")
    @classmethod
    def _clean(cls, v):
        return _clean_list(v)


class FindingCreate(FindingBase):
    title: str = Field(min_length=1, max_length=300)
    severity: Severity
    # checklist control this finding was raised from (fails that control and links the finding to it)
    checklist_id: str | None = Field(default=None, max_length=40)
    control_id: str | None = Field(default=None, max_length=40)


class FindingUpdate(FindingBase):
    pass


class RetestIn(Strict):
    date: date
    result: RetestResult
    poc: str = Field(default="", max_length=50000)
    notes: str = Field(default="", max_length=20000)


# ---------- evidence ----------
class TextEvidenceIn(Strict):
    caption: str = Field(default="", max_length=500)
    content: str = Field(min_length=1, max_length=200000)
    retest_id: str | None = None


class EvidenceUpdate(Strict):
    caption: str | None = Field(default=None, max_length=500)
    content: str | None = Field(default=None, max_length=200000)


class ReorderIn(Strict):
    ids: list[str]


# ---------- library ----------
class TemplateBase(Strict):
    title: str | None = Field(default=None, min_length=1, max_length=300)
    category: str | None = Field(default=None, max_length=120)
    severity: Severity | None = None
    cvss_vector: str | None = Field(default=None, max_length=200)
    description: LongText | None = Field(default=None, max_length=50000)
    impact: LongText | None = Field(default=None, max_length=50000)
    recommendation: LongText | None = Field(default=None, max_length=50000)
    references: list[str] | None = Field(default=None, max_length=100)
    tags: list[str] | None = Field(default=None, max_length=50)

    @field_validator("references", "tags")
    @classmethod
    def _clean(cls, v):
        return _clean_list(v)


class TemplateCreate(TemplateBase):
    title: str = Field(min_length=1, max_length=300)
    severity: Severity = "medium"


class TemplateUpdate(TemplateBase):
    ai_draft: bool | None = None  # False marks an AI-created template as reviewed


# ---------- checklists ----------
ControlSafety = Literal["passive", "active", "intrusive"]
ControlAiMode = Literal["passive", "active", "manual"]
ControlStatus = Literal["not_tested", "pass", "fail", "na"]


class ControlAi(Strict):
    mode: ControlAiMode = "manual"
    how: str = Field(default="", max_length=5000)


class ControlBase(Strict):
    section: str | None = Field(default=None, min_length=1, max_length=120)
    title: str | None = Field(default=None, min_length=1, max_length=300)
    category: str | None = Field(default=None, max_length=120)
    objective: str | None = Field(default=None, max_length=5000)
    applies_when: str | None = Field(default=None, max_length=2000)
    preconditions: str | None = Field(default=None, max_length=2000)
    steps: LongText | None = Field(default=None, max_length=20000)
    pass_criteria: str | None = Field(default=None, max_length=5000)
    fail_criteria: str | None = Field(default=None, max_length=5000)
    evidence: str | None = Field(default=None, max_length=5000)
    safety: ControlSafety | None = None
    ai: ControlAi | None = None
    tools: list[str] | None = Field(default=None, max_length=50)
    commands: list[str] | None = Field(default=None, max_length=50)
    references: list[str] | None = Field(default=None, max_length=50)
    template_ids: list[str] | None = Field(default=None, max_length=20)
    reviewed: bool | None = None

    @field_validator("tools", "commands", "references")
    @classmethod
    def _clean(cls, v):
        return _clean_list(v)


class ControlCreate(ControlBase):
    id: str = Field(pattern=r"^[A-Z0-9]+(-[A-Z0-9]+){1,3}$", max_length=40)
    section: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=300)


class ProjectChecklists(Strict):
    checklist_ids: list[str] = Field(max_length=20)


class ControlResultItem(Strict):
    checklist_id: str = Field(max_length=40)
    control_id: str = Field(max_length=40)
    status: ControlStatus | None = None
    note: str | None = Field(default=None, max_length=5000)
    finding_ids: list[str] | None = Field(default=None, max_length=50)


class ControlResults(Strict):
    items: list[ControlResultItem] = Field(min_length=1, max_length=500)


# ---------- settings ----------
class SlaDays(Strict):
    critical: int | None = Field(default=7, ge=1, le=3650)
    high: int | None = Field(default=30, ge=1, le=3650)
    medium: int | None = Field(default=60, ge=1, le=3650)
    low: int | None = Field(default=90, ge=1, le=3650)
    info: int | None = Field(default=None, ge=1, le=3650)


class AiTest(Strict):
    ai_provider: Literal["", "copilot", "openai", "anthropic"]
    ai_base_url: str | None = Field(default=None, max_length=500, pattern=r"^(https?://\S+)?$")
    ai_model: str | None = Field(default=None, max_length=200)
    ai_api_key: str | None = Field(default=None, max_length=2000)  # empty = use the stored key


class SettingsUpdate(Strict):
    organization_name: str | None = Field(default=None, max_length=200)
    organization_short: str | None = Field(default=None, max_length=20)
    report_style: Literal["standard", "generic"] | None = None
    team_name: str | None = Field(default=None, max_length=200)
    report_classification: str | None = Field(default=None, max_length=100)
    report_disclaimer: str | None = Field(default=None, max_length=20000)
    sla_days: SlaDays | None = None
    ai_style_guide: str | None = Field(default=None, max_length=20000)  # "" restores the built-in guide
    retest_proxy: str | None = Field(default=None, max_length=500, pattern=r"^(https?://\S+)?$")  # web retests; "" = direct
    ai_provider: Literal["", "copilot", "openai", "anthropic"] | None = None  # "" = server environment defaults
    ai_base_url: str | None = Field(default=None, max_length=500, pattern=r"^(https?://\S+)?$")  # "" = provider default
    ai_model: str | None = Field(default=None, max_length=200)  # "" = provider/environment default
    ai_api_key: str | None = Field(default=None, max_length=2000)  # write-only; "" clears the stored key