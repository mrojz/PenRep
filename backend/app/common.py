from datetime import UTC, date, datetime, timedelta

from pydantic import BaseModel

from . import db
from .ai_style import DEFAULT_STYLE_GUIDE
from .models import DEFAULT_USER_ORGANIZATION

DEFAULT_SETTINGS = {
    "organization_name": "Organization",
    "organization_short": "",
    "report_style": "standard",
    "team_name": "Internal Security Team",
    "report_classification": "CONFIDENTIAL",
    "report_disclaimer": (
        "This report contains confidential information about the security posture of the assessed systems. "
        "Distribution is restricted to authorized personnel only. The assessment reflects the state of the "
        "systems at the time of testing and does not guarantee that all vulnerabilities were identified."
    ),
    "sla_days": {"critical": 7, "high": 30, "medium": 60, "low": 90, "info": None},
    "report_template_file_id": None,
    "report_template_name": None,
    "ai_style_guide": DEFAULT_STYLE_GUIDE,
    "retest_proxy": "",
    # AI provider: "" = environment defaults (GitHub Copilot when GITHUB_TOKEN is set); else copilot | openai | anthropic
    "ai_provider": "",
    "ai_base_url": "",
    "ai_model": "",
    "ai_api_key_enc": None,
}


def now() -> datetime:
    return datetime.now(UTC)


def dump(model: BaseModel) -> dict:
    """Only fields explicitly sent by the client, with dates serialised to ISO strings."""
    return model.model_dump(exclude_unset=True, mode="json")


async def get_settings() -> dict:
    doc = await db.settings.find_one({"_id": "global"}) or {}
    merged = {**DEFAULT_SETTINGS, **{k: v for k, v in doc.items() if k != "_id"}}
    merged["sla_days"] = {**DEFAULT_SETTINGS["sla_days"], **(doc.get("sla_days") or {})}
    if not (merged.get("ai_style_guide") or "").strip():
        merged["ai_style_guide"] = DEFAULT_STYLE_GUIDE
    if merged.get("report_style") != "generic":
        merged["report_style"] = "standard"
    return merged


def sla_due_date(settings: dict, severity: str, start: date | None = None) -> str | None:
    days = settings["sla_days"].get(severity)
    if not days:
        return None
    return ((start or date.today()) + timedelta(days=days)).isoformat()


def user_public(user: dict, full: bool = True) -> dict:
    data = {
        "id": str(user["_id"]),
        "username": user["username"],
        "full_name": user.get("full_name", ""),
        "active": user.get("active", True),
    }
    company_id = user.get("company_id")
    if full:
        data.update(
            email=user.get("email"),
            employee_id=user.get("employee_id"),
            phone=user.get("phone"),
            organization=user.get("organization") or DEFAULT_USER_ORGANIZATION,
            role=user.get("role", "pentester"),
            company_id=str(company_id) if company_id else None,
            created_at=user.get("created_at"),
        )
    elif user.get("role") == "developer":
        data["role"] = "developer"  # lets project leads add developer accounts with the right project role
        data["company_id"] = str(company_id) if company_id else None
    return data


async def user_names(ids) -> dict:
    ids = [i for i in set(ids) if i]
    if not ids:
        return {}
    cursor = db.users.find({"_id": {"$in": ids}}, {"full_name": 1, "username": 1})
    return {u["_id"]: (u.get("full_name") or u["username"]) async for u in cursor}
