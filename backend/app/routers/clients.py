import re
from datetime import date, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException
from pymongo.errors import DuplicateKeyError

from .. import db
from ..common import dump, now
from ..models import OPEN_STATUSES, SEVERITIES, CompanyCreate, CompanyUpdate
from ..security import GLOBAL_TESTERS, admin_user, current_user, visible_projects_filter

router = APIRouter(prefix="/api", tags=["clients"])

ACTIVE_PROJECT_STATUSES = ("planned", "in_progress", "reporting")
TREND_DAYS = 90
RISK_LEVELS = ("critical", "high", "medium", "low")


_OWASP_PREFIX = re.compile(r"^(?:A|M|API)\d{1,2}:\d{4}\s*[\u2013\u2014-]\s*", re.IGNORECASE)


def normalize_category(category: str | None) -> str:
    """'A04:2025 – Cryptographic Failures' -> 'Cryptographic Failures', so OWASP and plain labels group together."""
    return _OWASP_PREFIX.sub("", (category or "").strip()).strip()


def risk_level(open_by_severity: dict) -> str:
    """Client risk = the highest severity that is still open ("none" when only informational issues remain)."""
    return next((s for s in RISK_LEVELS if open_by_severity.get(s)), "none")


def client_status(open_by_severity: dict, overdue_by_severity: dict) -> str:
    """Traffic light for management.

    action: a critical issue is open, or a critical/high issue is past its due date.
    watch:  a high issue is open, or anything is past its due date.
    ok:     neither.
    """
    if open_by_severity.get("critical") or overdue_by_severity.get("critical") or overdue_by_severity.get("high"):
        return "action"
    if open_by_severity.get("high") or any(overdue_by_severity.values()):
        return "watch"
    return "ok"


def _day(value) -> date | None:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str) and len(value) >= 10:
        try:
            return date.fromisoformat(value[:10])
        except ValueError:
            return None
    return None


def remediation_stats(findings: list[dict], today: date) -> dict:
    """Timeliness numbers a manager can act on.

    - fixed_on_time / fixed_with_due: closed findings that had a due date, and how many were closed by it.
    - avg_days_to_fix: mean days from reporting to closure for fixed findings.
    - found_recent / fixed_recent: findings reported / fixed in the last TREND_DAYS days.
    - oldest_overdue_days: how far past its due date the oldest open overdue finding is.
    """
    since = today - timedelta(days=TREND_DAYS)
    fixed_with_due = fixed_on_time = found_recent = fixed_recent = 0
    fix_days: list[int] = []
    oldest_overdue = 0
    for f in findings:
        created, closed, due = _day(f.get("created_at")), _day(f.get("closed_at")), _day(f.get("due_date"))
        if created and created >= since:
            found_recent += 1
        status = f.get("status")
        if status == "closed" and closed:
            if closed >= since:
                fixed_recent += 1
            if created:
                fix_days.append(max(0, (closed - created).days))
            if due:
                fixed_with_due += 1
                fixed_on_time += closed <= due
        elif status in OPEN_STATUSES and due and due < today:
            oldest_overdue = max(oldest_overdue, (today - due).days)
    return {
        "fixed_with_due": fixed_with_due,
        "fixed_on_time": fixed_on_time,
        "avg_days_to_fix": round(sum(fix_days) / len(fix_days)) if fix_days else None,
        "found_recent": found_recent,
        "fixed_recent": fixed_recent,
        "oldest_overdue_days": oldest_overdue,
    }


def _company_public(company: dict) -> dict:
    return {
        "id": str(company["_id"]),
        "name": company["name"],
        "code": company.get("code") or "",
        "active": company.get("active", True),
    }


@router.get("/companies")
async def list_companies(user: dict = Depends(current_user)):
    """Companies (clients) available for project and user assignment."""
    return [_company_public(c) async for c in db.companies.find({}).sort("name", 1)]


@router.post("/companies", status_code=201)
async def create_company(body: CompanyCreate, _: dict = Depends(admin_user)):
    doc = {
        "name": body.name,
        "code": body.code or "",
        "active": True if body.active is None else body.active,
        "created_at": now(),
        "updated_at": now(),
    }
    try:
        res = await db.companies.insert_one(doc)
    except DuplicateKeyError:
        raise HTTPException(409, "A company with this name already exists")
    doc["_id"] = res.inserted_id
    return _company_public(doc)


@router.put("/companies/{company_id}")
async def update_company(company_id: str, body: CompanyUpdate, _: dict = Depends(admin_user)):
    company = await db.companies.find_one({"_id": db.oid(company_id)})
    if not company:
        raise HTTPException(404, "Company not found")
    data = dump(body)
    data["updated_at"] = now()
    try:
        await db.companies.update_one({"_id": company["_id"]}, {"$set": data})
    except DuplicateKeyError:
        raise HTTPException(409, "A company with this name already exists")
    return _company_public(await db.companies.find_one({"_id": company["_id"]}))


@router.delete("/companies/{company_id}")
async def delete_company(company_id: str, _: dict = Depends(admin_user)):
    company = await db.companies.find_one({"_id": db.oid(company_id)})
    if not company:
        raise HTTPException(404, "Company not found")
    projects = await db.projects.count_documents({"company_id": company["_id"]})
    users = await db.users.count_documents({"company_id": company["_id"]})
    if projects or users:
        raise HTTPException(
            400,
            f"This company is still used by {projects} project(s) and {users} user(s). Reassign them first.",
        )
    await db.companies.delete_one({"_id": company["_id"]})
    await db.assets.delete_many({"client_id": company["_id"]})
    return {"ok": True}


def _empty_stats(company: dict | None) -> dict:
    return {
        "id": str(company["_id"]) if company else None,
        "name": company["name"] if company else "Unassigned",
        "code": (company.get("code") or "") if company else "",
        "active": company.get("active", True) if company else True,
        "project_count": 0,
        "active_project_count": 0,
        "findings_total": 0,
        "open_total": 0,
        "open_by_severity": {s: 0 for s in SEVERITIES},
        "overdue": 0,
        "overdue_by_severity": {s: 0 for s in SEVERITIES},
        "pending_verification": 0,
        "projects": [],
        "_categories": {},
        "_category_projects": {},
        "_findings": [],
    }


async def build_overview(user: dict, company_id=None) -> dict:
    """Management-friendly numbers per client company, including recurring OWASP categories.

    Recurrence is counted by the finding's OWASP category (stable and readable), not by free-text title.
    company_id limits the numbers to one client.
    """
    company_query = {"_id": company_id} if company_id else {}
    project_query = visible_projects_filter(user) | ({"company_id": company_id} if company_id else {})
    companies = [c async for c in db.companies.find(company_query, {"name": 1, "code": 1, "active": 1}).sort("name", 1)]
    projects = [
        p
        async for p in db.projects.find(
            project_query, {"name": 1, "code": 1, "status": 1, "company_id": 1, "start_date": 1, "end_date": 1}
        )
    ]
    project_rows: dict = {}
    buckets: dict = {c["_id"]: _empty_stats(c) for c in companies}
    project_company: dict = {}
    for p in projects:
        cid = p.get("company_id")
        if cid not in buckets:
            cid = None
        project_company[p["_id"]] = cid
        stats = buckets.setdefault(cid, _empty_stats(None))
        stats["project_count"] += 1
        if p.get("status") in ACTIVE_PROJECT_STATUSES:
            stats["active_project_count"] += 1
        row = {
            "id": str(p["_id"]),
            "name": p.get("name", ""),
            "code": p.get("code") or "",
            "status": p.get("status", "planned"),
            "start_date": p.get("start_date"),
            "end_date": p.get("end_date"),
            "open_total": 0,
            "overdue": 0,
        }
        project_rows[p["_id"]] = row
        stats["projects"].append(row)
    if None in buckets and not any(cid is None for cid in project_company.values()):
        buckets.pop(None)

    pids = list(project_company)
    if pids:
        pipeline = [
            {"$match": {"project_id": {"$in": pids}, "status": {"$ne": "false_positive"}}},
            {
                "$group": {
                    "_id": {
                        "project_id": "$project_id",
                        "category": "$category",
                        "status": "$status",
                        "severity": "$severity",
                    },
                    "n": {"$sum": 1},
                }
            },
        ]
        async for row in await db.findings.aggregate(pipeline):
            key = row["_id"]
            stats = buckets[project_company[key["project_id"]]]
            n = row["n"]
            stats["findings_total"] += n
            if key["status"] in OPEN_STATUSES:
                stats["open_total"] += n
                if key.get("severity") in stats["open_by_severity"]:
                    stats["open_by_severity"][key["severity"]] += n
            if key["status"] == "ready_for_retest":
                stats["pending_verification"] += n
            category = normalize_category(key.get("category"))
            if category:
                stats["_categories"][category] = stats["_categories"].get(category, 0) + n
                stats["_category_projects"].setdefault(category, set()).add(key["project_id"])

        today = date.today().isoformat()
        overdue_pipeline = [
            {
                "$match": {
                    "project_id": {"$in": pids},
                    "status": {"$in": OPEN_STATUSES},
                    "due_date": {"$lt": today, "$ne": None},
                }
            },
            {"$group": {"_id": {"project_id": "$project_id", "severity": "$severity"}, "n": {"$sum": 1}}},
        ]
        async for row in await db.findings.aggregate(overdue_pipeline):
            pid, severity = row["_id"]["project_id"], row["_id"].get("severity")
            stats = buckets[project_company[pid]]
            stats["overdue"] += row["n"]
            if severity in stats["overdue_by_severity"]:
                stats["overdue_by_severity"][severity] += row["n"]
            project_rows[pid]["overdue"] += row["n"]

        open_pipeline = [
            {"$match": {"project_id": {"$in": pids}, "status": {"$in": OPEN_STATUSES}}},
            {"$group": {"_id": "$project_id", "n": {"$sum": 1}}},
        ]
        async for row in await db.findings.aggregate(open_pipeline):
            project_rows[row["_id"]]["open_total"] += row["n"]

        timing = db.findings.find(
            {"project_id": {"$in": pids}, "status": {"$ne": "false_positive"}},
            {"project_id": 1, "status": 1, "created_at": 1, "closed_at": 1, "due_date": 1},
        )
        async for f in timing:
            buckets[project_company[f["project_id"]]]["_findings"].append(f)

    out = []
    for stats in buckets.values():
        recurring = [
            {"category": cat, "findings": n, "projects": len(stats["_category_projects"].get(cat, ()))}
            for cat, n in stats["_categories"].items()
            if n >= 2
        ]
        recurring.sort(key=lambda r: (-r["findings"], -r["projects"], r["category"]))
        stats["recurring"] = recurring
        stats.pop("_categories")
        stats.pop("_category_projects")
        stats.update(remediation_stats(stats.pop("_findings"), date.today()))
        stats["risk"] = risk_level(stats["open_by_severity"])
        stats["status"] = client_status(stats["open_by_severity"], stats["overdue_by_severity"])
        stats["projects"].sort(key=lambda r: (r["status"] not in ACTIVE_PROJECT_STATUSES, -r["open_total"], r["name"].lower()))
        out.append(stats)
    # Worst first: traffic light, then highest open severity, then overdue; unassigned projects last.
    status_rank = {"action": 0, "watch": 1, "ok": 2}
    rank = {level: i for i, level in enumerate((*RISK_LEVELS, "none"))}
    out.sort(
        key=lambda s: (s["id"] is None, status_rank[s["status"]], rank[s["risk"]], -s["overdue"], -s["open_total"], s["name"].lower())
    )
    fixed_with_due = sum(s["fixed_with_due"] for s in out)
    clients = [s for s in out if s["id"] is not None]
    return {
        "companies": out,
        "totals": {
            "companies": len(companies),
            "projects": len(projects),
            "open_total": sum(s["open_total"] for s in out),
            "overdue": sum(s["overdue"] for s in out),
            "pending_verification": sum(s["pending_verification"] for s in out),
            "fixed_with_due": fixed_with_due,
            "fixed_on_time": sum(s["fixed_on_time"] for s in out),
            "found_recent": sum(s["found_recent"] for s in out),
            "fixed_recent": sum(s["fixed_recent"] for s in out),
            "needs_attention": sum(1 for s in (clients or out) if s["status"] != "ok"),
            "clients_by_status": {k: sum(1 for s in clients if s["status"] == k) for k in status_rank},
            "trend_days": TREND_DAYS,
        },
    }


def require_management(user: dict) -> None:
    """Changing client data (assets): admins and managers."""
    if user.get("role") not in ("admin", "manager"):
        raise HTTPException(403, "Management access required")


def can_view_clients(user: dict) -> bool:
    """Client pages, posture numbers and asset inventories: admins, managers and pentesters."""
    return user.get("role") in GLOBAL_TESTERS


def require_client_access(user: dict) -> None:
    if not can_view_clients(user):
        raise HTTPException(403, "Client access required")


@router.get("/clients/overview")
async def clients_overview(user: dict = Depends(current_user)):
    """Per-client dashboard. Admins, managers and pentesters."""
    require_client_access(user)
    return await build_overview(user)


@router.get("/clients/{company_id}")
async def client_detail(company_id: str, user: dict = Depends(current_user)):
    """One client's details, posture numbers and projects. Admins, managers and pentesters."""
    require_client_access(user)
    company = await db.companies.find_one({"_id": db.oid(company_id)})
    if not company:
        raise HTTPException(404, "Client not found")
    stats = (await build_overview(user, company["_id"]))["companies"][0]
    stats["trend_days"] = TREND_DAYS
    stats["asset_count"] = await db.assets.count_documents({"client_id": company["_id"]})
    return stats
