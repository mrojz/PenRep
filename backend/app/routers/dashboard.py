from datetime import date, timedelta

from fastapi import APIRouter, Depends

from .. import db
from ..models import OPEN_STATUSES, SEVERITIES
from ..security import current_user, visible_findings_filter, visible_projects_filter
from .clients import build_overview, can_view_clients

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("")
async def dashboard(user: dict = Depends(current_user)):
    projects = [
        p
        async for p in db.projects.find(
            visible_projects_filter(user), {"name": 1, "code": 1, "status": 1, "end_date": 1, "start_date": 1, "members": 1, "project_manager_id": 1}
        )
    ]
    visible = visible_findings_filter(projects, user)
    today = date.today().isoformat()
    soon = (date.today() + timedelta(days=14)).isoformat()

    open_by_severity = {s: 0 for s in SEVERITIES}
    status_counts: dict[str, int] = {}
    async for row in await db.findings.aggregate(
        [{"$match": visible}, {"$group": {"_id": {"s": "$severity", "st": "$status"}, "n": {"$sum": 1}}}]
    ):
        status_counts[row["_id"]["st"]] = status_counts.get(row["_id"]["st"], 0) + row["n"]
        if row["_id"]["st"] in OPEN_STATUSES:
            open_by_severity[row["_id"]["s"]] += row["n"]

    overdue = await db.findings.count_documents(
        {**visible, "status": {"$in": OPEN_STATUSES}, "due_date": {"$lt": today, "$ne": None}}
    )
    due_soon = await db.findings.count_documents(
        {**visible, "status": {"$in": OPEN_STATUSES}, "due_date": {"$gte": today, "$lte": soon}}
    )

    project_status: dict[str, int] = {}
    for p in projects:
        project_status[p.get("status", "planned")] = project_status.get(p.get("status", "planned"), 0) + 1

    active = sorted(
        (p for p in projects if p.get("status") in ("planned", "in_progress", "reporting")),
        key=lambda p: p.get("end_date") or "9999",
    )[:10]

    data = {
        "open_by_severity": open_by_severity,
        "finding_status": status_counts,
        "overdue": overdue,
        "due_soon": due_soon,
        "ready_for_retest": status_counts.get("ready_for_retest", 0),
        "project_status": project_status,
        "project_count": len(projects),
        "active_projects": [
            {**db.ser({k: v for k, v in p.items() if k not in ("members", "project_manager_id")}), "late": bool(p.get("end_date") and p["end_date"] < today)} for p in active
        ],
    }
    if can_view_clients(user):
        overview = await build_overview(user)
        data["client_summary"] = {
            "totals": overview["totals"],
            "companies": [{k: v for k, v in c.items() if k not in ("projects", "recurring")} for c in overview["companies"]],
        }
    return data
