from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException

from .. import db
from ..common import dump, now, user_names
from ..models import (
    OPEN_STATUSES,
    PROJECT_FIELDS_MANAGE,
    PROJECT_FIELDS_META,
    PROJECT_FIELDS_REPORT,
    ProjectCreate,
    ProjectUpdate,
)
from ..security import access_for, current_user, project_access, require, visible_findings_filter, visible_projects_filter

router = APIRouter(prefix="/api/projects", tags=["projects"])


async def _validate_people(data: dict) -> None:
    """Convert member/PM ids to ObjectIds and make sure they reference active users."""
    ids: set[ObjectId] = set()
    if "members" in data and data["members"] is not None:
        seen = set()
        members = []
        for m in data["members"]:
            uid = db.oid(m["user_id"])
            if uid in seen:
                raise HTTPException(400, "A user can only be added once to a project")
            seen.add(uid)
            members.append({"user_id": uid, "role": m["role"]})
            ids.add(uid)
        if not any(m["role"] == "lead" for m in members):
            raise HTTPException(400, "A project needs at least one lead")
        data["members"] = members
    if data.get("project_manager_id"):
        data["project_manager_id"] = db.oid(data["project_manager_id"])
        ids.add(data["project_manager_id"])
    elif "project_manager_id" in data:
        data["project_manager_id"] = None
    if data.get("reviewer_id"):
        data["reviewer_id"] = db.oid(data["reviewer_id"])
        ids.add(data["reviewer_id"])
    elif "reviewer_id" in data:
        data["reviewer_id"] = None
    if ids:
        people = {u["_id"]: u async for u in db.users.find({"_id": {"$in": list(ids)}}, {"role": 1})}
        if len(people) != len(ids):
            raise HTTPException(400, "Unknown user in members/project manager/reviewer")
        for m in data.get("members") or []:
            if people[m["user_id"]].get("role") == "developer" and m["role"] != "developer":
                raise HTTPException(400, "Developer accounts can only be added to a project as Developer")
        for key in ("project_manager_id", "reviewer_id"):
            if data.get(key) and people[data[key]].get("role") == "developer":
                raise HTTPException(400, "A developer account cannot be the project manager or reviewer")


async def _validate_company(data: dict) -> None:
    if "company_id" not in data:
        return
    if data["company_id"]:
        cid = db.oid(data["company_id"])
        if not await db.companies.find_one({"_id": cid}, {"_id": 1}):
            raise HTTPException(400, "Unknown company")
        data["company_id"] = cid
    else:
        data["company_id"] = None


async def _severity_counts(projects: list[dict], user: dict) -> dict:
    pipeline = [
        {"$match": {**visible_findings_filter(projects, user), "status": {"$ne": "false_positive"}}},
        {
            "$group": {
                "_id": {"p": "$project_id", "s": "$severity"},
                "total": {"$sum": 1},
                "open": {"$sum": {"$cond": [{"$in": ["$status", OPEN_STATUSES]}, 1, 0]}},
            }
        },
    ]
    out: dict = {}
    async for row in await db.findings.aggregate(pipeline):
        entry = out.setdefault(row["_id"]["p"], {"total": 0, "open": 0, "by_severity": {}})
        entry["total"] += row["total"]
        entry["open"] += row["open"]
        entry["by_severity"][row["_id"]["s"]] = row["open"]
    return out


async def _expand(project: dict, user: dict) -> dict:
    ids = [m["user_id"] for m in project.get("members", [])] + [project.get("project_manager_id"), project.get("reviewer_id")]
    names = await user_names(ids)
    data = db.ser(project)
    data["members"] = [
        {"user_id": str(m["user_id"]), "role": m["role"], "name": names.get(m["user_id"], "Unknown")}
        for m in project.get("members", [])
    ]
    pm = project.get("project_manager_id")
    data["project_manager"] = {"id": str(pm), "name": names.get(pm, "Unknown")} if pm else None
    rv = project.get("reviewer_id")
    data["reviewer"] = {"id": str(rv), "name": names.get(rv, "Unknown")} if rv else None
    company = (
        await db.companies.find_one({"_id": project["company_id"]}, {"name": 1, "code": 1})
        if project.get("company_id")
        else None
    )
    data["company"] = (
        {"id": str(company["_id"]), "name": company["name"], "code": company.get("code") or ""} if company else None
    )
    data["access"] = access_for(project, user).as_dict()
    if data["access"]["is_developer"]:
        # report text can describe findings that are not shared with developers
        for key in ("executive_summary", "conclusion", "report_description", "distribution_list", "report_notes"):
            data.pop(key, None)
    return data


@router.get("")
async def list_projects(user: dict = Depends(current_user)):
    docs = [p async for p in db.projects.find(visible_projects_filter(user)).sort("updated_at", -1)]
    counts = await _severity_counts(docs, user)
    result = []
    for p in docs:
        data = await _expand(p, user)
        for big in ("executive_summary", "conclusion", "scope", "out_of_scope", "methodology", "description"):
            data.pop(big, None)
        data["stats"] = counts.get(p["_id"], {"total": 0, "open": 0, "by_severity": {}})
        result.append(data)
    return result


@router.post("", status_code=201)
async def create_project(body: ProjectCreate, user: dict = Depends(current_user)):
    data = dump(body)
    members = data.get("members") or []
    if not any(m["user_id"] == str(user["_id"]) for m in members):
        members.insert(0, {"user_id": str(user["_id"]), "role": "lead"})
    data["members"] = members
    await _validate_people(data)
    await _validate_company(data)
    data.setdefault("status", "planned")
    data.setdefault("project_type", "web")
    data.update(created_by=user["_id"], created_at=now(), updated_at=now(), finding_seq=0)
    res = await db.projects.insert_one(data)
    return await _expand(await db.projects.find_one({"_id": res.inserted_id}), user)


@router.get("/{project_id}")
async def get_project(project_id: str, user: dict = Depends(current_user)):
    access = await project_access(project_id, user, developer_ok=True)
    return await _expand(access.project, user)


@router.put("/{project_id}")
async def update_project(project_id: str, body: ProjectUpdate, user: dict = Depends(current_user)):
    access = await project_access(project_id, user)
    data = dump(body)
    for field in data:
        if field in PROJECT_FIELDS_MANAGE:
            require(access.can_manage, f"Only a project lead, manager, pentester or admin can change '{field}'")
        elif field in PROJECT_FIELDS_META:
            require(access.can_edit_meta, f"You cannot change '{field}'")
        elif field in PROJECT_FIELDS_REPORT:
            require(access.can_test, f"You cannot change '{field}'")
    if "name" in data and not data["name"]:
        raise HTTPException(400, "Name is required")
    await _validate_people(data)
    await _validate_company(data)
    data["updated_at"] = now()
    await db.projects.update_one({"_id": access.project["_id"]}, {"$set": data})
    return await _expand(await db.projects.find_one({"_id": access.project["_id"]}), user)


@router.delete("/{project_id}")
async def delete_project(project_id: str, user: dict = Depends(current_user)):
    access = await project_access(project_id, user)
    require(access.can_manage, "Only a project lead, manager, pentester or admin can delete a project")
    pid = access.project["_id"]
    async for ev in db.evidence.find({"project_id": pid, "file_id": {"$ne": None}}, {"file_id": 1}):
        try:
            await db.fs.delete(ev["file_id"])
        except Exception:
            pass
    await db.evidence.delete_many({"project_id": pid})
    await db.saved_requests.delete_many({"project_id": pid})
    await db.login_flows.delete_many({"project_id": pid})
    await db.checklist_results.delete_many({"project_id": pid})
    await db.findings.delete_many({"project_id": pid})
    await db.projects.delete_one({"_id": pid})
    return {"ok": True}
