import re
from datetime import date, timedelta

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, Query

from .. import checklist_links, db
from ..asset_match import covers_any
from ..common import dump, get_settings, now, sla_due_date, user_names
from ..cvss import CVSSError, base_score
from ..models import OPEN_STATUSES, PROJECT_ASSET_TYPE, SEVERITY_RANK, FindingCreate, FindingUpdate, RetestIn
from ..security import access_for, current_user, project_access, require, visible_findings_filter, visible_projects_filter

router = APIRouter(prefix="/api", tags=["findings"])

RETEST_STATUS = {"fixed": "closed", "not_fixed": "open", "partially_fixed": "in_remediation"}
CLOSED_STATUSES = {"closed", "risk_accepted", "false_positive"}


def _retest_status(result: str, by_developer: bool) -> str:
    """A developer's 'fixed' waits for a tester to confirm it."""
    return "ready_for_retest" if by_developer and result == "fixed" else RETEST_STATUS[result]


def mark_fixed_status(current: str) -> str | None:
    """Developer 'mark as fixed': None when the finding is closed and locked, else the resulting status."""
    if current in CLOSED_STATUSES:
        return None
    return current if current == "ready_for_retest" else "ready_for_retest"


def make_ref(project: dict, seq: int) -> str:
    return f"{project.get('code') or 'F'}-{seq:03d}"


def _apply_cvss(data: dict) -> None:
    if "cvss_vector" not in data:
        return
    vector = (data.get("cvss_vector") or "").strip()
    if not vector:
        data["cvss_vector"] = None
        data["cvss_score"] = None
        return
    try:
        data["cvss_score"] = base_score(vector)
    except CVSSError as e:
        raise HTTPException(400, f"Invalid CVSS vector: {e}")
    data["cvss_vector"] = vector


def _prepare(data: dict) -> None:
    _apply_cvss(data)
    if "severity" in data:
        data["severity_rank"] = SEVERITY_RANK[data["severity"]]
    if "template_id" in data:
        data["template_id"] = db.oid(data["template_id"]) if data["template_id"] else None
    if "status" in data:
        data["closed_at"] = now() if data["status"] in CLOSED_STATUSES else None


async def _output(finding: dict, project: dict, evidence_count: int | None = None) -> dict:
    data = db.ser(finding)
    data["ref"] = make_ref(project, finding["seq"])
    data["project_name"] = project.get("name")
    data["overdue"] = bool(
        finding.get("due_date") and finding["status"] in OPEN_STATUSES and finding["due_date"] < date.today().isoformat()
    )
    if finding.get("retests"):
        names = await user_names([r.get("tester_id") for r in finding["retests"]])
        for r, raw in zip(data["retests"], finding["retests"]):
            r["tester_name"] = names.get(raw.get("tester_id"), "Unknown")
    if evidence_count is not None:
        data["evidence_count"] = evidence_count
    return data


async def load_finding(finding_id: str, user: dict, developer_ok: bool = False):
    finding = await db.findings.find_one({"_id": db.oid(finding_id)})
    if not finding:
        raise HTTPException(404, "Finding not found")
    access = await project_access(finding["project_id"], user, developer_ok)
    return finding, access


@router.get("/projects/{project_id}/findings")
async def list_project_findings(project_id: str, user: dict = Depends(current_user)):
    access = await project_access(project_id, user, developer_ok=True)
    pid = access.project["_id"]
    query = {"project_id": pid}
    counts = {
        row["_id"]: row["n"]
        async for row in await db.evidence.aggregate(
            [{"$match": {"project_id": pid}}, {"$group": {"_id": "$finding_id", "n": {"$sum": 1}}}]
        )
    }
    cursor = db.findings.find(query).sort([("severity_rank", 1), ("cvss_score", -1), ("seq", 1)])
    return [await _output(f, access.project, counts.get(f["_id"], 0)) async for f in cursor]


@router.post("/projects/{project_id}/findings", status_code=201)
async def create_finding(project_id: str, body: FindingCreate, user: dict = Depends(current_user)):
    access = await project_access(project_id, user)
    require(access.can_test, "Only testers and leads can add findings")
    data = dump(body)
    target_checklist, target_control = data.pop("checklist_id", None), data.pop("control_id", None)
    target = None
    if target_checklist or target_control:
        target = (await checklist_links.control_exists(target_checklist or "", target_control or ""), target_control)
    data.setdefault("cvss_vector", None)
    _prepare(data)
    data.setdefault("status", "open")
    if not data.get("asset_type"):
        data["asset_type"] = PROJECT_ASSET_TYPE.get(access.project.get("project_type"), "other")
    if not data.get("due_date"):
        data["due_date"] = sla_due_date(await get_settings(), data["severity"])
    project = await db.projects.find_one_and_update(
        {"_id": access.project["_id"]},
        {"$inc": {"finding_seq": 1}, "$set": {"updated_at": now()}},
        return_document=True,
    )
    data.update(
        project_id=project["_id"],
        seq=project["finding_seq"],
        retests=[],
        created_by=user["_id"],
        created_at=now(),
        updated_at=now(),
    )
    res = await db.findings.insert_one(data)
    created = await db.findings.find_one({"_id": res.inserted_id})
    await checklist_links.link_new_finding(project, created, user, target)
    return await _output(created, project, 0)


@router.get("/findings/{finding_id}")
async def get_finding(finding_id: str, user: dict = Depends(current_user)):
    finding, access = await load_finding(finding_id, user, developer_ok=True)
    data = await _output(finding, access.project)
    data["access"] = access.as_dict()
    return data


@router.put("/findings/{finding_id}")
async def update_finding(finding_id: str, body: FindingUpdate, user: dict = Depends(current_user)):
    finding, access = await load_finding(finding_id, user)
    require(access.can_test, "Only testers and leads can edit findings")
    data = dump(body)
    if "title" in data and not data["title"]:
        raise HTTPException(400, "Title is required")
    if data.get("severity") is None:
        data.pop("severity", None)
    if data.get("status") is None:
        data.pop("status", None)
    if data.get("status") == "closed" and finding.get("status") != "closed":
        raise HTTPException(400, "Record a 'Fixed' retest to close a finding")
    _prepare(data)
    data["updated_at"] = now()
    await db.findings.update_one({"_id": finding["_id"]}, {"$set": data})
    if data.get("status") == "false_positive" and finding.get("status") != "false_positive":
        await checklist_links.unlink_finding(finding["_id"])
    await db.projects.update_one({"_id": access.project["_id"]}, {"$set": {"updated_at": now()}})
    return await get_finding(finding_id, user)


@router.post("/findings/{finding_id}/mark-fixed")
async def mark_finding_fixed(finding_id: str, user: dict = Depends(current_user)):
    """Developer action: the fix is ready for verification. A pentester then confirms it and closes the finding."""
    finding, access = await load_finding(finding_id, user, developer_ok=True)
    require(
        access.is_developer or access.can_test,
        "Only project developers, testers, managers and admins can mark a finding as fixed",
    )
    status = finding.get("status")
    new_status = mark_fixed_status(status)
    if new_status is None:
        raise HTTPException(403, "This finding is closed and can no longer be changed")
    if new_status == status:
        return await get_finding(finding_id, user)
    await db.findings.update_one(
        {"_id": finding["_id"]},
        {
            "$set": {
                "status": new_status,
                "closed_at": None,
                "fixed_marked_by": user["_id"],
                "fixed_marked_at": now(),
                "updated_at": now(),
            }
        },
    )
    await db.projects.update_one({"_id": access.project["_id"]}, {"$set": {"updated_at": now()}})
    return await get_finding(finding_id, user)


@router.delete("/findings/{finding_id}")
async def delete_finding(finding_id: str, user: dict = Depends(current_user)):
    finding, access = await load_finding(finding_id, user)
    require(access.can_test, "Only testers and leads can delete findings")
    async for ev in db.evidence.find({"finding_id": finding["_id"], "file_id": {"$ne": None}}, {"file_id": 1}):
        try:
            await db.fs.delete(ev["file_id"])
        except Exception:
            pass
    await db.evidence.delete_many({"finding_id": finding["_id"]})
    await db.saved_requests.delete_many({"finding_id": finding["_id"]})
    await db.findings.delete_one({"_id": finding["_id"]})
    await checklist_links.unlink_finding(finding["_id"])
    return {"ok": True}


@router.post("/findings/{finding_id}/retests", status_code=201)
async def add_retest(finding_id: str, body: RetestIn, user: dict = Depends(current_user)):
    finding, access = await load_finding(finding_id, user)
    require(access.can_record_retest, "Only testers, leads, managers, pentesters and admins can record retests")
    by_developer = not access.can_test
    retest = dump(body) | {"id": ObjectId(), "tester_id": user["_id"], "created_at": now()} | ({"by_developer": True} if by_developer else {})
    status = _retest_status(body.result, by_developer)
    # a fixed verdict covers every endpoint, so per-endpoint retest results (Burp) start over
    unset = {"$unset": {"asset_retests": ""}} if body.result == "fixed" else {}
    await db.findings.update_one(
        {"_id": finding["_id"]},
        {
            "$push": {"retests": retest},
            "$set": {
                "status": status,
                "closed_at": now() if status in CLOSED_STATUSES else None,
                "updated_at": now(),
            },
        }
        | unset,
    )
    data = await get_finding(finding_id, user)
    data["new_retest_id"] = str(retest["id"])
    return data


@router.put("/findings/{finding_id}/retests/{retest_id}")
async def update_retest(finding_id: str, retest_id: str, body: RetestIn, user: dict = Depends(current_user)):
    finding, access = await load_finding(finding_id, user)
    require(access.can_record_retest, "Only testers, leads, managers, pentesters and admins can modify retests")
    rid = db.oid(retest_id)
    retests = finding.get("retests", [])
    index = next((i for i, r in enumerate(retests) if r.get("id") == rid), None)
    if index is None:
        raise HTTPException(404, "Retest not found")
    if not access.can_test and not retests[index].get("by_developer"):
        raise HTTPException(403, "Developers cannot change a tester's retest")
    changes = {f"retests.{index}.{k}": v for k, v in dump(body).items()}
    changes["updated_at"] = now()
    if index == len(retests) - 1:
        # the latest retest drives the finding status
        status = _retest_status(body.result, bool(retests[index].get("by_developer")))
        changes.update(status=status, closed_at=now() if status in CLOSED_STATUSES else None)
    await db.findings.update_one({"_id": finding["_id"]}, {"$set": changes})
    return await get_finding(finding_id, user)


@router.delete("/findings/{finding_id}/retests/{retest_id}")
async def delete_retest(finding_id: str, retest_id: str, user: dict = Depends(current_user)):
    finding, access = await load_finding(finding_id, user)
    require(access.can_test, "Only testers and leads can modify retests")
    rid = db.oid(retest_id)
    async for ev in db.evidence.find({"finding_id": finding["_id"], "retest_id": rid, "file_id": {"$ne": None}}, {"file_id": 1}):
        try:
            await db.fs.delete(ev["file_id"])
        except Exception:
            pass
    await db.evidence.delete_many({"finding_id": finding["_id"], "retest_id": rid})
    await db.findings.update_one({"_id": finding["_id"]}, {"$pull": {"retests": {"id": rid}}})
    return await get_finding(finding_id, user)


@router.post("/findings/{finding_id}/save-to-library", status_code=201)
async def save_to_library(finding_id: str, user: dict = Depends(current_user)):
    finding, _ = await load_finding(finding_id, user)
    doc = {
        k: finding.get(k)
        for k in ("title", "category", "severity", "cvss_vector", "description", "impact", "recommendation", "references")
    }
    doc.update(tags=[], created_by=user["_id"], created_at=now(), updated_at=now())
    res = await db.library.insert_one(doc)
    return {"id": str(res.inserted_id)}


@router.get("/findings")
async def tracker(
    user: dict = Depends(current_user),
    status: str | None = Query(None, description="Comma separated statuses, or 'open' for all open statuses"),
    severity: str | None = None,
    project_id: str | None = None,
    company_id: str | None = Query(None, description="Client company id, or 'none' for projects without a client"),
    overdue: bool = False,
    due_within: int | None = Query(None, ge=0, le=365, description="Open findings due between today and today + N days"),
    q: str | None = Query(None, max_length=200),
    asset_id: str | None = Query(None, description="Only findings whose affected assets fall under this client asset"),
    limit: int = Query(500, le=2000),
):
    projects = {
        p["_id"]: p
        async for p in db.projects.find(
            visible_projects_filter(user), {"name": 1, "code": 1, "members": 1, "project_manager_id": 1, "company_id": 1}
        )
    }
    asset = None
    if asset_id:
        asset = await db.assets.find_one({"_id": db.oid(asset_id)}, {"client_id": 1, "key": 1})
        if not asset:
            raise HTTPException(404, "Asset not found")
        projects = {pid: p for pid, p in projects.items() if p.get("company_id") == asset["client_id"]}
    if company_id:
        if company_id == "none":
            known = {c["_id"] async for c in db.companies.find({}, {"_id": 1})}
            projects = {pid: p for pid, p in projects.items() if p.get("company_id") not in known}
        else:
            cid = db.oid(company_id)
            projects = {pid: p for pid, p in projects.items() if p.get("company_id") == cid}
    query: dict = {"project_id": {"$in": list(projects)}, **visible_findings_filter(list(projects.values()), user)}
    if project_id:
        query["project_id"] = db.oid(project_id) if db.oid(project_id) in projects else None
    if status:
        statuses = OPEN_STATUSES if status == "open" else status.split(",")
        query["status"] = {"$in": statuses}
    if severity:
        query["severity"] = {"$in": severity.split(",")}
    if overdue:
        query["due_date"] = {"$lt": date.today().isoformat(), "$ne": None}
        query.setdefault("status", {"$in": OPEN_STATUSES})
    elif due_within is not None:
        today = date.today()
        query["due_date"] = {"$gte": today.isoformat(), "$lte": (today + timedelta(days=due_within)).isoformat()}
        query.setdefault("status", {"$in": OPEN_STATUSES})
    if q:
        query["title"] = {"$regex": re.escape(q), "$options": "i"}
    if asset:
        query["affected_assets.0"] = {"$exists": True}
    cursor = db.findings.find(query, {"description": 0, "impact": 0, "steps_to_reproduce": 0, "recommendation": 0})
    cursor = cursor.sort([("severity_rank", 1), ("due_date", 1)])
    if not asset:
        cursor = cursor.limit(limit)
    can_test = {pid: access_for(p, user).can_test for pid, p in projects.items()}
    out = []
    async for f in cursor:
        if asset and not covers_any(asset["key"], f.get("affected_assets")):
            continue
        out.append(await _output(f, projects[f["project_id"]]) | {"can_delete": can_test[f["project_id"]]})
        if len(out) >= limit:
            break
    return out
