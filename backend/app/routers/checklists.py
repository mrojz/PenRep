"""Security checklists: the shared library (admins edit) and per-project results (testers mark)."""
from fastapi import APIRouter, Depends, HTTPException

from .. import db
from ..checklist_links import enabled_ids as _enabled_ids, lock_in, matching_controls, template_titles
from ..checklist_seed import seed
from ..common import dump, now, user_names
from ..models import ControlBase, ControlCreate, ControlResults, ProjectChecklists
from ..security import admin_user, current_user, project_access, require

router = APIRouter(prefix="/api", tags=["checklists"])


async def _get(checklist_id: str) -> dict:
    doc = await db.checklists.find_one({"_id": db.oid(checklist_id)})
    if not doc:
        raise HTTPException(404, "Checklist not found")
    return doc


def _summary(doc: dict) -> dict:
    controls = doc.get("controls") or []
    return {
        "id": str(doc["_id"]), "key": doc.get("key"), "name": doc.get("name"), "asset_type": doc.get("asset_type"),
        "description": doc.get("description", ""), "version": doc.get("version", ""), "builtin": bool(doc.get("builtin")),
        "sections": doc.get("sections") or [], "control_count": len(controls),
        "unreviewed": sum(1 for c in controls if not c.get("reviewed")),
    }


async def _templates(docs: list[dict]) -> dict:
    ids = {t for d in docs for c in d.get("controls") or [] for t in c.get("template_ids") or []}
    if not ids:
        return {}
    return {
        str(t["_id"]): {"id": str(t["_id"]), "title": t["title"], "severity": t.get("severity"), "ai_draft": bool(t.get("ai_draft"))}
        async for t in db.library.find({"_id": {"$in": list(ids)}}, {"title": 1, "severity": 1, "ai_draft": 1})
    }


def _full(doc: dict, templates: dict) -> dict:
    out = _summary(doc)
    out["controls"] = []
    for c in doc.get("controls") or []:
        item = db.ser(c)
        item["templates"] = [templates[t] for t in item.get("template_ids") or [] if t in templates]
        out["controls"].append(item)
    return out


async def _template_oids(ids: list[str]) -> list:
    oids = list(dict.fromkeys(db.oid(i) for i in ids))
    found = {t["_id"] async for t in db.library.find({"_id": {"$in": oids}}, {"_id": 1})}
    if len(found) != len(oids):
        raise HTTPException(400, "Unknown vulnerability template")
    return oids


def _control_data(body: ControlBase) -> dict:
    data = dump(body)
    if "ai" in data and data["ai"] is not None:
        data["ai"] = dict(data["ai"])
    for f in ("title", "section"):
        if f in data and not data[f]:
            raise HTTPException(400, f"{f.title()} is required")
    return data


# ---------- library ----------
@router.get("/checklists")
async def list_checklists(_: dict = Depends(current_user)):
    return [_summary(d) async for d in db.checklists.find({}).sort("name", 1)]


@router.get("/checklists/{checklist_id}")
async def get_checklist(checklist_id: str, user: dict = Depends(current_user)):
    doc = await _get(checklist_id)
    out = _full(doc, await _templates([doc]))
    out["can_edit"] = user.get("role") == "admin"
    return out


@router.post("/checklists/{checklist_id}/controls", status_code=201)
async def add_control(checklist_id: str, body: ControlCreate, user: dict = Depends(admin_user)):
    doc = await _get(checklist_id)
    data = _control_data(body)
    if any(c["id"] == data["id"] for c in doc.get("controls") or []):
        raise HTTPException(409, f"Control {data['id']} already exists")
    data["template_ids"] = await _template_oids(data.get("template_ids") or [])
    control = {
        "id": data["id"], "section": data["section"], "title": data["title"], "category": "", "objective": "",
        "applies_when": "", "preconditions": "", "steps": "", "pass_criteria": "", "fail_criteria": "", "evidence": "",
        "safety": "active", "ai": {"mode": "manual", "how": ""}, "tools": [], "commands": [], "references": [],
    } | data | {"reviewed": True}
    update: dict = {"$push": {"controls": control}, "$set": {"updated_at": now()}}
    if control["section"] not in doc.get("sections", []):
        update["$addToSet"] = {"sections": control["section"]}
    await db.checklists.update_one({"_id": doc["_id"]}, update)
    return await get_checklist(checklist_id, user)


@router.put("/checklists/{checklist_id}/controls/{control_id}")
async def update_control(checklist_id: str, control_id: str, body: ControlBase, user: dict = Depends(admin_user)):
    doc = await _get(checklist_id)
    if not any(c["id"] == control_id for c in doc.get("controls") or []):
        raise HTTPException(404, "Control not found")
    data = _control_data(body)
    if "template_ids" in data:
        data["template_ids"] = await _template_oids(data["template_ids"] or [])
    update: dict = {"$set": {f"controls.$.{k}": v for k, v in data.items()} | {"updated_at": now()}}
    if data.get("section") and data["section"] not in doc.get("sections", []):
        update["$addToSet"] = {"sections": data["section"]}
    await db.checklists.update_one({"_id": doc["_id"], "controls.id": control_id}, update)
    return await get_checklist(checklist_id, user)


@router.delete("/checklists/{checklist_id}/controls/{control_id}")
async def delete_control(checklist_id: str, control_id: str, _: dict = Depends(admin_user)):
    doc = await _get(checklist_id)
    await db.checklists.update_one({"_id": doc["_id"]}, {"$pull": {"controls": {"id": control_id}}, "$set": {"updated_at": now()}})
    await db.checklist_results.delete_many({"checklist_id": doc["_id"], "control_id": control_id})
    return {"ok": True}


@router.post("/checklists/{checklist_id}/restore")
async def restore_checklist(checklist_id: str, user: dict = Depends(admin_user)):
    """Replaces a built-in checklist with the shipped version (admin edits to it are lost; project results are kept)."""
    doc = await _get(checklist_id)
    require(bool(doc.get("builtin")), "Only built-in checklists can be restored")
    done = await seed(force=True, keys=[doc["key"]])
    if not done or done[0].startswith("Built-in checklists not loaded"):
        raise HTTPException(500, done[0] if done else "Built-in checklist file not found")
    return await get_checklist(checklist_id, user)


# ---------- per project ----------
@router.get("/projects/{project_id}/checklists")
async def project_checklists(project_id: str, user: dict = Depends(current_user)):
    from .findings import make_ref

    access = await project_access(project_id, user)
    project = access.project
    ids, suggested = await _enabled_ids(project)
    docs = {d["_id"]: d async for d in db.checklists.find({"_id": {"$in": ids}})}
    ordered = [docs[i] for i in ids if i in docs]
    results = [r async for r in db.checklist_results.find({"project_id": project["_id"], "checklist_id": {"$in": ids}})]
    names = await user_names([r.get("updated_by") for r in results])
    by_key = {(r["checklist_id"], r["control_id"]): r for r in results}
    templates = await _templates(ordered)
    findings = [
        f async for f in db.findings.find(
            {"project_id": project["_id"], "status": {"$ne": "false_positive"}},
            {"seq": 1, "title": 1, "severity": 1, "status": 1, "template_id": 1, "asset_type": 1},
        ).sort("seq", 1)
    ]
    brief = {f["_id"]: {"id": str(f["_id"]), "ref": make_ref(project, f["seq"]), "title": f["title"],
                        "severity": f["severity"], "status": f["status"]} for f in findings}
    # findings not yet linked to any control of a checklist are suggested on the controls they match
    titles = await template_titles(ordered)
    suggestions: dict = {}
    for d in ordered:
        linked = {fid for (cid, _), r in by_key.items() if cid == d["_id"] for fid in r.get("finding_ids") or []}
        for f in findings:
            if f["_id"] in linked:
                continue
            for c in matching_controls(d, f, titles):
                suggestions.setdefault((d["_id"], c["id"]), []).append(brief[f["_id"]])
    out = []
    for d in ordered:
        full = _full(d, templates)
        for c in full["controls"]:
            r = by_key.get((d["_id"], c["id"]))
            c["result"] = {
                "status": r.get("status", "not_tested"), "note": r.get("note", ""), "auto": bool(r.get("auto")),
                "findings": [brief[f] for f in r.get("finding_ids") or [] if f in brief],
                "updated_by_name": names.get(r.get("updated_by"), ""), "updated_at": r.get("updated_at"),
            } if r else {"status": "not_tested", "note": "", "auto": False, "findings": []}
            c["suggested_findings"] = suggestions.get((d["_id"], c["id"]), [])
        out.append(full)
    available = [_summary(d) async for d in db.checklists.find({}, {"controls.reviewed": 1, "key": 1, "name": 1, "asset_type": 1,
                                                                   "description": 1, "version": 1, "builtin": 1, "sections": 1}).sort("name", 1)]
    return {
        "checklist_ids": [str(i) for i in ids], "suggested": suggested, "available": available,
        "checklists": out, "findings": list(brief.values()), "can_test": access.can_test,
    }


@router.put("/projects/{project_id}/checklists")
async def set_project_checklists(project_id: str, body: ProjectChecklists, user: dict = Depends(current_user)):
    access = await project_access(project_id, user)
    require(access.can_test, "Only testers can choose the project's checklists")
    ids = list(dict.fromkeys(db.oid(i) for i in body.checklist_ids))
    found = {d["_id"] async for d in db.checklists.find({"_id": {"$in": ids}}, {"_id": 1})}
    if len(found) != len(ids):
        raise HTTPException(400, "Unknown checklist")
    await db.projects.update_one({"_id": access.project["_id"]}, {"$set": {"checklist_ids": ids, "updated_at": now()}})
    return await project_checklists(project_id, user)


@router.put("/projects/{project_id}/checklist-results")
async def set_results(project_id: str, body: ControlResults, user: dict = Depends(current_user)):
    access = await project_access(project_id, user)
    require(access.can_test, "Only testers can update checklist results")
    pid = access.project["_id"]
    cache: dict = {}
    project_findings: set | None = None
    for item in body.items:
        cid = db.oid(item.checklist_id)
        if cid not in cache:
            doc = await db.checklists.find_one({"_id": cid}, {"controls.id": 1})
            if not doc:
                raise HTTPException(400, "Unknown checklist")
            cache[cid] = {c["id"] for c in doc.get("controls") or []}
        if item.control_id not in cache[cid]:
            raise HTTPException(400, f"Unknown control {item.control_id}")
        data = dump(item)
        update = {k: data[k] for k in ("status", "note") if k in data and data[k] is not None}
        if data.get("finding_ids") is not None:
            if project_findings is None:
                project_findings = {f["_id"] async for f in db.findings.find({"project_id": pid}, {"_id": 1})}
            fids = list(dict.fromkeys(db.oid(f) for f in data["finding_ids"]))
            if any(f not in project_findings for f in fids):
                raise HTTPException(400, "Finding is not in this project")
            update["finding_ids"] = fids
        elif update.get("status") and update["status"] != "fail":
            update["finding_ids"] = []  # only failed controls point at findings
        if not update:
            continue
        unset = {"auto": "", "prev_status": ""} if "status" in update else {}
        await db.checklist_results.update_one(
            {"project_id": pid, "checklist_id": cid, "control_id": item.control_id},
            {"$set": update | {"updated_by": user["_id"], "updated_at": now()}} | ({"$unset": unset} if unset else {}),
            upsert=True,
        )
    await lock_in(access.project, list(cache))
    return {"ok": True, "updated": len(body.items)}
