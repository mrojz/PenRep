"""Links between findings and checklist controls.

A failed control points at the findings that prove it (result.finding_ids). Findings are linked:
- explicitly, when raised from a control (Raise button) or linked by a tester;
- automatically, when a new finding's template (or title) matches exactly ONE control of an enabled
  checklist for the finding's asset type. Templates shared by several controls are only suggested,
  so one finding never fails a handful of controls at once.
Auto-failed controls remember their previous status and fall back to it when their last finding goes.
"""
from fastapi import HTTPException

from . import db
from .checklist_seed import norm_title
from .common import now

# Checklists suggested for a project that has not picked any yet.
SUGGESTED = {"web": ["web"], "api": ["api"], "mobile": ["android", "ios"]}
CHECKLIST_ASSETS = {"web", "api", "android", "ios"}


async def enabled_ids(project: dict) -> tuple[list, bool]:
    """Checklists in use by the project and whether they are only a suggestion (none picked yet)."""
    if "checklist_ids" in project:
        return list(project["checklist_ids"]), False
    keys = list(SUGGESTED.get(project.get("project_type") or "", []))
    for a in await db.findings.distinct("asset_type", {"project_id": project["_id"]}):
        if a and a not in keys:
            keys.append(a)
    ids = [d["_id"] async for d in db.checklists.find({"key": {"$in": keys}}, {"_id": 1})]
    return ids, True


async def lock_in(project: dict, extra: list | None = None) -> None:
    """Saves the suggested checklists on the project so they don't change under the tester later."""
    if "checklist_ids" in project and not extra:
        return
    ids, _ = await enabled_ids(project)
    for cid in extra or []:
        if cid not in ids:
            ids.append(cid)
    project["checklist_ids"] = ids
    await db.projects.update_one({"_id": project["_id"]}, {"$set": {"checklist_ids": ids}})


async def control_exists(checklist_id: str, control_id: str) -> object:
    doc = await db.checklists.find_one({"_id": db.oid(checklist_id)}, {"controls.id": 1})
    if not doc or not any(c["id"] == control_id for c in doc.get("controls") or []):
        raise HTTPException(400, "Unknown checklist control")
    return doc["_id"]


async def template_titles(docs: list[dict]) -> dict:
    ids = {t for d in docs for c in d.get("controls") or [] for t in c.get("template_ids") or []}
    return {t["_id"]: norm_title(t["title"]) async for t in db.library.find({"_id": {"$in": list(ids)}}, {"title": 1})}


def matching_controls(doc: dict, finding: dict, titles: dict) -> list[dict]:
    """Controls of one checklist whose linked templates describe this finding."""
    if finding.get("asset_type") in CHECKLIST_ASSETS and doc.get("asset_type") != finding["asset_type"]:
        return []
    tid, title = finding.get("template_id"), norm_title(finding.get("title", ""))
    return [
        c for c in doc.get("controls") or []
        if any(t == tid or titles.get(t) == title for t in c.get("template_ids") or [])
    ]


async def fail_control(project_id, checklist_id, control_id: str, finding_id, user_id) -> None:
    key = {"project_id": project_id, "checklist_id": checklist_id, "control_id": control_id}
    current = await db.checklist_results.find_one(key) or {}
    update: dict = {"$addToSet": {"finding_ids": finding_id}, "$set": {"updated_at": now(), "updated_by": user_id}}
    if current.get("status") != "fail":
        update["$set"] |= {"status": "fail", "auto": True, "prev_status": current.get("status", "not_tested")}
    await db.checklist_results.update_one(key, update, upsert=True)


async def link_new_finding(project: dict, finding: dict, user: dict, target: tuple | None = None) -> int:
    """Fails the control(s) a new finding belongs to. Returns how many controls were failed."""
    if target:
        await fail_control(project["_id"], target[0], target[1], finding["_id"], user["_id"])
        await lock_in(project, [target[0]])
        return 1
    ids, _ = await enabled_ids(project)
    docs = [d async for d in db.checklists.find({"_id": {"$in": ids}})]
    titles = await template_titles(docs)
    n = 0
    for d in docs:
        hits = matching_controls(d, finding, titles)
        if len(hits) == 1:
            await fail_control(project["_id"], d["_id"], hits[0]["id"], finding["_id"], user["_id"])
            n += 1
    if n:
        await lock_in(project)
    return n


async def unlink_finding(finding_id) -> None:
    """Removes a deleted / false-positive finding; auto-failed controls with no findings left revert."""
    async for r in db.checklist_results.find({"finding_ids": finding_id}):
        left = [f for f in r.get("finding_ids") or [] if f != finding_id]
        update: dict = {"$set": {"finding_ids": left, "updated_at": now()}}
        if not left and r.get("auto"):
            update["$set"]["status"] = r.get("prev_status") or "not_tested"
            update["$unset"] = {"auto": "", "prev_status": ""}
        await db.checklist_results.update_one({"_id": r["_id"]}, update)
