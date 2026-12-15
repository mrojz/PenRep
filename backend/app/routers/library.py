import re

from fastapi import APIRouter, Depends, HTTPException, Query

from .. import db
from ..common import dump, now, user_names
from ..cvss import CVSSError, base_score
from ..security import current_user, require
from ..models import TemplateCreate, TemplateUpdate

router = APIRouter(prefix="/api/library", tags=["library"])


def _validate_cvss(data: dict) -> None:
    if data.get("cvss_vector"):
        try:
            data["cvss_score"] = base_score(data["cvss_vector"])
        except CVSSError as e:
            raise HTTPException(400, f"Invalid CVSS vector: {e}")
    elif "cvss_vector" in data:
        data["cvss_vector"] = None
        data["cvss_score"] = None


async def _get(template_id: str) -> dict:
    doc = await db.library.find_one({"_id": db.oid(template_id)})
    if not doc:
        raise HTTPException(404, "Template not found")
    return doc


def _can_edit(doc: dict, user: dict) -> bool:
    return user.get("role") == "admin" or doc.get("created_by") == user["_id"]


@router.get("")
async def list_templates(
    q: str | None = Query(None, max_length=200), category: str | None = None, user: dict = Depends(current_user)
):
    query: dict = {}
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        query["$or"] = [{"title": rx}, {"tags": rx}, {"category": rx}]
    if category:
        query["category"] = category
    docs = [d async for d in db.library.find(query).sort("title", 1)]
    names = await user_names([d.get("created_by") for d in docs])
    out = []
    for d in docs:
        item = db.ser(d)
        item["created_by_name"] = names.get(d.get("created_by"), "")
        item["can_edit"] = _can_edit(d, user)
        out.append(item)
    return out


@router.get("/categories")
async def categories(_: dict = Depends(current_user)):
    return sorted(c for c in await db.library.distinct("category") if c)


@router.get("/{template_id}")
async def get_template(template_id: str, user: dict = Depends(current_user)):
    doc = await _get(template_id)
    item = db.ser(doc)
    item["can_edit"] = _can_edit(doc, user)
    return item


@router.post("", status_code=201)
async def create_template(body: TemplateCreate, user: dict = Depends(current_user)):
    data = dump(body)
    data.setdefault("cvss_vector", None)
    _validate_cvss(data)
    data.update(created_by=user["_id"], created_at=now(), updated_at=now())
    res = await db.library.insert_one(data)
    return await get_template(str(res.inserted_id), user)


@router.put("/{template_id}")
async def update_template(template_id: str, body: TemplateUpdate, user: dict = Depends(current_user)):
    doc = await _get(template_id)
    require(_can_edit(doc, user), "Only the author or an admin can edit this template")
    data = dump(body)
    if "title" in data and not data["title"]:
        raise HTTPException(400, "Title is required")
    _validate_cvss(data)
    data["updated_at"] = now()
    await db.library.update_one({"_id": doc["_id"]}, {"$set": data})
    return await get_template(template_id, user)


@router.delete("/{template_id}")
async def delete_template(template_id: str, user: dict = Depends(current_user)):
    doc = await _get(template_id)
    require(_can_edit(doc, user), "Only the author or an admin can delete this template")
    await db.library.delete_one({"_id": doc["_id"]})
    return {"ok": True}
