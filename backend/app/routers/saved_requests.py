"""HTTP requests saved with a finding (from Burp) so they can be replayed when the finding is retested."""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import Field

from .. import db
from ..common import user_names
from ..models import Strict
from ..security import current_user, require
from .findings import load_finding

router = APIRouter(prefix="/api", tags=["saved requests"])


@router.get("/findings/{finding_id}/requests")
async def list_requests(finding_id: str, user: dict = Depends(current_user)):
    finding, _ = await load_finding(finding_id, user)
    docs = [d async for d in db.saved_requests.find({"finding_id": finding["_id"]}).sort("created_at", 1)]
    names = await user_names([d.get("created_by") for d in docs])
    return [
        {
            "id": str(d["_id"]),
            "url": d["url"],
            "label": d.get("label", ""),
            "role": d.get("role", ""),
            "request": d.get("request", ""),
            "response": d.get("response"),
            "created_at": d["created_at"],
            "created_by": names.get(d.get("created_by"), "Unknown"),
        }
        for d in docs
    ]


class RoleIn(Strict):
    role: str = Field(default="", max_length=60)


@router.patch("/findings/{finding_id}/requests/{request_id}")
async def set_request_role(finding_id: str, request_id: str, body: RoleIn, user: dict = Depends(current_user)):
    """Which login-flow role's session the saved request uses when it is replayed."""
    finding, access = await load_finding(finding_id, user)
    require(access.can_test, "Only testers and leads can change saved requests")
    result = await db.saved_requests.update_one(
        {"_id": db.oid(request_id), "finding_id": finding["_id"]}, {"$set": {"role": body.role.strip()}}
    )
    if not result.matched_count:
        raise HTTPException(404, "Saved request not found")
    return {"ok": True}


@router.delete("/findings/{finding_id}/requests/{request_id}")
async def delete_request(finding_id: str, request_id: str, user: dict = Depends(current_user)):
    finding, access = await load_finding(finding_id, user)
    require(access.can_test, "Only testers and leads can delete saved requests")
    result = await db.saved_requests.delete_one({"_id": db.oid(request_id), "finding_id": finding["_id"]})
    if not result.deleted_count:
        raise HTTPException(404, "Saved request not found")
    return {"ok": True}
