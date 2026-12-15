from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException
from pymongo.errors import DuplicateKeyError

from .. import db
from ..common import dump, now, user_public
from ..models import DEFAULT_USER_ORGANIZATION, UserCreate, UserUpdate
from ..security import GLOBAL_TESTERS, admin_user, current_user, hash_password

router = APIRouter(prefix="/api/users", tags=["users"])


async def _company_oid(value: str) -> ObjectId:
    cid = db.oid(value)
    if not await db.companies.find_one({"_id": cid}, {"_id": 1}):
        raise HTTPException(400, "Unknown company")
    return cid


@router.get("")
async def list_users(user: dict = Depends(current_user)):
    # Admin, managers and pentesters manage project teams, so they need roles and companies.
    full = user.get("role") in GLOBAL_TESTERS
    companies = {c["_id"]: c.get("name") async for c in db.companies.find({}, {"name": 1})}
    result = []
    async for u in db.users.find({}).sort("username", 1):
        data = user_public(u, full=full)
        if u.get("company_id"):
            data["company_name"] = companies.get(u["company_id"])
        result.append(data)
    return result


@router.post("", status_code=201)
async def create_user(body: UserCreate, _: dict = Depends(admin_user)):
    doc = {
        "username": body.username.lower(),
        "full_name": body.full_name,
        "email": body.email,
        "employee_id": body.employee_id,
        "phone": body.phone,
        "organization": body.organization or DEFAULT_USER_ORGANIZATION,
        "company_id": await _company_oid(body.company_id) if body.company_id else None,
        "role": body.role,
        "password_hash": hash_password(body.password),
        "active": True,
        "token_version": 0,
        "created_at": now(),
    }
    try:
        res = await db.users.insert_one(doc)
    except DuplicateKeyError:
        raise HTTPException(409, "Username already exists")
    doc["_id"] = res.inserted_id
    return user_public(doc)


@router.put("/{user_id}")
async def update_user(user_id: str, body: UserUpdate, admin: dict = Depends(admin_user)):
    target = await db.users.find_one({"_id": db.oid(user_id)})
    if not target:
        raise HTTPException(404, "User not found")
    data = dump(body)
    if target["_id"] == admin["_id"] and (data.get("active") is False or data.get("role") not in (None, "admin")):
        raise HTTPException(400, "You cannot deactivate or demote your own account")
    if data.get("company_id"):
        data["company_id"] = await _company_oid(data["company_id"])
    elif "company_id" in data:
        data["company_id"] = None
    update: dict = {k: v for k, v in data.items() if k != "password"}
    if data.get("role") == "developer" and target.get("role") != "developer":
        busy = await db.projects.count_documents(
            {"$or": [{"members": {"$elemMatch": {"user_id": target["_id"], "role": {"$ne": "developer"}}}},
                     {"project_manager_id": target["_id"]}, {"reviewer_id": target["_id"]}]}
        )
        if busy:
            raise HTTPException(400, f"This user has another role in {busy} project(s). Make them Developer there (or remove them) first.")
    if data.get("password"):
        update["password_hash"] = hash_password(data["password"])
    if data.get("password") or data.get("active") is False:
        update["token_version"] = target.get("token_version", 0) + 1
    if update:
        await db.users.update_one({"_id": target["_id"]}, {"$set": update})
    return user_public(await db.users.find_one({"_id": target["_id"]}))
