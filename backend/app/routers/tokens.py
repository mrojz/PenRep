"""Personal API tokens for the MCP server. Users only ever see and manage their own tokens."""

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException

from .. import db
from ..common import now
from ..models import ApiTokenCreate
from ..security import MAX_TOKENS_PER_USER, current_user, new_api_token

router = APIRouter(prefix="/api/auth/tokens", tags=["api tokens"])


def _out(token: dict) -> dict:
    expires = token.get("expires_at")
    return {
        "id": str(token["_id"]),
        "name": token["name"],
        "scope": token["scope"],
        "prefix": token["prefix"],
        "created_at": token["created_at"],
        "expires_at": expires,
        "last_used_at": token.get("last_used_at"),
        "expired": bool(expires and expires <= now()),
    }


@router.get("")
async def list_tokens(user: dict = Depends(current_user)):
    cursor = db.api_tokens.find({"user_id": user["_id"], "revoked": {"$ne": True}}).sort("created_at", -1)
    return [_out(t) async for t in cursor]


@router.post("", status_code=201)
async def create_token(body: ApiTokenCreate, user: dict = Depends(current_user)):
    active = await db.api_tokens.count_documents({"user_id": user["_id"], "revoked": {"$ne": True}})
    if active >= MAX_TOKENS_PER_USER:
        raise HTTPException(400, f"You can have at most {MAX_TOKENS_PER_USER} tokens. Revoke an old one first.")
    raw, token_hash = new_api_token()
    doc = {
        "user_id": user["_id"],
        "name": body.name,
        "scope": body.scope,
        "token_hash": token_hash,
        "prefix": raw[:14],
        "created_at": now(),
        "expires_at": now() + timedelta(days=body.expires_in_days) if body.expires_in_days else None,
        "last_used_at": None,
        "revoked": False,
    }
    res = await db.api_tokens.insert_one(doc)
    doc["_id"] = res.inserted_id
    return _out(doc) | {"token": raw}


@router.delete("/{token_id}")
async def revoke_token(token_id: str, user: dict = Depends(current_user)):
    res = await db.api_tokens.update_one(
        {"_id": db.oid(token_id), "user_id": user["_id"], "revoked": {"$ne": True}},
        {"$set": {"revoked": True, "revoked_at": now()}},
    )
    if not res.matched_count:
        raise HTTPException(404, "Token not found")
    return {"ok": True}
