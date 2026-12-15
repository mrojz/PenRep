from fastapi import APIRouter, Depends, HTTPException, Response

from .. import db
from ..common import dump, user_public
from ..config import COOKIE_NAME, COOKIE_SECURE, SESSION_HOURS
from ..models import LoginIn, PasswordChange, ProfileUpdate
from ..security import create_token, current_user, hash_password, login_throttle, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _set_cookie(response: Response, user: dict) -> None:
    response.set_cookie(
        COOKIE_NAME,
        create_token(user),
        max_age=SESSION_HOURS * 3600,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="strict",
        path="/",
    )


@router.post("/login")
async def login(body: LoginIn, response: Response):
    key = body.username.lower()
    if login_throttle.is_locked(key):
        raise HTTPException(429, "Too many failed attempts. Try again later.")
    user = await db.users.find_one({"username": key})
    if not verify_password(body.password, user.get("password_hash") if user else None) or not user.get("active", True):
        login_throttle.fail(key)
        raise HTTPException(401, "Invalid username or password")
    login_throttle.reset(key)
    _set_cookie(response, user)
    return user_public(user)


@router.post("/logout")
async def logout(response: Response):
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"ok": True}


@router.get("/me")
async def me(user: dict = Depends(current_user)):
    return user_public(user)


@router.put("/me")
async def update_me(body: ProfileUpdate, user: dict = Depends(current_user)):
    data = dump(body)
    if data:
        await db.users.update_one({"_id": user["_id"]}, {"$set": data})
    return user_public(await db.users.find_one({"_id": user["_id"]}))


@router.post("/change-password")
async def change_password(body: PasswordChange, response: Response, user: dict = Depends(current_user)):
    if not verify_password(body.current_password, user.get("password_hash")):
        raise HTTPException(400, "Current password is incorrect")
    tv = user.get("token_version", 0) + 1
    await db.users.update_one(
        {"_id": user["_id"]},
        {"$set": {"password_hash": hash_password(body.new_password), "token_version": tv}},
    )
    user["token_version"] = tv
    _set_cookie(response, user)  # other sessions are invalidated, this one is refreshed
    return {"ok": True}
