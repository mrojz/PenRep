import hashlib
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, HTTPException, Request, status

from . import db
from .config import COOKIE_NAME, JWT_ALGORITHM, JWT_SECRET, SESSION_HOURS

_hasher = PasswordHasher()
# Pre-computed hash used to equalise timing when the username does not exist.
_DUMMY_HASH = _hasher.hash("dummy-password-for-timing")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def create_token(user: dict) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": str(user["_id"]),
        "tv": user.get("token_version", 0),
        "iat": now,
        "exp": now + timedelta(hours=SESSION_HOURS),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


class LoginThrottle:
    """In-memory lockout: 5 failures within 15 min locks the username for 15 min."""

    MAX_FAILURES = 5
    WINDOW = 15 * 60

    def __init__(self) -> None:
        self._failures: dict[str, list[float]] = {}

    def _recent(self, key: str) -> list[float]:
        now = time.monotonic()
        items = [t for t in self._failures.get(key, []) if now - t < self.WINDOW]
        self._failures[key] = items
        return items

    def is_locked(self, key: str) -> bool:
        return len(self._recent(key)) >= self.MAX_FAILURES

    def fail(self, key: str) -> None:
        self._recent(key).append(time.monotonic())

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)


login_throttle = LoginThrottle()


# Developer accounts may only call these routes (secure by default: new endpoints stay closed to them).
# Project checks then limit them to the projects where they are a developer.
DEVELOPER_ROUTES = {
    ("GET", "/api/auth/me"),
    ("PUT", "/api/auth/me"),
    ("POST", "/api/auth/change-password"),
    ("GET", "/api/ai/status"),
    ("GET", "/api/dashboard"),
    ("GET", "/api/companies"),
    ("GET", "/api/projects"),
    ("GET", "/api/projects/{project_id}"),
    ("GET", "/api/projects/{project_id}/findings"),
    ("GET", "/api/findings"),
    ("GET", "/api/findings/{finding_id}"),
    ("POST", "/api/findings/{finding_id}/mark-fixed"),
    ("GET", "/api/findings/{finding_id}/evidence"),
    ("GET", "/api/evidence/{evidence_id}/file"),
}

# Global roles that see and work on every project.
GLOBAL_TESTERS = ("admin", "manager", "pentester")


def is_developer_account(user: dict) -> bool:
    return user.get("role") == "developer"


async def current_user(request: Request) -> dict:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired")
    user = await db.users.find_one({"_id": db.oid(payload.get("sub", ""))})
    if not user or not user.get("active", True) or user.get("token_version", 0) != payload.get("tv"):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session invalid")
    if is_developer_account(user):
        route = request.scope.get("route")
        if (request.method, getattr(route, "path", "")) not in DEVELOPER_ROUTES:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Developer accounts can only view findings and mark them as fixed")
    return user


async def admin_user(user: dict = Depends(current_user)) -> dict:
    if user.get("role") != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin only")
    return user


@dataclass
class ProjectAccess:
    project: dict
    user: dict
    is_admin: bool
    is_manager: bool
    is_pentester: bool
    role: str | None  # lead | tester | viewer | developer | None
    is_pm: bool

    @property
    def is_global_tester(self) -> bool:
        return self.is_admin or self.is_manager or self.is_pentester

    @property
    def can_view(self) -> bool:
        return self.is_global_tester or self.role is not None or self.is_pm

    @property
    def is_developer(self) -> bool:
        """Read-only project access plus 'mark as fixed'."""
        return self.role == "developer" and not self.is_global_tester

    @property
    def can_retest(self) -> bool:
        """Run 'Retest now' (server replay + AI verdict)."""
        return self.can_test

    @property
    def can_record_retest(self) -> bool:
        return self.can_test

    @property
    def can_manage(self) -> bool:
        """Edit members, name, company, delete project."""
        return self.is_global_tester or self.role == "lead"

    @property
    def can_edit_meta(self) -> bool:
        """Edit schedule, status, scope, etc."""
        return self.can_manage or self.is_pm

    @property
    def can_test(self) -> bool:
        """Create/edit findings, evidence, retests and report text."""
        return self.is_global_tester or self.role in ("lead", "tester")

    def as_dict(self) -> dict:
        return {
            "role": self.role,
            "is_pm": self.is_pm,
            "is_admin": self.is_admin,
            "is_manager": self.is_manager,
            "is_pentester": self.is_pentester,
            "can_manage": self.can_manage,
            "can_edit_meta": self.can_edit_meta,
            "can_test": self.can_test,
            "is_developer": self.is_developer,
            "can_retest": self.can_retest,
        }


def access_for(project: dict, user: dict) -> ProjectAccess:
    uid = user["_id"]
    role = next((m["role"] for m in project.get("members", []) if m["user_id"] == uid), None)
    global_role = user.get("role")
    return ProjectAccess(
        project=project,
        user=user,
        is_admin=global_role == "admin",
        is_manager=global_role == "manager",
        is_pentester=global_role == "pentester",
        role=role,
        is_pm=project.get("project_manager_id") == uid,
    )


async def project_access(project_id, user: dict, developer_ok: bool = False) -> ProjectAccess:
    """developer_ok: the endpoint is safe for project developers (read-only views of their projects)."""
    project = await db.projects.find_one({"_id": project_id if not isinstance(project_id, str) else db.oid(project_id)})
    if not project:
        raise HTTPException(404, "Project not found")
    access = access_for(project, user)
    if not access.can_view:
        # Hide existence of projects the user cannot see.
        raise HTTPException(404, "Project not found")
    if access.is_developer and not developer_ok:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Developers can only view their projects' findings")
    return access


def require(condition: bool, message: str = "You do not have permission for this action") -> None:
    if not condition:
        raise HTTPException(status.HTTP_403_FORBIDDEN, message)


def visible_projects_filter(user: dict) -> dict:
    if user.get("role") in GLOBAL_TESTERS:
        return {}
    return {"$or": [{"members.user_id": user["_id"]}, {"project_manager_id": user["_id"]}]}


def visible_findings_filter(projects: list[dict], user: dict) -> dict:
    """All findings of the projects the user may see. projects need members and project_manager_id."""
    return {"project_id": {"$in": [p["_id"] for p in projects]}}


# ---------- personal API tokens (used by the MCP server) ----------
API_TOKEN_PREFIX = "penrep_"
MAX_TOKENS_PER_USER = 20


def new_api_token() -> tuple[str, str]:
    """Return (plaintext, sha256 hash). Only the hash is stored; the plaintext is shown once."""
    raw = API_TOKEN_PREFIX + secrets.token_urlsafe(32)
    return raw, hash_api_token(raw)


def hash_api_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


async def authenticate_api_token(raw: str | None) -> tuple[dict, dict] | None:
    """Resolve a bearer token to (user, token). None if unknown, revoked, expired or the user is inactive."""
    if not raw or not raw.startswith(API_TOKEN_PREFIX) or len(raw) > 200:
        return None
    token = await db.api_tokens.find_one({"token_hash": hash_api_token(raw)})
    if not token or token.get("revoked"):
        return None
    current = datetime.now(UTC)
    if token.get("expires_at") and token["expires_at"] <= current:
        return None
    user = await db.users.find_one({"_id": token["user_id"]})
    if not user or not user.get("active", True) or is_developer_account(user):
        return None
    last = token.get("last_used_at")
    if not last or (current - last).total_seconds() > 60:
        await db.api_tokens.update_one({"_id": token["_id"]}, {"$set": {"last_used_at": current}})
    return user, token
