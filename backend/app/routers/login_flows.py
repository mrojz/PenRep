"""Recorded login flows: a role's login requests (e.g. "User A"), replayed by the Burp extension to get a fresh session
for retests. The raw requests contain test-account credentials, so they are encrypted at rest, only returned in full to
the project's testers through a read & write Burp token, and never exposed through MCP or the web UI."""

import asyncio
import logging
from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import Field

from .. import db, login_flow_ai
from ..common import now, user_names
from ..crypto import decrypt_json, encrypt_json
from ..models import Strict
from ..security import current_user, project_access, require
from .ai import _complete, _throttle, available_models, default_model, require_ai
from .burp import MAX_B64, _b64, _note, _step, burp_user

router = APIRouter(tags=["login flows"])
log = logging.getLogger("penrep.login_flows")
_tasks: set[asyncio.Task] = set()
MAX_STEPS = 15
MAX_USES = 50
MAX_RULES = 60


class FlowStep(Strict):
    url: str = Field(max_length=8000)
    request_b64: str = Field(max_length=MAX_B64)
    response_b64: str | None = Field(default=None, max_length=MAX_B64)
    otp: str = Field(default="", max_length=64)  # code typed while recording; the extension asks for a new one at replay


class FlowRule(Strict):
    """A value a later step sends that came from an earlier step's response (CSRF token, nonce...). The extension
    extracts it with the regex at replay. Recorded values may be secrets, so rules are encrypted like the steps."""

    from_step: int = Field(ge=1, le=MAX_STEPS)
    name: str = Field(min_length=1, max_length=100)
    regex: str = Field(min_length=1, max_length=500)  # Java syntax; the extension validates it
    recorded: str = Field(min_length=1, max_length=8000)
    where: str = Field(default="", max_length=200)
    used_in: str = Field(default="", max_length=1000)
    enabled: bool = True
    manual: bool = False
    ai: bool = False  # found by the AI analysis
    # the session token: after the login it is sent in this request header, e.g. "Authorization: Bearer"
    send_as: str = Field(default="", max_length=100, pattern=r"^([A-Za-z0-9-]{1,60}(:.*)?)?$")


class FlowAnalysis(Strict):
    """What the AI analysis concluded, shown in the web app and used to skip logins that cannot be replayed (no secrets)."""

    verdict: Literal["automatic", "needs_code", "not_replayable"]
    reason: str = Field(default="", max_length=300)
    summary: str = Field(default="", max_length=1500)
    session: str = Field(default="", max_length=300)
    verified: bool = False  # the tester's "Test login" in Burp succeeded before saving


class FlowIn(Strict):
    role: str = Field(min_length=1, max_length=60)
    steps: list[FlowStep] = Field(min_length=1, max_length=MAX_STEPS)
    rules: list[FlowRule] | None = Field(default=None, max_length=MAX_RULES)  # None: the extension detects them at replay
    analysis: FlowAnalysis | None = None


class AnalyzeIn(Strict):
    project_id: str = Field(max_length=40)
    steps: list[FlowStep] = Field(min_length=1, max_length=MAX_STEPS)
    model: str = Field(default="", max_length=100)


def _summary_step(step: FlowStep) -> dict:
    """What the web UI may show: method and URL without the query string (no headers, bodies or credentials)."""
    first = _b64(step.request_b64).split(b"\r\n", 1)[0].decode("latin-1")
    parts = urlsplit(step.url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise HTTPException(400, f"Invalid URL: {step.url[:200]}")
    if step.response_b64:
        _b64(step.response_b64)
    return {"method": first.split(" ", 1)[0][:10], "url": f"{parts.scheme}://{parts.netloc}{parts.path}", "otp": bool(step.otp)}


async def _out(flows: list[dict]) -> list[dict]:
    names = await user_names([f.get("created_by") for f in flows] + [u.get("user_id") for f in flows for u in f.get("uses", [])])
    return [
        {
            "id": str(f["_id"]),
            "role": f["role"],
            "steps": f.get("summary", []),
            "carried_values": f.get("rule_count"),
            "analysis": f.get("analysis"),
            "created_by": names.get(f.get("created_by"), "Unknown"),
            "updated_at": f.get("updated_at"),
            "uses": [
                {"user": names.get(u.get("user_id"), "Unknown"), "action": u.get("action"), "at": u.get("at")}
                for u in reversed(f.get("uses", [])[-10:])
            ],
        }
        for f in flows
    ]


async def _flows(project_id) -> list[dict]:
    return [f async for f in db.login_flows.find({"project_id": project_id}, {"steps_enc": 0, "rules_enc": 0}).sort("role", 1)]


def _use(user: dict, action: str) -> dict:
    return {"$push": {"uses": {"$each": [{"user_id": user["_id"], "action": action, "at": now()}], "$slice": -MAX_USES}}}


# ---------- Burp extension (read & write token) ----------
@router.get("/api/burp/projects/{project_id}/login-flows")
async def burp_list_flows(project_id: str, user: dict = Depends(burp_user)):
    access = await project_access(project_id, user)
    require(access.can_test, "Only testers and leads can use login flows")
    return {"flows": await _out(await _flows(access.project["_id"]))}


@router.put("/api/burp/projects/{project_id}/login-flows")
async def burp_save_flow(project_id: str, body: FlowIn, user: dict = Depends(burp_user)):
    """Create the role's login flow, or replace it when the role already has one."""
    access = await project_access(project_id, user)
    require(access.can_test, "Only testers and leads can save login flows")
    summary = [_summary_step(s) for s in body.steps]
    role = body.role.strip()
    if not role:
        raise HTTPException(400, "Give the login flow a role name, e.g. 'User A'")
    pid = access.project["_id"]
    existing = await db.login_flows.find_one({"project_id": pid, "role": role}, {"_id": 1})
    for r in body.rules or []:
        if r.from_step > len(body.steps):
            raise HTTPException(400, f"Rule '{r.name[:100]}' takes its value from step {r.from_step}, but the flow has {len(body.steps)} steps")
    fields = {"steps_enc": encrypt_json([s.model_dump() for s in body.steps]), "summary": summary, "updated_at": now()}
    if body.rules is not None:
        fields["rules_enc"] = encrypt_json([r.model_dump() for r in body.rules])
        fields["rule_count"] = len(body.rules)
    if body.analysis is not None:
        fields["analysis"] = body.analysis.model_dump()
    if existing:
        update = {"$set": fields | {"created_by": user["_id"]}} | _use(user, "updated")
        unset = ({"rules_enc": "", "rule_count": ""} if body.rules is None else {}) | ({"analysis": ""} if body.analysis is None else {})
        if unset:
            update["$unset"] = unset
        await db.login_flows.update_one({"_id": existing["_id"]}, update)
        fid = existing["_id"]
    else:
        doc = {"project_id": pid, "role": role, "created_by": user["_id"], "created_at": now(), "uses": []} | fields
        fid = (await db.login_flows.insert_one(doc)).inserted_id
        await db.login_flows.update_one({"_id": fid}, _use(user, "created"))
    return (await _out([await db.login_flows.find_one({"_id": fid}, {"steps_enc": 0, "rules_enc": 0})]))[0]


@router.post("/api/burp/login-flows/analyze", status_code=202)
async def burp_analyze_flow(body: AnalyzeIn, user: dict = Depends(burp_user)):
    """Starts the AI analysis of a recorded login; poll /api/burp/jobs/{job_id}. The result holds recorded values
    (tokens), so it is stored encrypted like the flows."""
    await require_ai()
    access = await project_access(body.project_id, user)
    require(access.can_test, "Only testers and leads can save login flows")
    for s in body.steps:
        _summary_step(s)
    if body.model and body.model not in {m["id"] for m in await available_models()}:
        raise HTTPException(400, f"The AI model '{body.model}' is not available. Pick another one in Burp's PenRep tab.")
    _throttle(user)
    model = body.model or await default_model()
    job = {
        "user_id": user["_id"], "project_id": access.project["_id"], "kind": "login_flow_analysis", "status": "running",
        "step": "Queued", "model": model, "created_at": now(),
        "log": [{"at": now(), "kind": "step", "text": f"Analysing {len(body.steps)} request(s) with AI model {model}"}],
    }
    job_id = (await db.burp_jobs.insert_one(job)).inserted_id
    task = asyncio.create_task(_analyze(job_id, [s.model_dump() for s in body.steps], model))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return {"job_id": str(job_id)}


async def _analyze(job_id, steps: list[dict], model: str) -> None:
    try:
        await _step(job_id, "Reading the login requests and responses")
        prompt = login_flow_ai.build_prompt(steps)
        await _step(job_id, "Asking the AI how the login works")
        raw = await _complete(login_flow_ai.SYSTEM, prompt, model)
        await _step(job_id, "Checking the AI's answer against the recording")
        result = login_flow_ai.sanitize(raw, steps)
        for w in result["warnings"]:
            await _note(job_id, w, "warning")
        update = {"status": "done", "step": "Done", "result_enc": encrypt_json(result)}
    except HTTPException as e:
        update = {"status": "error", "error": str(e.detail)}
    except Exception:
        log.exception("Login flow analysis failed")
        update = {"status": "error", "error": "Unexpected server error while analysing the login flow."}
    await db.burp_jobs.update_one({"_id": job_id}, {"$set": update | {"updated_at": now()}})


@router.get("/api/burp/login-flows/{flow_id}")
async def burp_get_flow(flow_id: str, user: dict = Depends(burp_user)):
    """The full recorded requests, for replay in Burp. Every fetch is logged on the flow."""
    flow = await db.login_flows.find_one({"_id": db.oid(flow_id)})
    if not flow:
        raise HTTPException(404, "Login flow not found")
    access = await project_access(str(flow["project_id"]), user)
    require(access.can_test, "Only testers and leads can use login flows")
    steps = decrypt_json(flow["steps_enc"])
    await db.login_flows.update_one({"_id": flow["_id"]}, _use(user, "replayed"))
    rules = decrypt_json(flow["rules_enc"]) if flow.get("rules_enc") else None
    return {"id": flow_id, "role": flow["role"], "steps": steps, "rules": rules}


# ---------- web app (masked) ----------
@router.get("/api/projects/{project_id}/login-flows")
async def list_flows(project_id: str, user: dict = Depends(current_user)):
    access = await project_access(project_id, user)
    require(access.can_test, "Only testers and leads can see login flows")
    return await _out(await _flows(access.project["_id"]))


@router.delete("/api/projects/{project_id}/login-flows/{flow_id}")
async def delete_flow(project_id: str, flow_id: str, user: dict = Depends(current_user)):
    access = await project_access(project_id, user)
    require(access.can_test, "Only testers and leads can delete login flows")
    result = await db.login_flows.delete_one({"_id": db.oid(flow_id), "project_id": access.project["_id"]})
    if not result.deleted_count:
        raise HTTPException(404, "Login flow not found")
    return {"ok": True}
