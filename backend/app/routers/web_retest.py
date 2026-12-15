"""Retests started from the web app: the server logs in with the role's saved login flow, replays each finding's saved
requests with the fresh session and runs the same AI retest as the Burp extension (one job, followed live in the UI)."""

import asyncio
import base64
import logging

from fastapi import APIRouter, Depends, HTTPException
from pydantic import Field

from .. import db, replay
from ..common import get_settings, now
from ..crypto import decrypt_json
from ..models import Strict
from ..security import current_user, project_access, require
from . import burp, findings
from .login_flows import _use
from .ai import _throttle, available_models, ai_config, default_model, require_ai

router = APIRouter(prefix="/api", tags=["web retest"])
log = logging.getLogger("penrep.retest")

MAX_FINDINGS = 30
MAX_REQUESTS = 5  # per finding, as in Burp
OTP_WAIT = 300
_tasks: set[asyncio.Task] = set()
_sessions = replay.SessionCache()


class RetestStart(Strict):
    finding_ids: list[str] = Field(min_length=1, max_length=MAX_FINDINGS)
    role: str = Field(default="", max_length=60)  # used for saved requests that have no role
    prompt: str = Field(default="", max_length=4000)
    model: str = Field(default="", max_length=100)


class OtpIn(Strict):
    code: str = Field(default="", max_length=64)  # "" cancels


class Cancelled(Exception):
    pass


@router.get("/projects/{project_id}/retest-options")
async def retest_options(project_id: str, user: dict = Depends(current_user)):
    """Roles with a login flow and which findings have saved requests, for the Retest dialog."""
    access = await project_access(project_id, user)
    require(access.can_retest, "Only testers, leads, managers, pentesters and admins can run retests")
    pid = access.project["_id"]
    counts = {
        c["_id"]: c["n"]
        async for c in await db.saved_requests.aggregate([{"$match": {"project_id": pid}}, {"$group": {"_id": "$finding_id", "n": {"$sum": 1}}}])
    }
    roles = [f["role"] async for f in db.login_flows.find({"project_id": pid}, {"role": 1}).sort("role", 1)]
    cfg = await ai_config()
    return {
        "roles": roles,
        "saved_requests": {str(k): v for k, v in counts.items()},
        "ai": cfg.enabled,
        "models": await available_models() if cfg.enabled else [],
        "default_model": cfg.model,
    }


@router.post("/projects/{project_id}/retests/run", status_code=202)
async def start_retest(project_id: str, body: RetestStart, user: dict = Depends(current_user)):
    await require_ai()
    access = await project_access(project_id, user)
    require(access.can_retest, "Only testers, leads, managers, pentesters and admins can run retests")
    pid = access.project["_id"]
    ids = list(dict.fromkeys(db.oid(i) for i in body.finding_ids))
    query = {"_id": {"$in": ids}, "project_id": pid}
    docs = {f["_id"]: f async for f in db.findings.find(query, {"title": 1, "seq": 1})}
    if len(docs) != len(ids):
        raise HTTPException(404, "A finding selected for retest is not in this project")
    with_requests = set(await db.saved_requests.distinct("finding_id", {"finding_id": {"$in": ids}}))
    if not with_requests:
        raise HTTPException(400, "None of these findings has a saved request to replay. Send the request from Burp first, "
                                 "or record the retest manually.")
    if body.model and body.model not in {m["id"] for m in await available_models()}:
        raise HTTPException(400, f"The AI model '{body.model}' is not available.")
    _throttle(user)
    model = body.model or await default_model()
    job = {
        "user_id": user["_id"], "project_id": pid, "kind": "web_retest", "status": "running", "step": "Queued", "model": model,
        "log": [{"at": now(), "kind": "step", "text": f"Queued {len(ids)} finding(s) (AI model: {model})"}], "board": [],
        "created_at": now(),
    }
    job_id = (await db.burp_jobs.insert_one(job)).inserted_id
    order = [(i, findings.make_ref(access.project, docs[i].get("seq") or 0), docs[i]["title"], i in with_requests) for i in ids]
    task = asyncio.create_task(_run(job_id, user, access.project, order, body, model))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return {"job_id": str(job_id)}


async def _job(job_id: str, user: dict) -> dict:
    job = await db.burp_jobs.find_one({"_id": db.oid(job_id), "user_id": user["_id"], "kind": "web_retest"})
    if not job:
        raise HTTPException(404, "Retest job not found")
    return job


@router.get("/retest-jobs/{job_id}")
async def get_job(job_id: str, user: dict = Depends(current_user)):
    job = await _job(job_id, user)
    otp = job.get("otp")
    return {
        "status": job.get("status"),
        "step": job.get("step"),
        "error": job.get("error"),
        "model": job.get("model"),
        "board": job.get("board") or [],
        "otp": {"role": otp.get("role"), "step": otp.get("step"), "url": otp.get("url")} if otp else None,
        "log": [{"kind": e.get("kind"), "text": e.get("text")} for e in job.get("log") or []],
    }


@router.post("/retest-jobs/{job_id}/otp")
async def send_otp(job_id: str, body: OtpIn, user: dict = Depends(current_user)):
    job = await _job(job_id, user)
    if not job.get("otp"):
        raise HTTPException(409, "This retest is not waiting for a one-time code")
    await db.burp_jobs.update_one({"_id": job["_id"]}, {"$set": {"otp_code": body.code.strip() or None, "otp_answered": True}})
    return {"ok": True}


@router.post("/retest-jobs/{job_id}/cancel")
async def cancel_job(job_id: str, user: dict = Depends(current_user)):
    job = await _job(job_id, user)
    if job.get("status") == "running":
        await db.burp_jobs.update_one({"_id": job["_id"]}, {"$set": {"cancel": True}})
    return {"ok": True}


# ---------- the job ----------
async def _cancelled(job_id) -> bool:
    return bool((await db.burp_jobs.find_one({"_id": job_id}, {"cancel": 1}) or {}).get("cancel"))


def _otp_asker(job_id, role: str):
    async def ask(step: int, url: str) -> str | None:
        await db.burp_jobs.update_one(
            {"_id": job_id},
            {"$set": {"otp": {"role": role, "step": step, "url": url.split("?", 1)[0][:300]}, "step": "Waiting for a one-time code"},
             "$unset": {"otp_code": "", "otp_answered": ""}},
        )
        await burp._note(job_id, f"Login flow \"{role}\", step {step} needs a new one-time code: enter it above.", "step")
        try:
            for _ in range(OTP_WAIT):
                await asyncio.sleep(1)
                job = await db.burp_jobs.find_one({"_id": job_id}, {"otp_answered": 1, "otp_code": 1, "cancel": 1}) or {}
                if job.get("cancel"):
                    raise Cancelled()
                if job.get("otp_answered"):
                    return job.get("otp_code")
            return None
        finally:
            await db.burp_jobs.update_one({"_id": job_id}, {"$unset": {"otp": "", "otp_code": "", "otp_answered": ""}})

    return ask


async def _session(job_id, user: dict, project: dict, role: str, fresh: bool, sender) -> tuple[replay.Session | None, str]:
    """A logged-in session for the role from its login flow (cached 10 minutes); None when the project has no flow for it."""
    flows = [f async for f in db.login_flows.find({"project_id": project["_id"]}, {"role": 1})]
    flow = next((f for f in flows if f["role"].lower() == role.lower()), None)
    if flow is None and not role and len(flows) == 1:
        flow = flows[0]
    if flow is None:
        if role:
            await burp._note(job_id, f"Warning: no login flow for role \"{role}\" in this project", "step")
        return None, ""
    name = flow["role"]
    key = (user["_id"], project["_id"], name.lower())
    if not fresh and (hit := _sessions.get(key)):
        return hit[0], f"login flow \"{name}\" (reused, logged in {hit[1]} min ago)"
    full = await db.login_flows.find_one({"_id": flow["_id"]})
    analysis = full.get("analysis") or {}
    if analysis.get("verdict") == "not_replayable" and not analysis.get("verified"):
        await burp._note(job_id, f"Warning: the login flow \"{name}\" cannot be replayed automatically ({analysis.get('reason') or 'see Burp'}); "
                                 "requests are sent with the session they were saved with", "step")
        return None, ""
    await burp._note(job_id, f"Logging in as \"{name}\" with the saved login flow", "step")

    async def step_log(line: str) -> None:
        await burp._note(job_id, line, "step")

    s = await replay.replay(decrypt_json(full["steps_enc"]), decrypt_json(full["rules_enc"]) if full.get("rules_enc") else None,
                            sender, _otp_asker(job_id, name), step_log)
    await db.login_flows.update_one({"_id": flow["_id"]}, _use(user, "replayed (web retest)"))
    if s.is_empty():
        await burp._note(job_id, f"Warning: the login flow \"{name}\" returned no cookies or tokens", "step")
    _sessions.put(key, s)
    return s, f"login flow \"{name}\""


async def _replay_finding(job_id, user, project, fid, default_role: str, sender) -> tuple[list[dict], str]:
    """Replays the finding's saved requests with a fresh session; returns Burp-style items and the role used."""
    items, used_role = [], default_role
    async for r in db.saved_requests.find({"finding_id": fid}).sort("created_at", 1).limit(MAX_REQUESTS):
        role = (r.get("role") or "").strip() or default_role
        original = replay.text(base64.b64decode(r["request_b64"]))
        url = r["url"]
        resp = None
        for fresh in (False, True):
            try:
                s, source = await _session(job_id, user, project, role, fresh, sender)
            except replay.FlowError as e:
                raise HTTPException(422, f"Login failed: {e}") from e
            req = original
            if s is None:
                await burp._note(job_id, "No login flow: sending the request as it was saved", "step")
            else:
                req, changes = replay.apply(original, url, s)
                await burp._note(job_id, f"Session from {source}: " + (f"replaced {', '.join(changes)}" if changes else "nothing to replace in the request"), "step")
            try:
                resp = replay.text(await sender(url, replay.raw(req)))
            except replay.FlowError as e:
                raise HTTPException(502, f"Could not reach {replay.host_of(url)}: {e}. The PenRep server must be able to reach the "
                                         "target (an admin can set a proxy in Settings).") from e
            line = req.split("\r\n", 1)[0].rsplit(" HTTP/", 1)[0]
            await burp._note(job_id, f"Replayed {line} -> {replay.status(resp)}", "step")
            if s is not None and not fresh and replay.looks_logged_out(resp):
                await burp._note(job_id, f"The response looks logged out ({replay.status(resp)}); logging in again", "step")
                continue
            break
        used_role = role
        items.append({"url": url, "request_b64": base64.b64encode(replay.raw(req)).decode(),
                      "response_b64": base64.b64encode(replay.raw(resp)).decode()})
    return items, used_role


async def _run(job_id, user: dict, project: dict, order: list, body: RetestStart, model: str) -> None:
    burp._model.set(model)
    proxy = ((await get_settings()).get("retest_proxy") or "").strip() or None

    async def sender(url: str, request: bytes) -> bytes:
        if await _cancelled(job_id):
            raise Cancelled()
        return await replay.send(url, request, proxy)

    board, status = [], "done"
    try:
        for n, (fid, ref, title, has_requests) in enumerate(order, 1):
            if await _cancelled(job_id):
                raise Cancelled()
            await burp._step(job_id, f"{n}/{len(order)}: {ref} {title}"[:120])
            await burp._note(job_id, f"=== {ref} {title} ===", "info")
            row = {"ref": ref, "title": title, "finding_id": str(fid), "verdict": ""}
            if not has_requests:
                row["verdict"] = "no saved request"
                await burp._note(job_id, "No saved request for this finding; retest it from Burp or record the result manually", "error")
            else:
                try:
                    items, role = await _replay_finding(job_id, user, project, fid, body.role.strip(), sender)
                    why = body.prompt.strip() or (
                        "Retest: PenRep replayed the request saved with this finding, with a fresh session"
                        + (f" for the role \"{role}\"" if role else "") + ". Judge whether it is still vulnerable."
                    )
                    send = burp.BurpSend(project_id=str(project["_id"]), prompt=why, items=[burp.BurpItem(**i) for i in items],
                                         retest_finding_ids=[str(fid)], model=model, role=role)
                    exchanges = [burp._decode_item(i) for i in send.items]
                    await burp._step(job_id, f"{n}/{len(order)}: judging {ref}"[:120])
                    result = await burp._ingest(job_id, user, send, exchanges)
                    r = next((x for x in result.get("results") or [result] if x.get("finding_id") == str(fid)), result)
                    row["verdict"] = (r.get("retest_result") or r.get("action") or "").replace("_", " ")
                    for e in result.get("errors") or []:
                        await burp._note(job_id, e, "error")
                except HTTPException as e:
                    detail = str(e.detail)
                    row["verdict"] = "inconclusive" if e.status_code == 409 else "error"
                    row["error"] = detail[:500]
                    await burp._note(job_id, detail, "error")
            board.append(row)
            await db.burp_jobs.update_one({"_id": job_id}, {"$set": {"board": board}})
    except Cancelled:
        status = "cancelled"
        await burp._note(job_id, "Cancelled", "error")
    except Exception:
        log.exception("Web retest failed")
        status = "error"
        await burp._note(job_id, "Unexpected server error during the retest", "error")
    ok = [r for r in board if r["verdict"] in ("fixed", "not fixed", "partially fixed")]
    await db.burp_jobs.update_one(
        {"_id": job_id},
        {"$set": {"status": status, "step": "Done" if status == "done" else status.capitalize(), "board": board, "updated_at": now(),
                  "error": None if status == "done" else "Retest " + status},
         "$unset": {"otp": "", "otp_code": "", "otp_answered": ""}},
    )
    if status == "done":
        await burp._note(job_id, f"Finished: {len(ok)} of {len(board)} finding(s) retested", "result")
