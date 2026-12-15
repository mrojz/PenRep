"""AI assistant for findings, backed by GitHub Copilot (via the Copilot SDK runtime)."""

import asyncio
import contextlib
import json
import logging
import os
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import Field

from ..ai_style import first_sentence, normalize_exploitability, normalize_reference, reference_key
from ..common import get_settings
from ..config import AI_MODEL, AI_RUNTIME_DIR, AI_TIMEOUT, GITHUB_TOKEN
from ..crypto import decrypt_json
from ..cvss import CVSSError, base_score, severity_for_score
from ..models import CATEGORIES_BY_ASSET, SEVERITIES, AssetType, Strict
from ..security import current_user

router = APIRouter(prefix="/api/ai", tags=["ai"])
log = logging.getLogger("penrep.ai")

RATE_LIMIT, RATE_WINDOW = 20, 60.0  # requests per user per window (seconds)
_calls: dict[str, deque] = defaultdict(deque)

TEXT_FIELDS = {"title": 300, "category": 120, "exploitability": 200}
LONG_FIELDS = {"description", "impact", "steps_to_reproduce", "recommendation"}
LIST_FIELDS = {"affected_assets": 50, "references": 3}
ASSET_TYPES = ["web", "android", "ios", "api", "other"]
SUGGESTIBLE = [*TEXT_FIELDS, "asset_type", "severity", "cvss_vector", *LONG_FIELDS, *LIST_FIELDS]
CATEGORY_LISTS = (
    f"web: {'; '.join(CATEGORIES_BY_ASSET['web'])}\n"
    f"  android / ios: {'; '.join(CATEGORIES_BY_ASSET['android'])}\n"
    f"  api: {'; '.join(CATEGORIES_BY_ASSET['api'])}\n"
    "  other: free text"
)

MARKUP = (
    "Long text fields use a light markup: blank line between paragraphs, '- ' bullets, '1. ' numbered steps, "
    "**bold**, `inline code`, and ``` fenced blocks for requests/responses/code."
)

SUGGEST_SYSTEM = f"""You are a senior penetration tester writing findings for the internal security team's pentest report.
The tester describes a vulnerability or asks for changes. You receive the current finding as JSON and a TASK.
Return ONLY a JSON object: {{"suggestions": {{<field>: <new value>}}, "summary": "<one sentence on what you changed>"}}.
Include only fields that should change. Allowed fields:
- title, severity (one of {", ".join(SEVERITIES)}), cvss_vector (valid CVSS:3.1 base vector; severity MUST match its
  base score: 9.0+ critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low),
- asset_type (one of web, android, ios, api, other - the kind of asset affected; keep the current one unless clearly wrong),
- category (use EXACTLY one entry from the list for the finding's asset_type, copied verbatim; free text only for "other"):
  {CATEGORY_LISTS}
- exploitability, description, impact, steps_to_reproduce, recommendation (strings),
- affected_assets (array of strings; keep existing ones unless the tester says otherwise), references (array of 2-3 strings).
{MARKUP}
Never invent hosts, credentials, payload results or evidence that the tester did not provide; use clear placeholders like <target> instead.
Keep the technical facts the tester wrote unless they are wrong.

Every piece of text you write MUST follow this HOUSE STYLE exactly, so that all findings in the report read the same way.
Before answering, check each field you return against it.
=== HOUSE STYLE ===
{{style}}
=== END HOUSE STYLE ==="""

REWRITABLE = ("title", "exploitability", "description", "impact", "steps_to_reproduce", "recommendation")
MODES = {
    "auto": "Follow the tester's request.",
    "full": "Write the complete finding: return every field (title, asset_type, category, cvss_vector, exploitability, description, impact, "
    "steps_to_reproduce, recommendation, references), rewriting existing text into the house style while keeping its facts.",
    "rewrite": "Rewrite the existing non-empty text fields (title, exploitability, description, impact, steps_to_reproduce, recommendation) "
    "so they follow the house style exactly. Keep every technical fact, name, value and step; add no new facts. Do not return empty fields.",
    "fill": "Fill ONLY the fields that are empty in the current finding, consistent with the existing content. "
    "Do not return any field that already has content.",
    "concise": "Shorten the existing non-empty text fields (description, impact, steps_to_reproduce, recommendation, exploitability) to the "
    "lower end of the house-style lengths, keeping every technical detail, name and step. Do not return empty fields.",
}

REFERENCES_SYSTEM = """You are a penetration tester. Given a finding as JSON (including its current references), return ONLY a JSON object
{"references": [...]} with the 2 or 3 best references for this vulnerability, each written as "<Title> – <URL>":
1. the matching OWASP Top 10 category for the finding's asset_type (OWASP Top 10:2025 for web, OWASP Mobile Top 10:2024 for android/ios,
   OWASP API Security Top 10:2023 for api), 2. the closest CWE (https://cwe.mitre.org/data/definitions/<id>.html),
3. optionally one OWASP Cheat Sheet or official vendor/standards page.
Keep a current reference if it is one of the best matches. Only use URLs you are confident exist. No commentary.
Example item: "CWE-209 – Generation of Error Message Containing Sensitive Information – https://cwe.mitre.org/data/definitions/209.html\""""


class FindingContext(Strict):
    title: str | None = Field(default=None, max_length=300)
    asset_type: AssetType | None = None
    severity: str | None = Field(default=None, max_length=20)
    cvss_vector: str | None = Field(default=None, max_length=200)
    category: str | None = Field(default=None, max_length=120)
    exploitability: str | None = Field(default=None, max_length=200)
    affected_assets: list[str] | None = Field(default=None, max_length=500)
    description: str | None = Field(default=None, max_length=50000)
    impact: str | None = Field(default=None, max_length=50000)
    steps_to_reproduce: str | None = Field(default=None, max_length=50000)
    recommendation: str | None = Field(default=None, max_length=50000)
    references: list[str] | None = Field(default=None, max_length=100)


class SuggestRequest(Strict):
    prompt: str = Field(default="", max_length=8000)
    mode: Literal["auto", "full", "rewrite", "fill", "concise"] = "auto"
    finding: FindingContext = FindingContext()


class ReferencesRequest(Strict):
    finding: FindingContext


def _throttle(user: dict) -> None:
    q, t = _calls[str(user["_id"])], time.monotonic()
    while q and t - q[0] > RATE_WINDOW:
        q.popleft()
    if len(q) >= RATE_LIMIT:
        raise HTTPException(429, "Too many AI requests. Please wait a minute and try again.")
    q.append(t)


_client = None
_client_token = ""
_client_lock = asyncio.Lock()


@dataclass(frozen=True)
class AiConfig:
    provider: str  # "", "copilot", "openai" or "anthropic"
    base_url: str
    api_key: str
    model: str

    @property
    def enabled(self) -> bool:
        if self.provider == "copilot":
            return bool(self.api_key)
        if self.provider == "openai":
            return bool(self.model and (self.api_key or self.base_url))  # keyless local servers need a custom URL
        if self.provider == "anthropic":
            return bool(self.model and self.api_key)
        return False


async def ai_config(override: dict | None = None) -> AiConfig:
    """Admin settings (Settings page) with the server environment (GITHUB_TOKEN / AI_MODEL) as fallback.

    `override` (provider, base_url, api_key, model) lets the settings page test values that are not saved yet.
    """
    s = await get_settings()
    o = override or {}
    provider = o.get("provider") if o.get("provider") is not None else s.get("ai_provider")
    server_default = not provider
    provider = provider or ("copilot" if GITHUB_TOKEN else "")
    key = o.get("api_key") or (decrypt_json(s["ai_api_key_enc"]) if s.get("ai_api_key_enc") else "")
    if server_default:
        key = GITHUB_TOKEN  # a key saved for another provider must not be sent as the GitHub token
    if provider == "copilot":
        key = key or GITHUB_TOKEN
    model = o.get("model") if o.get("model") is not None else s.get("ai_model")
    model = model or (AI_MODEL if provider == "copilot" else "")
    base = o.get("base_url") if o.get("base_url") is not None else s.get("ai_base_url")
    return AiConfig(provider, base or "", key, model)


async def default_model() -> str:
    return (await ai_config()).model


async def require_ai() -> AiConfig:
    cfg = await ai_config()
    if not cfg.enabled:
        raise HTTPException(503, "The AI assistant is not configured. An administrator can set it up under Settings → AI provider.")
    return cfg


async def _copilot(token: str):
    """Lazily start one shared GitHub Copilot runtime (Copilot SDK); restarted when the token changes."""
    global _client, _client_token
    async with _client_lock:
        if _client is not None and _client_token != token:
            old, _client = _client, None
            with contextlib.suppress(Exception):
                await old.stop()
        if _client is None:
            from copilot import CopilotClient, RuntimeConnection

            os.makedirs(AI_RUNTIME_DIR, exist_ok=True)
            client = CopilotClient(
                mode="empty",
                runtime=RuntimeConnection.for_spawned_stdio(base_directory=AI_RUNTIME_DIR, working_directory=AI_RUNTIME_DIR),
                github={"token": token, "use_logged_in_user": False},
            )
            await client.start()
            _client, _client_token = client, token
        return _client


async def _reset_client() -> None:
    global _client
    async with _client_lock:
        client, _client = _client, None
    if client is not None:
        with contextlib.suppress(Exception):
            await client.stop()


def parse_json_reply(content: str | None) -> dict:
    """Extract the JSON object from a model reply (tolerates code fences or surrounding prose)."""
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", (content or "").strip())
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("no JSON object in reply")
    result = json.loads(text[start : end + 1])
    if not isinstance(result, dict):
        raise ValueError("reply is not a JSON object")
    return result


_models_cache: tuple[tuple, float, list[dict]] | None = None
ANTHROPIC_VERSION = "2023-06-01"
PROVIDER_NAMES = {"copilot": "GitHub Copilot", "openai": "The OpenAI-compatible API", "anthropic": "The Anthropic-compatible API"}


def _openai_base(cfg: AiConfig) -> str:
    return (cfg.base_url or "https://api.openai.com/v1").rstrip("/")


def _anthropic_url(cfg: AiConfig, path: str) -> str:
    base = (cfg.base_url or "https://api.anthropic.com").rstrip("/")
    return f"{base}{path}" if base.endswith("/v1") else f"{base}/v1{path}"


def _headers(cfg: AiConfig) -> dict:
    if cfg.provider == "anthropic":
        return {"x-api-key": cfg.api_key, "anthropic-version": ANTHROPIC_VERSION, "content-type": "application/json"}
    h = {"content-type": "application/json"}
    if cfg.api_key:
        h["authorization"] = f"Bearer {cfg.api_key}"
    return h


async def available_models() -> list[dict]:
    """Chat models the configured provider offers (cached for 10 minutes); always includes the configured default."""
    global _models_cache
    cfg = await ai_config()
    if not cfg.enabled:
        return []
    sig = (cfg.provider, cfg.base_url, cfg.api_key, cfg.model)
    if _models_cache and _models_cache[0] == sig and time.monotonic() - _models_cache[1] < 600:
        return _models_cache[2]
    try:
        out = await fetch_models(cfg)
    except HTTPException as e:
        log.warning("Could not list AI models: %s", e.detail)
        out = []
    if not out and cfg.model:
        out = [{"id": cfg.model, "name": cfg.model}]
    _models_cache = (sig, time.monotonic(), out)
    return out


async def _list_http(cfg: AiConfig) -> list[dict] | None:
    """GET the provider's model list; None when it has no such endpoint (some Anthropic-compatible gateways)."""
    urls = [(f"{_openai_base(cfg)}/models", _headers(cfg))] if cfg.provider == "openai" else [(_anthropic_url(cfg, "/models?limit=1000"), _headers(cfg))]
    if cfg.provider == "anthropic" and cfg.base_url:
        # e.g. https://api.deepseek.com/anthropic -> https://api.deepseek.com/models (OpenAI-style, Bearer auth)
        root = re.sub(r"/anthropic(?:/v1)?$", "", cfg.base_url.rstrip("/"))
        if root != cfg.base_url.rstrip("/"):
            urls.append((f"{root}/models", {"authorization": f"Bearer {cfg.api_key}"}))
    last: httpx.HTTPStatusError | None = None
    async with httpx.AsyncClient(timeout=15) as http:
        for url, headers in urls:
            resp = await http.get(url, headers=headers)
            try:
                resp.raise_for_status()
            except httpx.HTTPStatusError as e:
                if e.response.status_code in (404, 405, 501):
                    last = e
                    continue
                raise
            return [
                {"id": m["id"], "name": m.get("display_name") or m["id"]}
                for m in resp.json().get("data") or []
                if isinstance(m, dict) and isinstance(m.get("id"), str)
            ]
    if cfg.provider == "anthropic" and last is not None:
        return None
    raise last  # type: ignore[misc]


async def fetch_models(cfg: AiConfig) -> list[dict]:
    """Ask the provider for its models (this also verifies the API key). Raises HTTPException with a readable message."""
    out: list[dict] = []
    try:
        if cfg.provider == "copilot":
            client = await _copilot(cfg.api_key)
            for m in await client.list_models():
                state = getattr(getattr(m, "policy", None), "state", None)
                if m.id == "auto" or str(getattr(state, "value", state) or "enabled") != "enabled":
                    continue
                out.append({"id": m.id, "name": m.name or m.id})
        else:
            out = await _list_http(cfg)
            if out is None:  # the provider has no model-list endpoint
                return []
            out.sort(key=lambda m: m["id"])
    except (httpx.HTTPError, ValueError, AttributeError) as e:
        raise _http_error(cfg, cfg.model, e)
    except Exception as e:
        log.warning("GitHub Copilot model listing failed: %s", str(e)[:300])
        await _reset_client()
        raise HTTPException(502, "GitHub Copilot rejected the token or could not be reached (check it is valid and has Copilot access).")
    if cfg.model and cfg.model not in {m["id"] for m in out}:
        out.insert(0, {"id": cfg.model, "name": cfg.model})
    return out


def _http_error(cfg: AiConfig, model: str, e: Exception) -> HTTPException:
    name = PROVIDER_NAMES.get(cfg.provider, "The AI provider")
    if isinstance(e, httpx.TimeoutException):
        return HTTPException(504, f"{name} took too long to respond. Please try again.")
    if isinstance(e, httpx.HTTPStatusError):
        code = e.response.status_code
        log.warning("%s returned %s: %s", name, code, e.response.text[:500])
        if code in (401, 403):
            return HTTPException(502, f"{name} rejected the configured API key. An administrator should check it under Settings → AI provider.")
        if code == 429:
            return HTTPException(429, f"{name} rate limit was reached. Please try again later.")
        if code in (400, 404) and "model" in e.response.text.lower():
            return HTTPException(502, f"The AI model '{model}' is not available from this provider.")
        return HTTPException(502, f"{name} returned an error ({code}) for {e.request.url.copy_with(query=None)}. Check the base URL and model.")
    log.warning("%s request failed: %s", name, str(e)[:300])
    return HTTPException(502, f"Could not reach {name}. Check the base URL under Settings → AI provider.")


async def _complete_http(cfg: AiConfig, system: str, user_content: str, model: str) -> str:
    if cfg.provider == "openai":
        url = f"{_openai_base(cfg)}/chat/completions"
        payload = {"model": model, "messages": [{"role": "system", "content": system}, {"role": "user", "content": user_content}]}
    else:
        url = _anthropic_url(cfg, "/messages")
        payload = {"model": model, "max_tokens": 8192, "system": system, "messages": [{"role": "user", "content": user_content}]}
    try:
        async with httpx.AsyncClient(timeout=AI_TIMEOUT) as http:
            resp = await http.post(url, headers=_headers(cfg), json=payload)
        resp.raise_for_status()
        data = resp.json()
    except (httpx.HTTPError, ValueError) as e:
        raise _http_error(cfg, model, e)
    if cfg.provider == "openai":
        content = ((data.get("choices") or [{}])[0].get("message") or {}).get("content")
        if isinstance(content, list):
            content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
    else:
        content = "".join(b.get("text", "") for b in data.get("content") or [] if isinstance(b, dict) and b.get("type") == "text")
    return content or ""


async def _complete(system: str, user_content: str, model: str | None = None) -> dict:
    cfg = await require_ai()
    model = model or cfg.model
    if cfg.provider != "copilot":
        try:
            return parse_json_reply(await _complete_http(cfg, system, user_content, model))
        except ValueError:
            raise HTTPException(502, f"{PROVIDER_NAMES[cfg.provider]} returned an unexpected response. Please try again.")
    try:
        client = await _copilot(cfg.api_key)
    except Exception:
        log.exception("Could not start the GitHub Copilot runtime")
        raise HTTPException(502, "Could not start the GitHub Copilot runtime on the server.")
    session = None
    try:
        session = await client.create_session(
            model=model,
            tools={"available_tools": []},
            system_message={"mode": "replace", "content": system},
        )
        reply = await session.send_and_wait(user_content, timeout=AI_TIMEOUT)
        return parse_json_reply(reply.data.content if reply else "")
    except (TimeoutError, asyncio.TimeoutError):
        raise HTTPException(504, "GitHub Copilot took too long to respond. Please try again.")
    except ValueError:
        raise HTTPException(502, "GitHub Copilot returned an unexpected response. Please try again.")
    except Exception as e:
        msg = str(e)
        log.warning("GitHub Copilot request failed: %s", msg[:500])
        if "rate" in msg.lower() and "limit" in msg.lower():
            raise HTTPException(429, "The GitHub Copilot rate limit was reached. Please try again later.")
        if any(k in msg.lower() for k in ("unauthorized", "401", "403", "forbidden", "token")):
            await _reset_client()
            raise HTTPException(502, "GitHub Copilot rejected the server's GitHub token (check it is valid and has Copilot access).")
        if "not available" in msg.lower() and "model" in msg.lower():
            raise HTTPException(502, f"The AI model '{model}' is not available for this GitHub account.")
        if "closed" in msg.lower() or "connection" in msg.lower():
            await _reset_client()
        raise HTTPException(502, "GitHub Copilot request failed. Please try again.")
    finally:
        if session is not None:
            sid = session.session_id
            with contextlib.suppress(Exception):
                await session.disconnect()
            with contextlib.suppress(Exception):
                await client.delete_session(sid)


async def shutdown() -> None:
    await _reset_client()


def _str_list(value, limit: int, item_len: int = 2000) -> list[str] | None:
    if not isinstance(value, list):
        return None
    out = []
    for v in value:
        if isinstance(v, str) and v.strip() and v.strip() not in out:
            out.append(v.strip()[:item_len])
    return out[:limit]


def _refs(value) -> list[str]:
    out, seen = [], set()
    for item in _str_list(value, 20) or []:
        ref = normalize_reference(item)
        if ref and reference_key(ref) not in seen:
            seen.add(reference_key(ref))
            out.append(ref)
    return out[: LIST_FIELDS["references"]]


def _filled(value) -> bool:
    return bool(value.strip()) if isinstance(value, str) else bool(value)


def sanitize_suggestions(raw, current: dict, mode: str = "auto") -> dict:
    """Keep only known, valid, house-style-normalised fields that differ from the current finding and fit the mode."""
    if not isinstance(raw, dict):
        return {}
    allowed = set(SUGGESTIBLE)
    if mode == "fill":
        allowed = {k for k in allowed if not _filled(current.get(k))}
    elif mode in ("rewrite", "concise"):
        allowed = {k for k in REWRITABLE if _filled(current.get(k))}
    out: dict = {}
    for key in SUGGESTIBLE:
        if key not in allowed or key not in raw or raw[key] is None:
            continue
        value = raw[key]
        if key in TEXT_FIELDS:
            value = value.strip()[: TEXT_FIELDS[key]] if isinstance(value, str) else None
            if value and key == "exploitability":
                value = normalize_exploitability(value)[: TEXT_FIELDS[key]]
        elif key in LONG_FIELDS:
            value = value.strip()[:50000] if isinstance(value, str) else None
            if value and key == "impact" and not re.search(r"^\s*(?:[-*]|\d+\.)\s|```", value, re.M):
                value = first_sentence(value)
        elif key == "asset_type":
            value = value.strip().lower() if isinstance(value, str) else None
            value = value if value in ASSET_TYPES else None
        elif key == "severity":
            value = value.strip().lower() if isinstance(value, str) else None
            value = {"informational": "info"}.get(value, value)
            value = value if value in SEVERITIES else None
        elif key == "cvss_vector":
            try:
                base_score(value)
                value = value.strip()
            except (CVSSError, AttributeError, TypeError, ValueError, KeyError):
                value = None
        elif key == "references":
            value = _refs(value)
        else:
            value = _str_list(value, LIST_FIELDS[key])
        if value in (None, "", []):
            continue
        cur = current.get(key)
        if value == cur or (isinstance(cur, str) and isinstance(value, str) and value.strip() == cur.strip()):
            continue
        out[key] = value
    asset = out.get("asset_type") or current.get("asset_type")
    if "category" in out and asset in CATEGORIES_BY_ASSET:
        # snap to the canonical list entry when the model only got the id right (e.g. "API1:2023")
        cat_id = re.split(r"[\s:]", out["category"].strip(), maxsplit=1)[0].upper()
        match = next((c for c in CATEGORIES_BY_ASSET[asset] if c.split(":")[0].upper() == cat_id), None)
        if match:
            out["category"] = match
            if match == current.get("category"):
                out.pop("category")
    if "cvss_vector" in out:
        # Keep severity consistent with the suggested vector (the model sometimes disagrees with its own vector).
        sev = severity_for_score(base_score(out["cvss_vector"]))
        out.pop("severity", None)
        if sev != current.get("severity"):
            out["severity"] = sev
    return out


@router.get("/status")
async def status(_: dict = Depends(current_user)):
    cfg = await ai_config()
    return {"enabled": cfg.enabled, "model": cfg.model if cfg.enabled else None}


async def _style_guide() -> str:
    return (await get_settings())["ai_style_guide"]


def build_suggest_prompt(current: dict, mode: str, prompt: str) -> str:
    parts = [f"Current finding:\n{json.dumps(current, ensure_ascii=False)}", f"TASK: {MODES[mode]}"]
    if prompt.strip():
        parts.append(f"Request / details from the tester:\n{prompt.strip()}")
    return "\n\n".join(parts)


@router.post("/finding-suggest")
async def finding_suggest(body: SuggestRequest, user: dict = Depends(current_user)):
    if body.mode == "auto" and not body.prompt.strip():
        raise HTTPException(400, "Describe the vulnerability or the change you want.")
    _throttle(user)
    current = body.finding.model_dump(exclude_none=True)
    system = SUGGEST_SYSTEM.replace("{style}", await _style_guide())
    result = await _complete(system, build_suggest_prompt(current, body.mode, body.prompt))
    raw = result.get("suggestions")
    suggestions = sanitize_suggestions(raw, current, body.mode)
    summary = result.get("summary") if isinstance(result.get("summary"), str) else ""
    if isinstance(raw, dict) and any(k in SUGGESTIBLE and k not in suggestions for k in raw):
        # the model's summary would describe changes that were filtered out
        names = [k.replace("_", " ") for k in SUGGESTIBLE if k in suggestions]
        summary = f"Suggested updates to: {', '.join(names)}." if names else ""
    return {"suggestions": suggestions, "summary": summary[:500], "model": await default_model()}


class ReportTextRequest(Strict):
    project_id: str
    kind: Literal["executive_summary", "conclusion"]


REPORT_TEXT_SYSTEM = """You write sections of a penetration test report for a client audience.
Use only the project and findings data supplied; never invent findings, counts or systems.
Executive summary: non-technical, 2-4 short paragraphs covering scope, overall risk posture, the most important issues and the main recommendation.
Conclusion: a brief wrap-up of the overall security posture and the priority remediation steps.
Markup allowed: **bold**, `code`, "- " bullets, "1. " numbered lists. No headings.
House style guidance:
{style}
Reply with JSON only: {"text": "<the section text>"}"""


@router.post("/report-text")
async def report_text(body: ReportTextRequest, user: dict = Depends(current_user)):
    from .. import db
    from ..security import project_access, require

    access = await project_access(body.project_id, user)
    require(access.can_test, "You cannot edit the report text")
    _throttle(user)
    p = access.project
    findings = [
        {k: f.get(k) for k in ("title", "severity", "status", "category", "affected_assets", "impact", "recommendation")}
        async for f in db.findings.find({"project_id": p["_id"], "status": {"$ne": "false_positive"}})
    ]
    context = {
        "project": {k: p.get(k) for k in ("name", "project_type", "scope", "out_of_scope", "methodology", "description")},
        "findings": findings[:80],
    }
    task = "Write the executive summary." if body.kind == "executive_summary" else "Write the conclusion."
    system = REPORT_TEXT_SYSTEM.replace("{style}", await _style_guide())
    result = await _complete(system, f"{task}\n\n{json.dumps(context, ensure_ascii=False, default=str)}")
    text = result.get("text")
    if not isinstance(text, str) or not text.strip():
        raise HTTPException(502, "The AI returned an empty result. Please try again.")
    return {"text": text.strip()[:20000], "model": await default_model()}


@router.post("/references")
async def references(body: ReferencesRequest, user: dict = Depends(current_user)):
    _throttle(user)
    finding = body.finding.model_dump(exclude_none=True)
    if not any(finding.get(k) for k in ("title", "description", "category")):
        raise HTTPException(400, "Add a title, category or description first so references can be matched.")
    result = await _complete(REFERENCES_SYSTEM, json.dumps(finding, ensure_ascii=False))
    return {"references": _refs(result.get("references")), "model": await default_model()}
