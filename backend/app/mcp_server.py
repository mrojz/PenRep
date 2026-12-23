"""PenRep MCP server (Model Context Protocol).

Exposed at ``/api/mcp`` over Streamable HTTP (stateless, JSON responses), so it works with any MCP client that
supports remote servers (Claude Desktop/Code, ChatGPT/OpenAI Responses & Agents SDK, VS Code Copilot, Copilot CLI,
Cursor, ...). Clients authenticate with a personal API token: ``Authorization: Bearer penrep_...``.

Every tool runs as the token's owner and reuses the REST handlers, so the same project permissions apply.
Read-only tokens only see read tools. Nothing can be deleted through MCP.
"""

import base64
import functools
import io
import json
import logging
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

import jwt
from fastapi import APIRouter, HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, Response
from mcp.server.mcpserver import Context, Image, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import BlobResourceContents, EmbeddedResource, ListToolsResult, TextContent, ToolAnnotations
from pydantic import ValidationError
from starlette.datastructures import Headers, UploadFile

from . import db
from .http_render import find_ranges, render_exchange, truncate
from fastapi.concurrency import run_in_threadpool
from .common import get_settings, user_public
from .config import JWT_ALGORITHM, JWT_SECRET, PUBLIC_URL
from .models import (
    CATEGORIES_BY_ASSET,
    OPEN_STATUSES,
    SEVERITIES,
    AssetCreate,
    AssetEnvironment,
    AssetType,
    AssetUpdate,
    DistributionEntry,
    EvidenceUpdate,
    FindingCreate,
    FindingStatus,
    FindingUpdate,
    GlobalRole,
    Member,
    ControlResultItem,
    ControlResults,
    ProjectChecklists,
    ProjectCreate,
    ProjectRole,
    ProjectStatus,
    ProjectType,
    ProjectUpdate,
    RetestIn,
    RetestResult,
    Severity,
    TemplateCreate,
    TemplateUpdate,
)
from .reporting.data import build_report_data
from .reporting.docx_template import TEMPLATE_PATH, render_template_docx
from .reporting.template_guide import (
    MAX_TEMPLATE_BYTES,
    build_context,
    forbidden_hits,
    guide,
    leftovers,
    lint_template,
    rendered_summary,
    sample_report_data,
)
from .routers import assets, checklists, clients, dashboard, evidence, findings, library, projects, reports, saved_requests, users
from .routers.settings import DOCX_MIME, current_report_template, store_report_template
from .security import authenticate_api_token, project_access

log = logging.getLogger("penrep.mcp")

MCP_PATH = "/api/mcp"
DOWNLOAD_TTL_MINUTES = 15
MAX_EMBED_BYTES = 8 * 1024 * 1024

INSTRUCTIONS = """\
PenRep is the internal security team's penetration-testing reporting and project-management platform.
You act as the user who owns the API token, with exactly their project permissions.

Workflow tips:
- Use list_projects / list_findings to find ids; most tools take a project_id or finding_id.
- Call get_reference_data for valid severities, statuses, asset types and OWASP categories per asset type.
- Before writing or rewording finding text (description, impact, exploitability, steps, recommendation,
  references) call get_writing_style_guide and follow it exactly, so text matches the team's house style.
- Prefer starting a finding from a Findings Library template (search_library, then create_finding with template_id).
- Findings and evidence text support light markup: **bold**, `code`, ``` code blocks ```, and "- " bullets.
- Nothing can be deleted through this server; deletions must be done in the web app.
- A finding is closed only by recording a 'fixed' retest (add_retest); update_finding cannot set status=closed.
- Managers and admins: client_overview gives per-client status, risk, overdue and recurring weaknesses;
  list_client_assets gives a client's asset inventory (add_client_asset / update_client_asset to maintain it) and
  list_findings(asset_id=...) the findings on one asset.
- Developers: mark_finding_fixed when a fix is deployed (the finding becomes ready_for_retest).
- Retests: list_saved_requests gives the finding's raw requests to replay. Checklist results
  (get_project_checklist / set_checklist_results) feed the report's OWASP Top 10 compliance table; testers choose the
  project's checklists with set_project_checklists (available_checklists in get_project_checklist).
- HTTP evidence: attach each request/response pair with add_http_evidence (the server renders the Burp-style
  screenshot). Never create, draw or convert images or PDFs yourself, and never mask cookies, sessions, CSRF
  tokens or JWTs: the developers must be able to verify the finding. Several requests (e.g. IDOR) = several
  evidences, explained in the steps to reproduce. Always highlight what proves the issue (highlight_request /
  highlight_response). There is no text evidence: put command output or notes in the finding's steps instead.
- If the Burp MCP tools are available, take every request/response from Burp (proxy history, organizer, or
  send_http1_request to reproduce) and pass it to add_http_evidence unchanged.
- Custom Word report templates (a key job: "make our reports look like this .docx", "use our client's template",
  "change the report layout"): ALWAYS call get_report_template_guide first and follow its workflow exactly (also
  available as the build_report_template prompt). Start from the user's own .docx when they give one, otherwise
  get_report_template. Outline the document, keep its styles, cover, headers and footers, replace data with
  placeholders, keep ONE finding section inside {{#findings}} ... {{/findings}} and ONE data row per repeating
  table. Never hand-write report data, counts or severity colours. Run validate_report_template (with a real
  project_id and, for a converted report, forbidden_text) until ok is true, show the user a rendered sample, and
  only after they confirm call upload_report_template (admins only).
"""


class PenRepMCP(MCPServer):
    async def _handle_list_tools(self, ctx, params) -> ListToolsResult:
        # Read-only tokens never see write tools.
        tools = await self.list_tools()
        auth = _scope_auth(getattr(ctx, "request", None))
        if not auth or auth[1].get("scope") != "read_write":
            tools = [t for t in tools if t.name not in WRITE_TOOLS]
        return ListToolsResult(tools=tools)


mcp = PenRepMCP(
    name="penrep",
    title="PenRep",
    description="Pentest reporting & project management for the internal security team",
    instructions=INSTRUCTIONS,
    version="1.0.0",
)

WRITE_TOOLS: set[str] = set()


# ---------- auth plumbing ----------
def _scope_auth(request) -> tuple[dict, dict] | None:
    scope = getattr(request, "scope", None) or {}
    return scope.get("penrep_auth")


def _auth(ctx: Context) -> tuple[dict, dict]:
    auth = _scope_auth(ctx.request_context.request)
    if not auth:
        raise ToolError("Not authenticated")
    return auth


def _user(ctx: Context, write: bool = False) -> dict:
    user, token = _auth(ctx)
    if write and token.get("scope") != "read_write":
        raise ToolError("This API token is read-only. Create a 'Read & write' token to make changes.")
    return user


def _clean(value: Any) -> Any:
    return jsonable_encoder(value)


def _errors(exc: ValidationError) -> str:
    parts = []
    for err in exc.errors():
        loc = ".".join(str(p) for p in err["loc"])
        parts.append(f"{loc}: {err['msg']}" if loc else err["msg"])
    return "Invalid input - " + "; ".join(parts)


def _tool(write: bool = False, title: str | None = None, idempotent: bool = False):
    """Register a tool, translating API errors into tool errors the model can read."""

    def decorator(fn):
        @functools.wraps(fn)
        async def wrapper(*args, **kwargs):
            try:
                result = await fn(*args, **kwargs)
            except HTTPException as e:
                raise ToolError(str(e.detail)) from None
            except ValidationError as e:
                raise ToolError(_errors(e)) from None
            if isinstance(result, (dict, list)) and not (
                isinstance(result, list) and result and isinstance(result[0], (TextContent, EmbeddedResource))
            ):
                # One JSON text block: the SDK would otherwise emit one content block per list item.
                return json.dumps(result, ensure_ascii=False, default=str)
            return result

        if write:
            WRITE_TOOLS.add(fn.__name__)
        annotations = ToolAnnotations(
            title=title,
            read_only_hint=not write,
            destructive_hint=False,
            idempotent_hint=True if not write else idempotent,
            open_world_hint=False,
        )
        mcp.tool(title=title, annotations=annotations, structured_output=False)(wrapper)
        return fn

    return decorator


def _pick(**values) -> dict:
    """Keep only the arguments the caller actually provided."""
    return {k: v for k, v in values.items() if v is not None}


# ---------- read tools ----------
@_tool(title="Who am I")
async def whoami(ctx: Context) -> dict:
    """Return the user this API token acts as, their global role and the token's scope (read or read_write)."""
    user, token = _auth(ctx)
    return _clean(user_public(user) | {"token_name": token["name"], "token_scope": token["scope"]})


@_tool(title="Reference data")
async def get_reference_data() -> dict:
    """Valid values for enums: severities, finding statuses, asset types with their OWASP categories,
    project types/statuses/roles and retest results."""
    return {
        "severities": SEVERITIES,
        "finding_statuses": list(FindingStatus.__args__),
        "open_statuses": OPEN_STATUSES,
        "asset_types": list(AssetType.__args__),
        "categories_by_asset_type": CATEGORIES_BY_ASSET,
        "project_types": list(ProjectType.__args__),
        "project_statuses": list(ProjectStatus.__args__),
        "project_roles": list(ProjectRole.__args__),
        "global_roles": list(GlobalRole.__args__),
        "retest_results": list(RetestResult.__args__),
        "exploitability_format": "Start with 'Easy,', 'Moderate,' or 'Complex,' followed by one sentence explaining why.",
    }


@_tool(title="Writing style guide")
async def get_writing_style_guide() -> str:
    """The team's house style for finding text (tone, length and format per field, with an example).
    Follow it whenever you write or reword description, impact, exploitability, steps, recommendation or references."""
    return (await get_settings())["ai_style_guide"]


@_tool(title="Dashboard summary")
async def dashboard_summary(ctx: Context) -> dict:
    """Open findings by severity, overdue / due-soon counts, finding and project status counts, active projects."""
    return _clean(await dashboard.dashboard(_user(ctx)))


@_tool(title="List projects")
async def list_projects(ctx: Context, status: ProjectStatus | None = None, query: str | None = None) -> list:
    """List projects visible to the user with finding statistics. Optional filter by status or name/code text."""
    items = await projects.list_projects(_user(ctx))
    if status:
        items = [p for p in items if p.get("status") == status]
    if query:
        q = query.lower()
        items = [p for p in items if q in (p.get("name") or "").lower() or q in (p.get("code") or "").lower()]
    return _clean(items)


@_tool(title="Get project")
async def get_project(ctx: Context, project_id: str) -> dict:
    """Full project details: scope, methodology, schedule, company, members, report texts and your access rights."""
    return _clean(await projects.get_project(project_id, _user(ctx)))


@_tool(title="List companies")
async def list_companies(ctx: Context) -> list:
    """Client companies available for assigning to projects and developer accounts."""
    return _clean(await clients.list_companies(_user(ctx)))


@_tool(title="Client overview")
async def client_overview(ctx: Context, company_id: str | None = None) -> dict:
    """Management view per client company (admins, managers and pentesters), worst first: traffic-light status
    (action / watch / ok), risk (highest open severity), open and overdue findings by severity, findings awaiting
    retest, fixed-on-time rate, average days to fix, findings found/fixed in the last trend_days days, recurring
    weaknesses (OWASP category without the 'A01:2025 -' prefix, found at least twice) and the projects.
    company_id: return only that client."""
    data = await clients.clients_overview(_user(ctx))
    if company_id:
        data["companies"] = [c for c in data["companies"] if c["id"] == company_id]
        if not data["companies"]:
            raise ToolError("No such client company (see list_companies)")
    return _clean(data)


@_tool(title="List client assets")
async def list_client_assets(ctx: Context, company_id: str) -> dict:
    """A client's asset inventory (admins, managers and pentesters). Each asset (URL, host, IP or app ID) has its type,
    environment, notes, open findings by severity, total findings, last tested date and projects. Findings link to
    assets automatically: a finding belongs to an asset when one of its affected assets falls under it (a host covers
    all its paths and ports, '*.example.com' covers subdomains). 'suggestions' lists hosts seen in the client's findings
    that no asset covers yet. Filter findings by asset with list_findings(asset_id=...)."""
    return _clean(await assets.list_assets(company_id, _user(ctx)))


@_tool(title="List findings")
async def list_findings(
    ctx: Context,
    project_id: str | None = None,
    company_id: str | None = None,
    asset_id: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    overdue: bool = False,
    due_within_days: int | None = None,
    query: str | None = None,
    limit: int = 200,
) -> list:
    """List findings across visible projects (summary fields only; use get_finding for full text).
    company_id: a client company id from list_companies (or 'none' for projects without a client).
    asset_id: a client asset id from list_client_assets; only findings whose affected assets fall under it.
    status: comma separated statuses or 'open' for all open statuses. severity: comma separated severities.
    overdue: open findings past their due date. due_within_days: open findings due between today and today + N days.
    query: text to match in the title."""
    if due_within_days is not None and not 0 <= due_within_days <= 365:
        raise ToolError("due_within_days must be between 0 and 365")
    return _clean(
        await findings.tracker(
            user=_user(ctx),
            status=status,
            severity=severity,
            project_id=project_id,
            company_id=company_id,
            asset_id=asset_id,
            overdue=overdue,
            due_within=due_within_days,
            q=query,
            limit=max(1, min(limit, 1000)),
        )
    )


@_tool(title="Get finding")
async def get_finding(ctx: Context, finding_id: str, include_evidence: bool = True) -> dict:
    """Full finding including retests. With include_evidence, text evidence is included in full and image
    evidence as metadata (use get_evidence_image to view an image)."""
    user = _user(ctx)
    data = await findings.get_finding(finding_id, user)
    if include_evidence:
        items = [e async for e in db.evidence.find({"finding_id": db.oid(finding_id)}).sort([("retest_id", 1), ("order", 1)])]
        data["evidence"] = [
            {k: v for k, v in evidence._out(e).items() if k not in ("url",)} for e in items
        ]
    return _clean(data)


@_tool(title="List saved requests")
async def list_saved_requests(ctx: Context, finding_id: str) -> list:
    """Raw HTTP requests saved with a finding (sent from Burp), with the original response and the login-flow role
    each one uses, oldest first. Use them to retest: replay the request (e.g. Burp's send_http1_request, with a
    fresh session from Burp's proxy history if the saved one expired) and attach the new exchange as retest PoC."""
    return _clean(await saved_requests.list_requests(finding_id, _user(ctx)))


@_tool(title="Get project checklist")
async def get_project_checklist(
    ctx: Context, project_id: str, status: str | None = None, control_id: str | None = None
) -> dict:
    """The project's security checklists with each control's result (not_tested, pass, fail, na), note and linked
    findings. Failed controls with unresolved findings make the report's OWASP Top 10 row "Not compliant".
    status: comma separated statuses to keep. Controls are listed briefly (id, section, title, safety, result);
    pass control_id to get that control's full text (objective, steps, pass/fail criteria, evidence, tools)."""
    data = await checklists.project_checklists(project_id, _user(ctx))
    want = {s.strip() for s in status.split(",") if s.strip()} if status else None
    out = []
    for cl in data["checklists"]:
        controls = []
        counts: dict[str, int] = {}
        for c in cl["controls"]:
            res = c.get("result") or {}
            st = res.get("status", "not_tested")
            counts[st] = counts.get(st, 0) + 1
            if (control_id and c.get("id") != control_id) or (want and st not in want):
                continue
            item = {
                "id": c.get("id"), "section": c.get("section"), "title": c.get("title"), "category": c.get("category"),
                "safety": c.get("safety"), "status": st, "note": res.get("note") or "",
                "findings": [f"{f['ref']} {f['title']} [{f['status']}]" for f in res.get("findings") or []],
                "suggested_findings": [f"{f['id']} {f['ref']} {f['title']}" for f in c.get("suggested_findings") or []],
            }
            if control_id:
                item |= {k: c.get(k) for k in ("objective", "applies_when", "preconditions", "steps", "pass_criteria",
                                                "fail_criteria", "evidence", "tools", "commands", "references")}
                item["templates"] = [x["title"] for x in c.get("templates") or []]
            controls.append(item)
        out.append({"checklist_id": cl["id"], "name": cl["name"], "asset_type": cl.get("asset_type"),
                    "results": counts, "controls": controls})
    if control_id and not any(cl["controls"] for cl in out):
        raise ToolError(f"Control {control_id} is not in this project's checklists")
    available = [{k: c[k] for k in ("id", "name", "asset_type", "control_count")} for c in data.get("available") or []]
    return _clean({"checklists": out, "can_test": data.get("can_test"), "selection_is_suggestion": data.get("suggested"),
                   "available_checklists": available})


@_tool(title="Get evidence image")
async def get_evidence_image(ctx: Context, evidence_id: str) -> Image:
    """Return an image evidence (screenshot) so it can be viewed."""
    ev, _ = await evidence._load_evidence(evidence_id, _user(ctx))
    if ev.get("kind") != "image" or not ev.get("file_id"):
        raise ToolError("This evidence is not an image")
    stream = await db.fs.open_download_stream(ev["file_id"])
    content = await stream.read()
    return Image(data=content, format="jpeg" if ev.get("content_type") == "image/jpeg" else "png")


@_tool(title="Search findings library")
async def search_library(ctx: Context, query: str | None = None, category: str | None = None, limit: int = 50) -> list:
    """Search reusable vulnerability templates by title, tag or category. Returns summaries; use
    get_library_template for full text."""
    items = await library.list_templates(q=query, category=category, user=_user(ctx))
    keep = ("id", "title", "category", "severity", "cvss_score", "tags", "can_edit")
    return _clean([{k: t.get(k) for k in keep} for t in items[: max(1, min(limit, 500))]])


@_tool(title="Get library template")
async def get_library_template(ctx: Context, template_id: str) -> dict:
    """Full text of a Findings Library template."""
    return _clean(await library.get_template(template_id, _user(ctx)))


@_tool(title="List users")
async def list_users(ctx: Context) -> list:
    """Users (id, username, full name) - needed to assign project members, project manager or reviewer."""
    items = await users.list_users(_user(ctx))
    return _clean([u for u in items if u.get("active", True)])


@_tool(title="Generate report")
async def generate_report(
    ctx: Context,
    project_id: str,
    format: Literal["docx", "pdf"] = "docx",
    include_info: bool = True,
    embed_file: bool = False,
) -> list:
    """Generate the project's pentest report (Word or PDF, using the configured template).
    Returns a download link valid for 15 minutes. Set embed_file=true to also receive the file inline
    (base64 resource) when your client can save attachments."""
    user = _user(ctx)
    access = await project_access(project_id, user)
    content = []
    payload = {
        "typ": "mcp_report",
        "sub": str(user["_id"]),
        "pid": str(access.project["_id"]),
        "fmt": format,
        "info": include_info,
        "exp": datetime.now(UTC) + timedelta(minutes=DOWNLOAD_TTL_MINUTES),
    }
    link = f"{_base_url(ctx)}{MCP_PATH}/download/{jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)}"
    text = f"Report for '{access.project['name']}' ({format.upper()}). Download (valid {DOWNLOAD_TTL_MINUTES} min): {link}"
    if embed_file:
        resp = await reports.generate_report(project_id, format=format, include_info=include_info, user=user)
        if len(resp.body) > MAX_EMBED_BYTES:
            text += "\nThe file is too large to embed; use the download link."
        else:
            filename = _filename(resp)
            content.append(
                EmbeddedResource(
                    resource=BlobResourceContents(
                        uri=f"penrep://reports/{filename}",
                        mime_type=reports.MIME[format],
                        blob=base64.b64encode(resp.body).decode(),
                    )
                )
            )
    return [TextContent(text=text), *content]


def _docx_resource(raw: bytes, filename: str) -> EmbeddedResource:
    return EmbeddedResource(
        resource=BlobResourceContents(uri=f"penrep://templates/{filename}", mime_type=DOCX_MIME, blob=base64.b64encode(raw).decode())
    )


def _require_admin(user: dict) -> None:
    if user.get("role") != "admin":
        raise ToolError("Only admins can read or change the uploaded report template.")


def _decode_docx(template_base64: str) -> bytes:
    try:
        raw = base64.b64decode(template_base64.split(",", 1)[-1] if template_base64.startswith("data:") else template_base64, validate=False)
    except Exception:
        raise ToolError("template_base64 is not valid base64.") from None
    if len(raw) > MAX_TEMPLATE_BYTES:
        raise ToolError("Template exceeds 10 MB.")
    return raw


async def _template_data(ctx: Context, user: dict, project_id: str | None) -> dict:
    if not project_id:
        return sample_report_data()
    access = await project_access(project_id, user)
    return await build_report_data(access.project, include_info=True, generated_by=user)


@_tool(title="Report template guide")
async def get_report_template_guide(ctx: Context, project_id: str | None = None) -> dict:
    """START HERE whenever the user wants a custom Word (.docx) report template, sends a .docx report to copy,
    or asks to change the report layout. Returns the step-by-step workflow, how to convert a past filled report,
    a section -> placeholder map, a python-docx recipe, the done checklist, the placeholder syntax, every
    placeholder with its meaning and an example value, and automatic formatting (severity/status colours, charts).
    Example values come from project_id when given, otherwise from built-in sample data."""
    user = _user(ctx)
    data = await _template_data(ctx, user, project_id)
    return guide(await run_in_threadpool(build_context, data))


@_tool(title="Get report template")
async def get_report_template(ctx: Context, which: Literal["builtin", "current"] = "builtin") -> list:
    """Download a report template as an embedded .docx (base64). 'builtin' is PenRep's standard template, the
    best starting point for a custom one. 'current' is the template an admin uploaded (admins only)."""
    user = _user(ctx)
    if which == "builtin":
        raw = await run_in_threadpool(TEMPLATE_PATH.read_bytes)
        return [TextContent(text="Built-in standard template (penrep-standard-template.docx)."),
                _docx_resource(raw, "penrep-standard-template.docx")]
    _require_admin(user)
    raw = await current_report_template()
    if raw is None:
        return [TextContent(text="No custom template is uploaded; reports use the built-in template (which='builtin').")]
    settings = await get_settings()
    return [TextContent(text=f"Uploaded template '{settings.get('report_template_name') or 'report-template.docx'}'."),
            _docx_resource(raw, "report-template.docx")]


def _validate(raw: bytes, data: dict, forbidden: list[str] | None = None) -> tuple[dict, bytes | None]:
    result = lint_template(raw)
    rendered = None
    if forbidden and result["mode"] != "invalid":
        hits = forbidden_hits(raw, forbidden)
        if hits:
            result["errors"].append("Text from the source report is still in the template (replace it with "
                                    "placeholders or delete it): " + ", ".join(hits))
    if result["mode"] == "engine":
        try:
            rendered = render_template_docx(data, raw)
            result["leftover_placeholders"] = leftovers(rendered)
            if result["leftover_placeholders"]:
                result["errors"].append("Placeholders left in the rendered report: " + ", ".join(result["leftover_placeholders"]))
            summary = rendered_summary(rendered, data)
            result["rendered_summary"] = summary
            repeated = [ref for ref, n in summary["finding_headings"].items() if n > 1]
            if repeated:
                result["warnings"].append("These findings appear in more than one heading, so the {{#findings}} block "
                                          "probably holds more than one finding section: " + ", ".join(repeated))
        except Exception as e:  # a broken template must not take the tool down
            result["errors"].append(f"Rendering failed: {type(e).__name__}: {e}")
    result["ok"] = not result["errors"]
    return result, rendered


@_tool(title="Validate report template")
async def validate_report_template(
    ctx: Context,
    template_base64: str,
    project_id: str | None = None,
    return_rendered: bool = False,
    forbidden_text: list[str] | None = None,
) -> list:
    """Check a custom .docx report template (base64) before uploading: syntax and placeholder names, block
    nesting, then a test render against project_id (or sample data) that must leave no placeholder behind.
    forbidden_text: when converting a filled report, pass values from it (client and system names, project code,
    hosts, finding titles, tester names); validation fails while any of them is still in the template.
    Returns {ok, errors, warnings, placeholders, rendered_summary (headings and how many headings name each
    finding: should be 1)}. Repeat until ok is true. Set return_rendered=true to also get the rendered report."""
    user = _user(ctx)
    raw = _decode_docx(template_base64)
    data = await _template_data(ctx, user, project_id)
    result, rendered = await run_in_threadpool(_validate, raw, data, forbidden_text)
    content = [TextContent(text=json.dumps(result, ensure_ascii=False))]
    if return_rendered and rendered:
        content.append(_docx_resource(rendered, "rendered-report.docx"))
    return content


@mcp.prompt(
    name="build_report_template",
    title="Build a custom Word report template",
    description="Turn the user's .docx (a past filled report, a blank branded template) or the built-in template "
    "into a PenRep report template, validate it and, once the user confirms, upload it.",
)
def build_report_template(source: str = "", project_id: str = "", changes: str = "") -> str:
    """Instructions for building a custom report template."""
    src = source or "not given yet: ask the user for their .docx (a past report or a branded template), or start from get_report_template"
    pid = project_id or "not given: pick one with list_projects that has findings and retests, else use sample data"
    return f"""Build a PenRep Word report template.

Source document: {src}
Project to test with: {pid}
Requested changes: {changes or 'make PenRep reports look like the source document'}

Follow these steps in order and do not skip validation:
1. Call get_report_template_guide (with the project_id) and read workflow, starting_points, convert_filled_report,
   section_map, python_docx_recipe, syntax and done_checklist. Use only placeholders listed in it.
2. Load the source .docx with python-docx and print an outline (body paragraphs and tables in order with style
   and text, then headers and footers). Map every section to placeholders (section_map) and show the user the
   plan in a short table before editing.
3. Edit a copy. Keep the document's styles, fonts, cover, logo, headers, footers, table formatting and static
   wording. Replace data with placeholders:
   - scalars in place ({{{{report_title}}}}, {{{{date_long}}}}, {{{{version}}}}, {{{{author}}}} ...);
   - narrative sections become one paragraph each: {{{{rich:executive_summary}}}}, {{{{rich:scope}}}} ...;
   - repeating tables keep the header row and ONE data row ({{{{f.*}}}}, {{{{d.*}}}}, {{{{a.*}}}}, {{{{asset.*}}}});
   - keep only the FIRST finding section, turn its values into {{{{f.*}}}} and wrap it in its own paragraphs
     {{{{#findings}}}} and {{{{/findings}}}} (top-level body paragraphs); delete the other finding sections;
   - screenshots become {{{{evidence:f.evidence}}}}, retest/PoC parts {{{{#each f.retests as rt}}}} ... {{{{/each}}}}.
   Never type report data, counts, CVSS values or severity colours: the engine fills and colours them.
   If you cannot run code, give the user exact per-section edits to make in Word instead.
4. validate_report_template(template_base64, project_id, forbidden_text=[client/system names, hosts, project code,
   finding titles and tester names from the source]). Fix every error and warning and repeat until ok is true;
   check rendered_summary (each finding heading exactly once).
5. Give the user the template and a rendered sample (return_rendered=true) and walk through the done_checklist.
6. Only when the user confirms, call upload_report_template (admins with a read-write token). Otherwise tell them
   an admin can upload it in Settings > Word report template."""


# ---------- write tools ----------
@_tool(write=True, title="Create project")
async def create_project(
    ctx: Context,
    name: str,
    code: str | None = None,
    company_id: str | None = None,
    project_type: ProjectType | None = None,
    status: ProjectStatus | None = None,
    business_unit: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    description: str | None = None,
    scope: str | None = None,
    out_of_scope: str | None = None,
    methodology: str | None = None,
    project_manager_id: str | None = None,
    reviewer_id: str | None = None,
    members: list[Member] | None = None,
) -> dict:
    """Create a project. You are added as lead automatically. members: [{user_id, role: lead|tester|viewer|developer}]."""
    body = ProjectCreate(
        **_pick(
            name=name, code=code, company_id=company_id, project_type=project_type, status=status,
            business_unit=business_unit,
            start_date=start_date, end_date=end_date, description=description, scope=scope, out_of_scope=out_of_scope,
            methodology=methodology, project_manager_id=project_manager_id, reviewer_id=reviewer_id,
            members=[m.model_dump() for m in members] if members is not None else None,
        )
    )
    return _clean(await projects.create_project(body, _user(ctx, write=True)))


@_tool(write=True, title="Update project", idempotent=True)
async def update_project(
    ctx: Context,
    project_id: str,
    name: str | None = None,
    code: str | None = None,
    company_id: str | None = None,
    project_type: ProjectType | None = None,
    status: ProjectStatus | None = None,
    business_unit: str | None = None,
    start_date: date | None = None,
    end_date: date | None = None,
    description: str | None = None,
    scope: str | None = None,
    out_of_scope: str | None = None,
    methodology: str | None = None,
    executive_summary: str | None = None,
    conclusion: str | None = None,
    report_title: str | None = None,
    report_description: str | None = None,
    report_version: str | None = None,
    distribution_list: list[DistributionEntry] | None = None,
    project_manager_id: str | None = None,
    reviewer_id: str | None = None,
    members: list[Member] | None = None,
) -> dict:
    """Update project fields; only the fields you pass are changed. members replaces the whole member list
    (it must keep at least one lead). Your project role decides which fields you may change."""
    body = ProjectUpdate(
        **_pick(
            name=name, code=code, company_id=company_id, project_type=project_type, status=status,
            business_unit=business_unit,
            start_date=start_date, end_date=end_date, description=description, scope=scope, out_of_scope=out_of_scope,
            methodology=methodology, executive_summary=executive_summary, conclusion=conclusion,
            report_title=report_title, report_description=report_description, report_version=report_version,
            distribution_list=[d.model_dump() for d in distribution_list] if distribution_list is not None else None,
            project_manager_id=project_manager_id, reviewer_id=reviewer_id,
            members=[m.model_dump() for m in members] if members is not None else None,
        )
    )
    return _clean(await projects.update_project(project_id, body, _user(ctx, write=True)))


@_tool(write=True, title="Add client asset")
async def add_client_asset(
    ctx: Context,
    company_id: str,
    name: str,
    asset_type: AssetType = "web",
    environment: AssetEnvironment | None = None,
    notes: str | None = None,
) -> dict:
    """Add an asset to a client's inventory (admins and managers only). name: a URL (https://app.example.com), host,
    '*.example.com', IP or mobile app ID. Assets are unique per client after normalisation (scheme, default ports and
    trailing slash are ignored), so adding one that exists fails. Existing findings link to it automatically."""
    body = AssetCreate(**_pick(name=name, asset_type=asset_type, environment=environment, notes=notes))
    return _clean(await assets.create_asset(company_id, body, _user(ctx, write=True)))


@_tool(write=True, title="Update client asset", idempotent=True)
async def update_client_asset(
    ctx: Context,
    asset_id: str,
    name: str | None = None,
    asset_type: AssetType | None = None,
    environment: AssetEnvironment | None = None,
    notes: str | None = None,
) -> dict:
    """Update a client asset (admins and managers only); only the fields you pass are changed."""
    body = AssetUpdate(**_pick(name=name, asset_type=asset_type, environment=environment, notes=notes))
    return _clean(await assets.update_asset(asset_id, body, _user(ctx, write=True)))


TEMPLATE_FIELDS = ("title", "category", "severity", "cvss_vector", "description", "impact", "recommendation", "references")


@_tool(write=True, title="Create finding")
async def create_finding(
    ctx: Context,
    project_id: str,
    title: str | None = None,
    severity: Severity | None = None,
    template_id: str | None = None,
    cvss_vector: str | None = None,
    status: FindingStatus | None = None,
    asset_type: AssetType | None = None,
    category: str | None = None,
    exploitability: str | None = None,
    affected_assets: list[str] | None = None,
    description: str | None = None,
    impact: str | None = None,
    steps_to_reproduce: str | None = None,
    recommendation: str | None = None,
    references: list[str] | None = None,
    due_date: date | None = None,
) -> dict:
    """Create a finding in a project. With template_id, fields you do not pass are copied from that
    Findings Library template (title and severity are then optional). The due date defaults to the SLA.
    references: 'Title - URL' entries. Follow get_writing_style_guide for all text fields.
    If a finding with the same title already exists in the project it is NOT created again: the existing
    finding is returned with already_exists=true. List findings first and reuse existing ones."""
    user = _user(ctx, write=True)
    data = _pick(
        title=title, severity=severity, cvss_vector=cvss_vector, status=status, asset_type=asset_type,
        category=category, exploitability=exploitability, affected_assets=affected_assets, description=description,
        impact=impact, steps_to_reproduce=steps_to_reproduce, recommendation=recommendation, references=references,
        due_date=due_date, template_id=template_id,
    )
    if template_id:
        template = await library._get(template_id)
        for field in TEMPLATE_FIELDS:
            if field not in data and template.get(field) not in (None, "", []):
                data[field] = template[field]
    if not data.get("title") or not data.get("severity"):
        raise ToolError("title and severity are required (or pass a template_id that provides them)")
    wanted = " ".join(data["title"].lower().split())
    for existing in await findings.list_project_findings(project_id, user):
        if " ".join(str(existing.get("title", "")).lower().split()) == wanted:
            return _clean(existing) | {
                "already_exists": True,
                "note": "A finding with this title already exists in the project, so nothing was created. "
                "Use this finding_id: attach new evidence to it, or change it with update_finding.",
            }
    return _clean(await findings.create_finding(project_id, FindingCreate(**data), user))


@_tool(write=True, title="Update finding", idempotent=True)
async def update_finding(
    ctx: Context,
    finding_id: str,
    title: str | None = None,
    severity: Severity | None = None,
    cvss_vector: str | None = None,
    status: FindingStatus | None = None,
    asset_type: AssetType | None = None,
    category: str | None = None,
    exploitability: str | None = None,
    affected_assets: list[str] | None = None,
    description: str | None = None,
    impact: str | None = None,
    steps_to_reproduce: str | None = None,
    recommendation: str | None = None,
    references: list[str] | None = None,
    due_date: date | None = None,
) -> dict:
    """Update a finding; only the fields you pass are changed (pass an empty string to clear a text field,
    an empty list to clear a list). Follow get_writing_style_guide for all text fields.
    status cannot be set to closed here: record a 'fixed' retest with add_retest instead."""
    data = _pick(
        title=title, severity=severity, cvss_vector=cvss_vector, status=status, asset_type=asset_type,
        category=category, exploitability=exploitability, affected_assets=affected_assets, description=description,
        impact=impact, steps_to_reproduce=steps_to_reproduce, recommendation=recommendation, references=references,
        due_date=due_date,
    )
    if not data:
        raise ToolError("Nothing to update")
    return _clean(await findings.update_finding(finding_id, FindingUpdate(**data), _user(ctx, write=True)))


@_tool(write=True, title="Mark finding as fixed")
async def mark_finding_fixed(ctx: Context, finding_id: str) -> dict:
    """Developer action: the fix is deployed and ready for verification. The finding moves to ready_for_retest;
    a pentester then retests it and closes it with a 'fixed' retest. Closed findings cannot be changed."""
    return _clean(await findings.mark_finding_fixed(finding_id, _user(ctx, write=True)))


@_tool(write=True, title="Choose project checklists", idempotent=True)
async def set_project_checklists(ctx: Context, project_id: str, checklist_ids: list[str]) -> dict:
    """Choose which security checklists the project uses (testers only), replacing the current selection.
    Ids come from get_project_checklist's available_checklists. Results already recorded are kept, and come back
    if a checklist is enabled again. Returns the project's checklists as get_project_checklist does (brief)."""
    user = _user(ctx, write=True)
    await checklists.set_project_checklists(project_id, ProjectChecklists(checklist_ids=checklist_ids), user)
    return await get_project_checklist(ctx, project_id, status="__none__")


@_tool(write=True, title="Set checklist results")
async def set_checklist_results(ctx: Context, project_id: str, items: list[ControlResultItem]) -> dict:
    """Record checklist results for the project (testers only). Each item: checklist_id and control_id (from
    get_project_checklist), status not_tested|pass|fail|na, an optional note (what was tested and seen) and, for
    fail, finding_ids of the project findings that document it. Only pass/fail based on real testing."""
    return _clean(await checklists.set_results(project_id, ControlResults(items=items), _user(ctx, write=True)))


@_tool(write=True, title="Record retest")
async def add_retest(
    ctx: Context,
    finding_id: str,
    result: RetestResult,
    retest_date: date | None = None,
    notes: str = "",
    poc: str = "",
) -> dict:
    """Record a retest. result: fixed -> finding closed, not_fixed -> open, partially_fixed -> in remediation.
    A finding with several affected assets is fixed only when every asset is fixed: if only some were retested or
    fixed, use partially_fixed and list the fixed, still vulnerable and untested assets in notes.
    Attach the PoC afterwards with add_http_evidence (retest_id = new_retest_id), one call per request/response."""
    body = RetestIn(date=retest_date or date.today(), result=result, notes=notes, poc=poc)
    return _clean(await findings.add_retest(finding_id, body, _user(ctx, write=True)))


@_tool(write=True, title="Update retest", idempotent=True)
async def update_retest(
    ctx: Context,
    finding_id: str,
    retest_id: str,
    result: RetestResult | None = None,
    retest_date: date | None = None,
    notes: str | None = None,
    poc: str | None = None,
) -> dict:
    """Update a recorded retest; only the fields you pass are changed."""
    user = _user(ctx, write=True)
    finding, _ = await findings.load_finding(finding_id, user)
    current = next((r for r in finding.get("retests", []) if str(r.get("id")) == retest_id), None)
    if not current:
        raise ToolError("Retest not found")
    body = RetestIn(
        date=retest_date or current["date"],
        result=result or current["result"],
        notes=current.get("notes", "") if notes is None else notes,
        poc=current.get("poc", "") if poc is None else poc,
    )
    return _clean(await findings.update_retest(finding_id, retest_id, body, user))


@_tool(write=True, title="Add HTTP evidence (Burp-style screenshot)")
async def add_http_evidence(
    ctx: Context,
    finding_id: str,
    request: str,
    response: str = "",
    caption: str = "",
    retest_id: str | None = None,
    highlight_request: list[str] | None = None,
    highlight_response: list[str] | None = None,
) -> dict:
    """Attach ONE HTTP request/response pair as a Burp-style screenshot, rendered by the server from the raw
    messages. This is the only way to attach HTTP proof: never draw, generate or convert images yourself.
    Pass the raw request and response exactly as captured (from Burp or the user), with NO masking or
    redaction: cookies, session IDs, CSRF tokens and JWTs must stay readable so the developers can verify the
    finding. Call it once per exchange: a finding that needs several requests (e.g. IDOR: the request with
    user A's object, then the same request with user B's session) gets several evidences, and the steps to
    reproduce must explain what each one shows. Highlights are REQUIRED: highlight_request / highlight_response
    are up to 3 exact substrings per message, copied from the message, that a developer must notice (the
    tampered parameter or ID, the injected payload, the leaked value, the missing/weak header). At least one
    is needed, and each must occur in its message. With retest_id the evidence is attached to that retest as PoC.
    When the Burp MCP tools are available, take request and response from Burp (proxy history, organizer or
    send_http1_request), never from memory."""
    user = _user(ctx, write=True)
    if not request.strip():
        raise ToolError("request is empty: pass the raw HTTP request")
    if len(caption) > 500:
        raise ToolError("caption is too long (max 500 characters)")
    req, resp = truncate(request, 200000), truncate(response, 100000) if response.strip() else None
    marks_req = [h for h in highlight_request or [] if h and h.strip()][:3]
    marks_resp = [h for h in highlight_response or [] if h and h.strip()][:3] if resp else []
    if not marks_req and not marks_resp:
        raise ToolError(
            "Highlights are required: pass highlight_request and/or highlight_response with the exact substrings "
            "that prove the issue (e.g. the tampered parameter and the leaked value)"
        )
    missing = [h for h in marks_req if not find_ranges(req, [h])] + [h for h in marks_resp if not find_ranges(resp, [h])]
    if missing:
        raise ToolError(
            "These highlights do not occur in their message (copy them exactly, at least 2 characters): "
            + ", ".join(repr(h[:80]) for h in missing)
        )
    png = await run_in_threadpool(render_exchange, req, resp, find_ranges(req, marks_req), find_ranges(resp, marks_resp) if resp else [])
    upload = UploadFile(file=io.BytesIO(png), filename="burp.png")
    return _clean(await evidence.upload_image(finding_id, file=upload, caption=caption, retest_id=retest_id, user=user))


@_tool(write=True, title="Add image evidence")
async def add_image_evidence(
    ctx: Context,
    finding_id: str,
    image_base64: str,
    caption: str = "",
    retest_id: str | None = None,
    filename: str = "screenshot.png",
) -> dict:
    """Attach an existing screenshot file that the USER provided (PNG/JPEG/GIF/WEBP, base64 encoded), e.g. a
    mobile app screen. Never use it for HTTP traffic (use add_http_evidence) and never attach images you
    generated, drew or converted from text/PDF/HTML. Metadata is stripped and the image is re-encoded."""
    user = _user(ctx, write=True)
    raw = image_base64.split(",", 1)[1] if image_base64.startswith("data:") else image_base64
    try:
        data = base64.b64decode(raw, validate=False)
    except ValueError:
        raise ToolError("image_base64 is not valid base64") from None
    if len(caption) > 500:
        raise ToolError("caption is too long (max 500 characters)")
    upload = UploadFile(file=io.BytesIO(data), filename=filename[:200])
    return _clean(
        await evidence.upload_image(finding_id, file=upload, caption=caption, retest_id=retest_id, user=user)
    )


@_tool(write=True, title="Update evidence", idempotent=True)
async def update_evidence(ctx: Context, evidence_id: str, caption: str) -> dict:
    """Change an evidence caption."""
    body = EvidenceUpdate(caption=caption)
    return _clean(await evidence.update_evidence(evidence_id, body, _user(ctx, write=True)))


@_tool(write=True, title="Create library template")
async def create_library_template(
    ctx: Context,
    title: str,
    severity: Severity = "medium",
    category: str | None = None,
    cvss_vector: str | None = None,
    description: str | None = None,
    impact: str | None = None,
    recommendation: str | None = None,
    references: list[str] | None = None,
    tags: list[str] | None = None,
) -> dict:
    """Add a reusable vulnerability template to the Findings Library."""
    body = TemplateCreate(
        **_pick(
            title=title, severity=severity, category=category, cvss_vector=cvss_vector, description=description,
            impact=impact, recommendation=recommendation, references=references, tags=tags,
        )
    )
    return _clean(await library.create_template(body, _user(ctx, write=True)))


@_tool(write=True, title="Update library template", idempotent=True)
async def update_library_template(
    ctx: Context,
    template_id: str,
    title: str | None = None,
    severity: Severity | None = None,
    category: str | None = None,
    cvss_vector: str | None = None,
    description: str | None = None,
    impact: str | None = None,
    recommendation: str | None = None,
    references: list[str] | None = None,
    tags: list[str] | None = None,
) -> dict:
    """Update a Findings Library template (only its author or an admin can). Only passed fields change."""
    body = TemplateUpdate(
        **_pick(
            title=title, severity=severity, category=category, cvss_vector=cvss_vector, description=description,
            impact=impact, recommendation=recommendation, references=references, tags=tags,
        )
    )
    return _clean(await library.update_template(template_id, body, _user(ctx, write=True)))


@_tool(write=True, title="Save finding to library")
async def save_finding_to_library(ctx: Context, finding_id: str) -> dict:
    """Copy a finding's reusable fields into the Findings Library as a new template."""
    return _clean(await findings.save_to_library(finding_id, _user(ctx, write=True)))


# ---------- HTTP plumbing ----------
@_tool(write=True, title="Upload report template")
async def upload_report_template(ctx: Context, template_base64: str, filename: str = "report-template.docx") -> dict:
    """Make a custom .docx template (base64) the report template for every Word and PDF report (admins only).
    It is validated first (as validate_report_template with sample data) and refused when there are errors.
    It replaces any previous upload; removing it is done in the web app (Settings > Word report template)."""
    user = _user(ctx, write=True)
    _require_admin(user)
    raw = _decode_docx(template_base64)
    result, _ = await run_in_threadpool(_validate, raw, sample_report_data())
    if not result["ok"]:
        raise ToolError("Template not uploaded: " + json.dumps({"errors": result["errors"], "warnings": result["warnings"]}))
    await store_report_template(raw, filename or "report-template.docx")
    return {"uploaded": True, "filename": filename, "mode": result["mode"], "warnings": result["warnings"]}


def _filename(resp: Response) -> str:
    disposition = resp.headers.get("content-disposition", "")
    return disposition.split('filename="', 1)[-1].rstrip('"') or "report"


def _base_url(ctx: Context) -> str:
    if PUBLIC_URL:
        return PUBLIC_URL
    headers = Headers(raw=list(ctx.request_context.request.scope.get("headers", [])))
    host = headers.get("x-forwarded-host") or headers.get("host") or "localhost:3000"
    proto = headers.get("x-forwarded-proto") or ctx.request_context.request.scope.get("scheme", "http")
    return f"{proto.split(',')[0].strip()}://{host.split(',')[0].strip()}"


def _unauthorized(message: str) -> JSONResponse:
    return JSONResponse(
        {"error": "invalid_token", "error_description": message},
        status_code=401,
        headers={"WWW-Authenticate": f'Bearer realm="penrep", error="invalid_token", error_description="{message}"'},
    )


class MCPEndpoint:
    """ASGI endpoint: authenticates the bearer token, then hands the request to the MCP transport."""

    async def __call__(self, scope, receive, send):
        headers = Headers(scope=scope)
        header = headers.get("authorization", "")
        raw = header[7:].strip() if header[:7].lower() == "bearer " else None
        if not raw:
            return await _unauthorized("Missing bearer token. Create an API token in PenRep (Account > API tokens).")(
                scope, receive, send
            )
        auth = await authenticate_api_token(raw)
        if not auth:
            return await _unauthorized("Invalid, expired or revoked API token")(scope, receive, send)
        scope["penrep_auth"] = auth
        await mcp.session_manager.handle_request(scope, receive, send)


# Builds the stateless session manager. Auth is bearer-token only (no cookies), so the SDK's
# Host/Origin DNS-rebinding check is not needed and would break access through a reverse proxy.
mcp.streamable_http_app(
    streamable_http_path=MCP_PATH,
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)
endpoint = MCPEndpoint()

download_router = APIRouter(prefix=MCP_PATH, tags=["mcp"])


@download_router.get("/download/{token}")
async def download_report(token: str):
    """Short-lived signed link returned by the generate_report tool (works without a browser session)."""
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError:
        raise HTTPException(410, "This download link has expired. Ask for the report again.")
    if payload.get("typ") != "mcp_report":
        raise HTTPException(404, "Not found")
    user = await db.users.find_one({"_id": db.oid(payload["sub"])})
    if not user or not user.get("active", True):
        raise HTTPException(404, "Not found")
    return await reports.generate_report(payload["pid"], format=payload["fmt"], include_info=payload["info"], user=user)
