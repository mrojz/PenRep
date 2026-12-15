from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.routing import Route

from . import checklist_seed, db
from .config import CORS_ORIGINS
from .mcp_server import MCP_PATH, download_router
from .mcp_server import endpoint as mcp_endpoint
from .mcp_server import mcp
from .routers import ai, assets, auth, burp, burp_checklist, checklists, clients, dashboard, evidence, findings, library, login_flows, projects, reports, saved_requests, settings, tokens, users, web_retest

log = logging.getLogger("penrep")


@asynccontextmanager
async def lifespan(_: FastAPI):
    await db.init_indexes()
    try:
        for line in await checklist_seed.seed():
            log.info(line)
    except Exception:
        log.exception("Seeding built-in checklists failed")
    async with mcp.session_manager.run():
        yield
    await ai.shutdown()
    await db.client.close()


app = FastAPI(title="PenRep API", version="1.0.0", lifespan=lifespan, docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)

if CORS_ORIGINS:
    allow_all = "*" in CORS_ORIGINS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[o for o in CORS_ORIGINS if o != "*"],
        allow_origin_regex=".*" if allow_all else None,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )


@app.middleware("http")
async def csrf_and_headers(request: Request, call_next):
    # Session cookie is SameSite=Strict; as defence in depth, state-changing requests must carry
    # a custom header that browsers cannot send cross-origin without a CORS preflight.
    # The MCP and Burp endpoints ignore cookies and only accept bearer API tokens, so they are exempt.
    path = request.url.path
    if (
        request.method not in ("GET", "HEAD", "OPTIONS")
        and path.startswith("/api/")
        and path != MCP_PATH
        and not path.startswith("/api/burp/")
    ):
        if request.headers.get("x-requested-with") != "penrep":
            return JSONResponse({"detail": "Missing CSRF header"}, status_code=403)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response


for r in (auth, tokens, users, ai, projects, findings, evidence, saved_requests, library, settings, dashboard, clients, assets, reports, burp, burp_checklist, login_flows, checklists, web_retest):
    app.include_router(r.router)
app.include_router(download_router)
app.router.routes.append(Route(MCP_PATH, endpoint=mcp_endpoint, methods=["GET", "POST", "DELETE"]))


@app.get("/api/health")
async def health():
    return {"ok": True}
