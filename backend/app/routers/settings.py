import io

from docx import Document
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response

from .. import db
from ..common import dump, get_settings
from ..crypto import encrypt_json
from ..models import AiTest, SettingsUpdate
from .ai import ai_config, fetch_models
from .ai import _complete_http as complete_http
from ..reporting.docx_template import TEMPLATE_PATH
from ..security import admin_user, current_user

router = APIRouter(prefix="/api/settings", tags=["settings"])

DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
MAX_TEMPLATE = 10 * 1024 * 1024


def _public(settings: dict) -> dict:
    data = {k: v for k, v in settings.items() if k not in ("report_template_file_id", "ai_api_key_enc")}
    data["has_report_template"] = bool(settings.get("report_template_file_id"))
    data["has_ai_api_key"] = bool(settings.get("ai_api_key_enc"))
    return data


@router.get("")
async def read_settings(_: dict = Depends(current_user)):
    return _public(await get_settings())


@router.put("")
async def update_settings(body: SettingsUpdate, _: dict = Depends(admin_user)):
    data = dump(body)
    if "ai_api_key" in data:
        key = (data.pop("ai_api_key") or "").strip()
        data["ai_api_key_enc"] = encrypt_json(key) if key else None
    for k in ("ai_base_url", "ai_model"):
        if k in data:
            data[k] = (data[k] or "").strip()
            if k == "ai_base_url":
                data[k] = data[k].rstrip("/")
    if data:
        await db.settings.update_one({"_id": "global"}, {"$set": data}, upsert=True)
    return _public(await get_settings())


@router.post("/ai/test")
async def test_ai(body: AiTest, _: dict = Depends(admin_user)):
    """Verify the AI provider settings (saved or not yet saved) and return the models the provider offers."""
    cfg = await ai_config(
        {"provider": body.ai_provider, "base_url": body.ai_base_url, "api_key": (body.ai_api_key or "").strip(), "model": body.ai_model}
    )
    if not cfg.provider:
        raise HTTPException(400, "No server default is available: GITHUB_TOKEN is not set in the backend environment. Choose a provider.")
    if cfg.provider != "copilot" and not cfg.api_key and not (cfg.provider == "openai" and cfg.base_url):
        raise HTTPException(400, "Enter an API key.")
    if cfg.provider == "copilot" and not cfg.api_key:
        raise HTTPException(400, "Enter a GitHub token.")
    models = await fetch_models(cfg)
    if not models:
        # no model-list endpoint: verify the key and model with a tiny completion instead
        if not cfg.model:
            raise HTTPException(400, "This provider does not list its models. Enter the model name and test again.")
        await complete_http(cfg, "Reply with the single word: ok", "ok", cfg.model)
        models = [{"id": cfg.model, "name": cfg.model}]
    return {"ok": True, "models": models}


@router.post("/report-template")
async def upload_template(file: UploadFile = File(...), _: dict = Depends(admin_user)):
    raw = await file.read(MAX_TEMPLATE + 1)
    if len(raw) > MAX_TEMPLATE:
        raise HTTPException(413, "Template exceeds 10 MB")
    try:
        await run_in_threadpool(Document, io.BytesIO(raw))
    except Exception:
        raise HTTPException(400, "File is not a valid .docx document")
    await store_report_template(raw, file.filename or "template.docx")
    return _public(await get_settings())


async def store_report_template(raw: bytes, filename: str) -> None:
    """Make `raw` the report template for every Word/PDF report, replacing the previous upload."""
    settings = await get_settings()
    file_id = await db.fs.upload_from_stream("report-template.docx", raw, metadata={"content_type": DOCX_MIME})
    await db.settings.update_one(
        {"_id": "global"},
        {"$set": {"report_template_file_id": file_id, "report_template_name": filename[:200]}},
        upsert=True,
    )
    if settings.get("report_template_file_id"):
        try:
            await db.fs.delete(settings["report_template_file_id"])
        except Exception:
            pass


async def current_report_template() -> bytes | None:
    settings = await get_settings()
    if not settings.get("report_template_file_id"):
        return None
    stream = await db.fs.open_download_stream(settings["report_template_file_id"])
    return await stream.read()


@router.get("/report-template/builtin")
async def download_builtin_template(_: dict = Depends(admin_user)):
    """The built-in standard template, as a starting point for a customised upload."""
    return Response(
        await run_in_threadpool(TEMPLATE_PATH.read_bytes),
        media_type=DOCX_MIME,
        headers={"Content-Disposition": 'attachment; filename="penrep-standard-template.docx"'},
    )


@router.get("/report-template")
async def download_template(_: dict = Depends(admin_user)):
    raw = await current_report_template()
    if raw is None:
        raise HTTPException(404, "No template uploaded")
    return Response(
        raw,
        media_type=DOCX_MIME,
        headers={"Content-Disposition": 'attachment; filename="report-template.docx"'},
    )


@router.delete("/report-template")
async def delete_template(_: dict = Depends(admin_user)):
    settings = await get_settings()
    if settings.get("report_template_file_id"):
        try:
            await db.fs.delete(settings["report_template_file_id"])
        except Exception:
            pass
    await db.settings.update_one(
        {"_id": "global"}, {"$set": {"report_template_file_id": None, "report_template_name": None}}, upsert=True
    )
    return _public(await get_settings())
