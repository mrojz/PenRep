import io

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response
from PIL import Image, UnidentifiedImageError

from .. import db
from ..common import dump, now
from ..config import MAX_UPLOAD_MB
from ..models import EvidenceUpdate, ReorderIn, TextEvidenceIn
from ..security import current_user, project_access, require
from .findings import load_finding

router = APIRouter(prefix="/api", tags=["evidence"])

MAX_BYTES = MAX_UPLOAD_MB * 1024 * 1024
Image.MAX_IMAGE_PIXELS = 60_000_000


async def _read_limited(upload: UploadFile) -> bytes:
    data = await upload.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(413, f"File exceeds {MAX_UPLOAD_MB} MB")
    if not data:
        raise HTTPException(400, "Empty file")
    return data


def _sanitize_image(raw: bytes) -> tuple[bytes, str, int, int]:
    """Validate and re-encode an image. Re-encoding strips metadata (EXIF, GPS) and any appended payloads."""
    try:
        with Image.open(io.BytesIO(raw)) as probe:
            probe.verify()
        img = Image.open(io.BytesIO(raw))
        img.load()
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError, SyntaxError):
        raise HTTPException(400, "Unsupported or corrupt image (use PNG, JPEG, GIF or WEBP)")
    if img.format not in ("PNG", "JPEG", "GIF", "WEBP", "BMP"):
        raise HTTPException(400, "Unsupported image format")
    out = io.BytesIO()
    if img.format == "JPEG":
        img.convert("RGB").save(out, format="JPEG", quality=92, optimize=True)
        mime = "image/jpeg"
    else:
        if img.mode not in ("RGB", "RGBA"):
            img = img.convert("RGBA")
        img.save(out, format="PNG", optimize=True)
        mime = "image/png"
    return out.getvalue(), mime, img.width, img.height


async def _store_image(upload: UploadFile, meta: dict) -> dict:
    raw = await _read_limited(upload)
    data, mime, width, height = await run_in_threadpool(_sanitize_image, raw)
    ext = "jpg" if mime == "image/jpeg" else "png"
    filename = f"evidence.{ext}"
    file_id = await db.fs.upload_from_stream(filename, data, metadata={"content_type": mime, **meta})
    return {"file_id": file_id, "content_type": mime, "size": len(data), "width": width, "height": height, "filename": filename}


async def _load_evidence(evidence_id: str, user: dict, developer_ok: bool = False):
    ev = await db.evidence.find_one({"_id": db.oid(evidence_id)})
    if not ev:
        raise HTTPException(404, "Evidence not found")
    access = await project_access(ev["project_id"], user, developer_ok)
    return ev, access


async def _next_order(finding_id, retest_id=None) -> int:
    last = await db.evidence.find_one({"finding_id": finding_id, "retest_id": retest_id}, sort=[("order", -1)])
    return (last["order"] + 1) if last else 0


def _retest_oid(finding: dict, retest_id: str | None):
    """Evidence can belong to the finding itself (None) or to one of its retests (retest PoC)."""
    if not retest_id:
        return None
    rid = db.oid(retest_id)
    if not any(r.get("id") == rid for r in finding.get("retests", [])):
        raise HTTPException(404, "Retest not found")
    return rid


def _out(ev: dict) -> dict:
    data = db.ser(ev)
    data.pop("file_id", None)
    if ev.get("kind") == "image":
        # cache-busting version so edited images refresh in the browser
        data["url"] = f"/api/evidence/{ev['_id']}/file?v={int(ev['updated_at'].timestamp() * 1000)}"
    return data


@router.get("/findings/{finding_id}/evidence")
async def list_evidence(finding_id: str, retest_id: str | None = Query(None), user: dict = Depends(current_user)):
    finding, _ = await load_finding(finding_id, user, developer_ok=True)
    query = {"finding_id": finding["_id"], "retest_id": _retest_oid(finding, retest_id)}
    return [_out(e) async for e in db.evidence.find(query).sort("order", 1)]


@router.post("/findings/{finding_id}/evidence/image", status_code=201)
async def upload_image(
    finding_id: str,
    file: UploadFile = File(...),
    caption: str = Form("", max_length=500),
    retest_id: str | None = Form(None),
    user: dict = Depends(current_user),
):
    finding, access = await load_finding(finding_id, user)
    # a developer's retest job adds the replayed traffic as that retest's PoC
    require(access.can_test or (bool(retest_id) and access.can_record_retest), "Only testers and leads can add evidence")
    rid = _retest_oid(finding, retest_id)
    stored = await _store_image(file, {"finding_id": str(finding["_id"])})
    doc = {
        "kind": "image",
        "project_id": finding["project_id"],
        "finding_id": finding["_id"],
        "retest_id": rid,
        "caption": caption.strip(),
        "original_name": (file.filename or "")[:200],
        "order": await _next_order(finding["_id"], rid),
        "uploaded_by": user["_id"],
        "created_at": now(),
        "updated_at": now(),
        **stored,
    }
    res = await db.evidence.insert_one(doc)
    doc["_id"] = res.inserted_id
    return _out(doc)


@router.post("/findings/{finding_id}/evidence/text", status_code=201)
async def add_text(finding_id: str, body: TextEvidenceIn, user: dict = Depends(current_user)):
    finding, access = await load_finding(finding_id, user)
    require(access.can_test, "Only testers and leads can add evidence")
    rid = _retest_oid(finding, body.retest_id)
    doc = {
        "kind": "text",
        "project_id": finding["project_id"],
        "finding_id": finding["_id"],
        "retest_id": rid,
        "caption": body.caption,
        "content": body.content,
        "file_id": None,
        "order": await _next_order(finding["_id"], rid),
        "uploaded_by": user["_id"],
        "created_at": now(),
        "updated_at": now(),
    }
    res = await db.evidence.insert_one(doc)
    doc["_id"] = res.inserted_id
    return _out(doc)


@router.get("/evidence/{evidence_id}/file")
async def get_file(evidence_id: str, user: dict = Depends(current_user)):
    ev, _ = await _load_evidence(evidence_id, user, developer_ok=True)
    if ev.get("kind") != "image" or not ev.get("file_id"):
        raise HTTPException(404, "No file")
    stream = await db.fs.open_download_stream(ev["file_id"])
    content = await stream.read()
    return Response(
        content,
        media_type=ev["content_type"],
        headers={
            "Cache-Control": "private, max-age=86400",
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": f'inline; filename="{ev["filename"]}"',
        },
    )


@router.put("/evidence/{evidence_id}/file")
async def replace_file(evidence_id: str, file: UploadFile = File(...), user: dict = Depends(current_user)):
    """Replace the image with an edited version. The previous image is deleted (redactions are not reversible)."""
    ev, access = await _load_evidence(evidence_id, user)
    require(access.can_test, "Only testers and leads can edit evidence")
    if ev.get("kind") != "image":
        raise HTTPException(400, "Not an image evidence")
    stored = await _store_image(file, {"finding_id": str(ev["finding_id"])})
    await db.evidence.update_one({"_id": ev["_id"]}, {"$set": {**stored, "updated_at": now()}})
    try:
        await db.fs.delete(ev["file_id"])
    except Exception:
        pass
    return _out(await db.evidence.find_one({"_id": ev["_id"]}))


@router.patch("/evidence/{evidence_id}")
async def update_evidence(evidence_id: str, body: EvidenceUpdate, user: dict = Depends(current_user)):
    ev, access = await _load_evidence(evidence_id, user)
    require(access.can_test, "Only testers and leads can edit evidence")
    data = dump(body)
    if "content" in data and ev.get("kind") != "text":
        data.pop("content")
    data["updated_at"] = now()
    await db.evidence.update_one({"_id": ev["_id"]}, {"$set": data})
    return _out(await db.evidence.find_one({"_id": ev["_id"]}))


@router.delete("/evidence/{evidence_id}")
async def delete_evidence(evidence_id: str, user: dict = Depends(current_user)):
    ev, access = await _load_evidence(evidence_id, user)
    require(access.can_test, "Only testers and leads can delete evidence")
    if ev.get("file_id"):
        try:
            await db.fs.delete(ev["file_id"])
        except Exception:
            pass
    await db.evidence.delete_one({"_id": ev["_id"]})
    return {"ok": True}


@router.post("/findings/{finding_id}/evidence/reorder")
async def reorder(finding_id: str, body: ReorderIn, user: dict = Depends(current_user)):
    finding, access = await load_finding(finding_id, user)
    require(access.can_test, "Only testers and leads can reorder evidence")
    for index, eid in enumerate(body.ids):
        await db.evidence.update_one({"_id": db.oid(eid), "finding_id": finding["_id"]}, {"$set": {"order": index}})
    return {"ok": True}
