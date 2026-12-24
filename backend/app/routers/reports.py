import re
from typing import Literal

from fastapi import APIRouter, Depends
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response

from ..reporting.data import build_report_data
from ..reporting.docx_report import render_docx
from ..reporting.docx_template import is_engine_template, render_template_docx
from ..reporting.pdf_convert import docx_to_pdf
from ..reporting.pdf_report import render_pdf
from ..security import current_user, project_access

router = APIRouter(prefix="/api/projects", tags=["reports"])

MIME = {
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "pdf": "application/pdf",
}


def _render_docx(data: dict) -> bytes:
    """Uploaded template (engine syntax or legacy {{content}}) wins, otherwise the configured built-in style."""
    uploaded = data.get("template_bytes")
    if uploaded:
        return render_template_docx(data, uploaded) if is_engine_template(uploaded) else render_docx(data)
    if data["settings"].get("report_style") != "generic":
        return render_template_docx(data)
    return render_docx(data)


def _render_pdf(data: dict) -> bytes:
    """With an uploaded template the PDF is the converted Word report, so it keeps the template's layout."""
    if data.get("template_bytes"):
        pdf = docx_to_pdf(_render_docx(data))
        if pdf:
            return pdf
    return render_pdf(data)


@router.get("/{project_id}/report")
async def generate_report(
    project_id: str,
    format: Literal["docx", "pdf"] = "docx",
    include_info: bool = True,
    user: dict = Depends(current_user),
):
    access = await project_access(project_id, user)
    data = await build_report_data(access.project, include_info=include_info, generated_by=user)
    content = await run_in_threadpool(_render_docx if format == "docx" else _render_pdf, data)
    safe = re.sub(r"[^A-Za-z0-9_-]+", "_", access.project.get("code") or access.project["name"]).strip("_") or "report"
    filename = f"PenTest_Report_{safe}_{data['generated']}.{format}"
    return Response(
        content,
        media_type=MIME[format],
        headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"},
    )
