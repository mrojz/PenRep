"""Convert the rendered .docx to PDF with a real Word processor so the PDF keeps the template's exact layout.

LibreOffice (``soffice``) is used when installed (Docker/Linux); on Windows Microsoft Word is driven through
PowerShell. ``docx_to_pdf`` returns ``None`` when no converter is available or conversion fails, so the caller can
fall back to the built-in PDF renderer.
"""
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

log = logging.getLogger(__name__)

TIMEOUT = int(os.getenv("PDF_CONVERT_TIMEOUT", "120"))
_lock = threading.Lock()  # Word automation and a shared LibreOffice profile are not safe to run concurrently

_WORD_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$word = New-Object -ComObject Word.Application
$word.Visible = $false
$word.DisplayAlerts = 0
try {
    $doc = $word.Documents.Open($args[0], $false, $true)
    try { $doc.ExportAsFixedFormat($args[1], 17) } finally { $doc.Close($false) }
} finally {
    $word.Quit()
}
"""


def _soffice() -> str | None:
    found = shutil.which("soffice") or shutil.which("libreoffice")
    if found:
        return found
    for path in (r"C:\Program Files\LibreOffice\program\soffice.exe", r"C:\Program Files (x86)\LibreOffice\program\soffice.exe"):
        if os.path.exists(path):
            return path
    return None


def _word_available() -> bool:
    if sys.platform != "win32":
        return False
    return any(
        os.path.exists(os.path.join(base, rel))
        for base in (os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        for rel in (r"Microsoft Office\root\Office16\WINWORD.EXE", r"Microsoft Office\Office16\WINWORD.EXE")
    )


def _run(cmd: list[str]) -> None:
    subprocess.run(cmd, check=True, capture_output=True, timeout=TIMEOUT, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def _via_soffice(exe: str, src: Path, out: Path, workdir: Path) -> None:
    profile = (workdir / "profile").as_uri()
    _run([exe, f"-env:UserInstallation={profile}", "--headless", "--norestore", "--convert-to", "pdf", "--outdir", str(workdir), str(src)])
    produced = workdir / (src.stem + ".pdf")
    if produced != out:
        produced.replace(out)


def _via_word(src: Path, out: Path, workdir: Path) -> None:
    script = workdir / "convert.ps1"
    script.write_text(_WORD_SCRIPT, encoding="utf-8")
    _run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script), str(src), str(out)])


def docx_to_pdf(docx: bytes) -> bytes | None:
    exe = _soffice()
    word = not exe and _word_available()
    if not exe and not word:
        log.warning("No LibreOffice or Microsoft Word found; falling back to the built-in PDF renderer")
        return None
    with _lock, tempfile.TemporaryDirectory(prefix="penrep-pdf-") as tmp:
        workdir = Path(tmp)
        src, out = workdir / "report.docx", workdir / "report.pdf"
        src.write_bytes(docx)
        try:
            if exe:
                _via_soffice(exe, src, out, workdir)
            else:
                _via_word(src, out, workdir)
            data = out.read_bytes()
        except Exception as e:  # converter missing/crashed/timed out: keep the report downloadable
            log.warning("DOCX to PDF conversion failed (%s); falling back to the built-in PDF renderer", e)
            return None
    return data if data.startswith(b"%PDF") else None
