"""Decode raw HTTP messages (from Burp Suite) and render a request/response pair as a report-ready PNG."""

import io
import os
import re

from PIL import Image, ImageDraw, ImageFont

WRAP = 110  # characters per rendered line
MAX_LINES = 60  # rendered lines per message
BINARY_NOTE = "[binary content, {n} bytes]"

_MONO = ["consola.ttf", "DejaVuSansMono.ttf", "LiberationMono-Regular.ttf", "cour.ttf"]
_MONO_BOLD = ["consolab.ttf", "DejaVuSansMono-Bold.ttf", "LiberationMono-Bold.ttf", "courbd.ttf"]
_FONT_DIRS = [
    os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts"),
    "/usr/share/fonts/truetype/dejavu",
    "/usr/share/fonts/truetype/liberation",
    "/usr/share/fonts/dejavu",
    "/usr/share/fonts/TTF",
    "/Library/Fonts",
]


def _font(names: list[str], size: int):
    for directory in _FONT_DIRS:
        for name in names:
            path = os.path.join(directory, name)
            if os.path.exists(path):
                return ImageFont.truetype(path, size)
    return ImageFont.load_default(size=size)


def decode_message(raw: bytes) -> str:
    """Bytes -> printable text. Normalises line endings and replaces binary bodies with a note."""
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition(b"\n\n")
    text = head.decode("utf-8", "replace")
    if sep and body.strip():
        decoded = body.decode("utf-8", "replace")
        bad = decoded.count("\ufffd") + sum(1 for c in decoded[:4000] if ord(c) < 32 and c not in "\r\n\t")
        text += "\n\n" + (BINARY_NOTE.format(n=len(body)) if body and bad > max(8, len(decoded[:4000]) // 50) else decoded)
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    return "".join(c if c >= " " or c == "\n" else "." for c in text)


def byte_to_char_ranges(raw: bytes, ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Convert Burp marker byte offsets into offsets of decode_message() text (approximate for binary bodies)."""
    out = []
    for start, end in ranges:
        if 0 <= start < end <= len(raw):
            s = len(decode_message(raw[:start])) if start else 0
            e = len(decode_message(raw[:end]))
            if e > s:
                out.append((s, e))
    return out


def find_ranges(text: str, needles: list[str], limit: int = 3) -> list[tuple[int, int]]:
    """Ranges of up to `limit` occurrences of each needle (exact match, then case-insensitive)."""
    out = []
    for needle in needles:
        needle = (needle or "").strip()
        if len(needle) < 2:
            continue
        hits = [m.span() for m in re.finditer(re.escape(needle), text)][:limit]
        if not hits:
            hits = [m.span() for m in re.finditer(re.escape(needle), text, re.I)][:limit]
        out.extend(hits)
    return out


def truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n[... {len(text) - limit} more characters truncated ...]"


def _wrap(text: str) -> list[tuple[str, int]]:
    """Split into display lines of at most WRAP characters, keeping each line's start offset."""
    lines, pos = [], 0
    for line in text.split("\n"):
        if not line:
            lines.append(("", pos))
        for i in range(0, len(line), WRAP):
            lines.append((line[i : i + WRAP], pos + i))
        pos += len(line) + 1
    return lines


def _select(lines: list[tuple[str, int]], text: str, ranges: list[tuple[int, int]]) -> list[tuple[str, int] | None]:
    """Choose which lines to draw: everything if it fits, else the headers plus a body window around the
    first highlight. None marks an elision."""
    if len(lines) <= MAX_LINES:
        return list(lines)
    body_at = text.find("\n\n")
    head = [ln for ln in lines if body_at < 0 or ln[1] <= body_at][:20]
    budget = MAX_LINES - len(head) - 2
    body = lines[len(head) :]
    targets = [s for s, _ in sorted(ranges) if body and s >= body[0][1]]
    centre = 0
    if targets:
        centre = next((i for i, ln in enumerate(body) if ln[1] + len(ln[0]) >= targets[0]), 0)
    start = max(0, min(centre - budget // 3, len(body) - budget))
    window: list = body[start : start + budget]
    out: list = list(head)
    if start > 0:
        out.append(None)
    out.extend(window)
    if start + budget < len(body):
        out.append(None)
    return out


def render_exchange(request: str, response: str | None, request_hl=(), response_hl=()) -> bytes:
    """Draw request (and response) panels, Burp style, with highlighted ranges. Returns PNG bytes."""
    font, bold, small = _font(_MONO, 15), _font(_MONO_BOLD, 15), _font(_MONO_BOLD, 14)
    char_w = font.getlength("M")
    line_h = 21
    pad = 14
    width = int(pad * 2 + 52 + char_w * WRAP)
    panels = [("Request", request, list(request_hl))]
    if response is not None:
        panels.append(("Response", response, list(response_hl)))
    prepared = []
    for label, text, ranges in panels:
        prepared.append((label, text, ranges, _select(_wrap(text), text, ranges)))
    height = pad + sum(34 + len(rows) * line_h + pad * 2 for *_, rows in prepared)

    img = Image.new("RGB", (width, height), "#ffffff")
    draw = ImageDraw.Draw(img)
    y = pad
    for label, text, ranges, rows in prepared:
        draw.rectangle([pad, y, width - pad, y + 30], fill="#f3f3f3", outline="#d0d0d0")
        draw.rectangle([pad, y, pad + 4, y + 30], fill="#ff6633")
        draw.text((pad + 14, y + 7), label, font=small, fill="#333333")
        y += 34
        top = y
        draw.rectangle([pad, top, width - pad, top + len(rows) * line_h + pad], fill="#ffffff", outline="#d0d0d0")
        y += pad // 2
        gutter = pad + 46
        first = True
        for row in rows:
            if row is None:
                draw.text((gutter + 6, y + 2), "⋯", font=font, fill="#999999")
                y += line_h
                continue
            line, offset = row
            is_first_line = first and offset == 0
            first = False
            line_no = text.count("\n", 0, offset) + 1
            if offset == 0 or text[offset - 1] == "\n":
                draw.text((pad + 6, y + 2), f"{line_no:>3}", font=font, fill="#aaaaaa")
            for s, e in ranges:
                a, b = max(s, offset), min(e, offset + len(line))
                if a < b:
                    x0 = gutter + 6 + font.getlength(line[: a - offset])
                    x1 = gutter + 6 + font.getlength(line[: b - offset])
                    draw.rectangle([x0, y, x1, y + line_h - 1], fill="#ffe066")
            draw.text((gutter + 6, y + 2), line, font=bold if is_first_line else font, fill="#1f1f1f")
            y += line_h
        draw.line([gutter, top + 1, gutter, top + len(rows) * line_h + pad - 1], fill="#e4e4e4")
        y = top + len(rows) * line_h + pad + pad
    out = io.BytesIO()
    img.save(out, format="PNG", optimize=True)
    return out.getvalue()
