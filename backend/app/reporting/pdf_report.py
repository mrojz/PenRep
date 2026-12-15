import io
import os
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from .data import SEVERITY_COLORS, SEVERITY_LABELS
from .text import parse_blocks

PAGE_W, PAGE_H = A4
MARGIN = 2 * cm
FRAME_W = PAGE_W - 2 * MARGIN
ACCENT = colors.HexColor("#1F2937")
LIGHT = colors.HexColor("#F3F4F6")
GRID = colors.HexColor("#BFBFBF")


def _register_fonts() -> tuple[str, str, str]:
    """Prefer a TTF font with wide Unicode coverage; fall back to the built-in Helvetica."""
    candidates = [
        (r"C:\Windows\Fonts\arial.ttf", r"C:\Windows\Fonts\arialbd.ttf", r"C:\Windows\Fonts\consola.ttf"),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
    ]
    for regular, bold, mono in candidates:
        if all(os.path.exists(p) for p in (regular, bold, mono)):
            try:
                pdfmetrics.registerFont(TTFont("Body", regular))
                pdfmetrics.registerFont(TTFont("Body-Bold", bold))
                pdfmetrics.registerFont(TTFont("Mono", mono))
                pdfmetrics.registerFontFamily("Body", normal="Body", bold="Body-Bold", italic="Body", boldItalic="Body-Bold")
                return "Body", "Body-Bold", "Mono"
            except Exception:
                continue
    return "Helvetica", "Helvetica-Bold", "Courier"


FONT, FONT_BOLD, FONT_MONO = _register_fonts()


def _styles():
    base = getSampleStyleSheet()
    s = {
        "body": ParagraphStyle("body", parent=base["BodyText"], fontName=FONT, fontSize=10, leading=14, spaceAfter=6),
        "h1": ParagraphStyle("h1", parent=base["Heading1"], fontName=FONT_BOLD, fontSize=18, leading=22, textColor=ACCENT, spaceBefore=6, spaceAfter=10),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontName=FONT_BOLD, fontSize=14, leading=18, textColor=ACCENT, spaceBefore=12, spaceAfter=8),
        "h3": ParagraphStyle("h3", parent=base["Heading3"], fontName=FONT_BOLD, fontSize=11, leading=14, textColor=colors.HexColor("#374151"), spaceBefore=8, spaceAfter=4),
        "cell": ParagraphStyle("cell", fontName=FONT, fontSize=9, leading=12),
        "cell_bold": ParagraphStyle("cell_bold", fontName=FONT_BOLD, fontSize=9, leading=12),
        "cell_white": ParagraphStyle("cell_white", fontName=FONT_BOLD, fontSize=9, leading=12, textColor=colors.white),
        "code": ParagraphStyle("code", fontName=FONT_MONO, fontSize=8, leading=10.5, wordWrap="CJK"),
        "caption": ParagraphStyle("caption", fontName=FONT, fontSize=8.5, leading=11, alignment=TA_CENTER, textColor=colors.HexColor("#4B5563"), spaceAfter=10),
        "bullet": ParagraphStyle("bullet", fontName=FONT, fontSize=10, leading=14, leftIndent=14, bulletIndent=4, spaceAfter=2),
    }
    return s


def _inline(runs) -> str:
    out = []
    for r in runs:
        text = escape(r.text).replace("\n", "<br/>")
        if r.code:
            text = f'<font face="{FONT_MONO}" size="9">{text}</font>'
        if r.bold:
            text = f"<b>{text}</b>"
        out.append(text)
    return "".join(out)


def _code(text: str, st) -> Table:
    html = escape(text).replace(" ", "&nbsp;").replace("\n", "<br/>")
    t = Table([[Paragraph(html or "&nbsp;", st["code"])]], colWidths=[FRAME_W])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), LIGHT), ("BOX", (0, 0), (-1, -1), 0.5, GRID), ("PADDING", (0, 0), (-1, -1), 6)]))
    return t


def _rich(text: str, st) -> list:
    flow = []
    for b in parse_blocks(text):
        if b.kind == "code":
            flow += [_code(b.text, st), Spacer(1, 6)]
        elif b.kind == "bullet":
            flow.append(Paragraph(_inline(b.runs), st["bullet"], bulletText="•"))
        elif b.kind == "numbered":
            flow.append(Paragraph(_inline(b.runs), st["bullet"], bulletText=f"{b.number}."))
        else:
            flow.append(Paragraph(_inline(b.runs), st["body"]))
    return flow


def _p(text: str, style) -> Paragraph:
    return Paragraph(escape(text).replace("\n", "<br/>"), style)


def _grid(data, widths, extra=None) -> Table:
    t = Table(data, colWidths=widths, repeatRows=0)
    cmds = [("GRID", (0, 0), (-1, -1), 0.5, GRID), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("PADDING", (0, 0), (-1, -1), 5)]
    t.setStyle(TableStyle(cmds + (extra or [])))
    return t


class _Doc(SimpleDocTemplate):
    """Adds PDF bookmarks for headings."""

    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph) and flowable.style.name in ("h1", "h2"):
            level = 0 if flowable.style.name == "h1" else 1
            key = f"h{id(flowable)}"
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(flowable.getPlainText(), key, level=level, closed=level > 0)


def render_pdf(data: dict) -> bytes:
    st = _styles()
    s, p = data["settings"], data["project"]
    buf = io.BytesIO()
    doc = _Doc(
        buf, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN, topMargin=MARGIN, bottomMargin=MARGIN,
        title=f"Penetration Test Report - {p['name']}", author=s["team_name"], subject=s["report_classification"],
    )

    def cover_page(canv, _doc):
        canv.saveState()
        canv.setFillColor(ACCENT)
        canv.rect(0, PAGE_H - 9 * cm, PAGE_W, 9 * cm, stroke=0, fill=1)
        canv.setFillColor(colors.white)
        canv.setFont(FONT, 13)
        canv.drawString(MARGIN, PAGE_H - 3 * cm, s["organization_name"])
        canv.setFont(FONT_BOLD, 26)
        canv.drawString(MARGIN, PAGE_H - 5 * cm, "Penetration Test Report")
        canv.setFont(FONT, 16)
        canv.drawString(MARGIN, PAGE_H - 6.3 * cm, p["name"][:70])
        canv.setFillColor(colors.HexColor("#B91C1C"))
        canv.setFont(FONT_BOLD, 12)
        canv.drawString(MARGIN, 2.5 * cm, s["report_classification"])
        canv.restoreState()

    def later_pages(canv, _doc):
        canv.saveState()
        canv.setFont(FONT, 8)
        canv.setFillColor(colors.HexColor("#6B7280"))
        canv.drawRightString(PAGE_W - MARGIN, PAGE_H - 1.2 * cm, s["report_classification"])
        canv.drawString(MARGIN, 1.2 * cm, f"{s['organization_name']} – {p['name']}"[:100])
        canv.drawRightString(PAGE_W - MARGIN, 1.2 * cm, f"Page {canv.getPageNumber()}")
        canv.restoreState()

    flow: list = [Spacer(1, 8 * cm)]
    cover_rows = [
        ("Prepared by", s["team_name"]),
        ("Assessment period", f"{p['start_date'] or 'N/A'} – {p['end_date'] or 'N/A'}"),
        ("Report date", data["generated"]),
        ("Version", p["version"]),
    ]
    flow.append(_grid([[_p(k, st["cell_bold"]), _p(v, st["cell"])] for k, v in cover_rows], [5 * cm, FRAME_W - 5 * cm],
                      [("GRID", (0, 0), (-1, -1), 0, colors.white)]))
    flow.append(PageBreak())

    # Document control
    flow.append(Paragraph("Document Control", st["h1"]))
    rows = [
        ("Project", p["name"] + (f" ({p['code']})" if p["code"] else "")),
        ("Business unit / Owner", p["business_unit"] or "—"),
        ("Assessment type", p["type"]),
        ("Assessment period", f"{p['start_date'] or 'N/A'} – {p['end_date'] or 'N/A'}"),
        ("Project manager", p["project_manager"] or "—"),
        ("Lead tester(s)", ", ".join(p["leads"]) or "—"),
        ("Testing team", ", ".join(p["testers"]) or "—"),
        ("Report version", p["version"]),
        ("Report date", data["generated"]),
        ("Classification", s["report_classification"]),
    ]
    flow.append(_grid([[_p(k, st["cell_bold"]), _p(v, st["cell"])] for k, v in rows], [5 * cm, FRAME_W - 5 * cm],
                      [("BACKGROUND", (0, 0), (0, -1), LIGHT)]))

    if p["executive_summary"].strip():
        flow.append(Paragraph("Executive Summary", st["h1"]))
        flow += _rich(p["executive_summary"], st)

    # Overview
    flow.append(Paragraph("Findings Overview", st["h1"]))
    sev = list(SEVERITY_LABELS)
    header = [_p(SEVERITY_LABELS[x], st["cell_white"]) for x in sev] + [_p("Total", st["cell_white"])]
    values = [_p(str(data["counts"][x]), st["h2"]) for x in sev] + [_p(str(sum(data["counts"].values())), st["h2"])]
    extra = [("BACKGROUND", (i, 0), (i, 0), colors.HexColor("#" + SEVERITY_COLORS[x])) for i, x in enumerate(sev)]
    extra += [("BACKGROUND", (len(sev), 0), (len(sev), 0), ACCENT), ("ALIGN", (0, 0), (-1, -1), "CENTER")]
    flow.append(_grid([header, values], [FRAME_W / (len(sev) + 1)] * (len(sev) + 1), extra))
    flow.append(Spacer(1, 10))

    if data["findings"]:
        flow.append(Paragraph("Summary of Findings", st["h2"]))
        rows = [[_p(h, st["cell_white"]) for h in ("Ref", "Title", "Severity", "CVSS", "Status")]]
        extra = [("BACKGROUND", (0, 0), (-1, 0), ACCENT)]
        for i, f in enumerate(data["findings"], start=1):
            rows.append([
                _p(f["ref"], st["cell"]),
                _p(f["title"], st["cell"]),
                _p(f["severity_label"], st["cell_white"]),
                _p(f"{f['cvss_score']:.1f}" if f["cvss_score"] is not None else "—", st["cell"]),
                _p(f["status"], st["cell"]),
            ])
            extra.append(("BACKGROUND", (2, i), (2, i), colors.HexColor("#" + SEVERITY_COLORS[f["severity"]])))
        t = _grid(rows, [2.2 * cm, FRAME_W - 9.4 * cm, 2.4 * cm, 1.5 * cm, 3.3 * cm], extra)
        t.repeatRows = 1
        flow.append(t)
    else:
        flow.append(_p("No findings were identified during this assessment.", st["body"]))

    # Scope
    if any(p[k].strip() for k in ("description", "scope", "out_of_scope", "methodology")):
        flow += [PageBreak(), Paragraph("Scope and Methodology", st["h1"])]
        for title, key in (("Background", "description"), ("In Scope", "scope"), ("Out of Scope", "out_of_scope"), ("Methodology", "methodology")):
            if p[key].strip():
                flow.append(Paragraph(title, st["h2"]))
                flow += _rich(p[key], st)

    # Findings
    if data["findings"]:
        flow += [PageBreak(), Paragraph("Detailed Findings", st["h1"])]
        figure = 0
        for f in data["findings"]:
            heading = Paragraph(escape(f"{f['ref']}  {f['title']}"), st["h2"])
            rows = [[_p("Severity", st["cell_bold"]), _p(f["severity_label"], st["cell_white"])]]
            if f["cvss_score"] is not None:
                rows.append([_p("CVSS v3.1", st["cell_bold"]), _p(f"{f['cvss_score']:.1f}  ({f['cvss_vector']})", st["cell"])])
            rows.append([_p("Status", st["cell_bold"]), _p(f["status"], st["cell"])])
            if f["asset_type_label"]:
                rows.append([_p("Asset type", st["cell_bold"]), _p(f["asset_type_label"], st["cell"])])
            if f["category"]:
                rows.append([_p("Category", st["cell_bold"]), _p(f["category"], st["cell"])])
            rows.append([_p("Affected assets", st["cell_bold"]), _p("\n".join(f["affected_assets"]) or "—", st["cell"])])
            if f["due_date"]:
                rows.append([_p("Target remediation date", st["cell_bold"]), _p(f["due_date"], st["cell"])])
            flow.append(KeepTogether([heading, _grid(rows, [4.5 * cm, FRAME_W - 4.5 * cm], [
                ("BACKGROUND", (0, 0), (0, -1), LIGHT),
                ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#" + SEVERITY_COLORS[f["severity"]])),
            ])]))

            for title, key in (("Description", "description"), ("Impact", "impact"), ("Steps to Reproduce", "steps_to_reproduce")):
                if f[key].strip():
                    flow.append(Paragraph(title, st["h3"]))
                    flow += _rich(f[key], st)

            def add_evidence(items):
                nonlocal figure, flow
                for ev in items:
                    if ev["kind"] == "image":
                        figure += 1
                        w = min(FRAME_W, ev["width"] * 0.75)
                        h = w * ev["height"] / max(ev["width"], 1)
                        max_h = PAGE_H - 2 * MARGIN - 3 * cm
                        if h > max_h:
                            w, h = w * max_h / h, max_h
                        caption = f"Figure {figure}" + (f": {ev['caption']}" if ev["caption"] else "")
                        flow.append(KeepTogether([Image(io.BytesIO(ev["data"]), width=w, height=h), Spacer(1, 4), _p(caption, st["caption"])]))
                    else:
                        if ev["caption"]:
                            flow.append(_p(ev["caption"], st["caption"]))
                        flow += [_code(ev["content"], st), Spacer(1, 8)]

            if f["evidence"]:
                flow.append(Paragraph("Evidence", st["h3"]))
                add_evidence(f["evidence"])

            for poc in f["poc_sections"]:
                flow.append(Paragraph(escape(poc["heading"]), st["h3"]))
                if poc["poc"].strip():
                    flow += _rich(poc["poc"], st)
                add_evidence(poc["evidence"])

            if f["recommendation"].strip():
                flow.append(Paragraph("Recommendation", st["h3"]))
                flow += _rich(f["recommendation"], st)
            if f["references"]:
                flow.append(Paragraph("References", st["h3"]))
                flow += [Paragraph(escape(r), st["bullet"], bulletText="•") for r in f["references"]]
            if f["retests"]:
                flow.append(Paragraph("Retest History", st["h3"]))
                rows = [[_p(h, st["cell_white"]) for h in ("Date", "Result", "Tester", "Notes")]]
                rows += [[_p(r["date"], st["cell"]), _p(r["result"], st["cell"]), _p(r["tester"], st["cell"]), _p(r["notes"], st["cell"])] for r in f["retests"]]
                flow.append(_grid(rows, [2.4 * cm, 2.8 * cm, 3.5 * cm, FRAME_W - 8.7 * cm], [("BACKGROUND", (0, 0), (-1, 0), ACCENT)]))
            flow.append(Spacer(1, 14))

    if p["conclusion"].strip():
        flow.append(Paragraph("Conclusion", st["h1"]))
        flow += _rich(p["conclusion"], st)
    if s["report_disclaimer"].strip():
        flow.append(Paragraph("Disclaimer", st["h1"]))
        flow += _rich(s["report_disclaimer"], st)

    doc.build(flow, onFirstPage=cover_page, onLaterPages=later_pages)
    return buf.getvalue()
