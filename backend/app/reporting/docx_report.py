import io
import re

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

from .data import SEVERITY_COLORS, SEVERITY_LABELS
from .text import parse_blocks

ACCENT = "1F2937"
CODE_FILL = "F3F4F6"
MAX_IMG_WIDTH_IN = 6.3
MAX_IMG_HEIGHT_IN = 8.0
PLACEHOLDER = re.compile(r"\{\{\s*([a-z_]+)\s*\}\}")


# ---------- low level helpers ----------
def _shade(cell, fill: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    tc_pr.append(shd)


def _borders(table, color: str = "BFBFBF") -> None:
    tbl_pr = table._tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color)
        borders.append(el)
    # CT_TblPr is an ordered sequence: tblBorders must precede shd/tblLayout/tblCellMar/tblLook.
    successor = next((tbl_pr.find(qn(t)) for t in ("w:shd", "w:tblLayout", "w:tblCellMar", "w:tblLook") if tbl_pr.find(qn(t)) is not None), None)
    if successor is not None:
        successor.addprevious(borders)
    else:
        tbl_pr.append(borders)


def _field(paragraph, instruction: str, placeholder: str = "") -> None:
    def fld(kind):
        r = paragraph.add_run()
        el = OxmlElement("w:fldChar")
        el.set(qn("w:fldCharType"), kind)
        r._r.append(el)

    fld("begin")
    r = paragraph.add_run()
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = instruction
    r._r.append(instr)
    fld("separate")
    paragraph.add_run(placeholder)
    fld("end")


def _style(doc, name: str) -> str | None:
    try:
        doc.styles[name]
        return name
    except KeyError:
        return None


def _heading(doc, text: str, level: int):
    if _style(doc, f"Heading {level}"):
        return doc.add_heading(text, level)
    p = doc.add_paragraph()
    run = p.add_run(text)
    run.bold = True
    run.font.size = Pt({0: 24, 1: 16, 2: 13, 3: 11}.get(level, 11))
    return p


def _set_cell(cell, text: str, bold: bool = False, color: str | None = None, size: float | None = None) -> None:
    cell.text = ""
    p = cell.paragraphs[0]
    run = p.add_run(text)
    run.bold = bold
    if color:
        run.font.color.rgb = RGBColor.from_string(color)
    if size:
        run.font.size = Pt(size)


def _table(doc, rows: int, cols: int, widths: list[float] | None = None):
    table = doc.add_table(rows=rows, cols=cols)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    _borders(table)
    if widths:
        for row in table.rows:
            for idx, w in enumerate(widths):
                row.cells[idx].width = Inches(w)
    return table


def _header_row(table, labels: list[str]) -> None:
    for cell, label in zip(table.rows[0].cells, labels):
        _set_cell(cell, label, bold=True, color="FFFFFF")
        _shade(cell, ACCENT)


def _code_block(doc, text: str) -> None:
    table = _table(doc, 1, 1)
    cell = table.rows[0].cells[0]
    _shade(cell, CODE_FILL)
    p = cell.paragraphs[0]
    run = p.add_run(text)
    run.font.name = "Consolas"
    run.font.size = Pt(8.5)
    doc.add_paragraph()


def _rich(doc, text: str) -> None:
    for block in parse_blocks(text):
        if block.kind == "code":
            _code_block(doc, block.text)
            continue
        style = None
        prefix = ""
        if block.kind == "bullet":
            style = _style(doc, "List Bullet")
            prefix = "" if style else "• "
        elif block.kind == "numbered":
            prefix = f"{block.number}. "
        p = doc.add_paragraph(style=style) if style else doc.add_paragraph()
        if prefix:
            p.add_run(prefix)
        for r in block.runs:
            run = p.add_run(r.text)
            run.bold = r.bold
            if r.code:
                run.font.name = "Consolas"
                run.font.size = Pt(9)


def _replace_placeholders(paragraphs, values: dict) -> None:
    for p in paragraphs:
        if "{{" not in p.text:
            continue
        new = PLACEHOLDER.sub(lambda m: values.get(m.group(1), m.group(0)), p.text)
        if new == p.text:
            continue
        runs = p.runs
        if runs:
            runs[0].text = new
            for r in runs[1:]:
                r.text = ""


def _all_paragraphs(doc):
    def walk(container):
        yield from container.paragraphs
        for t in container.tables:
            for row in t.rows:
                for cell in row.cells:
                    yield from walk(cell)

    yield from walk(doc)
    for section in doc.sections:
        for part in (section.header, section.footer, section.first_page_header, section.first_page_footer):
            yield from walk(part)


# ---------- document sections ----------
def _cover(doc, data: dict) -> None:
    s, p = data["settings"], data["project"]
    for _ in range(6):
        doc.add_paragraph()
    para = doc.add_paragraph()
    run = para.add_run(s["organization_name"])
    run.font.size = Pt(14)
    run.font.color.rgb = RGBColor.from_string("6B7280")
    para = doc.add_paragraph()
    run = para.add_run("Penetration Test Report")
    run.bold = True
    run.font.size = Pt(28)
    para = doc.add_paragraph()
    run = para.add_run(p["name"])
    run.font.size = Pt(18)
    run.font.color.rgb = RGBColor.from_string("374151")
    doc.add_paragraph()
    for label, value in (
        ("Prepared by", s["team_name"]),
        ("Assessment period", f"{p['start_date'] or 'N/A'} – {p['end_date'] or 'N/A'}"),
        ("Report date", data["generated"]),
        ("Version", p["version"]),
    ):
        para = doc.add_paragraph()
        para.add_run(f"{label}: ").bold = True
        para.add_run(value)
    doc.add_paragraph()
    para = doc.add_paragraph()
    run = para.add_run(s["report_classification"])
    run.bold = True
    run.font.color.rgb = RGBColor.from_string("B91C1C")
    doc.add_page_break()


def _header_footer(doc, data: dict) -> None:
    section = doc.sections[0]
    section.different_first_page_header_footer = True
    hp = section.header.paragraphs[0]
    hp.text = data["settings"]["report_classification"]
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    fp = section.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    fp.add_run(f"{data['settings']['organization_name']} – {data['project']['name']}    |    Page ")
    _field(fp, "PAGE", "1")
    fp.add_run(" of ")
    _field(fp, "NUMPAGES", "1")


def _toc(doc) -> None:
    _heading(doc, "Table of Contents", 1)
    p = doc.add_paragraph()
    _field(p, 'TOC \\o "1-2" \\h \\z \\u', "Right-click and choose 'Update Field' to build the table of contents.")
    update = OxmlElement("w:updateFields")
    update.set(qn("w:val"), "true")
    settings = doc.settings.element
    if settings.find(qn("w:updateFields")) is None:
        # CT_Settings is ordered; updateFields sits just before these elements.
        successor = next(
            (settings.find(qn(t)) for t in ("w:hdrShapeDefaults", "w:footnotePr", "w:endnotePr", "w:compat", "w:docVars", "w:rsids")
             if settings.find(qn(t)) is not None),
            None,
        )
        if successor is not None:
            successor.addprevious(update)
        else:
            settings.append(update)
    doc.add_page_break()


def _document_control(doc, data: dict) -> None:
    p, s = data["project"], data["settings"]
    _heading(doc, "Document Control", 1)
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
    table = _table(doc, len(rows), 2, [2.0, 4.3])
    for row, (k, v) in zip(table.rows, rows):
        _set_cell(row.cells[0], k, bold=True)
        _shade(row.cells[0], CODE_FILL)
        _set_cell(row.cells[1], v)
    doc.add_paragraph()


def _overview(doc, data: dict) -> None:
    _heading(doc, "Findings Overview", 1)
    counts = data["counts"]
    sev = list(SEVERITY_LABELS)
    table = _table(doc, 2, len(sev) + 1)
    for i, s in enumerate(sev):
        _set_cell(table.rows[0].cells[i], SEVERITY_LABELS[s], bold=True, color="FFFFFF")
        _shade(table.rows[0].cells[i], SEVERITY_COLORS[s])
        _set_cell(table.rows[1].cells[i], str(counts[s]), bold=True, size=14)
    _set_cell(table.rows[0].cells[-1], "Total", bold=True, color="FFFFFF")
    _shade(table.rows[0].cells[-1], ACCENT)
    _set_cell(table.rows[1].cells[-1], str(sum(counts.values())), bold=True, size=14)
    for row in table.rows:
        for c in row.cells:
            c.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
    doc.add_paragraph()

    if not data["findings"]:
        doc.add_paragraph("No findings were identified during this assessment.")
        return
    _heading(doc, "Summary of Findings", 2)
    table = _table(doc, len(data["findings"]) + 1, 5, [0.9, 3.0, 1.0, 0.6, 1.1])
    _header_row(table, ["Ref", "Title", "Severity", "CVSS", "Status"])
    for row, f in zip(table.rows[1:], data["findings"]):
        _set_cell(row.cells[0], f["ref"])
        _set_cell(row.cells[1], f["title"])
        _set_cell(row.cells[2], f["severity_label"], bold=True, color="FFFFFF")
        _shade(row.cells[2], SEVERITY_COLORS[f["severity"]])
        _set_cell(row.cells[3], f"{f['cvss_score']:.1f}" if f["cvss_score"] is not None else "—")
        _set_cell(row.cells[4], f["status"])
    doc.add_paragraph()


def _evidence(doc, items: list[dict], figure: list[int]) -> None:
    for ev in items:
        if ev["kind"] == "image":
            figure[0] += 1
            width_in = min(MAX_IMG_WIDTH_IN, ev["width"] / 110)
            height_in = width_in * ev["height"] / max(ev["width"], 1)
            if height_in > MAX_IMG_HEIGHT_IN:
                width_in *= MAX_IMG_HEIGHT_IN / height_in
            doc.add_picture(io.BytesIO(ev["data"]), width=Inches(width_in))
            doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
            cap = doc.add_paragraph()
            cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
            run = cap.add_run(f"Figure {figure[0]}" + (f": {ev['caption']}" if ev["caption"] else ""))
            run.italic = True
            run.font.size = Pt(9)
        else:
            if ev["caption"]:
                run = doc.add_paragraph().add_run(ev["caption"])
                run.italic = True
            _code_block(doc, ev["content"])


def _finding(doc, f: dict, figure: list[int]) -> None:
    _heading(doc, f"{f['ref']}  {f['title']}", 2)
    rows = [("Severity", f["severity_label"])]
    if f["cvss_score"] is not None:
        rows.append(("CVSS v3.1", f"{f['cvss_score']:.1f}  ({f['cvss_vector']})"))
    rows.append(("Status", f["status"]))
    if f["asset_type_label"]:
        rows.append(("Asset type", f["asset_type_label"]))
    if f["category"]:
        rows.append(("Category", f["category"]))
    rows.append(("Affected assets", "\n".join(f["affected_assets"]) or "—"))
    if f["due_date"]:
        rows.append(("Target remediation date", f["due_date"]))
    table = _table(doc, len(rows), 2, [1.9, 4.4])
    for row, (k, v) in zip(table.rows, rows):
        _set_cell(row.cells[0], k, bold=True)
        _shade(row.cells[0], CODE_FILL)
        if k == "Severity":
            _set_cell(row.cells[1], v, bold=True, color="FFFFFF")
            _shade(row.cells[1], SEVERITY_COLORS[f["severity"]])
        else:
            _set_cell(row.cells[1], v)

    for title, key in (("Description", "description"), ("Impact", "impact"), ("Steps to Reproduce", "steps_to_reproduce")):
        if f[key].strip():
            _heading(doc, title, 3)
            _rich(doc, f[key])

    if f["evidence"]:
        _heading(doc, "Evidence", 3)
        _evidence(doc, f["evidence"], figure)

    for poc in f["poc_sections"]:
        _heading(doc, poc["heading"], 3)
        if poc["poc"].strip():
            _rich(doc, poc["poc"])
        _evidence(doc, poc["evidence"], figure)

    if f["recommendation"].strip():
        _heading(doc, "Recommendation", 3)
        _rich(doc, f["recommendation"])
    if f["references"]:
        _heading(doc, "References", 3)
        for ref in f["references"]:
            style = _style(doc, "List Bullet")
            p = doc.add_paragraph(style=style) if style else doc.add_paragraph("• ")
            p.add_run(ref)
    if f["retests"]:
        _heading(doc, "Retest History", 3)
        table = _table(doc, len(f["retests"]) + 1, 4, [1.0, 1.2, 1.4, 2.7])
        _header_row(table, ["Date", "Result", "Tester", "Notes"])
        for row, r in zip(table.rows[1:], f["retests"]):
            for cell, val in zip(row.cells, (r["date"], r["result"], r["tester"], r["notes"])):
                _set_cell(cell, val)
    doc.add_paragraph()


def render_docx(data: dict) -> bytes:
    template = data.get("template_bytes")
    doc = Document(io.BytesIO(template)) if template else Document()
    body = doc.element.body
    existing = set(body.iterchildren())
    marker = next((p for p in doc.paragraphs if "{{content}}" in p.text.replace(" ", "")), None)

    if not template:
        normal = doc.styles["Normal"]
        normal.font.name = "Calibri"
        normal.font.size = Pt(10.5)
        for section in doc.sections:
            section.left_margin = section.right_margin = Inches(1)
        _cover(doc, data)
        _header_footer(doc, data)
    elif not marker and len(existing) > 1:
        doc.add_page_break()

    _toc(doc)
    _document_control(doc, data)
    if data["project"]["executive_summary"].strip():
        _heading(doc, "Executive Summary", 1)
        _rich(doc, data["project"]["executive_summary"])
    _overview(doc, data)

    p = data["project"]
    if any(p[k].strip() for k in ("description", "scope", "out_of_scope", "methodology")):
        doc.add_page_break()
        _heading(doc, "Scope and Methodology", 1)
        for title, key in (
            ("Background", "description"),
            ("In Scope", "scope"),
            ("Out of Scope", "out_of_scope"),
            ("Methodology", "methodology"),
        ):
            if p[key].strip():
                _heading(doc, title, 2)
                _rich(doc, p[key])

    if data["findings"]:
        doc.add_page_break()
        _heading(doc, "Detailed Findings", 1)
        figure = [0]
        for f in data["findings"]:
            _finding(doc, f, figure)

    if p["conclusion"].strip():
        _heading(doc, "Conclusion", 1)
        _rich(doc, p["conclusion"])
    if data["settings"]["report_disclaimer"].strip():
        _heading(doc, "Disclaimer", 1)
        _rich(doc, data["settings"]["report_disclaimer"])

    if template and marker is not None:
        # Move generated content to where the {{content}} marker sits in the template.
        sect_pr = body.find(qn("w:sectPr"))
        for el in [e for e in body.iterchildren() if e not in existing and e is not sect_pr]:
            marker._p.addprevious(el)
        marker._p.getparent().remove(marker._p)

    if template:
        s = data["settings"]
        _replace_placeholders(
            _all_paragraphs(doc),
            {
                "organization": s["organization_name"],
                "team": s["team_name"],
                "classification": s["report_classification"],
                "project_name": p["name"],
                "project_code": p["code"],
                "business_unit": p["business_unit"],
                "project_type": p["type"],
                "start_date": p["start_date"],
                "end_date": p["end_date"],
                "version": p["version"],
                "date": data["generated"],
                "project_manager": p["project_manager"],
            },
        )

    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()
