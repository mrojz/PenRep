"""Build the built-in "PenRep standard" Word report template.

    python tools/build_standard_template.py [output.docx]

Writes app/reporting/templates/standard.docx by default. The template uses the placeholder syntax of
app/reporting/docx_template.py ({{key}}, {{#findings}}, {{#if}}, {{#each}}, {{rich:}}, {{list:}}, {{evidence:}}),
so it doubles as a worked example for people and AI agents writing their own templates.
"""
import sys
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ROW_HEIGHT_RULE
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_TAB_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor, Twips

NAVY = "13233F"
ACCENT = "1F7A8C"
INK = "1F2933"
MUTED = "5B6B7B"
LINE = "D5DCE3"
PANEL = "F2F5F8"
WHITE = "FFFFFF"
SEVERITIES = [  # label, fill, text colour (same fills the engine uses for severity cells)
    ("Critical", "C00000", WHITE),
    ("High", "FF0000", WHITE),
    ("Medium", "FFC000", INK),
    ("Low", "FFFF00", INK),
    ("Informational", "BDD6EE", INK),
]
OWASP_2025 = [
    ("A01", "Broken Access Control"),
    ("A02", "Security Misconfiguration"),
    ("A03", "Software Supply Chain Failures"),
    ("A04", "Cryptographic Failures"),
    ("A05", "Injection"),
    ("A06", "Insecure Design"),
    ("A07", "Authentication Failures"),
    ("A08", "Software or Data Integrity Failures"),
    ("A09", "Logging and Alerting Failures"),
    ("A10", "Mishandling of Exceptional Conditions"),
]
RATINGS = [
    ("Critical", "Direct compromise of the system or its data with little effort or skill. Fix immediately."),
    ("High", "Serious impact on confidentiality, integrity or availability that is realistic to exploit. Fix as a priority."),
    ("Medium", "Exploitation needs specific conditions or yields limited impact. Fix in the next planned release."),
    ("Low", "Minor weakness that adds to the attack surface. Fix as part of routine maintenance."),
    ("Informational", "Good-practice observation without a direct security impact."),
]


def rgb(hex_: str) -> RGBColor:
    return RGBColor.from_string(hex_)


def shade(cell, fill: str) -> None:
    tcpr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    tcpr.append(shd)


def borders(table, color: str = LINE, inside: bool = True) -> None:
    tblpr = table._tbl.tblPr
    b = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        e = OxmlElement(f"w:{edge}")
        visible = inside or edge not in ("insideH", "insideV")
        e.set(qn("w:val"), "single" if visible else "nil")
        e.set(qn("w:sz"), "4")
        e.set(qn("w:space"), "0")
        e.set(qn("w:color"), color)
        b.append(e)
    tblpr.append(b)


def no_borders(table) -> None:
    tblpr = table._tbl.tblPr
    b = OxmlElement("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        e = OxmlElement(f"w:{edge}")
        e.set(qn("w:val"), "nil")
        b.append(e)
    tblpr.append(b)


def cell_margins(table, top=80, bottom=80, left=120, right=120) -> None:
    tblpr = table._tbl.tblPr
    m = OxmlElement("w:tblCellMar")
    for side, v in (("top", top), ("left", left), ("bottom", bottom), ("right", right)):
        e = OxmlElement(f"w:{side}")
        e.set(qn("w:w"), str(v))
        e.set(qn("w:type"), "dxa")
        m.append(e)
    tblpr.append(m)


def repeat_header(row) -> None:
    trpr = row._tr.get_or_add_trPr()
    h = OxmlElement("w:tblHeader")
    trpr.append(h)


def bottom_rule(paragraph, color: str = ACCENT, size: int = 12) -> None:
    ppr = paragraph._p.get_or_add_pPr()
    pbdr = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), str(size))
    bottom.set(qn("w:space"), "4")
    bottom.set(qn("w:color"), color)
    pbdr.append(bottom)
    ppr.append(pbdr)


def write(cell_or_doc, text: str = "", *, bold=False, size=None, color=None, align=None, style=None, space_after=None, caps=False):
    p = cell_or_doc.add_paragraph(style=style) if style else cell_or_doc.add_paragraph()
    if text:
        r = p.add_run(text)
        r.bold = bold or None
        if size:
            r.font.size = Pt(size)
        if color:
            r.font.color.rgb = rgb(color)
        if caps:
            r.font.all_caps = True
    if align is not None:
        p.alignment = align
    if space_after is not None:
        p.paragraph_format.space_after = Pt(space_after)
    return p


def set_cell(cell, text: str, *, bold=False, color=None, size=None, fill=None, align=None) -> None:
    cell.text = ""
    p = cell.paragraphs[0]
    r = p.add_run(text)
    r.bold = bold or None
    if color:
        r.font.color.rgb = rgb(color)
    if size:
        r.font.size = Pt(size)
    if align is not None:
        p.alignment = align
    p.paragraph_format.space_after = Pt(0)
    if fill:
        shade(cell, fill)


def field(paragraph, instr: str, placeholder: str = "1") -> None:
    for kind, text in (("begin", None), ("instr", instr), ("separate", None), ("text", placeholder), ("end", None)):
        r = OxmlElement("w:r")
        if kind == "instr":
            t = OxmlElement("w:instrText")
            t.set(qn("xml:space"), "preserve")
            t.text = f" {text} "
            r.append(t)
        elif kind == "text":
            t = OxmlElement("w:t")
            t.text = text
            r.append(t)
        else:
            fc = OxmlElement("w:fldChar")
            fc.set(qn("w:fldCharType"), kind)
            if kind == "begin":
                fc.set(qn("w:dirty"), "true")
            r.append(fc)
        paragraph._p.append(r)


def page_break(doc) -> None:
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


def grid_table(doc, header: list[str], row: list[str], widths: list[float], *, bold_cols=()):
    t = doc.add_table(rows=2, cols=len(header))
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    borders(t)
    cell_margins(t)
    for i, h in enumerate(header):
        set_cell(t.rows[0].cells[i], h, bold=True, color=WHITE, fill=NAVY, size=9)
    repeat_header(t.rows[0])
    for i, v in enumerate(row):
        set_cell(t.rows[1].cells[i], v, bold=i in bold_cols, size=9.5)
    for r in t.rows:
        for i, w in enumerate(widths):
            r.cells[i].width = Cm(w)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return t


def styles(doc) -> None:
    st = doc.styles
    normal = st["Normal"]
    normal.font.name = "Calibri"
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), "Calibri")
    normal.font.size = Pt(10.5)
    normal.font.color.rgb = rgb(INK)
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.15
    for name, size, color, before, after in (("Heading 1", 20, NAVY, 0, 10), ("Heading 2", 14, ACCENT, 14, 6), ("Heading 3", 11, NAVY, 10, 4)):
        s = st[name]
        s.font.name = "Calibri"
        for a in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
            s.element.rPr.rFonts.attrib.pop(qn(a), None)
        s.font.size = Pt(size)
        s.font.bold = True
        s.font.italic = False
        s.font.color.rgb = rgb(color)
        s.paragraph_format.space_before = Pt(before)
        s.paragraph_format.space_after = Pt(after)
        s.paragraph_format.keep_with_next = True
    title = st["Title"]
    title.font.name = "Calibri"
    title.font.size = Pt(20)
    title.font.color.rgb = rgb(NAVY)


def cover(doc) -> None:
    band = doc.add_table(rows=1, cols=1)
    no_borders(band)
    cell_margins(band, top=500, bottom=500, left=500, right=500)
    row = band.rows[0]
    row.height = Cm(15.5)
    row.height_rule = WD_ROW_HEIGHT_RULE.AT_LEAST
    c = row.cells[0]
    c.width = Cm(17)
    shade(c, NAVY)
    c.text = ""
    p = c.paragraphs[0]
    r = p.add_run("{{org_short}}")
    r.bold = True
    r.font.size = Pt(14)
    r.font.color.rgb = rgb(WHITE)
    p.paragraph_format.space_after = Pt(150)
    write(c, "Penetration test report", bold=True, size=11, color="8FD3DF", caps=True, space_after=6)
    write(c, "{{report_title}}", bold=True, size=28, color=WHITE, space_after=8)
    write(c, "{{subject}}", size=14, color="C9D3DE", space_after=40)
    write(c, "Prepared by {{team}}, {{organization}}", size=10.5, color="C9D3DE", space_after=0)

    doc.add_paragraph().paragraph_format.space_after = Pt(6)
    meta = doc.add_table(rows=2, cols=3)
    no_borders(meta)
    cell_margins(meta, top=40, bottom=40, left=60, right=60)
    for i, (label, value) in enumerate((("Version", "{{version}}"), ("Date", "{{date_long}}"), ("Classification", "{{classification}}"))):
        set_cell(meta.rows[0].cells[i], label, color=MUTED, size=8.5)
        meta.rows[0].cells[i].paragraphs[0].runs[0].font.all_caps = True
        set_cell(meta.rows[1].cells[i], value, bold=True, color=NAVY, size=12)
    page_break(doc)


def document_control(doc) -> None:
    doc.add_paragraph("Document control", style="Heading 1")
    info = doc.add_table(rows=6, cols=2)
    borders(info)
    cell_margins(info)
    for i, (label, value) in enumerate(
        (
            ("Document title", "{{report_title}}"),
            ("System assessed", "{{subject}}"),
            ("Version", "{{version}}"),
            ("Issue date", "{{date_long}}"),
            ("Classification", "{{classification}}"),
            ("Document owner", "{{owner}}"),
        )
    ):
        set_cell(info.rows[i].cells[0], label, bold=True, fill=PANEL, size=9.5)
        set_cell(info.rows[i].cells[1], value, size=9.5)
        info.rows[i].cells[0].width, info.rows[i].cells[1].width = Cm(5), Cm(12)
    doc.add_paragraph()

    doc.add_paragraph("Revision history", style="Heading 2")
    grid_table(
        doc,
        ["Version", "Date", "Description", "Author", "Approved by"],
        ["{{version}}", "{{date_long}}", "{{report_description}}", "{{author}}", "{{approver}}"],
        [2, 3.2, 4.6, 3.6, 3.6],
    )
    doc.add_paragraph("Distribution list", style="Heading 2")
    grid_table(doc, ["Name", "Department", "Organisation", "Contact"], ["{{d.name}}", "{{d.department}}", "{{d.organization}}", "{{d.contact}}"], [4.5, 4, 4, 4.5])
    doc.add_paragraph("Assessment team", style="Heading 2")
    grid_table(doc, ["Assessor", "Organisation", "Email", "Phone"], ["{{a.name}}", "{{a.organization}}", "{{a.email}}", "{{a.phone}}"], [4.5, 4, 5, 3.5])
    doc.add_paragraph("Reviewer", style="Heading 2")
    grid_table(doc, ["Reviewer", "Organisation", "Email", "Phone"], ["{{rv.name}}", "{{rv.organization}}", "{{rv.email}}", "{{rv.phone}}"], [4.5, 4, 5, 3.5])
    page_break(doc)

    doc.add_paragraph("Contents", style="Title")
    toc = doc.add_paragraph()
    field(toc, 'TOC \\o "1-2" \\h \\z \\u', "Right-click and choose Update Field to build the table of contents.")
    page_break(doc)


def summary(doc) -> None:
    doc.add_paragraph("Executive summary", style="Heading 1")
    doc.add_paragraph("{{rich:executive_summary}}")

    doc.add_paragraph("Results at a glance", style="Heading 2")
    t = doc.add_table(rows=2, cols=6)
    borders(t, color=WHITE)
    cell_margins(t, top=100, bottom=100)
    keys = ["critical", "high", "medium", "low", "info"]
    for i, (label, fill, fg) in enumerate(SEVERITIES):
        set_cell(t.rows[0].cells[i], label, bold=True, color=fg, fill=fill, size=9, align=WD_ALIGN_PARAGRAPH.CENTER)
        set_cell(t.rows[1].cells[i], "{{count.%s}}" % keys[i], bold=True, color=NAVY, fill=PANEL, size=20, align=WD_ALIGN_PARAGRAPH.CENTER)
    set_cell(t.rows[0].cells[5], "Total", bold=True, color=WHITE, fill=NAVY, size=9, align=WD_ALIGN_PARAGRAPH.CENTER)
    set_cell(t.rows[1].cells[5], "{{count.total}}", bold=True, color=WHITE, fill=ACCENT, size=20, align=WD_ALIGN_PARAGRAPH.CENTER)
    doc.add_paragraph()
    doc.add_paragraph("{{#if checklist.total}}")
    write(doc, "Checklist coverage: {{checklist.tested}} of {{checklist.total}} controls tested, "
               "{{checklist.pass}} passed and {{checklist.fail}} failed.", color=MUTED, size=9.5)
    doc.add_paragraph("{{/if}}")

    doc.add_paragraph("Findings overview", style="Heading 2")
    grid_table(
        doc,
        ["#", "Reference", "Finding", "Severity", "CVSS", "Status"],
        ["{{f.index}}", "{{f.ref}}", "{{f.title}}", "{{f.severity}}", "{{f.cvss}}", "{{f.fix_status}}"],
        [1, 2.6, 7.2, 2.4, 1.4, 2.4],
        bold_cols=(3,),
    )
    page_break(doc)


def scope(doc) -> None:
    doc.add_paragraph("Scope and approach", style="Heading 1")
    doc.add_paragraph("{{#if scope}}")
    doc.add_paragraph("In scope", style="Heading 2")
    doc.add_paragraph("{{rich:scope}}")
    doc.add_paragraph("{{/if}}")
    doc.add_paragraph("{{#if out_of_scope}}")
    doc.add_paragraph("Out of scope", style="Heading 2")
    doc.add_paragraph("{{rich:out_of_scope}}")
    doc.add_paragraph("{{/if}}")
    doc.add_paragraph("{{#if methodology}}")
    doc.add_paragraph("Methodology", style="Heading 2")
    doc.add_paragraph("{{rich:methodology}}")
    doc.add_paragraph("{{/if}}")

    doc.add_paragraph("Risk rating", style="Heading 2")
    doc.add_paragraph(
        "Each finding is rated on its likely impact and how easily it can be exploited. "
        "Where a CVSS 3.1 vector was recorded, its base score is shown with the finding."
    )
    t = doc.add_table(rows=len(RATINGS), cols=2)
    borders(t)
    cell_margins(t)
    for i, ((label, text), (_, fill, fg)) in enumerate(zip(RATINGS, SEVERITIES)):
        set_cell(t.rows[i].cells[0], label, bold=True, color=fg, fill=fill, size=9.5)
        set_cell(t.rows[i].cells[1], text, size=9.5)
        t.rows[i].cells[0].width, t.rows[i].cells[1].width = Cm(3.2), Cm(13.8)
    doc.add_paragraph()

    doc.add_paragraph("OWASP Top 10:2025 compliance", style="Heading 2")
    doc.add_paragraph(
        "A category is Not Compliant while it has an unresolved finding or a failed checklist control."
    )
    t = doc.add_table(rows=len(OWASP_2025) + 1, cols=3)
    borders(t)
    cell_margins(t)
    for i, h in enumerate(("ID", "Category", "Result")):
        set_cell(t.rows[0].cells[i], h, bold=True, color=WHITE, fill=NAVY, size=9)
    repeat_header(t.rows[0])
    for i, (oid, name) in enumerate(OWASP_2025, 1):
        set_cell(t.rows[i].cells[0], oid, bold=True, size=9.5)
        set_cell(t.rows[i].cells[1], name, size=9.5)
        set_cell(t.rows[i].cells[2], "{{owasp.%s}}" % oid, bold=True, size=9.5, color=WHITE)
    for r in t.rows:
        r.cells[0].width, r.cells[1].width, r.cells[2].width = Cm(1.6), Cm(10.4), Cm(5)
    page_break(doc)


def findings(doc) -> None:
    doc.add_paragraph("Detailed findings", style="Heading 1")
    doc.add_paragraph("{{#findings}}")
    h = doc.add_paragraph("{{f.ref}} \u2013 {{f.title}}", style="Heading 2")
    bottom_rule(h, LINE, 6)

    card = doc.add_table(rows=3, cols=4)
    borders(card)
    cell_margins(card)
    rows = (
        ("Severity", "{{f.severity}}", "CVSS 3.1", "{{f.cvss}}"),
        ("Status", "{{f.fix_status}}", "Ease of exploitation", "{{f.exploitability}}"),
        ("Category", "{{f.category}}", "Due date", "{{f.due_date}}"),
    )
    for r, values in enumerate(rows):
        for c, v in enumerate(values):
            label = c % 2 == 0
            set_cell(card.rows[r].cells[c], v, bold=label or c == 1 and r < 2, fill=PANEL if label else None, size=9.5)
        for c, w in enumerate((3, 5.5, 3.6, 4.9)):
            card.rows[r].cells[c].width = Cm(w)
    doc.add_paragraph()

    doc.add_paragraph("Affected assets", style="Heading 3")
    grid_table(doc, ["System", "Location"], ["{{asset.system}}", "{{asset.url}}"], [6, 11])
    for title, key in (("Description", "description"), ("Impact", "impact"), ("Steps to reproduce", "steps")):
        doc.add_paragraph(title, style="Heading 3")
        doc.add_paragraph("{{rich:f.%s}}" % key)
    doc.add_paragraph("{{#if f.evidence}}")
    doc.add_paragraph("Evidence", style="Heading 3")
    doc.add_paragraph("{{evidence:f.evidence}}")
    doc.add_paragraph("{{/if}}")
    doc.add_paragraph("{{#each f.retests as rt}}")
    doc.add_paragraph("{{rt.heading}}", style="Heading 3")
    doc.add_paragraph("{{rich:rt.poc}}")
    doc.add_paragraph("{{evidence:rt.evidence}}")
    doc.add_paragraph("{{/each}}")
    doc.add_paragraph("Recommendation", style="Heading 3")
    doc.add_paragraph("{{rich:f.recommendation}}")
    doc.add_paragraph("{{#if f.references}}")
    doc.add_paragraph("References", style="Heading 3")
    doc.add_paragraph("{{list:f.references}}")
    doc.add_paragraph("{{/if}}")
    doc.add_paragraph("{{#if f.justification}}")
    note = doc.add_paragraph()
    r = note.add_run("Note: ")
    r.bold = True
    note.add_run("{{f.justification}}")
    doc.add_paragraph("{{/if}}")
    page_break(doc)
    doc.add_paragraph("{{/findings}}")


def closing(doc) -> None:
    doc.add_paragraph("{{#if conclusion}}")
    doc.add_paragraph("Conclusion", style="Heading 1")
    doc.add_paragraph("{{rich:conclusion}}")
    doc.add_paragraph("{{/if}}")
    doc.add_paragraph("Disclaimer", style="Heading 1")
    doc.add_paragraph(
        "This assessment covered the systems and time frame agreed for the engagement and reflects their state at the time of "
        "testing. It cannot guarantee that no other weaknesses exist, and later changes to the systems may introduce new ones. "
        "The report is confidential and intended only for the people on the distribution list."
    )


def clear_style_tabs(paragraph) -> None:
    # the default Header/Footer styles carry centre (4680) and right (9360) tab stops that would catch our tabs first
    for pos in (4680, 9360):
        paragraph.paragraph_format.tab_stops.add_tab_stop(Twips(pos), WD_TAB_ALIGNMENT.CLEAR)


def header_footer(doc) -> None:
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21), Cm(29.7)
    sec.left_margin = sec.right_margin = Cm(2)
    sec.top_margin, sec.bottom_margin = Cm(2.2), Cm(2)
    sec.different_first_page_header_footer = True
    right = Cm(17)

    hp = sec.header.paragraphs[0]
    clear_style_tabs(hp)
    hp.paragraph_format.tab_stops.add_tab_stop(right, WD_TAB_ALIGNMENT.RIGHT)
    for text, bold in (("{{org_short}}", True), ("  |  {{report_title}}", False), ("\t{{classification}}", True)):
        r = hp.add_run(text)
        r.bold = bold or None
        r.font.size = Pt(8.5)
        r.font.color.rgb = rgb(MUTED if not bold else NAVY)
    bottom_rule(hp, LINE, 4)

    fp = sec.footer.paragraphs[0]
    clear_style_tabs(fp)
    fp.paragraph_format.tab_stops.add_tab_stop(right, WD_TAB_ALIGNMENT.RIGHT)
    r = fp.add_run("Version {{version}}, {{date_long}}\tPage ")
    r.font.size = Pt(8.5)
    r.font.color.rgb = rgb(MUTED)
    field(fp, "PAGE", "1")
    r = fp.add_run(" of ")
    r.font.size = Pt(8.5)
    r.font.color.rgb = rgb(MUTED)
    field(fp, "NUMPAGES", "1")
    for run in fp.runs:
        run.font.size = Pt(8.5)


def build() -> Document:
    doc = Document()
    styles(doc)
    header_footer(doc)
    first = doc.paragraphs[0] if doc.paragraphs else None
    if first is not None and not first.text:
        first._p.getparent().remove(first._p)
    cover(doc)
    document_control(doc)
    summary(doc)
    scope(doc)
    findings(doc)
    closing(doc)
    settings = doc.settings.element
    upd = OxmlElement("w:updateFields")
    upd.set(qn("w:val"), "true")
    settings.append(upd)
    cp = doc.core_properties
    cp.author = cp.last_modified_by = "PenRep"
    cp.title, cp.subject, cp.comments, cp.keywords = "{{report_title}}", "{{subject}}", "", ""
    cp.revision = 1
    return doc


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "app" / "reporting" / "templates" / "standard.docx"
    build().save(out)
    print(f"Wrote {out}")
