"""Authoring help for custom Word report templates: placeholder catalogue, sample data and a linter.

The catalogue mirrors build_context() in docx_template.py; tests/test_units.py fails when the two drift apart.
Used by the MCP tools get_report_template_guide / validate_report_template / upload_report_template.
"""
import base64
import io
import re
import zipfile

from lxml import etree

from .docx_template import BLOCK_ALIASES, PH, REPEAT_START, SECTION_START, W14, _ptext, build_context, is_engine_template

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
MAX_TEMPLATE_BYTES = 10 * 1024 * 1024

SYNTAX = [
    "{{key}} or {{a.b}}: inline value. It keeps the formatting of the run it starts in, so style the placeholder "
    "text itself (font, colour, bold). Word may split a placeholder across runs; that is handled.",
    "{{rich:key}}: alone in its own paragraph. Multi-line text with light markup (paragraphs, '- ' bullets, "
    "'1. ' numbered lists, ``` code blocks ```, **bold**, `code`). The paragraph is the style prototype.",
    "{{list:key}}: alone in its own paragraph. One paragraph per item; URLs and 'Title – URL' become hyperlinks.",
    "{{evidence:key}}: alone in its own paragraph. Screenshots scaled to the page width, with captions.",
    "{{#findings}} ... {{/findings}}: both markers are top-level body paragraphs of their own (not in a table, "
    "text box, header or footer). Everything between them is repeated per finding, available as `f`. "
    "A page break inside the block separates findings; it is removed after the last one. Without findings the "
    "block becomes 'No security findings were identified during this assessment.'",
    "{{#each list as x}} ... {{/each}}: markers are paragraphs of their own and siblings (same body or same "
    "table cell). Repeats the content for every item of `list`, available as `x` (e.g. {{#each f.retests as rt}}).",
    "{{#if key}} ... {{/if}}: markers are sibling paragraphs of their own. The content is kept only when `key` "
    "is non-empty / true (e.g. {{#if f.references}}). Blocks can be nested.",
    "Table rows repeat automatically: a row whose text references a list (f, a, d, rv, or inside a finding "
    "asset) is cloned once per item. An empty list leaves one blank row. Keep the header row separate.",
    "Check boxes: insert a check box content control (Developer tab) and set its Tag to a true/false key, "
    "e.g. f.resolved / f.not_resolved. It is ticked when the key is true; a ticked box in a status cell also "
    "colours that cell (green for resolved, red for not resolved).",
    "Placeholders work in the body, tables, headers and footers. {{#findings}} only works in the body.",
    "Unknown placeholders are left in the report as typed so typos stay visible; unknown fields of a known "
    "object (e.g. {{f.severty}}) render empty, so always run validate_report_template.",
]

AUTOMATIC = [
    "Cells holding a severity ({{f.severity}}) are filled Critical C00000, High FF0000, Medium FFC000, "
    "Low FFFF00, Informational BDD6EE.",
    "Cells holding {{f.fix_status}} are filled Fixed 00B050, Risk Accepted FFC000, Not Fixed C00000.",
    "Cells holding {{owasp.A01}} ... {{owasp.A10}} are filled Compliant 00B050, Not Compliant C00000.",
    "In those filled cells the text colour is set to white or near-black, whichever is readable.",
    "Existing Word charts (bar/column/pie in the template) get the severity counts as their data.",
    "Fields (TOC, PAGE, NUMPAGES) are kept; add <w:updateFields> or ask readers to press F9 to refresh the TOC.",
    "Document properties: title = report_title, subject = subject, company = organization.",
    "Leaving one paragraph with {{content}} and no other engine placeholder makes a legacy 'branding shell': "
    "PenRep then inserts its generic report there instead of using this syntax.",
]

WORKFLOW = [
    "1. get_report_template_guide (this) for the syntax and every placeholder; pass project_id to see real values.",
    "2. Pick the starting point (see starting_points): the user's own .docx (a blank branded template or a past "
    "filled report), the uploaded template (get_report_template(which='current'), admins) or the built-in one "
    "(get_report_template(which='builtin')).",
    "3. Outline the document first (every body paragraph and table in order, with style and text, plus headers and "
    "footers) and map each section to placeholders with section_map before changing anything.",
    "4. Edit the .docx with python-docx (python_docx_recipe) or, if you cannot run code, give the user exact "
    "per-section instructions to type in Word. Keep the client's styles, fonts, logo, headers, footers and wording; "
    "only replace data with placeholders. Put each block marker in its own paragraph.",
    "5. validate_report_template with the base64 .docx, a project_id that has findings and retests, and "
    "forbidden_text (the source report's client/system names, project code, hosts, finding titles). Fix every "
    "error and warning and repeat until ok is true. Check rendered_summary (every finding heading appears once).",
    "6. Give the user the template and, with return_rendered=true, a rendered sample to review in Word.",
    "7. Only after the user confirms: upload_report_template (admin, read-write token). The template is then used "
    "for every Word and PDF report. Admins can remove it again in Settings > Word report template.",
]

STARTING_POINTS = [
    "A past FILLED report from the client (most common: 'make our reports look like this'): convert it, following "
    "convert_filled_report. The result must contain no data from that report.",
    "A blank or branded .docx (cover, logo, styles, maybe headings): add the sections the user wants, using "
    "minimal_example and section_map, in the document's own styles.",
    "Small changes to the current layout: get_report_template(which='current') (admins) or which='builtin', then "
    "change only what was asked.",
]

CONVERT_FILLED_REPORT = [
    "1. Outline: list body elements in order (index, paragraph or table, style, first 80 characters; tables with "
    "their first two rows), then headers and footers. Name the sections (cover, document control, distribution, "
    "team, executive summary, scope, methodology, summary counts/chart, findings overview, OWASP table, findings, "
    "conclusion, appendices).",
    "2. Cover, headers and footers: replace values in place with scalars ({{report_title}}, {{subject}}, "
    "{{organization}}, {{date_long}}, {{classification}}, {{version}}); keep logos and layout.",
    "3. Document control / version history: keep the header row and ONE data row: {{version}} | {{date}} | "
    "{{author}} | {{report_description}}. Distribution list: one row with {{d.name}} | {{d.department}} | ...; "
    "team: one row with {{a.name}} | {{a.organization}} | ...; reviewer: one row with {{rv.name}}.",
    "4. Narrative sections (executive summary, scope, methodology, conclusion): keep the heading, replace the "
    "section's body with ONE paragraph {{rich:executive_summary}} (etc.) in the section's body style, and delete "
    "the other paragraphs of that section. Keep static text that is the same in every report (e.g. a generic "
    "methodology or disclaimer) only if the user wants it fixed.",
    "5. Numbers: severity count tables use {{count.critical}} ... {{count.total}}; existing Word charts are "
    "filled automatically; OWASP tables use {{owasp.A01}} ... {{owasp.A10}}.",
    "6. Findings overview table: keep the header row and ONE data row ({{f.index}} | {{f.ref}} | {{f.title}} | "
    "{{f.severity}} | {{f.fix_status}} ...); delete the other data rows.",
    "7. Finding sections: keep the FIRST finding's section as the prototype and delete every other finding "
    "section. In the prototype, replace each value with f.* ({{f.ref}} – {{f.title}} heading, severity/CVSS/"
    "status cells, {{rich:f.description}}, {{rich:f.impact}}, {{rich:f.steps}}, {{rich:f.recommendation}}, "
    "{{list:f.references}}); affected assets table: header + ONE row {{asset.system}} | {{asset.url}}; replace "
    "screenshots with a paragraph {{evidence:f.evidence}} (wrap in {{#if f.evidence}} ... {{/if}} with its caption "
    "heading); retest/PoC sections become {{#each f.retests as rt}} ... {{/each}}. Put a paragraph {{#findings}} "
    "right before the prototype and {{/findings}} right after it, both top-level body paragraphs.",
    "8. Delete leftovers: every name, host, URL, date, number, screenshot and sentence that came from the old "
    "report. Pass them as forbidden_text to validate_report_template, which fails while any remain.",
    "9. Keep the table of contents field as is (Word refreshes it with F9); do not type page numbers.",
]

PYTHON_DOCX_RECIPE = """\
from copy import deepcopy
from docx import Document
from docx.table import Table
from docx.text.paragraph import Paragraph
from docx.text.run import Run

doc = Document("source.docx")
body = doc.element.body

def outline():
    for i, el in enumerate(body.iterchildren()):
        if el.tag.endswith('}p'):
            p = Paragraph(el, doc); print(i, 'P', p.style.name, repr(p.text[:80]))
        elif el.tag.endswith('}tbl'):
            t = Table(el, doc); print(i, 'T', [[c.text[:25] for c in r.cells] for r in t.rows[:2]])

def set_text(p, text):
    # replace a paragraph's text, keeping the formatting of its first text run (also finds runs inside
    # hyperlinks and tracked changes, which p.runs skips); images in other runs are kept
    runs = p._p.xpath('.//w:r[w:t]')
    if not runs:
        p.add_run(text); return
    Run(runs[0], p).text = text
    for r in runs[1:]:
        if not r.xpath('.//w:drawing'):
            r.getparent().remove(r)

def add_paragraph_after(p, text):
    # new paragraph with p's style and run formatting (e.g. a block marker after a section)
    new = deepcopy(p._p)
    for el in new.xpath('./w:pPr/w:sectPr | .//w:bookmarkStart | .//w:bookmarkEnd | .//w:drawing/..'):
        el.getparent().remove(el)  # never duplicate section breaks, bookmarks or images
    p._p.addnext(new)
    para = Paragraph(new, p._parent); set_text(para, text); return para

def delete(el):
    # el: a Paragraph, a Table or a table row (table.rows[i]). Never delete a paragraph holding
    # w:pPr/w:sectPr (a section break with its own page setup, headers and footers): clear its text instead.
    x = el._element; x.getparent().remove(x)

def keep_one_data_row(table, header_rows=1):
    for row in list(table.rows)[header_rows + 1:]:
        delete(row)

# headers/footers: for s in doc.sections: s.header, s.footer, s.first_page_header, s.even_page_header ... .paragraphs/.tables
doc.save("template.docx")"""

NO_CODE_FALLBACK = (
    "If you cannot run code, do not try to produce the .docx yourself. Give the user a numbered, per-section list "
    "of exactly what to type in Word (placeholder text, which rows to delete, where the {{#findings}} and "
    "{{/findings}} paragraphs go), then validate the file they send back."
)

SECTION_MAP = [
    {"section": "Cover page", "placeholders": "{{report_title}}, {{subject}}, {{organization}}, {{date_long}}, {{classification}}, {{version}}"},
    {"section": "Header / footer", "placeholders": "{{classification}}, {{report_title}}, {{org_short}} (PAGE fields stay)"},
    {"section": "Document control / version history", "placeholders": "one row: {{version}} | {{date}} | {{author}} | {{report_description}}; owner {{owner}}, approver {{approver}}"},
    {"section": "Distribution list", "placeholders": "one row: {{d.name}} | {{d.department}} | {{d.organization}} | {{d.contact}}"},
    {"section": "Assessment team / reviewer", "placeholders": "one row: {{a.name}} | {{a.organization}} | {{a.email}}; reviewer row {{rv.name}}"},
    {"section": "Executive summary", "placeholders": "{{rich:executive_summary}}"},
    {"section": "Scope / out of scope", "placeholders": "{{rich:scope}}, {{rich:out_of_scope}}; dates {{project.start_date}} – {{project.end_date}}"},
    {"section": "Methodology", "placeholders": "{{rich:methodology}} (or keep the static text)"},
    {"section": "Summary of findings by severity", "placeholders": "{{count.critical}} {{count.high}} {{count.medium}} {{count.low}} {{count.info}} {{count.total}}; existing charts update automatically"},
    {"section": "Findings overview table", "placeholders": "one row: {{f.index}} | {{f.ref}} | {{f.title}} | {{f.severity}} | {{f.cvss}} | {{f.fix_status}}"},
    {"section": "OWASP Top 10 compliance table", "placeholders": "{{owasp.A01}} ... {{owasp.A10}}"},
    {"section": "Checklist summary", "placeholders": "{{checklist.pass}} {{checklist.fail}} {{checklist.na}} {{checklist.not_tested}} {{checklist.total}}"},
    {"section": "Finding details (one block)", "placeholders": "{{#findings}} ... {{f.ref}} {{f.title}} {{f.severity}} {{f.cvss}} {{f.cvss_vector}} {{f.category}} {{f.exploitability}} {{f.status}} {{f.due_date}}, {{rich:f.description}} {{rich:f.impact}} {{rich:f.steps}} {{rich:f.recommendation}} {{list:f.references}} {{evidence:f.evidence}} ... {{/findings}}"},
    {"section": "Affected assets (inside a finding)", "placeholders": "one row: {{asset.system}} | {{asset.url}}"},
    {"section": "Retest / PoC (inside a finding)", "placeholders": "{{#each f.retests as rt}} {{rt.heading}} {{rt.date}} {{rt.result}} {{rt.tester}} {{rich:rt.poc}} {{evidence:rt.evidence}} {{/each}}"},
    {"section": "Conclusion", "placeholders": "{{rich:conclusion}}"},
]

DONE_CHECKLIST = [
    "validate_report_template returns ok=true with a real project_id (findings and retests) and the source report's "
    "forbidden_text; no warnings left unexplained.",
    "rendered_summary shows the expected top-level headings, and every finding heading exactly once.",
    "Exactly one {{#findings}} block and one data row per repeating table; no hard-coded severity/status colours.",
    "The client's styles, cover, logo, headers and footers are unchanged apart from placeholders.",
    "The user reviewed the rendered sample and confirmed before upload_report_template.",
]

FINDING_FIELDS = {
    "index": "Position in the report (1, 2, 3 ...), ordered by severity.",
    "ref": "Finding reference, e.g. WEB-003.",
    "title": "Finding title.",
    "severity": "Critical, High, Medium, Low or Informational (cell gets the severity colour).",
    "risk_rating": "Same as severity, for templates that call it risk rating.",
    "cvss": "CVSS 3.1 base score, e.g. 8.1 (empty when no vector).",
    "cvss_vector": "CVSS vector string.",
    "category": "Category as entered, e.g. 'A01:2025 – Broken Access Control'.",
    "owasp": "OWASP Top 10:2025 id the finding maps to (A01..A10), or empty.",
    "status": "Workflow status label: Open, In Remediation, Pending Verification, Closed, Risk Accepted.",
    "fix_status": "Fixed, Risk Accepted or Not Fixed (cell gets the status colour).",
    "exploitability": "Ease of exploitation text (Easy / Moderate / Complex ...), N/A when unknown.",
    "description": "Rich text: use {{rich:f.description}}.",
    "impact": "Rich text: use {{rich:f.impact}}.",
    "steps": "Steps to reproduce, rich text: use {{rich:f.steps}}.",
    "recommendation": "Rich text: use {{rich:f.recommendation}}.",
    "references": "List of reference strings/URLs: use {{list:f.references}}.",
    "evidence": "Finding evidence screenshots: use {{evidence:f.evidence}}.",
    "asset": "List of affected assets ({system, url}). Inside a finding use a table row with {{asset.system}} {{asset.url}}.",
    "asset_type": "Asset type label, e.g. Web, API, Mobile (Android APK).",
    "retests": "List of retest proof-of-concept sections, oldest first: {{#each f.retests as rt}}.",
    "due_date": "Remediation due date (YYYY-MM-DD) or empty.",
    "justification": "Why a finding stays open (risk accepted, or the last retest notes), else empty.",
    "resolved": "true when the finding is closed (check box tag).",
    "not_resolved": "true while the finding is not closed (check box tag).",
    "is_finding": "Always true (check box tag for 'finding' vs 'observation' layouts).",
    "non_finding": "Always false.",
    "applicable": "Always true.",
    "not_applicable": "Always false.",
}
RETEST_FIELDS = {
    "heading": "Section heading, e.g. 'PoC Fixed' or 'PoC Not Fixed (2026-05-01)' when there are several.",
    "date": "Retest date (YYYY-MM-DD).",
    "result": "Fixed, Not Fixed or Partially Fixed.",
    "tester": "Name of the person who retested.",
    "poc": "Retest proof of concept, rich text: {{rich:rt.poc}}.",
    "notes": "Retest notes.",
    "evidence": "Retest screenshots: {{evidence:rt.evidence}}.",
}
ASSET_FIELDS = {"system": "System / application name.", "url": "URL, host, IP or 'METHOD /path'."}
PERSON_FIELDS = {
    "name": "Full name.", "organization": "Organisation.", "email": "Email.", "phone": "Phone.", "employee_id": "Employee id.",
}
DISTRIBUTION_FIELDS = {"name": "Name.", "department": "Department.", "organization": "Organisation.", "contact": "Contact details."}
PROJECT_FIELDS = {
    "name": "Project name.", "code": "Project code (prefix of finding references).", "business_unit": "Business unit.",
    "type": "Project type label, e.g. Web Application.", "project_type": "Project type id, e.g. web.",
    "start_date": "Start date.", "end_date": "End date.", "version": "Report version.", "description": "Project description.",
    "scope": "Scope (rich text).", "out_of_scope": "Out of scope (rich text).", "methodology": "Methodology (rich text).",
    "executive_summary": "Executive summary (rich text).", "conclusion": "Conclusion (rich text).",
    "project_manager": "Project manager name.", "leads": "Lead tester names (comma-separated inline).",
    "testers": "Lead and tester names (comma-separated inline).", "report_title": "Custom report title, or empty.",
    "report_description": "Report description, or empty.", "distribution_list": "Same list as d.",
    "reviewer": "Reviewer person, e.g. {{project.reviewer.name}}.", "project_manager_person": "Project manager person.",
    "assessors": "Same list as a.",
}
COUNT_FIELDS = {k: f"Number of {k} findings in the report." for k in ("critical", "high", "medium", "low", "info")}
COUNT_FIELDS["total"] = "Total number of findings in the report."
CHECKLIST_FIELDS = {
    "pass": "Checklist controls passed.", "fail": "Controls failed.", "na": "Controls not applicable.",
    "not_tested": "Controls not tested.", "total": "All controls of the project's checklists (0 = no checklist).",
    "tested": "Controls with a result.",
}
OWASP_FIELDS = {"A%02d" % n: "Compliant or Not Compliant (cell gets the colour)." for n in range(1, 11)}

SCALARS = {
    "report_title": "Report title: the project's custom title, else '<project> <type> Pen Testing Report'.",
    "subject": "Project / system name.",
    "team": "Security team name (Settings).",
    "organization": "Organisation name (Settings).",
    "org_short": "Organisation short name or acronym (Settings).",
    "classification": "Report classification, e.g. CONFIDENTIAL (Settings).",
    "version": "Report version, default 1.0.",
    "date": "Report generation date, YYYY-MM-DD.",
    "date_long": "Report generation date, e.g. 15 December 2026.",
    "owner": "Document owner (the team name).",
    "author": "Full name of the user who generated the report.",
    "approver": "Reviewer (or project manager) name.",
    "report_description": "Revision description, default 'Proactive Report'.",
    "executive_summary": "Rich text: {{rich:executive_summary}}.",
    "scope": "Rich text: {{rich:scope}}.",
    "out_of_scope": "Rich text: {{rich:out_of_scope}}.",
    "methodology": "Rich text: {{rich:methodology}}.",
    "conclusion": "Rich text: {{rich:conclusion}}.",
}
# key -> (description, item type of the list or object fields)
OBJECTS = {
    "f": ("Findings list: table rows with {{f.x}} repeat per finding; inside {{#findings}} it is the current finding.", FINDING_FIELDS),
    "findings": ("Findings list for {{#findings}} ... {{/findings}}.", FINDING_FIELDS),
    "a": ("Assessment team (leads, then testers): table row with {{a.name}} etc.", PERSON_FIELDS),
    "rv": ("Reviewer (zero or one person): table row with {{rv.name}} etc.", PERSON_FIELDS),
    "d": ("Distribution list: table row with {{d.name}} etc.", DISTRIBUTION_FIELDS),
    "count": ("Finding counts by severity.", COUNT_FIELDS),
    "checklist": ("Checklist results summary.", CHECKLIST_FIELDS),
    "owasp": ("OWASP Top 10:2025 compliance per category.", OWASP_FIELDS),
    "project": ("Raw project fields.", PROJECT_FIELDS),
}
# lists reachable with {{#each}} / row repeat and the fields of their items
LIST_ITEMS = {
    "findings": FINDING_FIELDS, "f": FINDING_FIELDS, "a": PERSON_FIELDS, "rv": PERSON_FIELDS, "d": DISTRIBUTION_FIELDS,
    "f.retests": RETEST_FIELDS, "f.asset": ASSET_FIELDS, "f.references": None, "f.evidence": None,
    "project.assessors": PERSON_FIELDS, "project.distribution_list": DISTRIBUTION_FIELDS,
    "project.leads": None, "project.testers": None,
}
# inside {{#findings}} the current finding's lists are also available by their own name (row repeat)
FINDING_LISTS = {"asset": ASSET_FIELDS, "retests": RETEST_FIELDS, "references": None, "evidence": None}

_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
)


def sample_report_data() -> dict:
    """Realistic report data for validating a template without touching a real project."""
    person = {"name": "Sara Ahmed", "organization": "Example Corp", "email": "sara@example.com", "phone": "+1 555 0100", "employee_id": "E-1001"}
    shot = {"kind": "image", "caption": "Response returns another customer's account", "data": _PNG, "width": 800, "height": 400}
    findings = [
        {
            "ref": "WEB-001", "title": "Broken object level authorisation on /api/accounts/{id}", "severity": "critical",
            "severity_label": "Critical", "cvss_score": 9.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            "status": "Closed", "status_code": "closed", "exploitability": "Easy, any logged-in user can change the id.",
            "category": "A01:2025 – Broken Access Control", "asset_type_label": "Web",
            "affected_assets": ["Customer Portal | https://portal.example.com/api/accounts/{id}"],
            "description": "The API returns any account when its id is changed.\n\n- No ownership check\n- Sequential ids",
            "impact": "An attacker can read and modify **every customer's** account.",
            "steps_to_reproduce": "1. Log in as user A.\n2. Request `GET /api/accounts/1002`.\n```\nGET /api/accounts/1002 HTTP/1.1\n```",
            "recommendation": "Check that the account belongs to the session user on every request.",
            "references": ["OWASP API1:2023 – https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"],
            "due_date": "2026-01-15", "evidence": [shot],
            "retests": [{"result_code": "fixed", "notes": ""}],
            "poc_sections": [{"heading": "PoC Fixed", "date": "2026-01-10", "result": "Fixed", "tester": "Sara Ahmed",
                              "poc": "The request now returns **403 Forbidden**.", "notes": "", "evidence": [shot]}],
        },
        {
            "ref": "WEB-002", "title": "Session cookie without Secure flag", "severity": "low", "severity_label": "Low",
            "cvss_score": None, "cvss_vector": "", "status": "Open", "status_code": "open", "exploitability": "",
            "category": "A02:2025 – Security Misconfiguration", "asset_type_label": "Web",
            "affected_assets": ["https://portal.example.com"], "description": "The session cookie lacks the Secure flag.",
            "impact": "The cookie may be sent over plain HTTP.", "steps_to_reproduce": "1. Inspect the Set-Cookie header.",
            "recommendation": "- Set the Secure flag\n- Set HttpOnly and SameSite", "references": [], "due_date": "",
            "evidence": [], "retests": [], "poc_sections": [],
        },
    ]
    return {
        "settings": {"organization_name": "Example Corp", "organization_short": "EXC", "team_name": "Offensive Security Team",
                     "report_classification": "CONFIDENTIAL"},
        "generated": "2026-01-20", "generated_by": "Sara Ahmed", "template_bytes": None,
        "project": {
            "name": "Customer Portal", "code": "WEB", "business_unit": "Retail", "type": "Web Application", "project_type": "web",
            "start_date": "2026-01-05", "end_date": "2026-01-12", "version": "1.0", "description": "Annual portal test.",
            "scope": "- https://portal.example.com\n- https://portal.example.com/api", "out_of_scope": "Denial of service testing.",
            "methodology": "OWASP WSTG with manual testing.", "executive_summary": "The portal has **one critical** issue, now fixed.",
            "conclusion": "One low finding remains open.", "project_manager": "Omar Khan", "leads": ["Sara Ahmed"],
            "testers": ["Sara Ahmed", "Ali Hassan"], "report_title": "", "report_description": "",
            "distribution_list": [{"name": "Lina Saleh", "department": "IT", "organization": "Example Corp", "contact": "lina@example.com"}],
            "reviewer": {**person, "name": "Omar Khan"}, "project_manager_person": {**person, "name": "Omar Khan"},
            "assessors": [person, {**person, "name": "Ali Hassan", "email": "ali@example.com"}],
        },
        "counts": {"critical": 1, "high": 0, "medium": 0, "low": 1, "info": 0},
        "findings": findings,
        "controls": [
            {"category": "A01:2025 – Broken Access Control", "title": "Object ownership", "status": "fail", "resolved": True},
            {"category": "A05:2025 – Injection", "title": "SQL injection", "status": "pass", "resolved": False},
            {"category": "A02:2025 – Security Misconfiguration", "title": "Cookie flags", "status": "not_tested", "resolved": False},
        ],
    }


def _example(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (list, tuple)):
        return f"<list of {len(value)}>"
    if isinstance(value, dict):
        return None
    text = str(value)
    return text if len(text) <= 120 else text[:117] + "..."


def guide(ctx: dict) -> dict:
    """The authoring guide, with example values taken from a build_context() result."""
    first = ctx["f"][0] if ctx["f"] else {}
    retest = next((r for f in ctx["f"] for r in f["retests"]), {})

    def fields(prefix: str, spec: dict, values: dict) -> list:
        return [{"key": f"{prefix}.{k}", "description": d, "example": _example(values.get(k, ""))} for k, d in spec.items()]

    return {
        "workflow": WORKFLOW,
        "starting_points": STARTING_POINTS,
        "convert_filled_report": CONVERT_FILLED_REPORT,
        "section_map": SECTION_MAP,
        "python_docx_recipe": PYTHON_DOCX_RECIPE,
        "no_code_fallback": NO_CODE_FALLBACK,
        "done_checklist": DONE_CHECKLIST,
        "syntax": SYNTAX,
        "automatic_formatting": AUTOMATIC,
        "placeholders": {
            "document": [{"key": k, "description": d, "example": _example(ctx.get(k, ""))} for k, d in SCALARS.items()],
            "lists_and_objects": [{"key": k, "description": d} for k, (d, _) in OBJECTS.items()],
            "finding (f.*)": fields("f", FINDING_FIELDS, first),
            "retest (inside {{#each f.retests as rt}})": fields("rt", RETEST_FIELDS, retest),
            "affected asset (table row inside {{#findings}})": fields("asset", ASSET_FIELDS, (first.get("asset") or [{}])[0]),
            "person (a.*, rv.*)": fields("a", PERSON_FIELDS, (ctx["a"] or [{}])[0]),
            "distribution (d.*)": fields("d", DISTRIBUTION_FIELDS, (ctx["d"] or [{}])[0]),
            "counts": fields("count", COUNT_FIELDS, ctx["count"]),
            "checklist": fields("checklist", CHECKLIST_FIELDS, ctx["checklist"]),
            "owasp": fields("owasp", OWASP_FIELDS, ctx["owasp"]),
            "project": fields("project", PROJECT_FIELDS, ctx["project"]),
        },
        "minimal_example": [
            "Cover: {{report_title}} / {{subject}} / {{date_long}} / {{classification}}",
            "Summary table header row: Critical | High | Medium | Low | Total; next row: {{count.critical}} | ... | {{count.total}}",
            "Overview table: header row, then ONE row: {{f.ref}} | {{f.title}} | {{f.severity}} | {{f.fix_status}}",
            "{{#findings}}",
            "Heading 2: {{f.ref}} – {{f.title}}",
            "Table: Severity | {{f.severity}} ; CVSS | {{f.cvss}}",
            "Table with a header row and ONE row: {{asset.system}} | {{asset.url}}",
            "{{rich:f.description}}",
            "{{#if f.evidence}}", "{{evidence:f.evidence}}", "{{/if}}",
            "{{#each f.retests as rt}}", "Heading 3: {{rt.heading}}", "{{rich:rt.poc}}", "{{evidence:rt.evidence}}", "{{/each}}",
            "{{rich:f.recommendation}}",
            "(page break)",
            "{{/findings}}",
        ],
    }


# ---------------------------------------------------------------- linter
def _parts(z: zipfile.ZipFile) -> list[str]:
    return ["word/document.xml"] + sorted(
        n for n in z.namelist() if re.match(r"^word/(header|footer)\d*\.xml$", n)
    )


def _snippet(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= 80 else text[:77] + "..."


_UNKNOWN = object()


def _field_spec(head: str, scope: dict):
    """Fields allowed after `head.` (dict), None for scalars/lists without fields, or _UNKNOWN."""
    if head in scope:
        return scope[head]
    if head in OBJECTS:
        return OBJECTS[head][1]
    if head in SCALARS:
        return None
    return _UNKNOWN


def _check_key(key: str, scope: dict, where: str, errors: list, warnings: list) -> None:
    parts = key.split(".")
    spec = _field_spec(parts[0], scope)
    if spec is _UNKNOWN:
        errors.append(f"Unknown placeholder {{{{{key}}}}} {where}: it will stay in the report as typed.")
        return
    if len(parts) == 1:
        return
    if spec is None:
        warnings.append(f"{{{{{key}}}}} {where}: '{parts[0]}' has no fields, so it renders empty.")
        return
    if parts[1] not in spec:
        warnings.append(f"{{{{{key}}}}} {where}: '{parts[1]}' is not a field of '{parts[0]}', so it renders empty. "
                        f"Valid: {', '.join(spec)}.")
    elif len(parts) > 2 and not (parts[0] == "project" and parts[1] in ("reviewer", "project_manager_person") and parts[2] in PERSON_FIELDS):
        warnings.append(f"{{{{{key}}}}} {where}: too many levels, it renders empty.")


def _list_spec(key: str, scope: dict):
    """Item fields for {{#each key}}; _UNKNOWN when `key` is not a list."""
    head, _, rest = key.partition(".")
    if key in LIST_ITEMS:
        return LIST_ITEMS[key]
    if head in scope and isinstance(scope[head], dict) and scope[head] is FINDING_FIELDS and rest:
        return LIST_ITEMS.get(f"f.{rest}", _UNKNOWN)
    if key in FINDING_LISTS and key in scope:
        return FINDING_LISTS[key]
    return _UNKNOWN


def lint_template(raw: bytes) -> dict:
    """Static checks of a template's syntax. Returns {mode, errors, warnings, placeholders}."""
    errors: list[str] = []
    warnings: list[str] = []
    if len(raw) > MAX_TEMPLATE_BYTES:
        errors.append("Template exceeds 10 MB.")
    try:
        z = zipfile.ZipFile(io.BytesIO(raw))
        z.read("word/document.xml")
    except Exception:
        return {"mode": "invalid", "errors": ["Not a .docx file (word/document.xml is missing)."], "warnings": [], "placeholders": []}
    if not is_engine_template(raw):
        text = re.sub(r"<[^>]+>", "", z.read("word/document.xml").decode("utf-8", "ignore"))
        if "{{content}}" in text.replace(" ", ""):
            warnings.append("Legacy branding shell: only {{content}} is used and PenRep inserts its generic report there. "
                            "Use the engine syntax (get_report_template_guide) for full control.")
            return {"mode": "legacy_shell", "errors": errors, "warnings": warnings, "placeholders": ["content"]}
        errors.append("Not recognised as a PenRep template: it needs a block ({{#findings}}, {{#if}}, {{#each}}), a "
                      "rich:/list:/evidence: placeholder or an f.* field. Otherwise it is treated as a legacy "
                      "branding shell with a {{content}} paragraph.")
        return {"mode": "invalid", "errors": errors, "warnings": warnings, "placeholders": []}

    used: set[str] = set()
    has_findings = False
    for name in _parts(z):
        root = etree.fromstring(z.read(name))
        body = root.find(W + "body")
        part = "body" if name == "word/document.xml" else name.split("/")[-1].removesuffix(".xml")
        stack: list[tuple[str, object, dict]] = []  # (closing marker, parent element, scope)
        scope: dict = {}
        for p in root.iter(W + "p"):
            text = _ptext(p)
            if "{{" not in text:
                continue
            stripped = text.strip()
            where = f"in {part} paragraph '{_snippet(text)}'"
            for m in PH.finditer(text):
                raw_key = m.group(1)
                used.add(raw_key)
                if raw_key[0] in "#/" and stripped != m.group(0):
                    errors.append(f"Block marker {{{{{raw_key}}}}} {where} must be alone in its own paragraph.")
                    continue
                kind, _, key = raw_key.partition(":")
                if key and kind in ("rich", "list", "evidence"):
                    if stripped != m.group(0):
                        errors.append(f"{{{{{raw_key}}}}} {where} must be alone in its own paragraph.")
                    _check_key(key, scope, where, errors, warnings)
                elif raw_key[0] == "#":
                    sec = SECTION_START.match(stripped)
                    rep = None if sec else REPEAT_START.match(stripped)
                    if sec:
                        kind, key, alias = sec.groups()
                        inner = dict(scope)
                        if kind == "each":
                            spec = _list_spec(key, scope)
                            if spec is _UNKNOWN:
                                errors.append(f"{{{{#each {key}}}}} {where}: '{key}' is not a list. "
                                              f"Lists: {', '.join(LIST_ITEMS)}.")
                                spec = None
                            inner[alias or key.split(".")[-1]] = spec
                        else:
                            _check_key(key, scope, where, errors, warnings)
                        stack.append((f"/{kind}", p.getparent(), scope))
                        scope = inner
                    elif rep:
                        block, alias = rep.groups()
                        if block not in ("findings", "f", "a", "rv", "d"):
                            errors.append(f"{{{{#{block}}}}} {where}: unknown block. Use {{{{#findings}}}}, {{{{#each list as x}}}} or {{{{#if key}}}}.")
                        if part != "body" or p.getparent() is not body:
                            errors.append(f"{{{{#{block}}}}} {where} must be a top-level body paragraph "
                                          "(not inside a table, text box, header or footer).")
                        has_findings |= block == "findings"
                        inner = dict(scope)
                        inner[alias or BLOCK_ALIASES.get(block, block)] = LIST_ITEMS.get(block)
                        if block == "findings":
                            inner.update(FINDING_LISTS)
                        stack.append((f"/{block}", p.getparent(), scope))
                        scope = inner
                    else:
                        errors.append(f"Malformed block marker {{{{{raw_key}}}}} {where}.")
                elif raw_key[0] == "/":
                    if not stack or stack[-1][0] != raw_key:
                        expected = f"{{{{{stack[-1][0]}}}}}" if stack else "no open block"
                        errors.append(f"{{{{{raw_key}}}}} {where} does not match the open block (expected {expected}).")
                        continue
                    closing, parent, outer = stack.pop()
                    if parent is not p.getparent():
                        errors.append(f"{{{{{raw_key}}}}} {where} is not a sibling of its opening marker: both must be in "
                                      "the same body / table cell.")
                    scope = outer
                else:
                    _check_key(raw_key, scope, where, errors, warnings)
        for closing, _, _ in stack:
            errors.append(f"A block in {part} is never closed: add a paragraph {{{{{closing}}}}}.")
        for sdt in root.iter(W + "sdt"):
            tag = sdt.find(f"{W}sdtPr/{W}tag")
            if sdt.find(f"{W}sdtPr/{{{W14}}}checkbox") is not None and tag is not None:
                key = tag.get(W + "val") or ""
                head, _, field = key.partition(".")
                if head in ("f", "findings") and field in FINDING_FIELDS or key in SCALARS:
                    used.add(f"checkbox:{key}")
                elif key:
                    warnings.append(f"Check box tag '{key}' in {part} is not a known true/false key (e.g. f.resolved).")
    if not has_findings and not any(k.startswith("f.") for k in used):
        warnings.append("The template never shows findings: add a {{#findings}} ... {{/findings}} block.")
    return {"mode": "engine", "errors": errors, "warnings": warnings, "placeholders": sorted(used)}


def _paragraphs(docx: bytes):
    z = zipfile.ZipFile(io.BytesIO(docx))
    for name in sorted(z.namelist()):
        if re.match(r"^word/(document|header\d*|footer\d*)\.xml$", name):
            yield from etree.fromstring(z.read(name)).iter(W + "p")


def leftovers(docx: bytes) -> list[str]:
    """Placeholders still present in a rendered report."""
    found: set[str] = set()
    for p in _paragraphs(docx):
        found.update(m.group(0) for m in PH.finditer(_ptext(p)))
    return sorted(found)


def forbidden_hits(docx: bytes, needles: list[str]) -> list[str]:
    """Which of `needles` (data from the source report) still appear in the template, case-insensitive."""
    text = "\n".join(" ".join(_ptext(p).split()) for p in _paragraphs(docx)).casefold()
    return [n for n in dict.fromkeys(n.strip() for n in needles) if n and " ".join(n.split()).casefold() in text]


def rendered_summary(docx: bytes, data: dict) -> dict:
    """Top-level body headings of a rendered report, and how many name each finding (should be exactly one)."""
    body = etree.fromstring(zipfile.ZipFile(io.BytesIO(docx)).read("word/document.xml")).find(W + "body")
    headings = []
    for p in body.iterchildren(W + "p"):
        style = p.find(f"{W}pPr/{W}pStyle")
        name = (style.get(W + "val") if style is not None else "") or ""
        text = " ".join(_ptext(p).split())
        if text and re.match(r"(?i)(heading|title|berschrift|titre)", name):
            headings.append(text[:100])
    per_finding = {}
    for f in data.get("findings") or []:
        title = " ".join(str(f.get("title") or "").split())
        if title:
            per_finding[f.get("ref") or title] = sum(title in h for h in headings)
    return {"headings": headings[:80], "finding_headings": per_finding}


__all__ = ["build_context", "forbidden_hits", "guide", "leftovers", "lint_template", "rendered_summary",
           "sample_report_data", "MAX_TEMPLATE_BYTES"]
