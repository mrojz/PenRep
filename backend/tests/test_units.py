import asyncio
import io
import re
import zipfile

import pytest
from lxml import etree

from app.cvss import CVSSError, base_score, severity_for_score
from app.reporting.data import poc_sections
from app.reporting.docx_template import _assets, exploitability_from_cvss, owasp_id, render_template_docx
from app.reporting.text import parse_blocks
from app.routers.burp import _RETEST_RE, _combine_assets, _retest_result
from app.routers.clients import client_status, normalize_category, remediation_stats, risk_level
from app.asset_match import asset_key, covers, suggestion_name
from app.routers.assets import asset_stats


@pytest.mark.parametrize(
    "vector,score",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_base_score(vector, score):
    assert base_score(vector) == score


@pytest.mark.parametrize(
    "vector",
    ["", "CVSS:2.0/AV:N", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "CVSS:3.1/AV:Q/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
)
def test_invalid_vectors(vector):
    with pytest.raises(CVSSError):
        base_score(vector)


def test_severity_bands():
    assert [severity_for_score(s) for s in (0, 0.1, 4.0, 7.0, 9.0)] == ["info", "low", "medium", "high", "critical"]


def test_markup_blocks():
    blocks = parse_blocks("Intro **bold** `code`\n\n- one\n1. first\n```\nraw *text*\n```")
    assert [b.kind for b in blocks] == ["paragraph", "bullet", "numbered", "code"]
    assert [(r.text, r.bold, r.code) for r in blocks[0].runs] == [("Intro ", False, False), ("bold", True, False), (" ", False, False), ("code", False, True)]
    assert blocks[3].text == "raw *text*"


# ---------- Word template engine ----------
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
W14 = "{http://schemas.microsoft.com/office/word/2010/wordml}"


def _finding(n, severity, status, title, category, assets):
    return {
        "ref": f"T-{n:03d}", "title": title, "severity": severity, "severity_label": severity.title(),
        "cvss_score": None, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "status": status,
        "status_code": status, "exploitability": "", "category": category, "affected_assets": assets,
        "description": "Desc **bold**", "impact": "Impact", "steps_to_reproduce": "```\nGET /\n```",
        "recommendation": "- Fix it", "references": ["https://owasp.org/"], "due_date": "",
        "retests": [], "evidence": [{"kind": "text", "caption": "Resp", "content": "HTTP/1.1 200 OK"}],
    }


def _render(findings, template=None):
    data = {
        "settings": {"organization_name": "Example Bank", "team_name": "Offensive Security", "organization_short": "EXB"},
        "generated": "2025-06-03", "template_bytes": None,
        "project": {
            "name": "Portal", "project_type": "web", "version": "1.0", "executive_summary": "Summary",
            "scope": "https://x", "leads": ["Sara"], "testers": [], "project_manager": "PM", "reviewer": None,
            "assessors": [{"name": "Sara"}, {"name": "Ali"}], "distribution_list": [],
        },
        "counts": {s: sum(f["severity"] == s for f in findings) for s in ("critical", "high", "medium", "low", "info")},
        "findings": findings,
    }
    z = zipfile.ZipFile(io.BytesIO(render_template_docx(data, template)))
    for name in z.namelist():
        if name.endswith((".xml", ".rels")):
            etree.fromstring(z.read(name))  # every part must stay well-formed
    return etree.fromstring(z.read("word/document.xml"))


def _text(el):
    return "".join(t.text or "" for t in el.iter(W + "t"))


def test_standard_template_renders_findings_and_rows():
    root = _render([
        _finding(1, "critical", "open", "SQL Injection", "A05:2025 – Injection", ["https://a", "Core API | https://b"]),
        _finding(2, "low", "closed", "Missing header", "Misconfiguration", []),
    ])
    text = _text(root)
    assert not re.search(r"\{\{[^}]*\}\}", text)
    assert "Portal Web App Pen Testing Report" in text
    assert "T-001 – SQL Injection" in text and "T-002 – Missing header" in text
    assert "Core API" in text and "https://b" in text
    assert text.count("Sara") >= 1 and "Ali" in text
    # severity cells get a fill and a readable text colour: white on Critical red, dark on Low yellow
    fills = {}
    for tc in root.iter(W + "tc"):
        shd = tc.find(f"{W}tcPr/{W}shd")
        label = _text(tc)
        if shd is not None and label in ("Critical", "Low"):
            fills[label] = (shd.get(W + "fill"), {c.get(W + "val") for c in tc.iter(W + "color")})
    assert fills["Critical"] == ("C00000", {"FFFFFF"})
    assert fills["Low"] == ("FFFF00", {"1A1A1A"})


def _checkbox_template() -> bytes:
    """Minimal custom template: a findings block whose table has two tick boxes tagged with finding flags."""
    from docx import Document

    doc = Document()
    doc.add_paragraph("{{#findings}}")
    doc.add_paragraph("{{f.ref}}")
    row = doc.add_table(rows=1, cols=2).rows[0]
    for cell, tag in zip(row.cells, ("f.not_resolved", "f.resolved")):
        cell._tc.remove(cell._tc.findall(W + "p")[0])
        cell._tc.append(etree.fromstring(
            f'<w:p xmlns:w="{W[1:-1]}" xmlns:w14="{W14[1:-1]}"><w:sdt><w:sdtPr><w:tag w:val="{tag}"/>'
            '<w14:checkbox><w14:checked w14:val="0"/></w14:checkbox></w:sdtPr>'
            '<w:sdtContent><w:r><w:t>\u2610</w:t></w:r></w:sdtContent></w:sdt></w:p>'
        ))
    doc.add_paragraph("{{/findings}}")
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


def test_custom_template_checkboxes_follow_status():
    root = _render(
        [_finding(1, "critical", "open", "SQL Injection", "Injection", []), _finding(2, "low", "closed", "Header", "Misc", [])],
        _checkbox_template(),
    )
    # finding 1 open → "not resolved" ticked, finding 2 closed → "resolved" ticked
    states = {}
    for sdt in root.iter(W + "sdt"):
        tag = sdt.find(f"{W}sdtPr/{W}tag")
        flag = sdt.find(f"{W}sdtPr/{W14}checkbox/{W14}checked")
        if tag is not None and flag is not None and tag.get(W + "val", "").startswith("f."):
            states.setdefault(tag.get(W + "val"), []).append(flag.get(W14 + "val"))
    assert states["f.not_resolved"] == ["1", "0"]
    assert states["f.resolved"] == ["0", "1"]


def test_poc_sections_order_and_headings():
    retests = [
        {"date": "2025-07-01", "result": "Fixed", "result_code": "fixed", "poc": "Now returns 403", "evidence": []},
        {"date": "2025-06-01", "result": "Not Fixed", "result_code": "not_fixed", "poc": "Still 200", "evidence": []},
        {"date": "2025-06-15", "result": "Fixed", "result_code": "fixed", "poc": "", "evidence": []},  # no PoC
    ]
    assert [x["heading"] for x in poc_sections(retests)] == ["PoC Not Fixed (2025-06-01)", "PoC Fixed (2025-07-01)"]
    assert poc_sections(retests[:1])[0]["heading"] == "PoC Fixed"


def test_standard_template_renders_retest_poc_between_steps_and_remediation():
    f = _finding(1, "high", "closed", "IDOR", "A01:2025 – Broken Access Control", [])
    f["steps_to_reproduce"] = "STEP-MARKER"
    f["recommendation"] = "REMEDIATION-MARKER"
    f["retests"] = [{"date": "2025-07-01", "result": "Fixed", "result_code": "fixed", "poc": "POC-MARKER **ok**",
                     "evidence": [{"kind": "text", "caption": "", "content": "POC-EVIDENCE"}]}]
    f["poc_sections"] = poc_sections(f["retests"])
    plain = _render([f, _finding(2, "low", "open", "Header", "Misconfiguration", [])])
    text = _text(plain)
    assert not re.search(r"\{\{[^}]*\}\}", text)
    i_steps, i_head, i_poc, i_ev, i_rem = (text.index(x) for x in ("STEP-MARKER", "PoC Fixed", "POC-MARKER", "POC-EVIDENCE", "REMEDIATION-MARKER"))
    assert i_steps < i_head < i_poc < i_ev < i_rem
    assert text.count("PoC Fixed") == 1  # finding 2 has no retest PoC


def test_template_guide_matches_engine_context():
    from app.reporting.docx_template import MISSING, build_context, resolve
    from app.reporting import template_guide as tg

    ctx = build_context(tg.sample_report_data())
    documented = set(tg.SCALARS) | set(tg.OBJECTS) | {"project"}
    assert set(ctx) == documented, "build_context() and the template guide catalogue drifted apart"
    assert set(ctx["f"][0]) == set(tg.FINDING_FIELDS)
    assert set(ctx["f"][0]["retests"][0]) == set(tg.RETEST_FIELDS)
    for name, spec in (("count", tg.COUNT_FIELDS), ("checklist", tg.CHECKLIST_FIELDS), ("owasp", tg.OWASP_FIELDS), ("project", tg.PROJECT_FIELDS)):
        assert set(ctx[name]) == set(spec), name
    assert all(resolve(k, ctx) is not MISSING for k in tg.SCALARS)


def test_template_guidance_placeholders_are_valid():
    from app.reporting import template_guide as tg

    text = " ".join([*tg.WORKFLOW, *tg.CONVERT_FILLED_REPORT, *tg.DONE_CHECKLIST, *tg.guide(
        tg.build_context(tg.sample_report_data()))["minimal_example"]] + [s["placeholders"] for s in tg.SECTION_MAP])
    specs = {"asset": tg.ASSET_FIELDS, "rt": tg.RETEST_FIELDS, **{k: v for k, (_, v) in tg.OBJECTS.items()}}
    keys = {m.group(1) for m in re.finditer(r"\{\{([^}]+)\}\}", text)}
    for raw in keys:
        key = raw.split(":", 1)[-1].split(" ")[-1] if raw[0] not in "#/" else ""
        if not key or key.endswith("*") or key == "...":
            continue
        head, _, field = key.partition(".")
        assert head in tg.SCALARS or head in specs, raw
        if field:
            assert field in specs[head], raw


def test_template_python_docx_recipe_runs(tmp_path, monkeypatch):
    from docx.table import Table
    from app.reporting.docx_template import TEMPLATE_PATH
    from app.reporting.template_guide import PYTHON_DOCX_RECIPE, lint_template

    (tmp_path / "source.docx").write_bytes(TEMPLATE_PATH.read_bytes())
    monkeypatch.chdir(tmp_path)
    ns: dict = {}
    exec(PYTHON_DOCX_RECIPE, ns)
    doc = ns["doc"]
    ns["outline"]()
    p = next(p for p in doc.paragraphs if p.text.strip() and not p._p.xpath("./w:pPr/w:sectPr"))
    ns["set_text"](p, "{{report_title}}")
    marker = ns["add_paragraph_after"](p, "{{subject}}")
    table = Table(doc.tables[0]._tbl, doc)
    ns["keep_one_data_row"](table)
    ns["delete"](marker)
    doc.save("out.docx")
    assert p.text == "{{report_title}}"
    assert lint_template((tmp_path / "out.docx").read_bytes())["errors"] == []


def test_template_validation_flags_source_text_and_repeated_findings():
    from docx import Document
    from app.reporting.template_guide import forbidden_hits, rendered_summary, sample_report_data

    doc = Document()
    doc.add_paragraph("Prepared for  ACME   Bank")
    doc.add_paragraph("{{#findings}}")
    doc.add_heading("{{f.title}}", 2)
    doc.add_heading("{{f.ref}} {{f.title}}", 2)
    doc.add_paragraph("{{/findings}}")
    out = io.BytesIO()
    doc.save(out)
    raw = out.getvalue()
    assert forbidden_hits(raw, ["acme bank", "Other Corp", ""]) == ["acme bank"]
    data = sample_report_data()
    summary = rendered_summary(render_template_docx(data, raw), data)
    assert summary["finding_headings"] == {"WEB-001": 2, "WEB-002": 2}


def test_template_lint_builtin_is_clean_and_catches_mistakes():
    from docx import Document
    from app.reporting.docx_template import TEMPLATE_PATH
    from app.reporting.template_guide import leftovers, lint_template, sample_report_data

    raw = TEMPLATE_PATH.read_bytes()
    assert lint_template(raw)["errors"] == lint_template(raw)["warnings"] == []
    assert leftovers(render_template_docx(sample_report_data(), raw)) == []

    doc = Document()
    for line in ("{{report_titel}}", "Severity {{#if scope}}", "{{#findings}}", "{{f.severty}}", "{{#if f.evidence}}", "{{/findings}}"):
        doc.add_paragraph(line)
    out = io.BytesIO()
    doc.save(out)
    result = lint_template(out.getvalue())
    errors = " | ".join(result["errors"])
    assert "Unknown placeholder {{report_titel}}" in errors
    assert "{{#if scope}}" in errors and "alone in its own paragraph" in errors
    assert "never closed" in errors
    assert any("'severty' is not a field of 'f'" in w for w in result["warnings"])


def test_standard_template_without_findings():
    text = _text(_render([]))
    assert "No security findings were identified" in text
    assert not re.search(r"\{\{[^}]*\}\}", text)


@pytest.mark.parametrize(
    "category,title,expected",
    [
        ("A05:2025 – Injection", "", "A05"),
        ("", "Reflected XSS in search", "A05"),
        ("Access control", "IDOR on invoices", "A01"),
        ("", "Something unrelated", None),
        ("API1:2023 – Broken Object Level Authorization", "", "A01"),
        ("API8:2023 – Security Misconfiguration", "", "A02"),
        ("M5:2024 – Insecure Communication", "", "A04"),
    ],
)
def test_owasp_mapping(category, title, expected):
    assert owasp_id(category, title) == expected


@pytest.mark.parametrize(
    "vector,expected",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Easy"),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "Moderate"),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "Complex"),
        (None, ""),
    ],
)
def test_exploitability_from_cvss(vector, expected):
    assert exploitability_from_cvss(vector) == expected


def test_ai_sanitize_suggestions_filters_invalid_and_unchanged():
    from app.routers.ai import sanitize_suggestions

    current = {"title": "XSS", "severity": "medium", "references": ["https://a.example/x"]}
    raw = {
        "title": "XSS",  # unchanged -> dropped
        "status": "fixed",  # not suggestible -> dropped
        "severity": "Critical",
        "cvss_vector": "not a vector",
        "category": "  A05:2025 – Injection  ",
        "affected_assets": ["host-a", "", "host-a", 5, "host-b"],
        "references": ["https://cwe.mitre.org/data/definitions/79.html", "javascript:alert(1)", "CWE-79"],
        "description": "d" * 60000,
    }
    out = sanitize_suggestions(raw, current)
    assert set(out) == {"severity", "category", "affected_assets", "references", "description"}
    assert out["severity"] == "critical"
    assert out["category"] == "A05:2025 – Injection"
    assert out["affected_assets"] == ["host-a", "host-b"]
    assert out["references"] == ["https://cwe.mitre.org/data/definitions/79.html"]
    assert len(out["description"]) == 50000
    assert sanitize_suggestions("nope", current) == {}


def test_ai_sanitize_derives_severity_from_cvss():
    from app.routers.ai import sanitize_suggestions

    out = sanitize_suggestions({"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, {"severity": "low"})
    assert out == {"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "severity": "critical"}
    # A contradicting severity is overridden by the vector's score (6.5 -> medium, already current).
    out = sanitize_suggestions({"severity": "high", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"}, {"severity": "medium"})
    assert out == {"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"}


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("easy - the endpoint is public", "Easy, as the endpoint is public."),
        ("Moderate, as it requires authentication. It also needs timing.", "Moderate, as it requires authentication."),
        ("This is difficult to exploit as the adversary needs to chain it", "Complex, as the adversary needs to chain it."),
        ("Complexe: local access is required", "Complex, as local access is required."),
        ("Easy", "Easy"),
        ("Requires a race window", "Requires a race window"),
    ],
)
def test_normalize_exploitability(raw, expected):
    from app.ai_style import normalize_exploitability

    assert normalize_exploitability(raw) == expected


def test_ai_references_house_format_and_limit():
    from app.routers.ai import sanitize_suggestions

    refs = [
        "CWE-209 - Generation of Error Message – https://cwe.mitre.org/data/definitions/209.html",
        "https://cwe.mitre.org/data/definitions/209.html/",  # duplicate URL
        "OWASP Top 10 A10:2025 — Mishandling – https://owasp.org/Top10/2025/A10/",
        "CWE-200 only text",
        "https://cheatsheetseries.owasp.org/x.html",
        "https://example.org/fourth",
    ]
    out = sanitize_suggestions({"references": refs}, {})
    assert out["references"] == [
        "CWE-209 - Generation of Error Message – https://cwe.mitre.org/data/definitions/209.html",
        "OWASP Top 10 A10:2025 — Mishandling – https://owasp.org/Top10/2025/A10/",
        "https://cheatsheetseries.owasp.org/x.html",
    ]


def test_ai_modes_restrict_fields():
    from app.routers.ai import sanitize_suggestions

    current = {"title": "XSS", "description": "Old text", "impact": "", "severity": "medium"}
    raw = {"title": "Reflected XSS", "description": "New text", "impact": "An attacker can…", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}
    assert set(sanitize_suggestions(raw, current, "fill")) == {"impact", "cvss_vector"}
    assert set(sanitize_suggestions(raw, current, "rewrite")) == {"title", "description"}
    assert set(sanitize_suggestions(raw, current, "auto")) == {"title", "description", "impact", "cvss_vector"}


def test_ai_impact_kept_to_one_sentence():
    from app.routers.ai import sanitize_suggestions

    two = "An attacker may read data, e.g. balances. This can lead to fraud."
    assert sanitize_suggestions({"impact": two}, {})["impact"] == "An attacker may read data, e.g. balances."

@pytest.mark.parametrize(
    "reply,expected",
    [
        ('{"a": 1}', {"a": 1}),
        ('```json\n{"a": 1}\n```', {"a": 1}),
        ('Here you go: {"a": {"b": 2}} done', {"a": {"b": 2}}),
    ],
)
def test_ai_parse_json_reply(reply, expected):
    from app.routers.ai import parse_json_reply

    assert parse_json_reply(reply) == expected
    with pytest.raises(ValueError):
        parse_json_reply("no json here")


def test_affected_assets_columns():
    rows = _assets(["GET /flows/{id}/states", "Portal | https://p.example.com/x", "https://a.example.com/b", "/api/v1/users", "api.example.com", "Core Banking"], "Proj")
    assert [(r["system"], r["url"]) for r in rows] == [
        ("Proj", "GET /flows/{id}/states"),
        ("Portal", "https://p.example.com/x"),
        ("Proj", "https://a.example.com/b"),
        ("Proj", "/api/v1/users"),
        ("Proj", "api.example.com"),
        ("Core Banking", ""),
    ]


@pytest.mark.parametrize(
    "prompt, is_retest, result",
    [
        ("retest WEB-003 not fixed", True, "not_fixed"),
        ("Re-test: issue is fixed", True, "fixed"),
        ("retesting, still vulnerable", True, "not_fixed"),
        ("fix verification, partially fixed", True, "partially_fixed"),
        ("verify the fix for the IDOR", True, None),
        ("customer 1042 can read 1043's cards", False, None),
        ("the latest version is not patched", False, "not_fixed"),
    ],
)
def test_burp_retest_prompt(prompt, is_retest, result):
    assert bool(_RETEST_RE.search(prompt)) is is_retest
    assert _retest_result(prompt) == result


ASSETS = ["https://shop.example.com/api/cards", "https://shop.example.com/api/orders", "Shop | https://shop.example.com/api/profile"]


def test_multi_endpoint_retest_is_partial_until_every_endpoint_is_fixed():
    one = [{"asset": ASSETS[0], "result": "fixed"}, {"asset": ASSETS[1], "result": "not_tested"}]
    result, current, summary = _combine_assets(ASSETS, {}, one, [], "fixed")
    assert result == "partially_fixed" and current == {ASSETS[0]: "fixed"}
    assert "1 of 3" in summary and "Not retested yet" in summary
    # earlier retests count: the last two endpoints fixed now completes the fix
    rest = [{"asset": "shop.example.com/api/orders/", "result": "fixed"}, {"asset": "https://shop.example.com/api/profile", "result": "fixed"}]
    assert _combine_assets(ASSETS, current, rest, [], "fixed")[0] == "fixed"
    # one still vulnerable endpoint keeps it partial
    mixed = [{"asset": ASSETS[0], "result": "fixed"}, {"asset": ASSETS[1], "result": "not_fixed"}]
    result, _, summary = _combine_assets(ASSETS, {}, mixed, [], "not_fixed")
    assert result == "partially_fixed" and "Still vulnerable: " + ASSETS[1] in summary
    assert _combine_assets(ASSETS, {}, [{"asset": ASSETS[1], "result": "not_fixed"}], [], "not_fixed")[0] == "not_fixed"


def test_multi_endpoint_retest_without_per_endpoint_verdicts():
    # falls back to the endpoints the traffic hit
    result, current, _ = _combine_assets(ASSETS, {}, None, ["https://shop.example.com/api/cards"], "fixed")
    assert result == "partially_fixed" and current == {ASSETS[0]: "fixed"}
    # unknown coverage never closes a multi-endpoint finding
    assert _combine_assets(ASSETS, {}, None, ["https://other/x"], "fixed")[0] == "partially_fixed"
    assert _combine_assets(ASSETS, {}, None, ["https://other/x"], "not_fixed") == ("not_fixed", {}, "")


# ---------- checklists ----------
def _control(**kw):
    from app.models import CATEGORIES_BY_ASSET

    c = {"id": "WEB-T-01", "section": "S", "title": "t", "category": CATEGORIES_BY_ASSET["web"][0], "objective": "o",
         "steps": "s", "pass_criteria": "p", "fail_criteria": "f", "evidence": "e", "safety": "passive",
         "ai": {"mode": "passive", "how": "h"}, "templates": ["Known"]}
    return c | kw


def _checklist(*controls):
    return {"key": "web", "name": "n", "asset_type": "web", "version": "1", "description": "d", "sections": ["S"], "controls": list(controls)}


def test_checklist_validate_catches_bad_controls():
    from app.checklist_seed import validate

    assert validate(_checklist(_control()), {"known"}) == []
    errs = validate(_checklist(
        _control(id="bad id"),
        _control(id="WEB-T-02", safety="active"),  # passive AI on an active check
        _control(id="WEB-T-03", category="Made up"),
        _control(id="WEB-T-04", templates=["Unknown"]),
        _control(id="WEB-T-04", section="Nope"),
    ), {"known"})
    text = "\n".join(errs)
    for needle in ("bad control id 'bad id'", "WEB-T-02 ai.mode passive requires safety passive", "WEB-T-03 category",
                   "WEB-T-04 template 'Unknown'", "duplicate control id WEB-T-04", "section 'Nope'"):
        assert needle in text, needle


def test_checklist_load_merges_split_files(tmp_path, monkeypatch):
    import json

    from app import checklist_seed

    (tmp_path / "web.json").write_text(json.dumps(_checklist(_control()) | {"templates": [{"title": "A"}]}), encoding="utf-8")
    (tmp_path / "web-2.json").write_text(json.dumps({"key": "web", "sections": ["S", "T"], "templates": [{"title": "B"}],
                                                     "controls": [_control(id="WEB-T-02", section="T")]}), encoding="utf-8")
    monkeypatch.setattr(checklist_seed, "DIR", tmp_path)
    [web] = checklist_seed.load_files()
    assert [c["id"] for c in web["controls"]] == ["WEB-T-01", "WEB-T-02"]
    assert web["sections"] == ["S", "T"] and [t["title"] for t in web["templates"]] == ["A", "B"]


def test_builtin_checklists_are_valid():
    from app.checklist_seed import validate_all

    assert validate_all() == []

def test_owasp_status_uses_checklist_results():
    from app.reporting.docx_template import owasp_status

    a01 = "A01:2025 – Broken Access Control"
    # no checklist in use: old behaviour
    assert owasp_status({}, [])["A01"] == "Compliant"
    controls = [
        {"category": a01, "title": "x", "status": "pass"},
        {"category": "A05:2025 – Injection", "title": "x", "status": "not_tested"},
        {"category": "A04:2025 – Cryptographic Failures", "title": "x", "status": "na"},
        {"category": "A07:2025 – Authentication Failures", "title": "x", "status": "fail", "resolved": False},
        {"category": "A10:2025 – Mishandling of Exceptional Conditions", "title": "x", "status": "fail", "resolved": True},
    ]
    s = owasp_status({"A01": [False]}, controls)
    assert (s["A01"], s["A05"], s["A04"], s["A07"], s["A10"], s["A03"]) == (
        "Not Compliant", "Compliant", "Compliant", "Not Compliant", "Compliant", "Compliant")
    assert owasp_status({}, controls)["A01"] == "Compliant"


def test_matching_controls_by_template_title_and_asset():
    from bson import ObjectId

    from app.checklist_links import matching_controls

    t1, t2 = ObjectId(), ObjectId()
    doc = {"asset_type": "web", "controls": [{"id": "A", "template_ids": [t1]}, {"id": "B", "template_ids": [t1, t2]}, {"id": "C", "template_ids": [t2]}]}
    titles = {t1: "sql injection", t2: "xss"}
    assert [c["id"] for c in matching_controls(doc, {"template_id": t2, "title": "?", "asset_type": "web"}, titles)] == ["B", "C"]
    assert [c["id"] for c in matching_controls(doc, {"title": "SQL  Injection", "asset_type": "other"}, titles)] == ["A", "B"]
    assert matching_controls(doc, {"template_id": t1, "title": "x", "asset_type": "android"}, titles) == []
from app.routers import burp as burp_router
from app.routers.burp_checklist import _plan, _verdict

_CTL = {"checklist_id": "c1", "control_id": "WEB-X-01", "title": "Thing", "status": "not_tested", "safety": "active",
        "objective": "", "pass_criteria": "", "fail_criteria": "", "how": "",
        "templates": [{"id": "t1", "title": "A"}, {"id": "t2", "title": "B"}]}


def test_checklist_verdict_defaults_and_template_fallback():
    v = _verdict({"verdict": "fail", "template_id": "bogus", "exchanges": [2, 2, 9, "1", 1]}, _CTL, 3)
    assert v["template_id"] == "t1" and v["exchanges"] == [2, 1] and v["vulnerability"] == "Thing"
    assert _verdict({"verdict": "fail", "template_id": "t2"}, _CTL, 1)["template_id"] == "t2"
    v = _verdict({"verdict": "maybe"}, _CTL, 1)
    assert v["verdict"] == "inconclusive" and v["template_id"] is None and v["reasoning"]


def test_checklist_plan_keeps_valid_probes_only(monkeypatch):
    async def fake_ai(system, prompt):
        good = {"control_id": "WEB-X-01", "exchange": 1, "request": "\nGET /a?q=1 HTTP/1.1\nHost: x\n\n", "purpose": "p"}
        return {"probes": [good, good, good, good,
                           {"control_id": "WEB-X-01", "exchange": 5, "request": "GET / HTTP/1.1"},
                           {"control_id": "OTHER", "exchange": 1, "request": "GET / HTTP/1.1"},
                           {"control_id": "WEB-X-01", "exchange": 1, "request": "curl http://x"}],
                "skipped": [{"control_id": "WEB-Y-02", "reason": "no login captured"}]}

    async def noop(*a, **k):
        pass

    monkeypatch.setattr(burp_router, "_ai", fake_ai)
    monkeypatch.setattr(burp_router, "_note", noop)
    other = {**_CTL, "control_id": "WEB-Y-02"}
    probes, skipped = asyncio.run(_plan(None, "", [_CTL, other], [{"url": "https://x/a"}]))
    assert len(probes) == 3 and probes[0]["request"].startswith("GET /a") and probes[0]["url"] == "https://x/a"
    assert skipped == [{"checklist_id": "c1", "control_id": "WEB-Y-02", "title": "Thing", "reason": "no login captured"}]


# ---------- web retest: replay engine ----------
from app import replay  # noqa: E402


def test_java_regex_quoting_and_nth_occurrence():
    assert re.search(replay.java_regex(r'\Qvalue="a.b\E([^"]+)'), 'x value="a.b"? value="a.bZZ9"').group(1) == "ZZ9"
    rx = replay.java_regex(r'(?s)\A(?:.*?\Qname="t" value="\E){1}.*?\Qname="t" value="\E([^"]+)')
    assert re.search(rx, 'name="t" value="one" name="t" value="two"').group(1) == "two"


def test_apply_puts_fresh_session_into_saved_request():
    s = replay.Session()
    replay.store_cookies(s, "HTTP/1.1 200 OK\r\nSet-Cookie: sid=NEW1; Path=/\r\nSet-Cookie: other=x; Domain=evil.test\r\n\r\n", "app.test")
    s.values["access_token"] = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.NEWSIG"
    saved = ("POST /api/x?t=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.OLDSIG HTTP/1.1\r\nHost: app.test\r\n"
             "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.OLDSIG\r\nCookie: sid=OLD; keep=1\r\nContent-Length: 2\r\n\r\n{}")
    req, changes = replay.apply(saved, "https://app.test/api/x", s)
    assert "Cookie: sid=NEW1; keep=1" in req and "other=" not in req
    assert "OLDSIG" not in req and req.count("NEWSIG") == 2
    assert set(changes) == {"Cookie", "Authorization"} and req.endswith("Content-Length: 2\r\n\r\n{}")


def test_replay_carries_rule_values_and_asks_for_otp():
    pages = iter([
        'HTTP/1.1 200 OK\r\nSet-Cookie: pre=P2\r\n\r\n<input name="csrf" value="NEW+tok/=">',
        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=S2\r\n\r\nok",
    ])
    sent = []

    async def sender(url, request):
        sent.append(replay.text(request))
        return replay.raw(next(pages))

    async def ask(step, url):
        return "654321"

    logs = []

    async def log(line):
        logs.append(line)

    enc = lambda s: __import__("base64").b64encode(s.encode()).decode()
    steps = [
        {"url": "https://a.test/login", "request_b64": enc("GET /login HTTP/1.1\r\nHost: a.test\r\n\r\n"),
         "response_b64": enc('HTTP/1.1 200 OK\r\n\r\n<input name="csrf" value="OLD+tok/=">')},
        {"url": "https://a.test/login", "otp": "111111", "response_b64": enc("HTTP/1.1 200 OK\r\n\r\n"),
         "request_b64": enc("POST /login HTTP/1.1\r\nHost: a.test\r\nCookie: pre=P1\r\nContent-Length: 30\r\n\r\ncsrf=OLD%2Btok%2F%3D&otp=111111")},
    ]
    rules = [{"from_step": 1, "name": "csrf", "regex": r'\Qname="csrf" value="\E([^"]+)', "recorded": "OLD+tok/=", "where": "input"}]
    s = asyncio.run(replay.replay(steps, rules, sender, ask, log))
    assert "csrf=NEW%2Btok%2F%3D&otp=654321" in sent[1] and "Cookie: pre=P2" in sent[1] and "Content-Length: 31" in sent[1]
    assert s.cookies("a.test", False)["sid"] == "S2" and "NEW+tok" not in "".join(logs)


def test_replay_reports_failed_step():
    async def sender(url, request):
        return b"HTTP/1.1 403 Forbidden\r\n\r\n"

    async def noop(*a):
        return None

    enc = lambda s: __import__("base64").b64encode(s.encode()).decode()
    steps = [{"url": "https://a.test/", "request_b64": enc("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"), "response_b64": enc("HTTP/1.1 200 OK\r\n\r\n")}]
    with pytest.raises(replay.FlowError, match="Step 1 returned 403 instead of 200"):
        asyncio.run(replay.replay(steps, [], sender, noop, noop))


def test_apply_sends_session_token_in_its_header():
    s = replay.Session()
    s.set_header("X-Customer-Key", "NEWKEY99")
    s.set_header("Authorization: Bearer", "NEWTOKEN1")
    saved = "GET /a?t=OLDTOKEN1 HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer OLDTOKEN1\r\nX-Customer-Key: OLDKEY11\r\n\r\n"
    req, changes = replay.apply(saved, "https://h/a", s)
    assert "OLD" not in req and req.count("NEWTOKEN1") == 2 and "X-Customer-Key: NEWKEY99" in req
    assert s.bearer() == "NEWTOKEN1"


from app import login_flow_ai  # noqa: E402

_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJpYXQiOjEwMDAsImV4cCI6MTkwMH0.c2ln"


def _flow():
    enc = lambda s: __import__("base64").b64encode(s.encode("latin-1")).decode()
    msgs = [
        ("GET /login HTTP/1.1\r\nHost: a.test\r\n\r\n",
         'HTTP/1.1 200 OK\r\nSet-Cookie: pre=1\r\n\r\n<form><input type="hidden" name="csrf" value="CSRFabc123xyz"></form>'),
        ("POST /login HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
         "csrf=CSRFabc123xyz&user=alice&password=S3cret!",
         'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"mfa_ticket":"TICKET98765"}'),
        ('POST /mfa HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/json\r\n\r\n{"ticket":"TICKET98765","code":"482913"}',
         f'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{"access_token":"{_JWT}"}}'),
        ("GET /logo.png HTTP/1.1\r\nHost: a.test\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nPNG"),
    ]
    return [{"url": "https://a.test/x", "request_b64": enc(q), "response_b64": enc(r)} for q, r in msgs]


def test_login_flow_prompt_masks_password_and_lists_carried_values():
    prompt = login_flow_ai.build_prompt(_flow())
    assert "S3cret" not in prompt and "password=\u00abmasked\u00bb" in prompt
    assert "step 2 sends form field csrf = CSRFabc123xyz (first seen in the response of step 1)" in prompt
    assert "step 3 sends JSON field ticket = TICKET98765" in prompt


def test_login_flow_analysis_is_checked_against_the_recording():
    raw = {
        "verdict": "automatic", "summary": "Form login, then an SMS code.",
        "steps": [{"step": 1, "purpose": "Login page", "needed": True}, {"step": 4, "purpose": "Logo", "needed": False}],
        "values": [
            {"name": "csrf", "from_step": 1, "regex": 'name="csrf" value="([^"]+)"', "recorded": "CSRFabc123xyz"},
            {"name": "ticket", "from_step": 2, "regex": '"mfa_ticket":"([^"]+)"', "recorded": "TICKET98765"},
            {"name": "bogus", "from_step": 1, "regex": 'nothing="([^"]+)"', "recorded": "x"},
        ],
        "session": {"kind": "bearer", "name": "access_token", "from_step": 3, "regex": '"access_token":"([^"]+)"'},
        "codes": [{"step": 3, "kind": "sms_otp", "field": "code", "recorded": "999999"}],
    }
    out = login_flow_ai.sanitize(raw, _flow())
    rules = {r["name"]: r for r in out["rules"]}
    assert rules["csrf"]["used_in"] == "step 2" and rules["ticket"]["used_in"] == "step 3" and "bogus" not in rules
    assert rules["access_token"]["send_as"] == "Authorization: Bearer" and rules["access_token"]["recorded"] == _JWT
    assert out["session"]["label"] == "Bearer token access_token from step 3, sent as Authorization, valid 15 min"
    assert out["codes"] == [{"step": 3, "kind": "sms_otp", "label": "SMS code", "recorded": "482913"}]  # found by field name
    assert out["verdict"] == "needs_code" and "SMS code (step 3)" in out["reason"]
    assert [s["removable"] for s in out["steps"]] == [False, False, False, False]  # the last step is never dropped
    assert any("bogus" in w for w in out["warnings"])


def test_login_flow_blocker_means_not_replayable():
    raw = {"verdict": "automatic", "blockers": [{"step": 2, "kind": "captcha", "note": "reCAPTCHA answer"}],
           "steps": [{"step": 1, "needed": False}]}
    flow = _flow()[:2] + _flow()[3:] + _flow()[2:3]
    out = login_flow_ai.sanitize(raw, flow)
    assert out["verdict"] == "not_replayable" and out["reason"] == "CAPTCHA at step 2"
    assert out["steps"][0]["removable"] is False  # sets a cookie


def test_looks_logged_out():
    assert replay.looks_logged_out("HTTP/1.1 401 Unauthorized\r\n\r\n")
    assert replay.looks_logged_out("HTTP/1.1 302 Found\r\nLocation: /login?reason=expired\r\n\r\n")
    assert not replay.looks_logged_out("HTTP/1.1 302 Found\r\nLocation: /dashboard\r\n\r\n")
    assert not replay.looks_logged_out("HTTP/1.1 200 OK\r\n\r\nlogin")

def test_global_roles_access_all_projects():
    from bson import ObjectId

    from app.security import access_for, visible_projects_filter

    project = {"members": [], "project_manager_id": None}
    for role in ("admin", "manager", "pentester"):
        user = {"_id": ObjectId(), "role": role}
        access = access_for(project, user)
        assert access.can_view and access.can_manage and access.can_test and access.can_retest
        assert not access.is_developer
        assert visible_projects_filter(user) == {}


def test_developer_project_access_is_read_only_plus_mark_fixed():
    from bson import ObjectId

    from app.security import access_for, visible_projects_filter

    uid = ObjectId()
    project = {"members": [{"user_id": uid, "role": "developer"}], "project_manager_id": None}
    access = access_for(project, {"_id": uid, "role": "developer"})
    assert access.can_view and access.is_developer
    assert not (access.can_manage or access.can_test or access.can_retest)
    assert visible_projects_filter({"_id": uid, "role": "developer"}) != {}


def test_mark_fixed_transitions():
    from app.routers.findings import mark_fixed_status

    assert mark_fixed_status("open") == "ready_for_retest"
    assert mark_fixed_status("in_remediation") == "ready_for_retest"
    assert mark_fixed_status("ready_for_retest") == "ready_for_retest"
    for closed in ("closed", "risk_accepted", "false_positive"):
        assert mark_fixed_status(closed) is None


def test_client_category_drops_owasp_prefix():
    assert normalize_category("A04:2025 \u2013 Cryptographic Failures") == "Cryptographic Failures"
    assert normalize_category("M9:2024 \u2013 Insecure Data Storage") == "Insecure Data Storage"
    assert normalize_category("API1:2023 - Broken Object Level Authorization") == "Broken Object Level Authorization"
    assert normalize_category(" Configuration ") == "Configuration"
    assert normalize_category(None) == ""


def test_client_status_traffic_light():
    none = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert client_status({**none, "critical": 1}, none) == "action"
    assert client_status({**none, "high": 2}, {**none, "high": 1}) == "action"
    assert client_status({**none, "high": 2}, none) == "watch"
    assert client_status({**none, "medium": 3}, {**none, "medium": 1}) == "watch"
    assert client_status({**none, "medium": 3, "low": 1}, none) == "ok"


def test_client_risk_level_is_highest_open_severity():
    assert risk_level({"critical": 0, "high": 2, "medium": 5, "low": 0, "info": 1}) == "high"
    assert risk_level({"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 3}) == "none"


def test_client_remediation_stats():
    from datetime import date, datetime

    today = date(2026, 12, 13)
    findings = [
        # fixed on time, 10 days to fix
        {"status": "closed", "created_at": datetime(2026, 11, 1), "closed_at": datetime(2026, 11, 11), "due_date": "2026-11-15"},
        # fixed late, 30 days to fix, reported before the trend window
        {"status": "closed", "created_at": datetime(2026, 8, 1), "closed_at": datetime(2026, 8, 31), "due_date": "2026-08-20"},
        # open and 13 days overdue
        {"status": "open", "created_at": datetime(2026, 11, 20), "due_date": "2026-11-30"},
        # risk accepted is neither fixed nor overdue
        {"status": "risk_accepted", "created_at": datetime(2026, 12, 1), "closed_at": datetime(2026, 12, 2), "due_date": "2026-12-01"},
    ]
    s = remediation_stats(findings, today)
    assert (s["fixed_with_due"], s["fixed_on_time"]) == (2, 1)
    assert s["avg_days_to_fix"] == 20
    assert (s["found_recent"], s["fixed_recent"]) == (3, 1)
    assert s["oldest_overdue_days"] == 13


@pytest.mark.parametrize(
    "value, key",
    [
        ("https://App.Example.com:443/login/?next=1#x", "app.example.com/login"),
        ("http://app.example.com:8080/api (parameter: id)", "app.example.com:8080/api"),
        ("POST https://api.example.com/v1/users", "api.example.com/v1/users"),
        ("app.example.com/", "app.example.com"),
        ("com.example.mobile", "com.example.mobile"),
        ("10.0.0.5", "10.0.0.5"),
        ("", ""),
    ],
)
def test_asset_key(value, key):
    assert asset_key(value) == key


def test_asset_covers():
    assert covers("app.example.com", "app.example.com/login")
    assert covers("app.example.com", "app.example.com:8443/admin")  # bare host: any port
    assert covers("app.example.com/api", "app.example.com/api/users")
    assert not covers("app.example.com/api", "app.example.com/apix")
    assert not covers("app.example.com/api", "app.example.com/login")
    assert not covers("app.example.com:8443", "app.example.com/login")
    assert not covers("example.com", "app.example.com/login")
    assert covers("*.example.com", "app.example.com:8080/x")
    assert covers("*.example.com", "example.com/")
    assert not covers("*.example.com", "badexample.com")
    assert suggestion_name("https://Shop.example.com/cart?id=1") == "https://shop.example.com"
    assert suggestion_name("com.example.mobile") == "com.example.mobile"
    assert suggestion_name("CDN.example.com:443/assets/app.js") == "cdn.example.com"


def test_asset_stats_counts_last_tested_and_suggestions():
    p1, p2 = "p1", "p2"
    projects = {
        p1: {"name": "Q1 web", "status": "completed", "end_date": "2026-03-01", "scope": ""},
        # names the API in scope without reporting anything on it
        p2: {"name": "Q3 API", "status": "completed", "end_date": "2026-09-01", "scope": "- https://api.example.com/v1\n- e.g. staging"},
    }
    assets = [
        {"_id": "web", "client_id": "c", "name": "https://app.example.com", "key": "app.example.com", "asset_type": "web"},
        {"_id": "api", "client_id": "c", "name": "api.example.com", "key": "api.example.com", "asset_type": "api"},
    ]
    findings = [
        {"_id": 1, "project_id": p1, "severity": "high", "status": "open", "asset_type": "web",
         "affected_assets": ["https://app.example.com/login", "https://app.example.com/reset"], "created_at": "2026-02-20"},
        {"_id": 2, "project_id": p1, "severity": "low", "status": "closed", "asset_type": "web",
         "affected_assets": ["https://app.example.com/"], "created_at": "2026-02-21"},
        {"_id": 3, "project_id": p1, "severity": "medium", "status": "open", "asset_type": "web",
         "affected_assets": ["https://shop.example.com/cart", "https://shop.example.com/pay"], "created_at": "2026-02-22"},
    ]
    rows, suggestions = asset_stats(assets, findings, projects, today="2026-12-01")
    web, api = rows
    assert (web["findings_total"], web["open_total"], web["open_by_severity"]["high"]) == (2, 1, 1)
    assert web["last_tested"] == "2026-03-01" and [p["name"] for p in web["projects"]] == ["Q1 web"]
    assert (api["findings_total"], api["last_tested"]) == (0, "2026-09-01")
    assert suggestions == [{"name": "https://shop.example.com", "asset_type": "web", "findings_total": 1, "open_total": 1}]
