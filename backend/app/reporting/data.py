from datetime import date

from .. import db
from ..common import get_settings, user_names
from ..models import DEFAULT_USER_ORGANIZATION, SEVERITIES

SEVERITY_COLORS = {
    "critical": "7F1D1D",
    "high": "DC2626",
    "medium": "EA580C",
    "low": "CA8A04",
    "info": "2563EB",
}
SEVERITY_LABELS = {s: s.capitalize() for s in SEVERITIES} | {"info": "Informational"}
STATUS_LABELS = {
    "open": "Open",
    "in_remediation": "In Remediation",
    "ready_for_retest": "Pending Verification",
    "closed": "Closed",
    "risk_accepted": "Risk Accepted",
    "false_positive": "False Positive",
}
TYPE_LABELS = {
    "web": "Web Application",
    "api": "API",
    "mobile": "Mobile Application",
    "network_internal": "Internal Network",
    "network_external": "External Network",
    "cloud": "Cloud",
    "wireless": "Wireless",
    "red_team": "Red Team",
    "other": "Other",
}
RETEST_LABELS = {"fixed": "Fixed", "not_fixed": "Not Fixed", "partially_fixed": "Partially Fixed"}
ASSET_TYPE_LABELS = {"web": "Web", "android": "Mobile (Android APK)", "ios": "Mobile (iOS IPA)", "api": "API", "other": "Other"}


def poc_sections(retests: list[dict]) -> list[dict]:
    """Retests that carry a proof of concept, oldest first, each with a report heading
    such as "PoC Fixed". The date is appended only when there are several, to tell them apart."""
    sections = [r for r in retests if (r.get("poc") or "").strip() or r.get("evidence")]
    sections = sorted(sections, key=lambda r: r.get("date") or "")
    many = len(sections) > 1
    return [
        r | {"heading": f"PoC {RETEST_LABELS.get(r.get('result_code'), r.get('result') or '')}".strip()
             + (f" ({r['date']})" if many and r.get("date") else "")}
        for r in sections
    ]


async def build_report_data(project: dict, include_info: bool = True, generated_by: dict | None = None) -> dict:
    from ..routers.findings import make_ref

    settings = await get_settings()
    query: dict = {"project_id": project["_id"], "status": {"$ne": "false_positive"}}
    if not include_info:
        query["severity"] = {"$ne": "info"}
    findings = [f async for f in db.findings.find(query).sort([("severity_rank", 1), ("cvss_score", -1), ("seq", 1)])]

    member_ids = [m["user_id"] for m in project.get("members", [])]
    retester_ids = [r.get("tester_id") for f in findings for r in f.get("retests", [])]
    names = await user_names(member_ids + retester_ids + [project.get("project_manager_id"), project.get("reviewer_id")])
    people_ids = [i for i in member_ids + [project.get("reviewer_id"), project.get("project_manager_id")] if i]
    people = {
        u["_id"]: {
            "name": u.get("full_name") or u["username"],
            "email": u.get("email") or "",
            "employee_id": u.get("employee_id") or "",
            "phone": u.get("phone") or "",
            "organization": u.get("organization") or DEFAULT_USER_ORGANIZATION,
        }
        async for u in db.users.find({"_id": {"$in": people_ids}})
    }

    evidence_by_finding: dict = {}
    async for ev in db.evidence.find({"finding_id": {"$in": [f["_id"] for f in findings]}}).sort("order", 1):
        item = {"kind": ev["kind"], "caption": ev.get("caption", "")}
        if ev["kind"] == "image":
            try:
                stream = await db.fs.open_download_stream(ev["file_id"])
                item.update(data=await stream.read(), width=ev.get("width") or 800, height=ev.get("height") or 600)
            except Exception:
                continue
        else:
            item["content"] = ev.get("content", "")
        key = (ev["finding_id"], ev.get("retest_id"))
        evidence_by_finding.setdefault(key, []).append(item)

    counts = {s: 0 for s in SEVERITIES}
    items = []
    for f in findings:
        counts[f["severity"]] += 1
        retests = [
            {
                "date": r.get("date", ""),
                "result": RETEST_LABELS.get(r.get("result"), r.get("result", "")),
                "result_code": r.get("result", ""),
                "tester": names.get(r.get("tester_id"), ""),
                "notes": r.get("notes", ""),
                "poc": r.get("poc", ""),
                "evidence": evidence_by_finding.get((f["_id"], r.get("id")), []),
            }
            for r in f.get("retests", [])
        ]
        items.append(
            {
                "ref": make_ref(project, f["seq"]),
                "title": f["title"],
                "severity": f["severity"],
                "severity_label": SEVERITY_LABELS[f["severity"]],
                "cvss_score": f.get("cvss_score"),
                "cvss_vector": f.get("cvss_vector"),
                "status": STATUS_LABELS.get(f["status"], f["status"]),
                "status_code": f["status"],
                "exploitability": f.get("exploitability") or "",
                "category": f.get("category") or "",
                "asset_type": f.get("asset_type") or "",
                "asset_type_label": ASSET_TYPE_LABELS.get(f.get("asset_type"), ""),
                "affected_assets": f.get("affected_assets") or [],
                "description": f.get("description") or "",
                "impact": f.get("impact") or "",
                "steps_to_reproduce": f.get("steps_to_reproduce") or "",
                "recommendation": f.get("recommendation") or "",
                "references": f.get("references") or [],
                "due_date": f.get("due_date") or "",
                "retests": retests,
                "poc_sections": poc_sections(retests),
                "evidence": evidence_by_finding.get((f["_id"], None), []),
            }
        )

    template_bytes = None
    if settings.get("report_template_file_id"):
        try:
            stream = await db.fs.open_download_stream(settings["report_template_file_id"])
            template_bytes = await stream.read()
        except Exception:
            template_bytes = None

    controls = await _checklist_controls(project)
    pm = project.get("project_manager_id")
    rv = project.get("reviewer_id")
    members = project.get("members", [])
    return {
        "settings": settings,
        "template_bytes": template_bytes,
        "generated": date.today().isoformat(),
        "generated_by": ((generated_by or {}).get("full_name") or (generated_by or {}).get("username") or "").strip(),
        "project": {
            "name": project["name"],
            "code": project.get("code") or "",
            "business_unit": project.get("business_unit") or "",
            "type": TYPE_LABELS.get(project.get("project_type"), project.get("project_type") or ""),
            "start_date": project.get("start_date") or "",
            "end_date": project.get("end_date") or "",
            "version": project.get("report_version") or "1.0",
            "description": project.get("description") or "",
            "scope": project.get("scope") or "",
            "out_of_scope": project.get("out_of_scope") or "",
            "methodology": project.get("methodology") or "",
            "executive_summary": project.get("executive_summary") or "",
            "conclusion": project.get("conclusion") or "",
            "project_manager": names.get(pm, "") if pm else "",
            "leads": [names.get(m["user_id"], "") for m in project.get("members", []) if m["role"] == "lead"],
            "testers": [names.get(m["user_id"], "") for m in project.get("members", []) if m["role"] in ("lead", "tester")],
            "project_type": project.get("project_type") or "",
            "report_title": project.get("report_title") or "",
            "report_description": project.get("report_description") or "",
            "distribution_list": project.get("distribution_list") or [],
            "reviewer": people.get(rv) if rv else None,
            "project_manager_person": people.get(pm) if pm else None,
            "assessors": [
                people[m["user_id"]]
                for role in ("lead", "tester")
                for m in members
                if m["role"] == role and m["user_id"] in people
            ],
        },
        "counts": counts,
        "findings": items,
        "controls": controls,
    }


async def _checklist_controls(project: dict) -> list[dict]:
    """Checklist controls of the project with their result; empty when no control has been marked yet."""
    if not await db.checklist_results.count_documents({"project_id": project["_id"]}, limit=1):
        return []
    from ..checklist_links import enabled_ids

    ids, _ = await enabled_ids(project)
    results = {
        (r["checklist_id"], r["control_id"]): r
        async for r in db.checklist_results.find({"project_id": project["_id"], "checklist_id": {"$in": ids}})
    }
    linked = {fid for r in results.values() for fid in r.get("finding_ids") or []}
    status = {f["_id"]: f["status"] async for f in db.findings.find({"_id": {"$in": list(linked)}}, {"status": 1})}
    out = []
    async for d in db.checklists.find({"_id": {"$in": ids}}):
        for c in d.get("controls") or []:
            r = results.get((d["_id"], c["id"])) or {}
            fs = [status[f] for f in r.get("finding_ids") or [] if f in status and status[f] != "false_positive"]
            out.append({
                "checklist": d.get("name", ""), "asset_type": d.get("asset_type", ""), "id": c["id"], "title": c.get("title", ""),
                "category": c.get("category", ""), "status": r.get("status", "not_tested"),
                # a failed control counts as fixed once every finding linked to it is closed
                "resolved": bool(fs) and all(s == "closed" for s in fs),
            })
    return out
