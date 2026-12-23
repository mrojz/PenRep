"""End-to-end smoke test against a running API.

Usage (uses a throwaway database):
    set MONGO_DB=penrep_test & uvicorn app.main:app --port 8001
    python tests/smoke_test.py http://localhost:8001
"""
import io
import json
import sys
from datetime import date, timedelta

import httpx
from PIL import Image
from pymongo import MongoClient

sys.path.insert(0, ".")
from app.security import hash_password  # noqa: E402

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8001"
H = {"X-Requested-With": "penrep"}

mongo = MongoClient("mongodb://localhost:27017")
mongo.drop_database("penrep_test")
mongo["penrep_test"].users.insert_one({
    "username": "admin", "full_name": "Admin", "role": "admin", "active": True, "token_version": 0,
    "password_hash": hash_password("AdminPass123!"),
})


def check(resp: httpx.Response, code: int = 200):
    assert resp.status_code == code, f"{resp.request.method} {resp.request.url} -> {resp.status_code}: {resp.text}"
    return resp.json() if "json" in resp.headers.get("content-type", "") else resp.content


admin = httpx.Client(base_url=BASE, headers=H)
check(admin.post("/api/auth/login", json={"username": "admin", "password": "wrong"}), 401)
check(admin.post("/api/auth/login", json={"username": "admin", "password": "AdminPass123!"}))
assert httpx.post(f"{BASE}/api/auth/logout").status_code == 403, "CSRF header must be required"

alice = check(admin.post("/api/users", json={"username": "alice", "full_name": "Alice Tester", "password": "AlicePass123!"}), 201)
bob = check(admin.post("/api/users", json={"username": "bob", "full_name": "Bob Developer", "password": "BobPass12345!", "role": "developer"}), 201)
carol = check(admin.post("/api/users", json={"username": "carol", "full_name": "Carol PM", "password": "CarolPass123!", "role": "manager"}), 201)
dave = check(admin.post("/api/users", json={"username": "dave", "full_name": "Dave Outsider", "password": "DavePass1234!", "role": "developer"}), 201)

project = check(admin.post("/api/projects", json={
    "name": "Mobile Banking API", "code": "MB24", "project_type": "api", "status": "in_progress",
    "start_date": date.today().isoformat(), "end_date": (date.today() + timedelta(days=10)).isoformat(),
    "scope": "- https://api.example.local\n- Mobile app v5.2", "executive_summary": "Testing **found** issues.",
    "project_manager_id": carol["id"],
    "members": [{"user_id": alice["id"], "role": "tester"}, {"user_id": bob["id"], "role": "developer"}],
}), 201)
pid = project["id"]
assert project["access"]["can_manage"] and project["members"][0]["role"] == "lead"


def login(name, pw):
    c = httpx.Client(base_url=BASE, headers=H)
    check(c.post("/api/auth/login", json={"username": name, "password": pw}))
    return c


a, b, c, d = login("alice", "AlicePass123!"), login("bob", "BobPass12345!"), login("carol", "CarolPass123!"), login("dave", "DavePass1234!")

# visibility: admins, managers and pentesters see every project; developer accounts only their own
assert len(check(d.get("/api/projects"))) == 0
check(d.get(f"/api/projects/{pid}"), 404)
assert len(check(c.get("/api/projects"))) == 1
assert check(b.get(f"/api/projects/{pid}"))["access"]["is_developer"]

# permissions
check(c.put(f"/api/projects/{pid}", json={"status": "reporting"}))  # manager can change status
check(c.put(f"/api/projects/{pid}", json={"members": []}), 400)  # a project keeps a lead
check(admin.put(f"/api/projects/{pid}", json={"members": [{"user_id": bob["id"], "role": "lead"}]}), 400)  # developer stays developer
check(b.post(f"/api/projects/{pid}/findings", json={"title": "x", "severity": "low"}), 403)  # developer cannot add
check(b.put(f"/api/projects/{pid}", json={"status": "completed"}), 403)
check(a.put(f"/api/projects/{pid}", json={"executive_summary": "Updated by tester"}))

# library
tpl = check(a.post("/api/library", json={"title": "SQLi", "severity": "critical", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "description": "desc", "references": ["https://owasp.org", " "]}), 201)
assert tpl["cvss_score"] == 9.8 and tpl["references"] == ["https://owasp.org"]
check(b.put(f"/api/library/{tpl['id']}", json={"title": "hijack"}), 403)

# findings
f1 = check(a.post(f"/api/projects/{pid}/findings", json={
    "title": "SQL Injection in /login", "severity": "critical", "cvss_vector": tpl["cvss_vector"], "template_id": tpl["id"],
    "affected_assets": ["https://api.example.local/login"], "description": "The `user` param is injectable.\n\n```\nGET /login?user=' OR 1=1--\n```",
    "recommendation": "- Use prepared statements\n- Least privilege", "references": ["https://owasp.org"],
}), 201)
assert f1["ref"] == "MB24-001" and f1["cvss_score"] == 9.8 and f1["due_date"]
f2 = check(a.post(f"/api/projects/{pid}/findings", json={"title": "Verbose errors", "severity": "low", "due_date": "2020-01-01"}), 201)
assert f2["overdue"] and f2["cvss_score"] is None
check(a.post(f"/api/projects/{pid}/findings", json={"title": "Bad", "severity": "low", "cvss_vector": "CVSS:3.1/AV:X"}), 400)
check(a.put(f"/api/findings/{f2['id']}", json={"cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"}))
assert check(a.get(f"/api/findings/{f2['id']}"))["cvss_score"] == 3.1
check(a.put(f"/api/findings/{f2['id']}", json={"cvss_vector": ""}))
assert check(a.get(f"/api/findings/{f2['id']}"))["cvss_score"] is None

# evidence
buf = io.BytesIO()
Image.new("RGB", (640, 360), "white").save(buf, format="JPEG")
ev = check(a.post(f"/api/findings/{f1['id']}/evidence/image", files={"file": ("shot.jpg", buf.getvalue(), "image/jpeg")}, data={"caption": "Login bypass"}), 201)
check(a.post(f"/api/findings/{f1['id']}/evidence/image", files={"file": ("x.png", b"not an image", "image/png")}), 400)
txt = check(a.post(f"/api/findings/{f1['id']}/evidence/text", json={"caption": "Request", "content": "POST /login HTTP/1.1\nHost: x"}), 201)
raw = check(b.get(ev["url"]))
assert raw[:2] == b"\xff\xd8"
check(d.get(ev["url"]), 404)
buf = io.BytesIO()
Image.new("RGBA", (300, 200), "red").save(buf, format="PNG")
ev2 = check(a.put(f"/api/evidence/{ev['id']}/file", files={"file": ("edited.png", buf.getvalue(), "image/png")}))
assert ev2["content_type"] == "image/png" and ev2["width"] == 300
check(a.post(f"/api/findings/{f1['id']}/evidence/reorder", json={"ids": [txt["id"], ev["id"]]}))
assert [e["id"] for e in check(a.get(f"/api/findings/{f1['id']}/evidence"))] == [txt["id"], ev["id"]]

# retest (PoC = screenshots/text scoped to the retest; legacy poc text still accepted)
today_iso = date.today().isoformat()
r = check(a.post(f"/api/findings/{f1['id']}/retests", json={"date": today_iso, "result": "not_fixed", "poc": "Still returns 200", "notes": "still vulnerable"}), 201)
assert r["status"] == "open" and r["retests"][0]["tester_name"] == "Alice Tester" and r["retests"][0]["poc"] == "Still returns 200"
rid = r["new_retest_id"]
check(a.post(f"/api/findings/{f1['id']}/evidence/text", json={"content": "HTTP/1.1 200 OK", "retest_id": rid}), 201)
assert len(check(a.get(f"/api/findings/{f1['id']}/evidence", params={"retest_id": rid}))) == 1
assert len(check(a.get(f"/api/findings/{f1['id']}/evidence"))) == 2  # finding evidence excludes the retest's
r = check(a.put(f"/api/findings/{f1['id']}/retests/{rid}", json={"date": today_iso, "result": "partially_fixed", "poc": "Partly blocked"}))
assert r["status"] == "in_remediation" and r["retests"][0]["poc"] == "Partly blocked"
r = check(a.post(f"/api/findings/{f1['id']}/retests", json={"date": today_iso, "result": "fixed", "poc": "Now returns 403"}), 201)
assert r["status"] == "closed"

# tracker & dashboard
assert len(check(c.get("/api/findings", params={"overdue": True}))) == 1
assert len(check(d.get("/api/findings"))) == 0
assert all(f["can_delete"] for f in check(a.get("/api/findings")))  # tester
assert not any(f["can_delete"] for f in check(b.get("/api/findings")))  # developer
dash = check(a.get("/api/dashboard"))
assert dash["overdue"] == 1 and dash["open_by_severity"]["low"] == 1

# reports
check(b.get(f"/api/projects/{pid}/report"), 403)  # developers cannot export
docx = check(c.get(f"/api/projects/{pid}/report", params={"format": "docx"}))
pdf = check(c.get(f"/api/projects/{pid}/report", params={"format": "pdf"}))
assert docx[:2] == b"PK" and pdf[:4] == b"%PDF"
open("tests/out_report.docx", "wb").write(docx)
open("tests/out_report.pdf", "wb").write(pdf)

# ---------- API tokens + MCP ----------
MCP = f"{BASE}/api/mcp"


def mcp_call(token, method, params=None, version="2025-06-18", expect=200):
    headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": version}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    resp = httpx.post(MCP, headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}, timeout=60)
    assert resp.status_code == expect, f"{method} -> {resp.status_code}: {resp.text}"
    return resp.json() if expect == 200 else resp


def tool(token, tool_name, /, **args):
    res = mcp_call(token, "tools/call", {"name": tool_name, "arguments": args})["result"]
    text = res["content"][0].get("text", "") if res["content"] else ""
    return res, text


check(a.post("/api/auth/tokens", json={"name": "x"}, headers={"X-Requested-With": ""}), 403)  # CSRF still applies
ro = check(a.post("/api/auth/tokens", json={"name": "Claude read", "scope": "read"}), 201)
rw = check(a.post("/api/auth/tokens", json={"name": "Copilot rw", "scope": "read_write", "expires_in_days": None}), 201)
assert ro["token"].startswith("penrep_") and ro["expires_at"] and rw["expires_at"] is None
listed = check(a.get("/api/auth/tokens"))
assert len(listed) == 2 and all("token" not in t and "token_hash" not in t for t in listed)
assert check(admin.get("/api/auth/tokens")) == []  # admins never see other users' tokens
check(admin.delete(f"/api/auth/tokens/{ro['id']}"), 404)
check(a.post("/api/auth/tokens", json={"name": "bad", "expires_in_days": 999}), 422)

mcp_call(None, "tools/list", expect=401)
assert "WWW-Authenticate" in mcp_call("penrep_bogus", "tools/list", expect=401).headers
for version in ("2025-03-26", "2025-06-18", "2025-11-25"):
    init = mcp_call(ro["token"], "initialize", {"protocolVersion": version, "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}, version=version)
    assert init["result"]["protocolVersion"] == version and init["result"]["serverInfo"]["name"] == "penrep"
ro_tools = {t["name"] for t in mcp_call(ro["token"], "tools/list")["result"]["tools"]}
rw_tools = {t["name"] for t in mcp_call(rw["token"], "tools/list")["result"]["tools"]}
assert "list_findings" in ro_tools and "create_finding" not in ro_tools and "create_finding" in rw_tools
assert not any(n.startswith("delete") for n in rw_tools)

res, text = tool(ro["token"], "whoami")
assert '"username":"alice"' in text.replace(" ", "") and not res.get("isError")
res, text = tool(ro["token"], "create_finding", project_id=pid, title="x", severity="low")
assert res["isError"] and "read-only" in text
res, text = tool(ro["token"], "list_findings", project_id=pid)
assert "SQL Injection in /login" in text
res, text = tool(ro["token"], "get_finding", finding_id=f1["id"])
assert "POST /login HTTP/1.1" in text and '"evidence"' in text
res, _ = tool(ro["token"], "get_evidence_image", evidence_id=ev["id"])
assert res["content"][0]["type"] == "image" and res["content"][0]["mimeType"] == "image/png"
assert "IMPACT" in tool(ro["token"], "get_writing_style_guide")[1]

res, text = tool(rw["token"], "create_finding", project_id=pid, template_id=tpl["id"], affected_assets=["https://api.example.local/search"])
assert not res.get("isError"), text
mf = __import__("json").loads(text)
assert mf["title"] == "SQLi" and mf["cvss_score"] == 9.8 and mf["ref"] == "MB24-003"
res, text = tool(rw["token"], "update_finding", finding_id=mf["id"], impact="An attacker may read the database.")
assert '"impact":"An attacker may read the database."' in text.replace(": ", ":")
res, text = tool(rw["token"], "add_retest", finding_id=mf["id"], result="not_fixed", notes="Still injectable")
assert '"status":"open"' in text.replace(" ", "")
mrid = __import__("json").loads(text)["new_retest_id"]
png = io.BytesIO()
Image.new("RGB", (50, 40), "blue").save(png, format="PNG")
res, text = tool(rw["token"], "add_image_evidence", finding_id=mf["id"], retest_id=mrid, caption="PoC",
                 image_base64=__import__("base64").b64encode(png.getvalue()).decode())
assert not res.get("isError") and '"width":50' in text.replace(" ", "")
res, text = tool(rw["token"], "update_retest", finding_id=mf["id"], retest_id=mrid, result="fixed")
assert '"status":"closed"' in text.replace(" ", "")
res, text = tool(rw["token"], "add_text_evidence", finding_id=mf["id"], content="GET /search?q=1' HTTP/1.1")
assert res.get("isError") and "add_text_evidence" not in rw_tools  # evidence is a screenshot or a rendered HTTP exchange
res, text = tool(rw["token"], "update_project", project_id=pid, members=[{"user_id": bob["id"], "role": "tester"}])
assert res["isError"] and "lead" in text  # same validation as the web app
res, text = tool(rw["token"], "get_project", project_id="0" * 24)
assert res["isError"] and "not found" in text.lower()
res, text = tool(rw["token"], "generate_report", project_id=pid, format="docx", embed_file=True)
assert not res.get("isError") and res["content"][1]["type"] == "resource"
link = text.split("): ", 1)[1].strip()
assert link.startswith("http://127.0.0.1:8001/api/mcp/download/") or "/api/mcp/download/" in link
assert httpx.get(link.replace(link.split("/api/")[0], BASE)).content[:2] == b"PK"
check(httpx.get(f"{BASE}/api/mcp/download/garbage"), 410)

# checklist selection, and the report template prompt + validation
mongo.penrep_test.checklists.insert_one({"key": "web", "name": "Web checklist", "asset_type": "web", "sections": ["Auth"],
                                         "controls": [{"id": "W-1", "section": "Auth", "title": "Login", "reviewed": True}]})
pc = json.loads(tool(rw["token"], "get_project_checklist", project_id=pid)[1])
avail = pc["available_checklists"]
assert avail and "selection_is_suggestion" in pc
assert "set_project_checklists" in rw_tools and "set_project_checklists" not in ro_tools
res, text = tool(rw["token"], "set_project_checklists", project_id=pid, checklist_ids=[avail[0]["id"]])
sel = json.loads(text)
assert not res.get("isError") and [c["checklist_id"] for c in sel["checklists"]] == [avail[0]["id"]]
assert sel["selection_is_suggestion"] is False
res, text = tool(rw["token"], "set_project_checklists", project_id=pid, checklist_ids=["0" * 24])
assert res["isError"] and "Unknown checklist" in text
prompts = mcp_call(ro["token"], "prompts/list")["result"]["prompts"]
assert [p["name"] for p in prompts] == ["build_report_template"]
msg = mcp_call(ro["token"], "prompts/get", {"name": "build_report_template", "arguments": {"source": "acme.docx"}})
msg = msg["result"]["messages"][0]["content"]["text"]
assert "acme.docx" in msg and "validate_report_template" in msg and "{{#findings}}" in msg
res, _ = tool(ro["token"], "get_report_template")
blob = res["content"][1]["resource"]["blob"]
res, text = tool(ro["token"], "validate_report_template", template_base64=blob, project_id=pid,
                 forbidden_text=["Executive Summary", "no-such-text"])
v = json.loads(text)
assert v["ok"] is False and "Executive Summary" in " ".join(v["errors"]) and "no-such-text" not in " ".join(v["errors"])
assert v["rendered_summary"]["headings"] and v["leftover_placeholders"] == []
assert '"python_docx_recipe"' in tool(ro["token"], "get_report_template_guide")[1]

check(d.post("/api/auth/tokens", json={"name": "dave", "scope": "read_write"}), 403)  # developer accounts get no tokens
erin = check(admin.post("/api/users", json={"username": "erin", "full_name": "Erin Leaver", "password": "ErinPass1234!"}), 201)
etok = check(login("erin", "ErinPass1234!").post("/api/auth/tokens", json={"name": "erin", "scope": "read"}), 201)["token"]

# Burp Suite extension endpoints (token auth only, no AI calls here)
def burp(method, path, token=None, **kw):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.request(method, f"{BASE}/api/burp{path}", headers=headers, timeout=30, **kw)


check(burp("GET", "/projects"), 401)
check(a.get("/api/burp/projects"), 401)  # session cookies are not accepted
check(burp("GET", "/projects", ro["token"]), 403)  # read-only token
bp = check(burp("GET", "/projects", rw["token"]))
assert bp["user"] and pid in [p["id"] for p in bp["projects"]]
check(burp("POST", "/send", rw["token"], json={"project_id": pid, "items": []}), 400)
check(burp("POST", "/send", rw["token"], json={"project_id": pid, "items": [{"url": "x", "request_b64": "x"}] * 6}), 422)
assert burp("POST", "/send", rw["token"], json={"project_id": "0" * 24, "issue": {"name": "x"}}).status_code in (404, 503)
check(burp("GET", f"/jobs/{'0' * 24}", rw["token"]), 404)

check(a.delete(f"/api/auth/tokens/{ro['id']}"))
mcp_call(ro["token"], "tools/list", expect=401)
assert len(check(a.get("/api/auth/tokens"))) == 1
mongo["penrep_test"].api_tokens.update_one({"_id": __import__("bson").ObjectId(rw["id"])}, {"$set": {"expires_at": __import__("datetime").datetime(2020, 1, 1)}})
mcp_call(rw["token"], "tools/list", expect=401)  # expired

# custom template with placeholders and content marker
from docx import Document  # noqa: E402

tdoc = Document()
tdoc.add_paragraph("{{organization}} – {{project_name}} ({{date}})")
tdoc.add_paragraph("{{content}}")
tdoc.add_paragraph("End of report")
tbuf = io.BytesIO()
tdoc.save(tbuf)
check(a.post("/api/settings/report-template", files={"file": ("t.docx", tbuf.getvalue())}), 403)
check(admin.put("/api/settings", json={"organization_name": "Test Bank", "sla_days": {"critical": 5}}))
assert check(a.get("/api/settings"))["sla_days"]["high"] == 30
check(admin.post("/api/settings/report-template", files={"file": ("t.docx", tbuf.getvalue())}))
out = Document(io.BytesIO(check(a.get(f"/api/projects/{pid}/report"))))
texts = [p.text for p in out.paragraphs]
assert texts[0].startswith("Test Bank – Mobile Banking API"), texts[0]
assert texts[-1] == "End of report" and "{{content}}" not in texts
open("tests/out_template_report.docx", "wb").write(check(a.get(f"/api/projects/{pid}/report")))

# client page and assets (admins, managers and pentesters read; admins and managers edit assets)
acme = check(admin.post("/api/companies", json={"name": "Acme Bank"}), 201)
check(admin.put(f"/api/projects/{pid}", json={"company_id": acme["id"]}))
assert check(a.get(f"/api/clients/{acme['id']}"))["name"] == "Acme Bank"  # pentesters see clients
assert any(co["id"] == acme["id"] for co in check(a.get("/api/clients/overview"))["companies"])
assert any(co["id"] == acme["id"] for co in check(a.get("/api/dashboard"))["client_summary"]["companies"])
check(a.get(f"/api/clients/{acme['id']}/assets"))
check(b.get(f"/api/clients/{acme['id']}"), 403)
check(b.get(f"/api/clients/{acme['id']}/assets"), 403)
assert check(c.get(f"/api/clients/{acme['id']}"))["asset_count"] == 0
inv = check(c.get(f"/api/clients/{acme['id']}/assets"))
assert inv["assets"] == [] and [s["name"] for s in inv["suggestions"]] == ["https://api.example.local"], inv
asset = check(c.post(f"/api/clients/{acme['id']}/assets", json={"name": "https://api.example.local/", "environment": "production"}), 201)
check(c.post(f"/api/clients/{acme['id']}/assets", json={"name": "https://api.example.local"}), 409)
check(c.post(f"/api/clients/{acme['id']}/assets", json={"name": "   "}), 422)
check(a.post(f"/api/clients/{acme['id']}/assets", json={"name": "x.example.local"}), 403)
inv = check(c.get(f"/api/clients/{acme['id']}/assets"))
row = inv["assets"][0]
assert row["findings_total"] == 2 and row["open_total"] == 0 and inv["suggestions"] == [], inv
assert [p["id"] for p in row["projects"]] == [pid] and row["last_tested"]
assert {f["id"] for f in check(c.get("/api/findings", params={"asset_id": asset["id"]}))} == {f1["id"], mf["id"]}
assert check(c.get("/api/findings", params={"asset_id": asset["id"], "status": "open"})) == []
check(a.put(f"/api/assets/{asset['id']}", json={"notes": "x"}), 403)
assert check(c.put(f"/api/assets/{asset['id']}", json={"notes": "Core API"}))["notes"] == "Core API"
assert check(c.get(f"/api/clients/{acme['id']}"))["asset_count"] == 1

ctok = check(c.post("/api/auth/tokens", json={"name": "carol", "scope": "read_write"}), 201)["token"]
res, text = tool(ctok, "add_client_asset", company_id=acme["id"], name="*.example.local")
assert not res.get("isError"), text
wid = json.loads(text)["id"]
res, text = tool(ctok, "add_client_asset", company_id=acme["id"], name="https://api.example.local")
assert res["isError"] and "already" in text
res, text = tool(ctok, "update_client_asset", asset_id=wid, environment="staging")
assert '"environment":"staging"' in text.replace(" ", ""), text
assert len(json.loads(tool(ctok, "list_client_assets", company_id=acme["id"])[1])["assets"]) == 2
assert len(json.loads(tool(ctok, "list_findings", asset_id=wid)[1])) == 2  # the wildcard covers api.example.local
etok_a = check(login("alice", "AlicePass123!").post("/api/auth/tokens", json={"name": "a2", "scope": "read_write"}), 201)["token"]
res, text = tool(etok_a, "list_client_assets", company_id=acme["id"])
assert not res.get("isError") and len(json.loads(text)["assets"]) == 2, text  # pentesters read clients
res, text = tool(etok_a, "add_client_asset", company_id=acme["id"], name="y.example.local")
assert res["isError"]  # but only admins and managers edit assets
check(c.delete(f"/api/assets/{wid}"))
check(c.delete(f"/api/assets/{wid}"), 404)

# password change invalidates other sessions
a2 = login("alice", "AlicePass123!")
check(a.post("/api/auth/change-password", json={"current_password": "AlicePass123!", "new_password": "AliceNewPass1!"}))
check(a.get("/api/auth/me"))
check(a2.get("/api/auth/me"), 401)

# deactivate + cascade delete
check(admin.put(f"/api/users/{dave['id']}", json={"active": False}))
check(d.get("/api/auth/me"), 401)
mcp_call(etok, "tools/list")
check(admin.put(f"/api/users/{erin['id']}", json={"active": False}))
mcp_call(etok, "tools/list", expect=401)  # deactivated users' tokens stop working
check(admin.put(f"/api/users/{check(admin.get('/api/auth/me'))['id']}", json={"active": False}), 400)
check(b.delete(f"/api/projects/{pid}"), 403)
check(admin.delete(f"/api/projects/{pid}"))
assert mongo["penrep_test"].evidence.count_documents({}) == 0
assert mongo["penrep_test"]["files.files"].count_documents({"filename": {"$ne": "report-template.docx"}}) == 0
check(admin.delete(f"/api/companies/{acme['id']}"))
assert mongo["penrep_test"].assets.count_documents({}) == 0

print("ALL SMOKE TESTS PASSED")
