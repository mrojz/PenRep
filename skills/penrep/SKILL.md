---
name: penrep
description: Work with PenRep, the security team's pentest reporting and project-management platform, through its MCP server. Use when the user wants to create, update, review or retest pentest findings, attach evidence (HTTP requests, screenshots, Burp traffic), check project or finding status, record security checklist results, mark a finding as fixed (developers), get client/management stats, manage the findings library, generate a pentest report, or build a custom Word report template.
---

# PenRep (MCP)

PenRep exposes an MCP server named `penrep`. Its tools may appear prefixed by the client, for example `mcp__penrep__create_finding` in Claude Code or `penrep-create_finding` in Copilot. Every call runs as the user who owns the API token, with that user's project permissions.

## Before you start

- If no `penrep` tools are available, tell the user to connect the server: in PenRep open **My account → API tokens & MCP**, generate a token and follow the snippet for their client. Do not guess URLs or tokens.
- If a write tool fails with "This API token is read-only", tell the user they need a **Read & write** token. Do not retry.
- Nothing can be deleted through MCP. If the user asks for a deletion, explain that it must be done in the web app.
- **Word report templates are a key job.** When the user sends a `.docx` report or asks for a custom report layout, follow *Custom report templates (Word)* below step by step, starting with `get_report_template_guide`. Never skip validation or upload without the user's confirmation.
- Call `whoami` once if you need the user's role or token scope. What a user may do depends on the role: **admin** and **manager** see everything, including `client_overview`; a **pentester** tests and writes findings; a **developer** only sees the projects they are assigned to, read-only, plus `mark_finding_fixed`.

## Core rules

1. **House style first.** Before you write or reword any finding or template text (title, description, impact, exploitability, steps to reproduce, recommendation, references), call `get_writing_style_guide` and follow it exactly. Admins can edit the guide in PenRep, so never rely on a remembered version. It currently requires, among other things:
   - British English; third person; present tense.
   - Description: 2–3 sentences.
   - Impact: exactly one sentence, starting "An attacker may…".
   - Exploitability: "Easy|Moderate|Complex, as …".
   - Steps: numbered.
   - Recommendation: 2–3 "- " bullets.
   - References: 2–3 items of the form "Title – URL".
2. **Valid values only.** Get severities, statuses, asset types, project types and roles, and retest results from `get_reference_data`. `category` must come from `categories_by_asset_type[asset_type]` (web → OWASP Top 10, android/ios → OWASP Mobile Top 10, api → OWASP API Top 10).
3. **Library first.** Before you create a finding, `search_library` with 2–3 keyword variants (e.g. "IDOR", "authorization", "access control"). If a template fits, call `create_finding` with `template_id` and pass only the fields that differ for this instance: affected assets, steps, asset type, and a description adapted to the instance. Fields you omit are copied from the template.
4. **No duplicates.** Before you create a finding, call `list_findings(project_id=…, query=<keyword>)`. If the same weakness already exists, do NOT create it again: reuse its `finding_id`, attach any new evidence to it, and add a new location to `affected_assets` (`update_finding` with the full merged list). The server also refuses to create a second finding with the same title and returns the existing one with `already_exists=true`.
5. **Never invent evidence.** Steps, endpoints, parameters and payloads must come from what the user gave you or from real tool output (e.g. Burp). Ask if something is missing.
6. **Confirm the target.** If the project is ambiguous, call `list_projects(query=…)` and ask the user. Before bulk changes (more than ~3 findings), summarise the plan and get confirmation.
7. **Report what you did.** After writes, give the finding `ref` (e.g. `MB24-003`), the title and the severity, and mention where to review it in PenRep.

## Evidence rules (mandatory)

PenRep reports are for internal teams, and developers must be able to verify every finding from its evidence.

1. **Only real HTTP request/response proof.** Evidence is the Burp-style request/response screenshot, created by `add_http_evidence`. The server renders it from the raw HTTP messages. You only pass text.
2. **Never create images yourself.** Do not draw, generate, render or "design" images; do not convert text, HTML, JSON or PDF files into images (no PIL/Pillow, matplotlib, headless browser, canvas, ImageMagick, `wkhtmltoimage` or similar); do not use `add_image_evidence` for HTTP traffic. If you catch yourself producing an image or a PDF as evidence, stop and use `add_http_evidence` instead.
3. **`add_image_evidence` is only for an existing screenshot file the user gave you** (e.g. a mobile app screen). Never for anything you produced.
4. **No masking, ever.** Keep cookies, session IDs, `Authorization` headers, CSRF tokens, JWTs and credentials exactly as captured. Do not truncate, redact, replace with `***` or `<token>`, or "clean up" the messages. Only mask if the user explicitly asks.
5. **Real traffic only, from Burp when it is available.** If the Burp MCP tools are connected (Burp running on the same machine or reachable), always take the request and response from Burp: `get_proxy_http_history_regex`, `get_organizer_items_regex`, or `send_http1_request` / `send_http2_request` to reproduce the issue and capture the real response. Use the user's pasted traffic only when Burp is not connected. Never write a request/response from memory or by guessing the response. If the real response is not available, ask.
6. **One evidence per request/response pair, several when the issue needs them.** For example, an IDOR needs at least: (1) the request that returns the victim's object using the attacker's session, and (2) the legitimate request showing the same object belongs to the victim (or the same call with the correct owner). A privilege escalation, a missing authentication check or a CSRF may also need a baseline request and the abused request. Attach each pair with its own `add_http_evidence` call, in the order a developer should read them, with captions such as `Request 1/2 – victim's invoice returned to attacker`.
7. **Explain the evidence in the steps to reproduce.** The numbered steps must reference every evidence in order ("Send the request shown in evidence 1 …", "Replay it with the session of user B, as in evidence 2 …") and state what the response proves.
8. **Always highlight what proves the issue (required).** Every `add_http_evidence` call needs `highlight_request` and/or `highlight_response`: up to 3 substrings each, copied exactly from the message (at least 2 characters). Mark the tampered parameter, ID or payload in the request and the leaked value, reflected payload, error or missing/weak header in the response. The server rejects calls without highlights or with text that is not in the message. This gives the same result as a highlighted Burp screenshot; Burp's MCP cannot take screenshots of its window, so never try to capture the screen.
9. **No text evidence.** There is no text-evidence tool. Put command output, code or notes that support a finding in its steps to reproduce (in a fenced code block), not as evidence.
10. **Nothing else.** The evidence is the highlighted request/response and a one-line caption. No extra images, diagrams, summaries or annotations that repeat what the HTTP pair already shows. Pass `response` only if you have the real one; a request-only evidence is fine.

## Field formats

| Field | Format |
|---|---|
| `severity` | `critical`, `high`, `medium`, `low`, `info`. Keep it consistent with the CVSS score. |
| `cvss_vector` | Full CVSS 3.1 vector, e.g. `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`. The server computes the score. |
| `asset_type` | `web`, `android`, `ios`, `api`, `other` |
| `affected_assets` | List; `System name \| URL` or a plain URL/host (the project name is then used as the system) |
| `references` | List of `Title – URL` |
| `status` | `open`, `in_remediation`, `ready_for_retest`, `closed`, `risk_accepted`, `false_positive`. `closed` cannot be set with `update_finding`: record a `fixed` retest with `add_retest` instead. |
| `due_date` | `YYYY-MM-DD`; omit it to apply the SLA for the severity |

Text fields support light markup: `**bold**`, `` `code` ``, fenced ``` code blocks ``` and `- ` bullets. Put endpoints, parameters and headers in `inline code`.

`update_*` tools change only the fields you pass. An empty string clears a text field and an empty list clears a list. `update_project(members=…)` **replaces** the whole member list and must keep at least one lead, so read the project first.

## Workflows

### Create a finding from the user's description
1. Get the project id (`list_projects`), then `get_reference_data` and `get_writing_style_guide`.
2. Check for duplicates (`list_findings`) and search the library (`search_library`, then `get_library_template` to read a candidate).
3. Call `create_finding` with `template_id`, adapting the fields, or without a template, filling all fields in the house style.
4. Attach evidence **only as HTTP request/response proof** (see the *Evidence rules* section below): one `add_http_evidence` call per request/response pair, with a caption such as `Request 1/2 – POST /api/login` and the highlights that prove the issue.
5. If the vulnerability is likely to recur and no template matched, offer `save_finding_to_library`.

### From Burp Suite traffic (when the Burp MCP tools are also available)
1. Find the exchange with `get_proxy_http_history_regex` or `get_organizer_items_regex` (or start from `get_scanner_issues`). `get_active_editor_contents` returns only the message open in the user's active editor (e.g. a Repeater request); to get the matching response, send it again with `send_http1_request` / `send_http2_request`.
2. Base the finding on that exact request and response, using the endpoint, parameter and observed behaviour in the steps.
3. Attach each exchange unchanged with `add_http_evidence`: the raw request and response as Burp returned them, plus `highlight_request` / `highlight_response` with the exact substrings that prove the issue. Never mask cookies, session IDs, CSRF tokens or JWTs.
4. Tip: the PenRep Burp extension (right-click → **Send to PenRep**) does all of this server-side in one step.
5. Saved login flows (role sessions used for retests) are recorded in Burp (**Save as PenRep login flow**, then **✨ Analyse with AI**) and are never available through MCP, because they contain credentials. For authenticated retests, point the user to Burp's *Replay & retest* or the web app's *Retest now*.

### Retest
1. Call `get_finding` to read the current state and earlier retests, and `list_saved_requests(finding_id)` for the raw requests that proved it (with their original response and session role).
2. If the Burp MCP tools are available, replay each saved request with `send_http1_request` / `send_http2_request`. If its session expired, take a fresh cookie/token from the newest matching request in Burp's proxy history first. Compare the new response with the original one. Never guess the result.
3. Call `add_retest(finding_id, result=fixed|not_fixed|partially_fixed, notes=…)`. The status follows automatically: fixed → closed, not_fixed → open, partially_fixed → in_remediation.
4. Attach the PoC to the retest with `add_http_evidence` and `retest_id=<new_retest_id>` (one call per request/response pair, with highlights, following the evidence rules above).
5. To correct a retest, use `update_retest`.
6. Tip: Burp's *Replay & retest* and the web app's *Retest now* do this with the project's saved login flows (fresh sessions, one-time codes), which MCP cannot use.

### Developers: mark a finding as fixed
- When a developer says a fix is deployed, call `mark_finding_fixed(finding_id)`. The finding becomes `ready_for_retest`; a pentester then retests it. Developers cannot close, edit or retest findings, and closed findings cannot be changed.
- To show a developer what is left: `list_findings(status="open")` (it lists only their projects).

### Security checklists
1. `get_project_checklist(project_id)` lists the project's checklists with each control's result and counts; filter with `status="not_tested"` or `status="fail"`, and pass `control_id` for a control's full test steps and pass/fail criteria. If `selection_is_suggestion` is true or a needed checklist is missing (e.g. API or mobile), choose them with `set_project_checklists(project_id, checklist_ids)` from `available_checklists` (this replaces the selection; recorded results are kept).
2. Record results with `set_checklist_results(project_id, items=[{checklist_id, control_id, status, note, finding_ids}])`: `pass`/`fail` only after real testing, `na` when the control does not apply, with a short note of what was tested and seen. A `fail` must link the finding(s) that document it (`finding_ids`; `suggested_findings` lists likely matches). Create the finding first if it does not exist.
3. Failed controls count like findings in the report's OWASP Top 10 table: the row stays **Not compliant** until the linked findings are resolved.

### Status and triage
- Use `dashboard_summary` for the overall picture.
- Use `list_findings(status="open", severity="critical,high", overdue=true)` for what is urgent, and `due_within_days=14` for what is due soon. Add `company_id` (from `list_companies`) to limit it to one client.
- Use `get_project` for scope, team and report texts.
- Present results as a short table: ref, title, severity, status, due date.

### Client / management overview (admins, managers and pentesters)
- Call `client_overview` (optionally with `company_id`). Each client has a traffic-light `status` (`action`, `watch`, `ok`), a `risk` (highest open severity), open and overdue counts by severity, findings awaiting retest (`pending_verification`), the fixed-on-time rate (`fixed_on_time` / `fixed_with_due`), `avg_days_to_fix`, findings found and fixed in the last `trend_days` days, `recurring` weaknesses and the projects.
- Managers want stats, not detail. Lead with the clients that need action, then one short table: client, status, risk, open, overdue, fixed on time (%). Name recurring weaknesses by their plain category (e.g. "Broken Access Control", never "A01:2025 – Broken Access Control").
- Drill down with `list_findings(company_id=…, status="open")` only if asked.

### Client assets (admins, managers and pentesters; only admins and managers add or update assets)
- `list_client_assets(company_id)` returns the client's inventory: each asset (URL, host, `*.domain`, IP or app ID) with type, environment, open findings by severity, `findings_total`, `last_tested` and projects, plus `suggestions` (hosts seen in the client's findings that no asset covers).
- Findings link to assets automatically: a finding belongs to an asset when one of its affected assets falls under it (a host covers all its paths and ports; `*.example.com` covers subdomains). Never edit findings to "attach" them to an asset.
- For "which findings are on X?" use `list_findings(asset_id=…, status="open")`. For "what hasn't been tested lately?" sort by `last_tested` (null = never tested).
- `add_client_asset(company_id, name, asset_type, environment, notes)` adds one; offer to add the `suggestions` when the user asks to complete the inventory, and confirm the list first. `update_client_asset` changes fields. Removing an asset is only possible in the web app.

### Report
1. Before generating, check that `executive_summary` and `conclusion` are filled (`get_project`). If they are empty, offer to draft them in the house style and save them with `update_project`. Base them only on the project and its findings (`get_project`, `list_findings(project_id=…)`); never invent findings, counts or systems. The executive summary is for non-technical readers (2–4 short paragraphs: scope, overall risk, the most important issues, the main recommendation); the conclusion is a brief wrap-up with the priority remediation steps. (In the web app, the ✨ button next to each field drafts it too.)
2. Make sure every finding has the right `category`: the report's OWASP Top 10 table marks a category **Not compliant** while any finding (or failed checklist control) in it is unresolved, and **Compliant** otherwise.
3. Call `generate_report(project_id, format="docx"|"pdf")`. It returns a download link valid for 15 minutes. Use `embed_file=true` only if the client can save attachments. The document history ("Change Author") shows the full name of the user who generates the report, i.e. the token's owner, and the dates are set to the generation date.

### Custom report templates (Word) — follow this exactly
Use this whenever the user wants reports in their own layout: "make our reports look like this .docx", "use the client's template", "add our logo / change the report layout", or they send a past report. A template that is rushed renders broken reports for every project, so never skip a step. The MCP prompt `build_report_template` gives the same steps.

**1. Read the guide.** Call `get_report_template_guide(project_id=…)` with a project that has findings and retests (`list_projects`). Read `workflow`, `starting_points`, `convert_filled_report`, `section_map`, `python_docx_recipe`, `syntax` and `done_checklist`. Use only placeholders listed in it; never invent names.

**2. Pick the starting point.**

| The user gives you | Do this |
|---|---|
| A past **filled** report (most common) | Convert it: keep its layout, replace every value with a placeholder, keep ONE finding section. The result must contain no data from that report. |
| A blank or branded `.docx` (cover, logo, styles) | Add the sections they want in the document's own styles, using `section_map` and `minimal_example`. |
| "Change X in our report" | `get_report_template(which="current")` (admins) or `which="builtin"`, and change only X. |
| Nothing | Ask for their document, or start from `get_report_template(which="builtin")`. |

**3. Outline and plan before editing.** Load the `.docx` with python-docx and print every body paragraph and table in order (style + text; first rows of tables), then the headers and footers (`outline()` in `python_docx_recipe`). Show the user a short section → placeholder plan:

| Section | Placeholders |
|---|---|
| Cover, header, footer | `{{report_title}}` `{{subject}}` `{{organization}}` `{{date_long}}` `{{classification}}` `{{version}}` |
| Document control / revision history | header row + ONE row: `{{version}}` `{{date}}` `{{author}}` `{{report_description}}` |
| Distribution list, team, reviewer | ONE row each: `{{d.name}}` … / `{{a.name}}` … / `{{rv.name}}` … |
| Executive summary, scope, methodology, conclusion | ONE paragraph each: `{{rich:executive_summary}}`, `{{rich:scope}}`, `{{rich:methodology}}`, `{{rich:conclusion}}` |
| Severity counts / chart | `{{count.critical}}` … `{{count.total}}`; existing Word charts are filled automatically |
| Findings overview table | header row + ONE row: `{{f.index}}` `{{f.ref}}` `{{f.title}}` `{{f.severity}}` `{{f.fix_status}}` |
| OWASP Top 10 table | `{{owasp.A01}}` … `{{owasp.A10}}` |
| Finding details | ONE section between `{{#findings}}` and `{{/findings}}` using `{{f.*}}`, `{{rich:f.description}}`, `{{rich:f.impact}}`, `{{rich:f.steps}}`, `{{rich:f.recommendation}}`, `{{list:f.references}}`, `{{evidence:f.evidence}}`, an assets table row `{{asset.system}}` `{{asset.url}}`, and `{{#each f.retests as rt}}` … `{{/each}}` for retest PoCs |

**4. Edit a copy** with python-docx, using the helpers in `python_docx_recipe` (`set_text` keeps the run formatting, `add_paragraph_after`, `keep_one_data_row`, `delete`). If you cannot run code, do not produce the file yourself: give the user numbered, per-section edits to make in Word, then validate the file they send back.
- Keep the document's styles, fonts, cover, logo, headers, footers, table formatting and static wording. Only data becomes placeholders.
- `{{key}}` / `{{f.title}}` are inline and keep the formatting of the run they start in.
- `{{rich:…}}`, `{{list:…}}`, `{{evidence:…}}` and every block marker (`{{#findings}}`, `{{/findings}}`, `{{#each list as x}}`, `{{/each}}`, `{{#if key}}`, `{{/if}}`) must be the only text in their paragraph. Open and close markers must be siblings (same body or same table cell).
- `{{#findings}} … {{/findings}}` are top-level body paragraphs, never inside a table. Keep only the FIRST finding section of a filled report inside them and delete the others.
- Repeating tables keep the header row and exactly ONE data row; the row repeats per item.
- Screenshots become `{{evidence:f.evidence}}` (wrap with `{{#if f.evidence}}` … `{{/if}}` when it has a caption heading).
- Never type report data, counts, CVSS values or severity/status/OWASP cell colours: the engine fills and colours them.
- Keep the table of contents field; do not type page numbers. Never delete a paragraph that holds a section break (`w:sectPr`): clear its text instead.

**5. Validate in a loop.** Call `validate_report_template(template_base64, project_id=…, forbidden_text=[…])`. For a converted report, `forbidden_text` lists values from the source: client and system names, project code, hosts and URLs, finding titles, tester names. Fix every error and warning and repeat until `ok` is true. Then check `rendered_summary`: the expected top-level headings, and every finding named in exactly one heading. Unknown placeholders stay in the report as typed, so one typo is visible to the client.

**6. Review with the user.** Give them the template and a rendered sample (`return_rendered=true`), and walk through `done_checklist`.

**7. Upload only after the user confirms:** `upload_report_template` (admins, read-write token). It validates again and refuses a template with errors. Non-admins hand the file to an admin, who uploads it in PenRep under Settings → *Word report template*. To go back to the built-in layout, an admin removes the template there.

### Library maintenance
- Use `search_library` and `get_library_template`, then `create_library_template` or `update_library_template`. Only the template's author or an admin can update it.
- Templates created by the Burp extension are marked "AI draft – needs review". The review flag is cleared by saving the template in the web app.
