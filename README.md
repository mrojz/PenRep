<img src="docs/logo.svg" alt="PenRep logo" width="64">

# PenRep — Pentest Reporting & Project Management

[![CI](https://github.com/mrojz/PenRep/actions/workflows/ci.yml/badge.svg)](https://github.com/mrojz/PenRep/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mrojz/PenRep)](https://github.com/mrojz/PenRep/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A self-hosted platform that takes a penetration test from first request to final report, built
around the tools pentesters already use. A **Burp Suite extension** turns selected requests into
fully written findings with highlighted, Burp-style evidence; records **login flows per role**
(User A, User B, Admin) that AI ✨ analyses to extract the session token, flag OTP steps and replay
them on demand; and runs **one-click retests** and **security checklists** with an AI verdict and
proof for each. Findings, evidence, retests and developer fixes are tracked in one place, managers
get a plain **client dashboard** with the stats that matter, and a **Word or PDF report** (your own
template or the built-in one) is generated in one click. An **MCP server** and agent skill let AI
agents such as Claude Code or GitHub Copilot do the same work through chat.

**Demo (2 min):** a finding from Burp, AI edits, the findings library, an AI agent over MCP, a one-click
report, the developer fix, an OTP login flow, retests from Burp and the web, and the manager dashboard.

https://github.com/user-attachments/assets/70d3cf88-c5f7-403c-8884-718d349e9835

**Highlights**

- 📋 **From finding to report in one place**: findings, evidence, retests and a ready-to-send Word or PDF report.
- 🧑‍💼 **For managers too**: a dashboard with clear stats per client, overdue findings and remediation progress.
- 🛠️ **Developers close the loop**: they see their assigned findings and click *Mark as fixed*; a pentester verifies.
- 🔌 **Burp Suite extension**: send requests and findings, replay saved login flows per role, retest, and run checklists.
- 🤖 **MCP server + agent skill**: let Claude Code or GitHub Copilot log findings with Burp-style HTTP evidence.
- ✅ **Security checklists** for Web, API, Android and iOS, linked to findings and the report's OWASP table.

## Quick start

With Docker:

```bash
git clone https://github.com/mrojz/PenRep.git penrep && cd penrep
cp .env.example .env    # set JWT_SECRET and MONGO_PASSWORD
docker compose up -d --build
docker compose exec backend python -m app.manage create-admin admin "Administrator"
```

Then open http://localhost:3000. On Windows without Docker, with Python 3.11+, Node.js 20+ and MongoDB installed,
run `run.bat`. For sample data, see *Setup*. For HTTPS and backups, see *Docker*.

**Contents:** [Features](#features) · [Setup](#setup) · [Configuration](#configuration) · [AI assistant](#ai-assistant) ·
[MCP server](#mcp-server-connect-ai-assistants) · [Burp Suite extension](#burp-suite-extension) · [Docker](#docker) ·
[Report templates](#report-templates) · [Tests](#tests) · [Contributing](#contributing-security-and-licence)

| Layer    | Tech                                                           |
|----------|----------------------------------------------------------------|
| Backend  | FastAPI, PyMongo (async), GridFS, python-docx, ReportLab       |
| Frontend | Next.js 16 (App Router, client components), Tailwind CSS v4    |
| Database | MongoDB 6+                                                      |

```
Browser ──► Next.js :3000 ──(/api/* rewrite)──► FastAPI :8000 ──► MongoDB
```

The browser only talks to Next.js. Next.js forwards `/api/*` to FastAPI, so the
HttpOnly session cookie stays first-party (`SameSite=Strict`).

## Features

- **Projects**: type, business unit, dates, scope, methodology, and status.
  - Each project has its own roles: **Lead** (manages the project and its team), **Tester** (findings, evidence, retests, report text) and **Viewer** (read-only, can download reports).
  - **Developer** (for the team fixing the issues): managers and pentesters assign projects to developer accounts. A developer reads every finding in the assigned projects and can open its evidence. On a finding they click **Mark as fixed**: it becomes **Pending Verification** until a pentester confirms and closes it. Once a finding is closed (including Risk Accepted / False Positive), developers can no longer change its status. No retests, edits, saved requests, login flows, checklists, reports, API tokens or MCP.
  - Global roles: **Admin** (full access, manages users, companies and settings), **Manager** (all projects plus the Clients pages, including editing client assets) and **Pentester** (all projects: findings, evidence, retests and report text; read-only Clients pages). Developer accounts are limited to their assigned projects.
  - A **project manager** is optional. The PM can update status, dates and scope but cannot edit findings.
- **Companies (clients)**: projects and developer accounts can belong to a client company (Admin → Users for people, the project's Details tab or MCP for projects). The **Clients** page (Admins, Managers and Pentesters) shows per-client project counts, open findings by severity, overdue and pending-verification counts, and recurring categories (OWASP prefixes such as "A04:2025 –" are dropped so the same weakness groups together). The main dashboard lists every client worst first, linked to its client page, with its status, open issues by severity, late fixes, findings awaiting retest and fixed-on-time rate; each number opens the matching findings. Recurrence uses the stable OWASP category rather than free-text titles.
- **Client page and assets**: click a client to open its page, with an overview (posture, trend, projects), its findings (filter by status, severity, asset or overdue) and an **asset inventory** (Admins and Managers edit it; Pentesters can view it) (URLs, hosts, IPs or app IDs, with type, environment and notes). Findings link to assets automatically: a finding belongs to an asset when one of its affected assets falls under it (`https://app.example.com` covers every path on that host, a bare host covers every port, `*.example.com` covers subdomains). Each asset shows its open findings by severity, total findings, last tested date and projects; clicking it lists its findings. Hosts that appear in findings but not in the inventory are suggested for one-click adding.
- **Findings**:
  - Each finding gets an auto reference such as `IBP-001`.
  - Severity can come from an optional CVSS v3.1 calculator.
  - Text fields support markdown-lite: `**bold**`, `` `code` ``, bullet and numbered lists, and ``` code blocks.
  - Statuses: Open, In Remediation, Pending Verification, Closed, Risk Accepted, False Positive.
  - If no due date is given, it is set from the severity SLA.
- **Evidence**:
  - Add screenshots by upload, drag and drop, or **Ctrl+V paste**. Manual text evidence is disabled in the UI and the Burp extension; existing text evidence still shows.
  - Images are re-encoded on upload, which strips EXIF data.
  - The **image editor** has rectangle (custom colour, outline or filled), **blur**, **crop** and undo.
  - Saving an edit **replaces** the stored image, so redactions cannot be reversed.
- **Affected asset type**: Web, Android (APK), iOS (IPA), API or Other. It defaults from the project type. The **Category** list follows the type: OWASP Top 10:2025 (web), OWASP Mobile Top 10:2024 (Android/iOS) or OWASP API Security Top 10:2023 (API). Choose **Custom…** for free text.
- **Retests**: record the date, result, **PoC screenshots** (at least one; text/HTTP evidence can be added to the retest afterwards) and notes/justification. Retests can be edited or deleted; deleting one also deletes its screenshots.
  - The finding status follows the latest retest: Fixed → Closed, Not fixed → Open, Partially fixed → In Remediation.
  - In reports, each retest PoC is rendered as **PoC Fixed / PoC Not Fixed / PoC Partially Fixed** (with the date when there are several), in the same style as Detailed Steps, right after Detailed Steps and before Remediation.
- **Findings library**: reusable templates. Use them when creating a finding, or save any finding to the library.
- **Checklists**: built-in test checklists for **Web** (52 controls), **API** (32), **Android** (46) and **iOS** (41). Each control has its objective, steps, pass/fail criteria, evidence to capture, tools/commands, references, a safety level (passive / active / intrusive), instructions for an AI agent, and the library templates raised when it fails.
  - The **Checklist** tab on a project suggests checklists from the project type and its findings' asset types. You can change the selection. Mark each control **Pass / Fail / N/A** with an optional note, or mark a whole section's untested controls at once. When a control fails, one click opens a new finding pre-filled from a linked template.
    - **Findings ↔ controls**: a finding raised from a control is linked to it. A new finding from any source (UI, Burp, MCP) auto-fails a control only when its template or title matches exactly **one** control in the project's checklists. Templates shared by several controls show up as **Possibly related** suggestions instead. You can also link or unlink existing findings on a failed control. When an auto-failed control loses its last finding (deleted or marked false positive), it reverts to its previous status. Manual results are never changed automatically.
    - **Report**: the OWASP Top 10 table combines findings with checklist results. A category is **Not Compliant** while it has an unresolved finding or a failed control, and **Compliant** otherwise.
    - **From Burp**: the extension's **Run PenRep checklist** checks passive and active controls with the AI (see the Burp section).
  - Built-in content is AI-drafted and flagged **unreviewed**. Admins edit, add, delete or mark controls reviewed on the **Checklists** page. **Restore built-in** reloads the shipped version and keeps project results.
  - Content lives in `backend/app/checklists/*.json`. It is loaded on startup when missing. Templates it needs are added to the library, and new ones are marked AI draft. Validate edits with `python -m app.checklist_seed --check`. Force a reload of every checklist with `python -m app.checklist_seed --force`.
- **AI assistant** (GitHub Copilot): draft or improve a finding from a short description, accepting or rejecting each suggested field, and generate references (see *AI assistant* below).
- **Remediation tracker**: findings across all projects you can access. Filter by status, severity or overdue, and export to CSV.
- **Dashboard**: open findings by severity, overdue findings, findings due soon, findings ready for retest, and late projects.
- **Reports**:
  - **DOCX** (editable) and **PDF**.
  - Contents: cover, table of contents, executive summary, severity overview, findings summary, scope and methodology, detailed findings with figures and retest history, conclusion, and disclaimer.
  - The Word report uses the **standard pentest report** layout by default (see *Report templates* below). Admins can switch to the generic layout or upload their own template.
- **Security**:
  - Passwords hashed with argon2 and login throttling.
  - JWT stored in an HttpOnly cookie; it is revoked when the password changes or the user is deactivated.
  - CSRF protection through a required `X-Requested-With` header.
  - Personal API tokens for the MCP server, stored hashed, with read-only or read & write scope.
  - Strict input validation and per-project authorization on every endpoint.

## Requirements

- Python 3.11+
- Node.js 20+
- MongoDB running locally or reachable via `MONGO_URI`

## Setup

### 1. Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# create the first administrator (prompts for a password, min 10 chars)
.\.venv\Scripts\python.exe -m app.manage create-admin admin "Administrator"

# optional: add starter templates to the findings library
.\.venv\Scripts\python.exe -m app.manage seed-library

# optional: 10 demo client companies with projects and a year of findings (remove with --remove)
.\.venv\Scripts\python.exe -m app.demo_clients

.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

On first start, a random `JWT_SECRET` is generated and saved to `backend\.env`. Keep that file private.
Interactive API docs are at http://127.0.0.1:8000/api/docs.

### 2. Frontend

```powershell
cd frontend
npm install
npm run dev          # http://localhost:3000
```

On Windows, if PowerShell blocks `npm`, use `npm.cmd`.

## Configuration

Set backend options in the environment or in `backend\.env`:

| Variable         | Default                     | Notes                                                    |
|------------------|-----------------------------|----------------------------------------------------------|
| `MONGO_URI`      | `mongodb://localhost:27017` |                                                          |
| `MONGO_DB`       | `penrep`                    |                                                          |
| `JWT_SECRET`     | auto-generated              | Keep this the same across restarts and instances.        |
| `SESSION_HOURS`  | `8`                         | Session lifetime                                         |
| `COOKIE_SECURE`  | `false`                     | **Set `true` in production (HTTPS).**                    |
| `MAX_UPLOAD_MB`  | `15`                        | Image size limit. Keep it below the Next.js proxy limit of 25 MB. |
| `CORS_ORIGINS`   | empty                       | Only needed if the API is called directly from another origin. |
| `GITHUB_TOKEN`   | empty                       | Fallback AI provider (GitHub Copilot) when none is configured in **Settings → AI provider**. Keep it only in `backend\.env`. |
| `AI_MODEL`       | `claude-sonnet-5.5`         | Default model for the Copilot fallback, e.g. `claude-haiku-5.5` for faster replies. |
| `AI_TIMEOUT`     | `90`                        | Seconds to wait for an AI reply.                          |
| `AI_RUNTIME_DIR` | `backend\.copilot-runtime`  | Working/state directory for the Copilot runtime.         |
| `PUBLIC_URL`     | empty                       | Public base URL for links returned by the MCP server. If empty, it is taken from the request headers. |
| `FLOW_KEY`       | derived from `JWT_SECRET`   | Encrypts saved Burp login flows. If it (or `JWT_SECRET`, when unset) changes, existing flows can't be read and must be recorded again. |

Frontend:

| Variable  | Default                 | Notes                                                                 |
|-----------|-------------------------|-----------------------------------------------------------------------|
| `API_URL` | `http://127.0.0.1:8000` | FastAPI base URL. Rewrites are resolved at build time, so set this before `npm run build`. |
| `DEV_ORIGINS` | empty | `npm run dev` only: extra hosts allowed to open the dev server, comma separated (e.g. `192.168.1.27`). |

## AI assistant

Admins choose the provider in **Settings → AI provider**:

- **GitHub Copilot** (token + optional model), or **Server default**, which uses `GITHUB_TOKEN` / `AI_MODEL` from `backend\.env`.
- **OpenAI-compatible API**: any server exposing `/chat/completions` and `/models` (OpenAI, OpenRouter, Ollama, vLLM, LiteLLM…). Set the base URL (default `https://api.openai.com/v1`), default model and API key (the key may be empty for keyless local servers with a custom base URL).
- **Anthropic-compatible API**: `/v1/messages` and `/v1/models` (default `https://api.anthropic.com`). Needs an API key and a default model.

The API key is stored encrypted (like saved login flows) and is never returned by the API; leave the field untouched to keep it, or use *Clear*. The model pickers in Burp and web retests list the provider's models. The AI features are hidden or disabled until a provider is configured.

The finding form has a **✨ Ask AI** prompt bar and a **✨ Suggest references** button.

- **Ask AI**: describe the vulnerability or the change you want, for example "reflected XSS in `q` on /search, write the full finding". Press Enter to send (Shift+Enter for a new line), or use the quick chips *Write full finding*, *Improve wording*, *Fill missing fields*, *Make concise*. A running request can be cancelled.
  - The AI proposes new values for title, asset type, severity, CVSS vector, category (from the list for the asset type), ease of exploitation, affected assets, description, impact, steps, recommendation and references.
  - Each suggestion appears inline under its field, with a word-level diff. **Accept** or **Reject** each one; a sticky bar shows how many are pending, with **Accept all** / **Reject all**.
  - Nothing is saved until you save the finding.
- **House style**: every request includes the *AI writing style* guide from **Settings** (built-in default; *Restore default* resets it). It enforces British English, third-person active voice, 2–3 sentences for Description and **one sentence for Impact**, Ease of Exploitation as "Easy/Moderate/Complex, as …" (one sentence), 2–3 remediation bullets and 2–3 references, plus a worked example finding.
- **Modes**: the quick chips are fixed modes enforced by the server, not just prompts. *Fill missing fields* can only change empty fields; *Improve wording* and *Make concise* can only change existing text fields (never severity, CVSS, category, assets or references).
- **Normalisation**: Ease of Exploitation is normalised to "Level, as reason." (Difficult → Complex), references are limited to 3 and must be a URL or "Title – URL".
- **Suggest references**: replaces the list with the 2–3 best references ("Title – URL": OWASP Top 10 for the asset type, CWE, optionally a cheat sheet), keeping current ones that still fit. In Word reports, "Title – URL" renders as the title linked to the URL.
- The backend calls GitHub Copilot through the official Copilot SDK (`microsoft-copilot-sdk`), which runs the Copilot CLI runtime with no tools enabled.
  - Each request uses a throwaway session that is deleted afterwards.
  - Model output is validated: unknown fields, invalid CVSS vectors and non-HTTP links are dropped, and severity is forced to match the suggested CVSS score. If anything is dropped, the summary is regenerated from the remaining suggestions.
  - Requests are limited to 20 per user per minute.
- **Token**: use a fine-grained personal access token (`github_pat_…`) of an account with a Copilot licence. GitHub App or OAuth user tokens also work; classic `ghp_` tokens do not.
- **Data**: the prompt and the finding's text fields are sent to GitHub Copilot. Do not paste secrets, real credentials or customer data you are not allowed to share.

## MCP server (connect AI assistants)

PenRep includes a [Model Context Protocol](https://modelcontextprotocol.io) server, so assistants such as Claude, ChatGPT/OpenAI, GitHub Copilot, Cursor and Gemini can read and update your pentest data.

- **Endpoint**: `https://<your-penrep>/api/mcp` (served through the Next.js proxy). It uses Streamable HTTP in stateless JSON mode, and supports MCP protocol versions 2024-11-05 to 2025-11-25.
- **Authentication**: each user creates **personal API tokens** under **My account → API tokens & MCP** and sends them as `Authorization: Bearer penrep_…`.
  - **Access**: *Read-only* or *Read & write*.
  - **Expiry**: 30, 90 (default), 180 or 365 days, or none.
  - A user can have up to 20 tokens.
  - The token is shown once. Only its SHA-256 hash is stored.
  - Tokens are private to their owner; admins cannot list or revoke other users' tokens. A token stops working when it is revoked, when it expires, or when its user is deactivated.
  - The page generates ready-to-paste configuration for VS Code/Copilot, Copilot CLI, Claude Code, Claude Desktop (via `mcp-remote`), OpenAI Codex CLI, OpenAI API/Agents SDK, Cursor, Gemini CLI and other clients.
- **Permissions**: a token acts as its user, with the same project permissions as the web app. Read-only tokens do not see write tools. **No tool can delete anything.**
- **Read tools**:
  - `whoami`, `get_reference_data`, `get_writing_style_guide`, `dashboard_summary`
  - `list_projects`, `get_project`, `list_companies`
  - `client_overview` (admins, managers and pentesters): per-client traffic light, risk, open/overdue findings, fix-on-time rate and recurring weaknesses
  - `list_client_assets` (admins, managers and pentesters): a client's asset inventory with open findings by severity, last tested date and projects per asset, plus hosts seen in findings but not yet in the inventory
  - `list_findings` (filters: project, client, asset, status, severity, overdue, due within N days, title text), `get_finding` (includes text evidence), `get_evidence_image`, `list_saved_requests` (raw requests saved with a finding, for replaying in a retest)
  - `get_project_checklist` (checklist results per control; full text of one control on request)
  - `search_library`, `get_library_template`, `list_users`
  - `generate_report`: returns a signed download link valid for 15 minutes, and optionally the file inline.
  - `get_report_template_guide` (workflow, section map, python-docx recipe, syntax and every placeholder), `get_report_template` (built-in, or the uploaded one for admins), `validate_report_template` (lint, test render, leftover placeholders, `forbidden_text` from the source report, rendered headings summary): help an agent build a custom Word template.
- **Write tools**:
  - `create_project`, `update_project`
  - `add_client_asset`, `update_client_asset` (admins and managers): maintain a client's asset inventory; findings link to assets automatically
  - `create_finding` (optionally from a library template), `update_finding` (cannot close: closing takes a `fixed` retest), `mark_finding_fixed` (developers: moves the finding to ready for retest)
  - `add_retest`, `update_retest`, `set_project_checklists` (choose the project's checklists), `set_checklist_results`
  - `add_http_evidence` (raw request/response rendered server-side as a Burp-style screenshot, unmasked, one call per exchange; at least one highlight of the substring that proves the issue is required and must occur in the message), `add_image_evidence` (base64, only for user-provided screenshots), `update_evidence` (caption). There is no text-evidence tool.
  - `create_library_template`, `update_library_template`, `save_finding_to_library`
  - `upload_report_template` (admins): validates a `.docx` template and makes it the report template.
- **Prompt**: `build_report_template` (optional `source`, `project_id`, `changes`) walks the agent through turning a client's `.docx` (a past filled report or a branded template) into a PenRep template: outline, section-to-placeholder plan, edit, validate until clean, review, then upload only after the user confirms.
- **Wording**: the server instructions tell the model to load `get_writing_style_guide` before writing finding text, so findings written through MCP follow the same house style as the built-in assistant.
- **Network access**: cloud-hosted callers, such as the OpenAI Responses API or claude.ai/ChatGPT web connectors, must be able to reach the URL. Local clients (desktop apps, CLIs, IDEs) only need network access to PenRep.
- Set `PUBLIC_URL` (e.g. `https://penrep.example.com`) if report download links show the wrong host. By default the host is taken from `X-Forwarded-Host`/`Host`.
- **Agent skill**: `skills/penrep/SKILL.md` teaches Claude Code and GitHub Copilot (CLI and VS Code) how to use these tools: house style first, library templates, duplicate checks, and workflows for retests, triage, reports and custom report templates.
  - Install it in `~/.claude/skills/penrep/` (Claude Code) or `~/.copilot/skills/penrep/` (Copilot), or download it from *My account → API tokens & MCP*.
  - After editing it, copy it to `frontend/public/downloads/penrep-SKILL.md`.

## Burp Suite extension

Send findings straight from Burp Suite Professional (2023.12 or later, Montoya API).

- **Install**: download `penrep-burp.jar` from *Account → API tokens & MCP*, or take `burp-extension\dist\penrep-burp.jar`. In Burp go to *Extensions → Installed → Add*, type *Java*, and select the jar.
- **Configure**: generate a **Read & write** API token. In Burp's *PenRep* tab, enter the PenRep URL (e.g. `http://localhost:3000`) and the token, then click *Save connection*. *Test connection* checks the entered values (saved or not).
- **AI model**: the *AI model* list in the same tab shows the models your Copilot plan offers (`GET /api/burp/models`). The choice is saved at once and sent with each request; *Server default* uses `AI_MODEL`. An unavailable model is rejected with 400.
- **Use**: right-click one or more requests (Proxy, Repeater, Target, Logger…) or a scanner issue and choose **Send to PenRep**. Type to search for the project, then optionally describe the issue. If you select text in a message editor, that text is highlighted in the evidence.
  - After you pick a project, the dialog lists its open findings (tick *Show all findings* to include closed ones). Tick **Retest** on one or more findings to retest them with the selected request(s); no prompt is needed.
  - **Open in Repeater** loads the request that identified the selected finding into a Repeater tab (named after the finding ref). Its session is refreshed first (see *Login flows* below).
  - **Replay & retest** replays each ticked finding's saved requests (up to 5) with a fresh session, retries once with a new login if the response looks logged out, and sends the result to PenRep as a retest.
  - **Retest all (N)** asks for confirmation, then does *Replay & retest* for every open finding that has a saved request, one AI retest per finding. It ends with a results table (`RP-001  fixed`, `RP-002  not fixed`…) and the totals.
  - **Session role** picks the login flow (User A, User B…) used by Repeater and Replay. A saved request that remembers its role uses that role.
  - After **Send**, the dialog stays open. Its **AI activity** pane streams each step and the AI's reasoning: which vulnerability it identified and why, which template or existing finding it used, the severity and CVSS rationale, and for retests what it observed and its verdict (fixed / not fixed / partially fixed / inconclusive). It ends with a summary and an **Open in PenRep** button. If you close the dialog early, the job continues and Burp shows a notification when it finishes.
- **What happens on the server** (`/api/burp`, about 20–60 seconds; the job's step and reasoning log is returned by `GET /api/burp/jobs/{id}`):
  1. The AI reads the traffic and your note and compares them with the project's findings and the library.
  2. If the project already has this vulnerability, the new URL is added to its affected assets and the request is attached as evidence.
  3. Otherwise a finding is created from the best matching library template, adapted to this instance in the house style. If no template fits, the AI writes a new template flagged **AI draft – needs review** in the library; saving it there marks it as reviewed.
  4. Each request/response is attached as a Burp-style screenshot with highlights (no text evidence).
  5. **Retests**: if you tick findings in the dialog, or your note says it is a retest (e.g. `retest WEB-003 not fixed`), the request is attached as retest PoC instead. The finding comes from the reference in the note, or else the AI's match. The result (fixed / not fixed / partially fixed) is decided from the retest traffic. Claims like "the developer says it's fixed" are not taken as the verdict. If the traffic cannot show the result at all (rate limiting, brute force or race conditions that need many requests), the retest is reported as **inconclusive** and nothing is recorded, so you can retest it manually. The finding status is updated. **Several affected endpoints**: the AI judges each endpoint separately, and PenRep remembers each endpoint's latest result across retests. The finding is fixed only when every endpoint is fixed. Otherwise it is **partially fixed**, and the retest notes list the endpoints that are fixed, still vulnerable or not retested yet. Requests sent the same day by the same tester with the same result go into one retest, and its notes are updated. If no finding matches, nothing is created and Burp shows an error.
  6. **Saved requests**: when a finding is created or a request is added to it, the raw request (and original response) is saved with the finding, up to 20 per finding. They appear under **Saved requests** on the finding page with *Copy* and *Copy as cURL*, and in Burp through *Open in Repeater*. Retest traffic is not saved.
  7. **Session guard**: if a retest response shows that your own session expired (redirect to login, "session expired", invalid token), nothing is recorded and Burp tells you to log in again and resend.
  8. **Several vulnerabilities at once**: a note such as `retest WEB-003 and WEB-005` or `check this for IDOR and version disclosure` is split into one item per vulnerability. Each item is retested, merged or created separately, using only the requests that show it. Every finding ref named in a retest note is checked. Burp lists all results and any item that could not be processed.
- **Login flows (authenticated retests)**: in Proxy history, select every request of a login in order (login page, credentials, MFA…), right-click and choose **Save as PenRep login flow**. The steps are listed in the order they were sent, whatever the Proxy history sort. Pick the project and type any role name (`Customer`, `Teller`, `Branch manager`?): a project can have as many roles as you need, and picking an existing role replaces its flow after a confirmation. Then *Save*.
  - **✨ AI analysis**: click **Analyse with AI** and the AI reads the steps (passwords, secret fields and Basic credentials are masked first). It says what each step does, which values must be taken fresh from earlier responses, where the session comes from (cookie, Bearer JWT or a custom header) and whether replay needs a person: a one-time code (SMS, email, authenticator), or a blocker such as a CAPTCHA, push approval, magic link or values computed by JavaScript.
  - Its answer is checked against the recording before use: every regex must find the recorded value in its response, and every code must be in its step's request. The verdict follows from what passes: **Replays automatically**, **Needs a code at each login** (the code column is filled in; Burp asks for a new one at each replay) or **Can't be replayed automatically**.
  - Requests not needed for the login (static files, plain GETs that set nothing) are removed. When the verdict is automatic, *Test login* runs by itself. *Analyse again with AI* re-runs it after you change steps. If the AI is unavailable, the built-in detection below is used.
  - The verdict, the session and whether *Test login* worked are saved with the flow and shown on the project's *Team* tab. A flow the AI found impossible to replay, saved without a successful test, is skipped by retests (Burp falls back to Proxy history).
  - When replayed, the steps are sent again in order. If a step used a one-time code, Burp asks you for a new one.
  - **Values carried between steps**: the dialog lists every value a later step sends that an earlier response issued (CSRF tokens, nonces, `state`, transaction IDs), including values hidden in JavaScript, HTML attributes, redirect URLs/paths and JSON. It shows where each one was found and sent. At replay each value is read fresh from the same place and used wherever the recorded value was sent, and the log shows every carried value (masked). Untick a value to send it as recorded. Use *Add rule…* with a regex (one capture group) for anything not detected; it is checked against the recorded response. Cookies are handled by the cookie jar.
  - If a login step fails and a carried value was no longer found, the error names it and the step whose response lost it, so you know which rule to fix or that you must record again. Flows saved before this feature detect their values automatically at replay.
  - The new cookies, Bearer token and token-like headers (CSRF, API key…) replace the old ones in the saved request; only cookies the request already carries are replaced. Sessions are cached in Burp for 10 minutes per project and role.
  - **Fallbacks**: with no login flow, the newest logged-in request to the same host in Proxy history is used. If the request still carries an expired JWT, the AI activity shows a warning.
  - **Security**: flows (including the password) are stored encrypted (`FLOW_KEY`) and shared with the project's testers. Only testers on the project can record or use them. Their contents are returned only to the Burp extension with a Read & write token: never through MCP, read-only tokens or the browser (web retests replay them on the server without showing them). The project's *Team* tab lists the flows (method and URL only, never the request) with the last uses, and lets testers delete them. Each record, update and replay is logged. Saved requests show their role, which testers can edit.
- **Retest from the web app**: on a finding, click **Retest now** in *Retests*, or on the project's *Findings* tab click **Retest open findings** (pick up to 30). The PenRep **server** logs in with the role's login flow (carried values, cookies and redirects handled as in Burp), puts the fresh session into each finding's saved requests (up to 5), sends them, and runs the same AI retest as Burp. The result, screenshot and status are recorded on the finding.
  - The dialog shows every step live (login steps, what was replaced, the response status, the AI's reasoning and verdict). If a login step needs a one-time code, it asks for it there. *Skip* cancels that login; *Cancel retest* stops the job.
  - Role: a saved request uses its own role; otherwise the role chosen in the dialog, or the project's only flow. With no flow, the request is sent as saved. A logged-out response (401 or a redirect to a login page) triggers one fresh login and a resend. Sessions are cached on the server for 10 minutes per user, project and role.
  - **Network**: the server must reach the targets. An admin can set an **Outbound proxy** in *Settings → Web retests* (e.g. an internal proxy or Burp). Only the hosts of the saved requests and login steps are contacted, redirects are not followed, and target TLS certificates are not verified.
  - Findings without a saved request must be retested from Burp or recorded manually. Inconclusive verdicts and expired sessions record nothing and are shown in the dialog.
- **Proxy highlighting**: in the PenRep tab, pick a project and tick *Highlight and annotate new Proxy traffic…*. Proxy responses to an endpoint that already has a finding (affected asset URL or saved request; IDs in the path are ignored, so `/customers/8/cards` matches `/customers/7/cards`) get a note such as `PenRep: RP-001 IDOR… [high, open]` and a colour: red critical/high, orange medium, yellow low, cyan info, green when fixed. Highlights you set yourself are kept. *Annotate existing Proxy history* applies it to past traffic; *Remove PenRep highlights* undoes it. The list (`GET /api/burp/projects/{id}/endpoints`) refreshes every 3 minutes and after each Send.
- **Run checklist**: right-click requests and choose **Run PenRep checklist**, or click **Run checklist on Proxy history…** in the PenRep tab. Proxy history uses the newest request per endpoint in the target scope (IDs in the path ignored, static files skipped, at most 40). Pick the project, then tick the controls to run; manual controls stay on the PenRep Checklist tab.
  - **Passive** controls (version disclosure, security headers, cookie flags…) are judged from the captured traffic only.
  - **Active** controls get up to 3 probe requests each. Nothing is sent until you tick **Send** (or **Approve all non-intrusive**). You can edit a probe or open it in Repeater first. The AI then judges the responses.
  - **Results** shows each verdict with its reasoning and evidence. Pass/fail verdicts on untested controls are ticked by default; inconclusive ones are not. **Record ticked in PenRep** sets the control results (note "Burp (AI): …"). A Fail with evidence becomes a finding from the control's template, linked to the control. If the control already has a finding, or the project has one from the same template, the evidence is added to it instead.
  - Endpoints: `GET /api/burp/projects/{id}/checklist`, and `POST /api/burp/checklist/run`, `/evaluate` and `/apply` (jobs polled with `GET /api/burp/jobs/{id}`).
- Requests and responses, including cookies and auth headers, are sent unmasked to PenRep and to GitHub Copilot. Only Bearer API tokens are accepted, and read-only tokens are rejected.
- Build from source (JDK 17+): `powershell -File burp-extension\build.ps1`. This also copies the jar to `frontend\public\downloads\`.

## Production notes

- Build and run the frontend:
  ```powershell
  $env:API_URL="http://127.0.0.1:8000"
  npm run build
  npm run start
  ```
- Serve both behind a TLS reverse proxy (IIS/ARR or nginx) that exposes **only Next.js**. Keep FastAPI bound to `127.0.0.1`.
- Set `COOKIE_SECURE=true`. Back up MongoDB, including the GridFS `files.*` collections that hold evidence and the report template.
- Use additional admins as break-glass accounts. Day-to-day testers should be global **Pentester** role (all projects). Developers get only assigned projects.

## Docker

`docker-compose.yml` runs MongoDB, the backend and the frontend. Only the web app is published (default `127.0.0.1:3000`). It proxies `/api/*`, including the MCP server and Burp extension calls, to the backend. MongoDB sits on an internal network with no ports and no internet access.

```bash
cp .env.example .env          # set JWT_SECRET and MONGO_PASSWORD (see the comments)
docker compose up -d --build
docker compose exec backend python -m app.manage create-admin admin "Administrator"
docker compose exec backend python -m app.manage seed-library   # optional
```

- **HTTPS:** point a DNS name at the server, then set `PENREP_DOMAIN` and `COOKIE_SECURE=true`. Run `docker compose --profile tls up -d --build` to add Caddy on ports 80/443 with Let's Encrypt (`deploy/Caddyfile`). If you use your own reverse proxy instead, point it at `127.0.0.1:3000`.
- **Moving an existing install:** reuse `JWT_SECRET` from `backend/.env` so saved login flows stay readable. Copy the data with `mongodump --archive` on the old host and `docker compose exec -T mongo mongorestore --archive -u penrep -p "$MONGO_PASSWORD" --authenticationDatabase admin < dump.archive` on the new one.
- **Backups:** `docker compose exec -T mongo mongodump --archive -u penrep -p "$MONGO_PASSWORD" --authenticationDatabase admin > penrep-$(date +%F).archive` includes the GridFS evidence and templates.
- **Retests** are sent from inside the backend container. Targets must be reachable from the server, and `127.0.0.1` refers to the container itself.
- **Single worker:** the backend runs one uvicorn worker on purpose. Retest jobs, login-flow sessions and rate limits are held in memory.
- The Copilot runtime is downloaded when the backend image is built. Set `PYTHON_VERSION` with `--build-arg` if you need a different base image.

## Report templates

The Word report is produced in one of three ways. An uploaded template always takes precedence.

1. **Standard (default).** `backend/app/reporting/templates/standard.docx`: cover page, document control, revision history, distribution list, assessment team and reviewer tables, table of contents, executive summary with a results-at-a-glance severity table and findings overview, scope and methodology, risk rating definitions, OWASP Top 10:2025 compliance table, one block per finding (summary card, affected assets, description, impact, steps, evidence, retest PoCs, recommendation, references), conclusion and disclaimer.
   - Data comes from the project's **Report** tab (title, revision description, version, distribution list, executive summary), the **Team** tab (leads/testers are the assessors, reviewer), user profiles (employee ID and phone), and **Settings** (organization, short name, team, classification).
   - OWASP status (web Top 10:2025): each finding maps to a category from an explicit `A0x` in its category, or otherwise by keywords in its category or title. API Top 10:2023 and Mobile Top 10:2024 categories map to their Web equivalent (e.g. `API1` BOLA → A01, `API8` → A02, `M5` Insecure Communication → A04). A category is **Not Compliant** while it has an unresolved finding or failed checklist control, and **Compliant** otherwise.
   - Ease of exploitation comes from the finding field, or is derived from the CVSS vector.
   - Affected assets use the format `System name | URL`. A plain URL, host, path or `METHOD /path` goes in the URL column, with the project name as the system.
   - The template is generated by `python tools\build_standard_template.py` (run from `backend`); change the script, not the `.docx`.
2. **Generic layout.** Choose it in Settings → *Word report layout*.
3. **Uploaded template.** Settings → *Word report template*.
   - **Full template:** download the built-in template from the settings page, change wording and branding in Word, then upload it. Any `.docx` that contains `{{#findings}}` is rendered with this syntax:
     - `{{key}}`, `{{f.title}}`: text placeholders. They work anywhere, including headers and footers. Main keys: `report_title`, `subject`, `project`, `team`, `organization`, `org_short`, `classification`, `version`, `date_long`, `author`, `approver`, `report_description`. Per finding: `f.ref`, `f.title`, `f.severity`, `f.cvss`, `f.category`, `f.exploitability`, `f.status`, `f.fix_status`, `f.justification`,      `f.due_date`, `f.asset_type`.
     - `{{#findings}} … {{/findings}}`: repeats everything between the markers once per finding, with the finding available as `f`.
          - Paragraph blocks: `{{#each list as x}} … {{/each}}` repeats the paragraphs between the markers for each item; `{{#if key}} … {{/if}}` keeps them only when `key` is non-empty. Each marker must be a paragraph of its own. Example: `{{#each f.retests as rt}}` with `{{rt.heading}}`, `{{rich:rt.poc}}`, `{{evidence:rt.evidence}}`, and also `rt.date`, `rt.result`, `rt.tester`, `rt.notes`.
     - Table rows repeat for each item when they reference a list: `{{f.index}}` (findings), `{{asset.url}}` (affected assets), `{{a.name}}` (assessors), `{{d.name}}` (distribution list).
     - Rich content, on a paragraph of its own: `{{rich:f.description}}` (markup), `{{list:f.references}}`, `{{evidence:f.evidence}}`.
     - Check-box content controls tagged `f.resolved`, `f.not_resolved`, `f.is_finding`, `f.non_finding`, `f.applicable` or `f.not_applicable` are ticked automatically.
     - Severity, status and OWASP result cells are filled with their colour and given readable text, and any severity chart in the template is updated.
     - Unknown placeholders stay in the report as typed, so typos are visible.
   - **With an AI agent:** ask it to "make our reports look like this .docx". The MCP prompt `build_report_template` and the tools `get_report_template_guide` (workflow, section map and every placeholder with example values), `get_report_template` (the built-in template as a starting point), `validate_report_template` (syntax check, a test render against a project or sample data, and a check that no data from the source report is left) and `upload_report_template` (admins) let an agent convert a client's own Word report into a PenRep template.
   - **Branding shell:** any other `.docx`. Add a paragraph that contains only `{{content}}` where the generated report should go; if it is missing, the content is appended at the end. You can use `{{organization}}`, `{{team}}`, `{{classification}}`, `{{project_name}}`, `{{project_code}}`, `{{business_unit}}`, `{{project_type}}`, `{{start_date}}`, `{{end_date}}`, `{{version}}`, `{{date}}` and `{{project_manager}}` anywhere, including headers and footers.
- PDF export always uses the generic layout.
- Word fields (table of contents, chart caption numbers) are refreshed when the file is opened in Word; you can also press F9.

## Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q tests\test_units.py
.\.venv\Scripts\python.exe -m app.checklist_seed --check

# end-to-end API test. It DROPS and reseeds the database named by MONGO_DB, so use a throwaway DB:
$env:MONGO_DB="penrep_test"; .\.venv\Scripts\python.exe -m uvicorn app.main:app --port 8001
.\.venv\Scripts\python.exe tests\smoke_test.py http://127.0.0.1:8001
```

Frontend checks: `npm run lint`, `npx tsc --noEmit` and `npm run build`. GitHub Actions runs all of these, and also builds the Burp extension, on every push and pull request.

## Project layout

```
backend/app/
  main.py            app, CSRF + security-header middleware
  config.py, db.py   settings, Mongo/GridFS
  security.py        auth, sessions, per-project access model
  models.py          request schemas / validation
  cvss.py            CVSS 3.1 calculator
  routers/           auth, users, projects, findings, evidence, library, checklists, clients, assets, settings, dashboard, reports, ai, burp, login flows, retests
  mcp_server.py      MCP server for AI agents
  checklists/        built-in checklist content (JSON); checklist_seed.py validates and loads it
  http_render.py     HTTP request/response decoding and Burp-style PNG evidence
  reporting/         markup parser, report data, DOCX + PDF renderers
  manage.py          CLI: create-admin, seed-library
burp-extension/      Burp Suite extension (Java, Montoya API); build.ps1 -> dist/penrep-burp.jar
skills/penrep/       agent skill for Claude Code / GitHub Copilot
frontend/src/
  app/login, app/(app)/...   pages
  components/                AppShell, FindingForm, CvssCalculator, EvidencePanel, ImageEditor, ui
  lib/                       api client, types, constants, cvss
```

## Contributing, security and licence

- Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup and the checks to run.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), never in a public issue. The same file has a deployment hardening checklist.
- Release history: [CHANGELOG.md](CHANGELOG.md). Tagging `vX.Y.Z` publishes a GitHub release with the Burp extension jar and the agent skill attached.
- Licensed under the [MIT License](LICENSE). Burp Suite is a trademark of PortSwigger Ltd. GitHub Copilot is a trademark of GitHub, Inc. PenRep is not affiliated with either.
