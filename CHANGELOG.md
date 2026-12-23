# Changelog

All notable changes to PenRep are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- Pentesters can now see clients: the Clients page, client pages, asset inventories (read-only) and the `client_overview` / `list_client_assets` MCP tools. Adding, editing and removing assets stays with Admins and Managers.
- The dashboard's client summary is shown to Managers and Pentesters too, and each client now links to its client page with its project count, open issues by severity, late fixes, findings awaiting retest and fixed-on-time rate; the numbers open the matching findings.
- The Clients page opens in the table layout by default; the cards layout is still one click away and the choice is remembered.

## [1.0.0] - 2026-12-15

First public release.

### Platform
- Projects with per-project roles (Lead, Tester, Viewer, Developer) and global roles (Admin, Manager, Pentester).
- Client companies, with a **Clients** management view (cards or sortable table) and a client posture summary on the dashboard for managers.
- Client pages: details, projects, open findings and a simple **asset inventory** per client. Findings link to assets automatically (a host covers its paths, `*.example.com` its subdomains), with hosts seen in findings suggested as new assets.
- Findings with auto references, optional CVSS 3.1 calculator, OWASP categories per asset type, severity SLAs and due dates.
- Evidence: screenshots (paste, drag and drop) with a redaction editor, and Burp-style rendered HTTP evidence with highlights.
- Retests with PoC screenshots; the finding status follows the latest retest. Developers can **Mark as fixed**.
- Findings library, remediation tracker with CSV export, and dashboard.
- Built-in security checklists: Web (52 controls), API (32), Android (46) and iOS (41), linked to findings and the report's OWASP table.
- DOCX (standard or generic layout, or your own Word template) and PDF reports. Severity and status cells get their colour with readable text. The OWASP Top 10 table shows Compliant / Not Compliant.
  Revision history uses the report date and the generating user as Change Author.

### AI ✨ (GitHub Copilot)
- Draft and improve findings, generate references, and draft the executive summary and conclusion, following an editable house style guide.
- Analyse recorded login flows: token extraction, replay parameters and whether a human step (OTP) is needed.

### Integrations
- **MCP server** (39 tools and a `build_report_template` prompt) for AI agents, with read-only or read & write personal API tokens, and the `penrep` agent skill. Agents can turn a client's own Word report into a PenRep template: a step-by-step guide, the built-in template, validation with a test render and a check that no source data is left, and upload (admins).
- **Burp Suite extension**: send requests and findings to PenRep, saved login flows per role (analysed with AI on demand),
  replay and retest, and the PenRep checklist runner.

### Deployment
- Docker Compose stack (MongoDB, backend, frontend) with an optional Caddy profile for automatic HTTPS.

[1.0.0]: https://github.com/mrojz/PenRep/releases/tag/v1.0.0
