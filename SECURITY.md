# Security policy

PenRep stores sensitive engagement data: findings, evidence, HTTP traffic and encrypted login flows.
Security reports are taken seriously.

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.x     | Yes       |
| < 1.0   | No        |

## Reporting a vulnerability

**Do not open a public issue.** Report privately through
[GitHub private vulnerability reporting](https://github.com/mrojz/PenRep/security/advisories/new).

Please include:

- the affected component (backend API, web app, MCP server, Burp extension) and version or commit;
- steps to reproduce, with the requests and responses involved;
- the impact you observed;
- any suggested fix.

You can expect an acknowledgement within 5 working days. A fix or mitigation for confirmed issues is
targeted within 30 days, depending on severity. Reporters are credited in the release notes unless they
prefer to stay anonymous.

## Scope

In scope: the code in this repository and its default Docker deployment.

Out of scope:

- findings that need an already compromised admin account or host;
- missing hardening that this document or the README tells operators to configure (TLS, `COOKIE_SECURE`, firewalling);
- denial of service through excessive traffic;
- vulnerabilities in third-party dependencies without a demonstrated impact on PenRep (report them upstream).

## Deployment hardening checklist

- Serve PenRep over HTTPS only (`docker compose --profile tls up -d`) and set `COOKIE_SECURE=true`.
- Use long random values for `JWT_SECRET` and `MONGO_PASSWORD`. Keep `.env` out of version control.
- Leave `CORS_ORIGINS` empty unless another origin must call the API directly. Never use `*` in production.
- Keep `PENREP_BIND=127.0.0.1` behind a reverse proxy. Do not publish MongoDB or the backend port.
- Do not run `seed_demo.py` on a production instance: it creates demo accounts with a known password.
  `python -m app.demo_clients` adds fictitious clients and findings; remove them with `--remove`.
- Issue read-only API tokens to AI agents unless they need to write, and revoke tokens that are no longer used.
