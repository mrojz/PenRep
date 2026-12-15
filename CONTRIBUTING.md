# Contributing to PenRep

Thanks for helping. Bug reports, fixes and new checklist content are all welcome.

## Ground rules

- **Never commit engagement data**: no real client names, hosts, traffic, Burp project files (`*.burp`), screenshots or tokens.
  Use `example.com` hosts and fictitious data in tests, docs and issues.
- Security issues go through [SECURITY.md](SECURITY.md), not public issues.
- Keep pull requests focused: one fix or feature per PR.

## Development setup

Requirements: Python 3.11+, Node.js 20+, MongoDB 6+, and JDK 17+ for the Burp extension.

```powershell
# backend
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m app.manage create-admin admin "Administrator"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload

# frontend (another terminal)
cd frontend
npm install
npm run dev
```

On Windows, `run.bat` does all of this and opens http://localhost:3000.
For sample data, see *Setup* in the [README](README.md).

## Before opening a pull request

```powershell
# backend unit tests and checklist validation
cd backend
.\.venv\Scripts\python.exe -m pytest tests/test_units.py -q
.\.venv\Scripts\python.exe -m app.checklist_seed --check

# frontend lint and type check
cd ..\frontend
npm run lint
npx tsc --noEmit
```

CI runs the same checks, plus a production build of the frontend and the Burp extension.

### Project-specific rules

- **Agent skill**: `skills/penrep/SKILL.md` is the source. Copy it to `frontend/public/downloads/penrep-SKILL.md`
  in the same commit; CI fails if the two differ.
- **MCP server** (`backend/app/mcp_server.py`): when a tool calls a router function directly, pass every parameter
  that has a FastAPI `Query()`/`Body()` default explicitly. Otherwise the function receives the `FieldInfo` object.
  Update `INSTRUCTIONS`, the skill and the README tool list when you add or change a tool.
- **Burp extension**: rebuild with `powershell -File burp-extension\build.ps1` and commit `dist/penrep-burp.jar`
  together with `frontend/public/downloads/penrep-burp.jar`.
- **Checklists**: edit `backend/app/checklists/*.json` and run `python -m app.checklist_seed --check`.
- **Writing style**: UI text, docs and AI prompts use British English, in short and direct sentences.
- Add focused tests to `backend/tests/test_units.py` for the behaviour you change.

## Commit messages

Use the imperative mood and say what changes, e.g. `Fix list_findings filters in the MCP server`.
Reference issues with `Fixes #123`.

## Licence

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
