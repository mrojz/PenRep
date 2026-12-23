"""Per-client asset inventory. Findings are linked to assets by their affected assets (see asset_match)."""

from collections import Counter
from datetime import date

from fastapi import APIRouter, Depends, HTTPException
from pymongo.errors import DuplicateKeyError

from .. import db
from ..asset_match import asset_key, covers, suggestion_name
from ..common import dump, now
from ..models import OPEN_STATUSES, SEVERITIES, AssetCreate, AssetUpdate
from ..security import current_user, visible_projects_filter
from .clients import require_client_access, require_management

router = APIRouter(prefix="/api", tags=["assets"])

MAX_SUGGESTIONS = 25
TESTED_PROJECT_STATUSES = ("in_progress", "reporting", "completed")


def _day(value) -> str | None:
    if isinstance(value, date):
        return value.isoformat()[:10]
    return value[:10] if isinstance(value, str) and len(value) >= 10 else None


def _scope_keys(scope: str | None) -> list[str]:
    """Hosts, URLs and app IDs mentioned in a project's scope text."""
    return [k for k in (asset_key(t) for t in (scope or "").split() if "." in t or "://" in t) if k]


def _tested_on(project: dict, today: str) -> str | None:
    if project.get("status") not in TESTED_PROJECT_STATUSES:
        return None
    day = _day(project.get("end_date")) or _day(project.get("start_date"))
    return min(day, today) if day else None


def _public(asset: dict) -> dict:
    return {
        "id": str(asset["_id"]),
        "client_id": str(asset["client_id"]),
        "name": asset["name"],
        "asset_type": asset.get("asset_type") or "other",
        "environment": asset.get("environment"),
        "notes": asset.get("notes") or "",
        "created_at": asset.get("created_at"),
    }


def asset_stats(assets: list[dict], findings: list[dict], projects: dict, today: str | None = None) -> tuple[list[dict], list[dict]]:
    """Finding numbers per asset, plus suggested assets for affected assets that nothing in the inventory covers.

    findings: _id, project_id, severity, status, asset_type, affected_assets, created_at (false positives excluded).
    projects: id -> name, status, start_date, end_date, scope. An asset counts as tested by a project when the
    project reported a finding on it or names it in its scope.
    """
    today = today or date.today().isoformat()
    keyed = [(a["_id"], a.get("key") or asset_key(a["name"])) for a in assets]
    stats = {
        aid: {"open_total": 0, "findings_total": 0, "open_by_severity": {s: 0 for s in SEVERITIES}, "_projects": set(), "_last_finding": None}
        for aid, _ in keyed
    }
    suggestions: dict[str, dict] = {}
    for f in findings:
        is_open = f.get("status") in OPEN_STATUSES
        hit: set = set()
        for value in f.get("affected_assets") or []:
            key = asset_key(value) if isinstance(value, str) else ""
            if not key:
                continue
            matched = [aid for aid, akey in keyed if covers(akey, key)]
            if matched:
                hit.update(matched)
                continue
            name = suggestion_name(value)
            s = suggestions.setdefault(asset_key(name), {"name": name, "_findings": set(), "_open": set(), "_types": Counter()})
            s["_findings"].add(f["_id"])
            if is_open:
                s["_open"].add(f["_id"])
            s["_types"][f.get("asset_type") or "other"] += 1
        found = _day(f.get("created_at"))
        for aid in hit:
            st = stats[aid]
            st["findings_total"] += 1
            if is_open:
                st["open_total"] += 1
                if f.get("severity") in st["open_by_severity"]:
                    st["open_by_severity"][f["severity"]] += 1
            st["_projects"].add(f["project_id"])
            if found and (not st["_last_finding"] or found > st["_last_finding"]):
                st["_last_finding"] = found

    scope_keys = {pid: _scope_keys(p.get("scope")) for pid, p in projects.items()}
    rows = []
    for asset in assets:
        akey = asset.get("key") or asset_key(asset["name"])
        st = stats[asset["_id"]]
        tested_by = st.pop("_projects") | {
            pid for pid, keys in scope_keys.items() if any(covers(akey, k) or covers(k, akey) for k in keys)
        }
        tested = [d for d in (_tested_on(projects[pid], today) for pid in tested_by if pid in projects) if d]
        last_finding = st.pop("_last_finding")
        rows.append(
            _public(asset)
            | st
            | {
                "last_tested": max(tested) if tested else last_finding,
                "projects": sorted(
                    ({"id": str(pid), "name": projects[pid].get("name", "")} for pid in tested_by if pid in projects),
                    key=lambda p: p["name"].lower(),
                ),
            }
        )

    suggested = [
        {
            "name": s["name"],
            "asset_type": s["_types"].most_common(1)[0][0],
            "findings_total": len(s["_findings"]),
            "open_total": len(s["_open"]),
        }
        for s in suggestions.values()
    ]
    suggested.sort(key=lambda s: (-s["open_total"], -s["findings_total"], s["name"].lower()))
    return rows, suggested[:MAX_SUGGESTIONS]


async def _client(company_id: str) -> dict:
    company = await db.companies.find_one({"_id": db.oid(company_id)}, {"name": 1})
    if not company:
        raise HTTPException(404, "Client not found")
    return company


async def _asset(asset_id: str) -> dict:
    asset = await db.assets.find_one({"_id": db.oid(asset_id)})
    if not asset:
        raise HTTPException(404, "Asset not found")
    return asset


DUPLICATE = "This asset is already in the client's inventory"


async def _unique_key(client_id, name: str, exclude=None) -> str:
    key = asset_key(name)
    if not key:
        raise HTTPException(422, "Enter a URL, host name, IP address or app ID")
    query = {"client_id": client_id, "key": key} | ({"_id": {"$ne": exclude}} if exclude else {})
    if await db.assets.find_one(query, {"_id": 1}):
        raise HTTPException(409, DUPLICATE)
    return key


@router.get("/clients/{company_id}/assets")
async def list_assets(company_id: str, user: dict = Depends(current_user)):
    require_client_access(user)
    company = await _client(company_id)
    projects = {
        p["_id"]: p
        async for p in db.projects.find(
            visible_projects_filter(user) | {"company_id": company["_id"]},
            {"name": 1, "status": 1, "start_date": 1, "end_date": 1, "scope": 1},
        )
    }
    findings = [
        f
        async for f in db.findings.find(
            {"project_id": {"$in": list(projects)}, "status": {"$ne": "false_positive"}},
            {"project_id": 1, "severity": 1, "status": 1, "asset_type": 1, "affected_assets": 1, "created_at": 1},
        )
    ]
    assets = [a async for a in db.assets.find({"client_id": company["_id"]}).sort("name", 1)]
    rows, suggestions = asset_stats(assets, findings, projects)
    return {"assets": rows, "suggestions": suggestions}


@router.post("/clients/{company_id}/assets", status_code=201)
async def create_asset(company_id: str, body: AssetCreate, user: dict = Depends(current_user)):
    require_management(user)
    company = await _client(company_id)
    doc = dump(body) | {
        "asset_type": body.asset_type,
        "client_id": company["_id"],
        "key": await _unique_key(company["_id"], body.name),
        "created_at": now(),
        "updated_at": now(),
        "created_by": user["_id"],
    }
    try:
        res = await db.assets.insert_one(doc)
    except DuplicateKeyError:
        raise HTTPException(409, DUPLICATE)
    doc["_id"] = res.inserted_id
    return _public(doc)


@router.put("/assets/{asset_id}")
async def update_asset(asset_id: str, body: AssetUpdate, user: dict = Depends(current_user)):
    require_management(user)
    asset = await _asset(asset_id)
    data = dump(body)
    for field in ("name", "asset_type"):
        if field in data and not data[field]:
            data.pop(field)
    if "name" in data:
        data["key"] = await _unique_key(asset["client_id"], data["name"], exclude=asset["_id"])
    data["updated_at"] = now()
    try:
        await db.assets.update_one({"_id": asset["_id"]}, {"$set": data})
    except DuplicateKeyError:
        raise HTTPException(409, DUPLICATE)
    return _public(await db.assets.find_one({"_id": asset["_id"]}))


@router.delete("/assets/{asset_id}")
async def delete_asset(asset_id: str, user: dict = Depends(current_user)):
    require_management(user)
    asset = await _asset(asset_id)
    await db.assets.delete_one({"_id": asset["_id"]})
    return {"ok": True}
