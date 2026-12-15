"""Built-in checklists (app/checklists/*.json): validation and seeding into the database.

Usage:
    python -m app.checklist_seed --check     validate the JSON files
    python -m app.checklist_seed             add missing checklists (and their templates) to the database
"""
import asyncio
import json
import re
import sys
from pathlib import Path

from . import db
from .common import now
from .cvss import CVSSError, base_score
from .models import CATEGORIES_BY_ASSET, SEVERITIES

DIR = Path(__file__).parent / "checklists"
SAFETY = ("passive", "active", "intrusive")
AI_MODES = ("passive", "active", "manual")
CONTROL_ID = re.compile(r"^[A-Z0-9]+(-[A-Z0-9]+){1,3}$")
CONTROL_TEXT = ("title", "objective", "steps", "pass_criteria", "fail_criteria", "evidence")
TEMPLATE_TEXT = ("title", "category", "description", "impact", "recommendation")


COMMON = "_common"  # file with shared templates only (no controls), created in the library when missing


def norm_title(title: str) -> str:
    return re.sub(r"\s+", " ", title or "").strip().lower()


def load_files() -> list[dict]:
    """One dict per checklist key; files sharing a key (e.g. web.json + web-2.json) are merged in name order."""
    merged: dict[str, dict] = {}
    for p in sorted(DIR.glob("*.json"), key=lambda p: (p.stem.split("-")[0], p.stem)):
        d = json.loads(p.read_text(encoding="utf-8"))
        key = d.get("key") or p.stem
        if key not in merged:
            merged[key] = d
            continue
        base = merged[key]
        for f in ("templates", "controls"):
            base[f] = (base.get(f) or []) + (d.get(f) or [])
        for s in d.get("sections") or []:
            if s not in base.setdefault("sections", []):
                base["sections"].append(s)
    return list(merged.values())


def validate(data: dict, known_titles: set[str] | None = None) -> list[str]:
    """Problems in one checklist file; known_titles are template titles that exist elsewhere (library or other files)."""
    errs: list[str] = []
    key = data.get("key", "?")
    for f in ("key", "name", "asset_type", "version", "description"):
        if not isinstance(data.get(f), str) or not data[f].strip():
            errs.append(f"{key}: missing '{f}'")
    asset = data.get("asset_type")
    if asset not in CATEGORIES_BY_ASSET:
        errs.append(f"{key}: asset_type must be one of {list(CATEGORIES_BY_ASSET)}")
    sections = data.get("sections") or []
    if not sections or not all(isinstance(s, str) and s.strip() for s in sections):
        errs.append(f"{key}: 'sections' must be a non-empty list of names")
    own = {}
    for t in data.get("templates") or []:
        title = t.get("title", "?")
        for f in TEMPLATE_TEXT:
            if not isinstance(t.get(f), str) or not t[f].strip():
                errs.append(f"{key}: template '{title}' missing '{f}'")
        if t.get("severity") not in SEVERITIES:
            errs.append(f"{key}: template '{title}' severity must be one of {SEVERITIES}")
        if t.get("cvss_vector"):
            try:
                base_score(t["cvss_vector"])
            except CVSSError as e:
                errs.append(f"{key}: template '{title}' bad cvss_vector: {e}")
        for f in ("references", "tags"):
            if not isinstance(t.get(f, []), list):
                errs.append(f"{key}: template '{title}' '{f}' must be a list")
        if norm_title(title) in own:
            errs.append(f"{key}: template '{title}' defined twice")
        own[norm_title(title)] = t
    titles = set(own) | (known_titles or set())
    seen = set()
    controls = data.get("controls") or []
    if not controls:
        errs.append(f"{key}: no controls")
    for c in controls:
        cid = c.get("id", "?")
        if not isinstance(cid, str) or not CONTROL_ID.match(cid):
            errs.append(f"{key}: bad control id '{cid}' (e.g. WEB-ATHN-01)")
        if cid in seen:
            errs.append(f"{key}: duplicate control id {cid}")
        seen.add(cid)
        for f in CONTROL_TEXT:
            if not isinstance(c.get(f), str) or not c[f].strip():
                errs.append(f"{key}: {cid} missing '{f}'")
        if c.get("section") not in sections:
            errs.append(f"{key}: {cid} section '{c.get('section')}' is not in 'sections'")
        if asset in CATEGORIES_BY_ASSET and c.get("category") not in CATEGORIES_BY_ASSET[asset]:
            errs.append(f"{key}: {cid} category '{c.get('category')}' must be copied exactly from the {asset} list")
        if c.get("safety") not in SAFETY:
            errs.append(f"{key}: {cid} safety must be one of {SAFETY}")
        ai = c.get("ai") or {}
        if ai.get("mode") not in AI_MODES or not isinstance(ai.get("how"), str) or not ai["how"].strip():
            errs.append(f"{key}: {cid} needs ai.mode {AI_MODES} and ai.how")
        if ai.get("mode") == "passive" and c.get("safety") != "passive":
            errs.append(f"{key}: {cid} ai.mode passive requires safety passive")
        for f in ("references", "tools", "commands"):
            if not isinstance(c.get(f, []), list):
                errs.append(f"{key}: {cid} '{f}' must be a list")
        tl = c.get("templates")
        if not isinstance(tl, list) or not tl:
            errs.append(f"{key}: {cid} needs at least one template title")
        else:
            for t in tl:
                if norm_title(t) not in titles:
                    errs.append(f"{key}: {cid} template '{t}' is neither in this file's 'templates' nor known")
    return errs


def validate_all(library_titles: set[str] | None = None) -> list[str]:
    files = load_files()
    known = set(library_titles or set())
    for d in files:
        known |= {norm_title(t.get("title", "")) for t in d.get("templates") or []}
    errs = []
    for d in files:
        if d.get("key") == COMMON:
            for t in d.get("templates") or []:
                if not t.get("title") or t.get("severity") not in SEVERITIES:
                    errs.append(f"{COMMON}: bad template '{t.get('title')}'")
            continue
        errs += validate(d, known)
    return errs


async def _template_ids(templates: list[dict], by_title: dict, draft: bool = True) -> None:
    """Creates templates that the library does not have yet (checklist-specific ones flagged as AI drafts for review)."""
    for t in templates:
        k = norm_title(t["title"])
        if k in by_title:
            continue
        doc = {f: t.get(f) for f in ("title", "category", "severity", "cvss_vector", "description", "impact", "recommendation")}
        doc["references"] = list(t.get("references") or [])
        doc["tags"] = list(dict.fromkeys([*(t.get("tags") or []), "checklist"]))
        doc["cvss_score"] = base_score(t["cvss_vector"]) if t.get("cvss_vector") else None
        doc.update(ai_draft=draft, created_by=None, created_at=now(), updated_at=now())
        res = await db.library.insert_one(doc)
        by_title[k] = res.inserted_id


def control_doc(c: dict, by_title: dict) -> dict:
    out = {f: c.get(f) for f in ("id", "section", "title", "category", "objective", "applies_when", "preconditions", "steps",
                                 "pass_criteria", "fail_criteria", "evidence", "safety")}
    out["applies_when"] = out["applies_when"] or ""
    out["preconditions"] = out["preconditions"] or ""
    out["references"] = list(c.get("references") or [])
    out["tools"] = list(c.get("tools") or [])
    out["commands"] = list(c.get("commands") or [])
    out["ai"] = {"mode": c["ai"]["mode"], "how": c["ai"]["how"]}
    out["template_ids"] = list(dict.fromkeys(by_title[norm_title(t)] for t in c["templates"] if norm_title(t) in by_title))
    out["reviewed"] = False
    return out


async def seed(force: bool = False, keys: list[str] | None = None) -> list[str]:
    """Adds built-in checklists that are missing (force: replaces them). Returns what was done."""
    every = load_files()
    pool: dict[str, tuple[dict, bool]] = {}
    for d in every:
        for t in d.get("templates") or []:
            pool.setdefault(norm_title(t["title"]), (t, d.get("key") != COMMON))
    files = [d for d in every if d.get("key") != COMMON and (keys is None or d.get("key") in keys)]
    by_title = {norm_title(t["title"]): t["_id"] async for t in db.library.find({}, {"title": 1})}
    errs = validate_all(set(by_title))
    if errs:
        return ["Built-in checklists not loaded: " + "; ".join(errs[:5])]
    done = []
    for data in files:
        existing = await db.checklists.find_one({"key": data["key"]}, {"_id": 1})
        if existing and not force:
            continue
        used = [pool[k] for k in dict.fromkeys(norm_title(t) for c in data["controls"] for t in c["templates"]) if k in pool]
        await _template_ids([t for t, draft in used if not draft], by_title, draft=False)
        await _template_ids([t for t, draft in used if draft], by_title)
        doc = {
            "key": data["key"], "name": data["name"], "asset_type": data["asset_type"], "description": data["description"],
            "version": data["version"], "sections": data["sections"], "builtin": True,
            "controls": [control_doc(c, by_title) for c in data["controls"]], "updated_at": now(),
        }
        if existing:
            await db.checklists.update_one({"_id": existing["_id"]}, {"$set": doc})
        else:
            await db.checklists.insert_one(doc | {"created_at": now()})
        done.append(f"{'Replaced' if existing else 'Added'} checklist {data['key']} ({len(doc['controls'])} controls)")
    return done


async def _library_titles() -> set[str]:
    return {norm_title(t["title"]) async for t in db.library.find({}, {"title": 1})}


def main() -> None:
    if "--check" in sys.argv:
        errs = validate_all(asyncio.run(_library_titles()) if "--db" in sys.argv else None)
        for d in load_files():
            print(f"{d.get('key')}: {len(d.get('controls') or [])} controls, {len(d.get('templates') or [])} new templates")
        print("\n".join(errs) if errs else "OK")
        sys.exit(1 if errs else 0)
    for line in asyncio.run(seed("--force" in sys.argv)) or ["Nothing to do"]:
        print(line)


if __name__ == "__main__":
    main()
