from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException
from gridfs import AsyncGridFSBucket
from pymongo import ASCENDING, DESCENDING, AsyncMongoClient

from .config import MONGO_DB, MONGO_URI

client: AsyncMongoClient = AsyncMongoClient(MONGO_URI, tz_aware=True)
db = client[MONGO_DB]
fs = AsyncGridFSBucket(db, bucket_name="files")

users = db["users"]
companies = db["companies"]
assets = db["assets"]
projects = db["projects"]
findings = db["findings"]
evidence = db["evidence"]
library = db["library"]
settings = db["settings"]
api_tokens = db["api_tokens"]
burp_jobs = db["burp_jobs"]
saved_requests = db["saved_requests"]
login_flows = db["login_flows"]
checklists = db["checklists"]
checklist_results = db["checklist_results"]


async def init_indexes() -> None:
    await users.create_index("username", unique=True)
    await users.create_index("company_id")
    await companies.create_index("name", unique=True)
    await assets.create_index([("client_id", ASCENDING), ("key", ASCENDING)], unique=True)
    await projects.create_index("members.user_id")
    await projects.create_index("company_id")
    await projects.create_index("project_manager_id")
    await findings.create_index([("project_id", ASCENDING), ("severity_rank", ASCENDING), ("seq", ASCENDING)])
    await findings.create_index([("status", ASCENDING), ("due_date", ASCENDING)])
    await evidence.create_index([("finding_id", ASCENDING), ("order", ASCENDING)])
    await library.create_index([("title", ASCENDING)])
    await library.create_index([("updated_at", DESCENDING)])
    await api_tokens.create_index("token_hash", unique=True)
    await api_tokens.create_index("user_id")
    await burp_jobs.create_index("created_at", expireAfterSeconds=7 * 86400)
    await saved_requests.create_index([("finding_id", ASCENDING), ("created_at", ASCENDING)])
    await saved_requests.create_index("project_id")
    await login_flows.create_index([("project_id", ASCENDING), ("role", ASCENDING)], unique=True)
    await checklists.create_index("key", unique=True)
    await checklist_results.create_index(
        [("project_id", ASCENDING), ("checklist_id", ASCENDING), ("control_id", ASCENDING)], unique=True
    )


def oid(value: str) -> ObjectId:
    try:
        return ObjectId(value)
    except (InvalidId, TypeError):
        raise HTTPException(status_code=404, detail="Not found")


def ser(doc: dict | None) -> dict | None:
    """Convert a Mongo document into a JSON-friendly dict (ObjectIds -> str, _id -> id)."""
    if doc is None:
        return None
    return _convert(doc)


def _convert(value):
    if isinstance(value, ObjectId):
        return str(value)
    if isinstance(value, list):
        return [_convert(v) for v in value]
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            out["id" if k == "_id" else k] = _convert(v)
        return out
    return value
