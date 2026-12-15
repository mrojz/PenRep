import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BASE_DIR / ".env"


def _load_env() -> None:
    if not ENV_FILE.exists():
        return
    for raw in ENV_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _ensure_jwt_secret() -> str:
    secret = os.environ.get("JWT_SECRET")
    if secret:
        return secret
    # Persist a generated secret so sessions survive restarts.
    secret = secrets.token_urlsafe(48)
    with ENV_FILE.open("a", encoding="utf-8") as f:
        f.write(f"\nJWT_SECRET={secret}\n")
    os.environ["JWT_SECRET"] = secret
    return secret


_load_env()

MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27017")
MONGO_DB = os.environ.get("MONGO_DB", "penrep")
JWT_SECRET = _ensure_jwt_secret()
JWT_ALGORITHM = "HS256"
SESSION_HOURS = int(os.environ.get("SESSION_HOURS", "8"))
COOKIE_NAME = "penrep_session"
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "15"))
CORS_ORIGINS = [o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()]
# Public base URL of the web app (e.g. https://penrep.example.com), used for links returned by the MCP server.
# When empty it is derived from the request's Host / X-Forwarded-* headers.
PUBLIC_URL = os.environ.get("PUBLIC_URL", "").rstrip("/")

# AI assistant (GitHub Models, authenticated with a GitHub token that has the "models: read" permission)
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
AI_MODEL = os.environ.get("AI_MODEL", "claude-sonnet-5.5")
AI_RUNTIME_DIR = os.environ.get("AI_RUNTIME_DIR", str(Path(__file__).resolve().parents[1] / ".copilot-runtime"))
AI_TIMEOUT = float(os.environ.get("AI_TIMEOUT", "90"))
# Key for encrypting saved login flows (credentials). Defaults to a key derived from JWT_SECRET; changing either makes
# existing flows unreadable, so they have to be recorded again.
FLOW_KEY = os.environ.get("FLOW_KEY", "")
