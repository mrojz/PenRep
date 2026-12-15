"""Link a client's asset inventory to findings by comparing asset names with the findings' affected assets.

Affected assets are free text (usually URLs, sometimes followed by a note such as "(parameter: id)"), so both
sides are reduced to a comparable key: lowercase host[:port] plus path, without scheme, query, fragment or
trailing slash. An asset covers every target on the same host under its path, so "app.example.com" covers
"https://app.example.com/login", and "*.example.com" covers any subdomain.
"""

import re
from urllib.parse import urlsplit

_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s\"'<>]+")
_DEFAULT_PORTS = (80, 443)


def _first_token(value: str) -> str:
    m = _URL.search(value)
    if m:
        return m.group(0)
    tokens = value.split()
    return tokens[0] if tokens else ""


def asset_key(value: str | None) -> str:
    """'https://App.Example.com:443/login/?a=1' -> 'app.example.com/login'. Non-URLs (app IDs, IPs) are kept as one token."""
    token = _first_token((value or "").strip()).rstrip(".,;")
    if not token:
        return ""
    try:
        parts = urlsplit(token if "://" in token else f"//{token}")
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return token.lower().rstrip("/")
    if not host:
        return token.lower().rstrip("/")
    netloc = f"{host}:{port}" if port and port not in _DEFAULT_PORTS else host
    return netloc + parts.path.rstrip("/")


def _host(key: str) -> str:
    return key.split("/", 1)[0].rsplit(":", 1)[0]


def covers(asset: str, target: str) -> bool:
    """Does the asset key cover the target key?"""
    if not asset or not target:
        return False
    if asset.startswith("*."):
        domain = asset[2:].split("/", 1)[0]
        host = _host(target)
        return host == domain or host.endswith("." + domain)
    if target == asset or target.startswith(asset + "/"):
        return True
    # A bare host (no port, no path) covers that host on any port.
    return "/" not in asset and ":" not in asset and _host(target) == asset


def covers_any(asset: str, values: list | None) -> bool:
    """Does the asset key cover any of a finding's affected assets?"""
    return any(covers(asset, asset_key(v)) for v in values or [] if isinstance(v, str))


def suggestion_name(value: str | None) -> str:
    """What to propose as a new asset for an unmatched affected asset: the URL origin, or the bare token."""
    token = _first_token((value or "").strip()).rstrip(".,;")
    if "://" in token:
        try:
            parts = urlsplit(token)
            if parts.hostname:
                port = parts.port
                netloc = parts.hostname.lower() + (f":{port}" if port and port not in _DEFAULT_PORTS else "")
                return f"{parts.scheme.lower()}://{netloc}"
        except ValueError:
            pass
    return asset_key(token).split("/", 1)[0] or token
