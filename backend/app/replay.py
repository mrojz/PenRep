"""Server-side replay for retests started from the web app: logs in with a saved login flow, puts the fresh session into
a finding's saved request and sends it. A port of the Burp extension's SessionManager (same rules and behaviour), so a
flow recorded in Burp replays the same way here. Messages are handled as latin-1 strings, as raw HTTP bytes."""

import base64
import gzip
import json
import re
import time
import zlib
from collections.abc import Awaitable, Callable
from urllib.parse import quote_plus, urlsplit

import httpx

MAX_RESPONSE = 3 * 1024 * 1024
TIMEOUT = 30.0
JWT = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
TOKEN_HEADER = re.compile(r"(?i).*(token|csrf|xsrf|auth|session|api-?key).*")
JSON_FIELD = re.compile(r'"([A-Za-z0-9_.\-]{1,64})"\s*:\s*"([^"\\]{4,8000})"')
INPUT = re.compile(r"(?is)<input\b[^>]*>")
META = re.compile(r"(?is)<meta\b[^>]*>")
ATTR = re.compile(r"""(?is)\b(name|value|content)\s*=\s*("([^"]*)"|'([^']*)')""")
LOGGED_OUT = re.compile(r"(?i).*(login|signin|sign-in|logon|session|expired).*")
HOP_HEADERS = {"content-length", "transfer-encoding", "connection", "keep-alive", "proxy-connection", "upgrade"}

Log = Callable[[str], Awaitable[None]]
AskOtp = Callable[[int, str], Awaitable[str | None]]


class FlowError(Exception):
    pass


def text(data: bytes | None) -> str:
    return (data or b"").decode("latin-1")


def raw(s: str) -> bytes:
    return s.encode("latin-1", "replace")


def b64(value: str | None) -> bytes:
    return base64.b64decode(value) if value else b""


# ---------- messages ----------
def _head_end(m: str) -> int:
    i = m.find("\r\n\r\n")
    return len(m) if i < 0 else i


def headers(m: str) -> list[tuple[str, str]]:
    out = []
    for line in m[: _head_end(m)].split("\r\n")[1:]:
        c = line.find(":")
        if c > 0:
            out.append((line[:c].strip(), line[c + 1 :].strip()))
    return out


def header(m: str, name: str) -> str | None:
    return next((v for k, v in headers(m) if k.lower() == name.lower()), None)


def status(response: str) -> int:
    m = re.match(r"HTTP/\S+\s+(\d{3})", response)
    return int(m.group(1)) if m else -1


def without_headers(m: str, *names: str) -> str:
    end = _head_end(m)
    lines = m[:end].split("\r\n")
    low = {n.lower() for n in names}
    kept = [lines[0]] + [ln for ln in lines[1:] if ln.split(":", 1)[0].strip().lower() not in low or ":" not in ln]
    return "\r\n".join(kept) + m[end:]


def set_header(m: str, name: str, value: str) -> str:
    end = _head_end(m)
    lines = m[:end].split("\r\n")
    done = False
    for i in range(1, len(lines)):
        if not done and lines[i].lower().startswith(name.lower() + ":"):
            lines[i] = f"{name}: {value}"
            done = True
    if not done:
        lines.append(f"{name}: {value}")
    return "\r\n".join(lines) + m[end:]


def fix_content_length(req: str) -> str:
    i = req.find("\r\n\r\n")
    if i < 0 or header(req, "Content-Length") is None:
        return req
    return set_header(req, "Content-Length", str(len(req) - i - 4))


def _dechunk(data: bytes) -> bytes:
    out, pos = bytearray(), 0
    while pos < len(data):
        eol = data.find(b"\r\n", pos)
        if eol < 0:
            break
        try:
            size = int(data[pos:eol].split(b";")[0].strip(), 16)
        except ValueError:
            return data
        if size == 0:
            break
        start = eol + 2
        out += data[start : start + size]
        pos = start + size + 2
    return bytes(out)


def body(m: str) -> str:
    """Body as text, with chunked transfer and gzip/deflate decoded."""
    i = m.find("\r\n\r\n")
    if i < 0:
        return ""
    data = raw(m[i + 4 :])
    if "chunked" in (header(m, "Transfer-Encoding") or "").lower():
        data = _dechunk(data)
    enc = (header(m, "Content-Encoding") or "").lower()
    try:
        if "gzip" in enc:
            data = gzip.decompress(data)
        elif "deflate" in enc:
            data = zlib.decompress(data)
    except (OSError, zlib.error, EOFError):
        pass
    return text(data)


def searchable(response: str) -> str:
    """Response headers plus the decoded body: what value rules are matched against."""
    if not response:
        return ""
    i = response.find("\r\n\r\n")
    return response if i < 0 else response[:i] + "\r\n\r\n" + body(response)


def norm(name: str) -> str:
    n = name.lower()
    if n.startswith("x-"):
        n = n[2:]
    return re.sub(r"[^a-z0-9]", "", n)


def mask(v: str) -> str:
    if not v:
        return ""
    return v[0] + "..." if len(v) <= 8 else f"{v[:6]}... ({len(v)} chars)"


def host_of(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


# ---------- session ----------
class Session:
    def __init__(self) -> None:
        self.jar: dict[tuple[str, str], tuple[bool, str]] = {}  # (name, domain) -> (host_only, value)
        self.values: dict[str, str] = {}
        self.send_headers: dict[str, str] = {}  # lower-case header -> full value, for the session token (rule send_as)
        self.source = ""

    def set_header(self, send_as: str, value: str) -> None:
        """send_as is "Header: prefix" (e.g. "Authorization: Bearer"): the token is sent as "prefix value" in that header."""
        name, _, prefix = send_as.partition(":")
        name, prefix = name.strip(), prefix.strip()
        if not name:
            return
        full = f"{prefix} {value}" if prefix else value
        self.send_headers[name.lower()] = full
        self.values[name] = full

    def is_empty(self) -> bool:
        return not self.jar and not self.values

    def set_cookie(self, name: str, value: str, domain: str, host_only: bool) -> None:
        if value:
            self.jar[(name, domain)] = (host_only, value)
        else:
            self.jar.pop((name, domain), None)

    def cookies(self, host: str, any_host: bool) -> dict[str, str]:
        out: dict[str, str] = {}
        h = host.lower()
        for (name, domain), (host_only, value) in self.jar.items():
            d = domain.lower()
            if h == d or (not host_only and h.endswith("." + d)):
                out[name] = value
            elif any_host:
                out.setdefault(name, value)
        return out

    def bearer(self) -> str | None:
        auth = next((v for k, v in self.values.items() if k.lower() == "authorization"), None)
        if auth is not None:
            return auth[7:].strip() if auth[:7].lower() == "bearer " else auth
        for want in ("accesstoken", "token", "idtoken", "jwt", "authtoken", "bearertoken", "sessiontoken"):
            for k, v in self.values.items():
                if norm(k) == want:
                    return v
        for v in self.values.values():
            if JWT.fullmatch(v):
                return v
        for _, v in self.jar.values():
            if JWT.fullmatch(v):
                return v
        return None

    def for_header(self, name: str, host: str) -> str | None:
        h = norm(name)
        everything = dict(self.values) | self.cookies(host, True)
        for k, v in everything.items():
            if norm(k) == h:
                return v
        for kw in ("csrf", "xsrf", "apikey", "session", "auth", "token"):
            if kw in h:
                for k, v in everything.items():
                    if kw in norm(k):
                        return v
        return None


def extract(response: str) -> dict[str, str]:
    """Values a response hands to the client: cookies, JSON string fields, inputs, meta tags, token headers, redirect params."""
    out: dict[str, str] = {}
    for k, v in headers(response):
        low = k.lower()
        if low == "set-cookie":
            pair = v.split(";", 1)[0]
            eq = pair.find("=")
            if eq > 0:
                out["cookie:" + pair[:eq].strip()] = pair[eq + 1 :].strip()
        elif low == "location":
            q = v.find("?")
            if q >= 0:
                for kv in re.split(r"[&#]", v[q + 1 :]):
                    eq = kv.find("=")
                    if eq > 0:
                        out[kv[:eq]] = kv[eq + 1 :]
        elif TOKEN_HEADER.fullmatch(k):
            out[k] = v
    b = body(response)
    for m in JSON_FIELD.finditer(b):
        out[m.group(1)] = m.group(2)
    for tag in (INPUT, META):
        for t in tag.finditer(b):
            name = value = None
            for a in ATTR.finditer(t.group()):
                v = a.group(3) if a.group(3) is not None else a.group(4)
                if a.group(1).lower() == "name":
                    name = v
                else:
                    value = v
            if name is not None and value:
                out[name] = value
    return out


def _java_encode(s: str) -> str:
    return quote_plus(s, safe="*-._")


def _replace_all(t: str, subst: dict[str, str], url_encoded: bool) -> str:
    for old, new in sorted(subst.items(), key=lambda e: -len(e[0])):
        enc_old, enc_new = _java_encode(old), _java_encode(new)
        if enc_old != old:
            t = t.replace(enc_old, enc_new)
        t = t.replace(old, enc_new if url_encoded else new)
    return t


def substitute(req: str, subst: dict[str, str]) -> str:
    """Fresh values in place of recorded ones (URL-encoded in the request line and form bodies)."""
    if not subst:
        return req
    end = _head_end(req)
    head, rest = req[:end], req[end:]
    nl = head.find("\r\n")
    line, hdrs = (head, "") if nl < 0 else (head[:nl], head[nl:])
    form = "x-www-form-urlencoded" in (header(req, "Content-Type") or "").lower()
    return _replace_all(line, subst, True) + _replace_all(hdrs, subst, False) + _replace_all(rest, subst, form)


def _learn(subst: dict[str, str], old: str | None, now: str | None) -> None:
    if old and now and old != now and len(old) >= 4:
        subst[old] = now


def store_cookies(s: Session, response: str, host: str) -> None:
    for k, v in headers(response):
        if k.lower() != "set-cookie":
            continue
        parts = v.split(";")
        eq = parts[0].find("=")
        if eq <= 0:
            continue
        domain, host_only, expired = host, True, False
        for p in parts[1:]:
            p = p.strip()
            low = p.lower()
            if low.startswith("domain="):
                domain, host_only = p[7:].strip().lstrip("."), False
            elif low == "max-age=0" or low.startswith("max-age=-"):
                expired = True
        s.set_cookie(parts[0][:eq].strip(), "" if expired else parts[0][eq + 1 :].strip(), domain, host_only)


def with_cookies(req: str, fresh: dict[str, str], add_missing: bool) -> str:
    current = header(req, "Cookie")
    pairs: dict[str, str] = {}
    for kv in (current or "").split(";"):
        eq = kv.find("=")
        if eq > 0:
            pairs[kv[:eq].strip()] = kv[eq + 1 :].strip()
    changed = False
    for k, v in fresh.items():
        if k in pairs or add_missing:
            changed |= pairs.get(k) != v
            pairs[k] = v
    if not changed:
        return req
    return set_header(req, "Cookie", "; ".join(f"{k}={v}" for k, v in pairs.items()))


# ---------- value rules (saved by the Burp extension, in Java regex syntax) ----------
def java_regex(rx: str) -> str:
    """Java's \\Q...\\E quoting (Pattern.quote) as Python escapes; the rest of the syntax used by rules is the same."""
    out, i = [], 0
    while i < len(rx):
        if rx.startswith("\\Q", i):
            end = rx.find("\\E", i + 2)
            end = len(rx) if end < 0 else end
            out.append(re.escape(rx[i + 2 : end]))
            i = end + 2
        elif rx[i] == "\\" and i + 1 < len(rx):
            out.append(rx[i : i + 2])
            i += 2
        else:
            out.append(rx[i])
            i += 1
    return "".join(out)


def rule_extract(rule: dict, text_: str) -> str | None:
    try:
        m = re.search(java_regex(rule.get("regex") or ""), text_)
    except re.error:
        return None
    if not m:
        return None
    v = m.group(1) if m.re.groups >= 1 else m.group()
    return v or None


# ---------- sending ----------
async def send(url: str, request: bytes, proxy: str | None = None) -> bytes:
    """Sends a raw HTTP request to the URL's host as is (no redirects followed, invalid TLS accepted) and returns the
    raw response with its body decoded."""
    req = text(request)
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise FlowError(f"Invalid URL {url[:200]}")
    end = req.find("\r\n\r\n")
    head = req if end < 0 else req[:end]
    payload = b"" if end < 0 else raw(req[end + 4 :])
    first = head.split("\r\n", 1)[0].split(" ")
    if len(first) < 2:
        raise FlowError("Malformed request line")
    method, target = first[0], first[1]
    if target.lower().startswith(("http://", "https://")):
        t = urlsplit(target)
        if t.netloc.lower() != parts.netloc.lower():
            raise FlowError("The request targets another host than its saved URL")
        target = t.path + (f"?{t.query}" if t.query else "")
    if not target.startswith("/"):
        target = "/" + target
    hdrs = []
    for k, v in headers(req):
        low = k.lower()
        if low in HOP_HEADERS or low.startswith(":"):
            continue
        hdrs.append((k.encode("latin-1", "replace"), v.encode("latin-1", "replace")))
    if "chunked" in (header(req, "Transfer-Encoding") or "").lower():
        payload = _dechunk(payload)
    full = f"{parts.scheme}://{parts.netloc}{target}"
    try:
        async with httpx.AsyncClient(verify=False, proxy=proxy or None, timeout=TIMEOUT, follow_redirects=False, trust_env=False) as c:
            r = c.build_request(method, httpx.URL(full), headers=hdrs, content=payload if payload or method not in ("GET", "HEAD") else None)
            resp = await c.send(r, stream=True)
            try:
                data = bytearray()
                async for chunk in resp.aiter_bytes():
                    data += chunk
                    if len(data) > MAX_RESPONSE:
                        data = data[:MAX_RESPONSE]
                        break
            finally:
                await resp.aclose()
    except httpx.HTTPError as e:
        raise FlowError(f"{type(e).__name__}: {e or 'no response'}".strip()) from e
    lines = [f"HTTP/1.1 {resp.status_code} {resp.reason_phrase}"]
    for k, v in resp.headers.raw:
        name = k.decode("latin-1")
        if name.lower() not in ("content-encoding", "transfer-encoding", "content-length"):
            lines.append(f"{name}: {v.decode('latin-1')}")
    lines.append(f"Content-Length: {len(data)}")
    return raw("\r\n".join(lines) + "\r\n\r\n") + bytes(data)


Sender = Callable[[str, bytes], Awaitable[bytes]]


# ---------- login flow replay ----------
async def replay(steps: list[dict], rules: list[dict] | None, sender: Sender, ask_otp: AskOtp, log: Log) -> Session:
    """Replays the login flow's steps in order and returns the session. steps: {url, request_b64, response_b64, otp}."""
    active = [r for r in rules or [] if r.get("enabled", True)]
    if rules is None:
        await log("This login flow was saved before carried values existed; values are matched by name only. "
                  "Open it in Burp (Save as PenRep login flow) and save it again if the login fails.")
    missing: list[dict] = []
    s = Session()
    subst: dict[str, str] = {}
    for i, step in enumerate(steps):
        url = step.get("url") or ""
        host = host_of(url)
        recorded_req = text(b64(step.get("request_b64")))
        req = substitute(recorded_req, subst)
        req = without_headers(req, "If-None-Match", "If-Modified-Since", "Accept-Encoding")
        req = with_cookies(req, s.cookies(host, False), True)
        otp = step.get("otp") or ""
        if otp and otp in req:
            code = await ask_otp(i + 1, url)
            if not code or not code.strip():
                raise FlowError(f"Cancelled: no one-time code entered for step {i + 1}.")
            req = req.replace(otp, code.strip())
        req = fix_content_length(req)
        line = re.sub(r"\s+HTTP/[\d.]+$", "", req.split("\r\n", 1)[0])
        try:
            resp = text(await sender(url, raw(req)))
        except FlowError as e:
            raise FlowError(f"Step {i + 1} ({line}) failed: {e}") from e
        if not resp:
            raise FlowError(f"Step {i + 1} ({line}) got no response.")
        recorded = text(b64(step.get("response_b64")))
        got, want = status(resp), status(recorded)
        await log(f"Step {i + 1}: {line} -> {got}" + (f" (recorded {want})" if want > 0 and want != got else ""))
        if 0 < want < 400 and got >= 400:
            why = "".join(
                f" Step {r['from_step']}'s response no longer contains \"{r['name']}\" ({r.get('where')}), which this step sends, "
                "so the recorded value was sent."
                for r in missing
                if r.get("recorded") and r["recorded"] in recorded_req
            )
            raise FlowError(
                f"Step {i + 1} returned {got} instead of {want}."
                + (why + " Fix or add the value's rule in Burp (Save as PenRep login flow), or record the flow again."
                   if why else " The credentials, one-time code or flow may have changed; record the login flow again in Burp.")
            )
        store_cookies(s, resp, host)
        before, after = extract(recorded), extract(resp)
        for k, v in after.items():
            _learn(subst, before.get(k), v)
            if not k.startswith("cookie:"):
                s.values[k] = v
        found_in = None
        for r in active:
            if r.get("from_step") != i + 1:
                continue
            found_in = found_in if found_in is not None else searchable(resp)
            fresh = rule_extract(r, found_in)
            used = r.get("used_in") or ""
            if fresh is None:
                missing.append(r)
                await log(f"  ! \"{r.get('name')}\" not found in the response ({r.get('where')})"
                          + (f"; {used} will send the recorded value" if used else ""))
                continue
            if fresh != r.get("recorded"):
                subst[r["recorded"]] = fresh
            s.values[r.get("name") or "value"] = fresh
            if r.get("send_as"):
                s.set_header(r["send_as"], fresh)
            await log(f"  \"{r.get('name')}\" = {mask(fresh)} from {r.get('where')}" + (f" -> {used}" if used else "")
                      + (" (same as recorded)" if fresh == r.get("recorded") else ""))
    for r in missing:
        if r.get("used_in"):
            await log(f"Warning: \"{r.get('name')}\" was not refreshed; if the login did not work, check its rule in Burp.")
    return s


def apply(request: str, url: str, s: Session) -> tuple[str, list[str]]:
    """Puts the session into a saved request; returns it and what changed."""
    host = host_of(url)
    changes: list[str] = []
    before = header(request, "Cookie")
    req = with_cookies(request, s.cookies(host, True), False)
    if before is not None and before != header(req, "Cookie"):
        changes.append("Cookie")
    subst: dict[str, str] = {}
    for name, old in headers(req):
        low = name.lower()
        if low in ("cookie", "host"):
            continue
        fresh = None
        if low in s.send_headers:
            fresh = s.send_headers[low]
            cut = fresh.rfind(" ") + 1  # same prefix ("Bearer "): replace only the token, wherever the request sends it
            if cut and old[:cut].lower() == fresh[:cut].lower():
                old, fresh = old[cut:], fresh[cut:]
        elif low == "authorization":
            if old[:7].lower() != "bearer ":
                continue
            old = old[7:].strip()
            fresh = s.bearer()
        elif TOKEN_HEADER.fullmatch(name):
            fresh = s.for_header(name, host)
        if fresh and fresh != old and len(old) >= 4:
            subst[old] = fresh
            changes.append(name)
    return fix_content_length(substitute(req, subst)), changes


def looks_logged_out(response: str) -> bool:
    code = status(response)
    loc = header(response, "Location") or ""
    return code == 401 or (300 <= code < 400 and bool(LOGGED_OUT.fullmatch(loc)))


def jwt_exp(token: str) -> int | None:
    parts = token.split(".")
    if len(parts) < 2:
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        return int(data["exp"]) if isinstance(data, dict) and "exp" in data else None
    except (ValueError, TypeError, KeyError):
        return None


class SessionCache:
    """Sessions per (user, project, role), reused for 10 minutes like in Burp."""

    TTL = 600

    def __init__(self) -> None:
        self._items: dict[tuple, tuple[Session, float]] = {}

    def get(self, key: tuple) -> tuple[Session, int] | None:
        hit = self._items.get(key)
        if not hit or time.time() - hit[1] > self.TTL:
            return None
        return hit[0], int((time.time() - hit[1]) // 60)

    def put(self, key: tuple, s: Session) -> None:
        self._items[key] = (s, time.time())

    def forget(self, key: tuple) -> None:
        self._items.pop(key, None)
