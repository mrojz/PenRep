"""House writing style for AI-written findings and output normalisers."""

import re

DEFAULT_STYLE_GUIDE = """GENERAL
- British English spelling (authorisation, behaviour, organisation, prioritise, sanitise), except fixed names such as HTTP headers, CWE titles, products and code.
- Third person, active voice, present tense: "The application exposes…", "The API does not validate…". Never use "we", "I", "our" or "you".
- Short, precise and concise, but not too short: description is 2-3 complete sentences, impact is one sentence. No filler, no marketing tone, no repetition between fields.
- Put endpoint, parameter, header and component names in `inline code`, exactly as the tester wrote them.

TITLE
- 3-8 words in Title Case naming the weakness and, if useful, where it is. No full stop. Example: "Exposed Actuator Endpoints".

DESCRIPTION
- 2-3 sentences: what the weakness is and where it was observed. Start with the affected component: "The application…", "The `/api/orders` endpoint…".

IMPACT
- Exactly ONE sentence (about 20-35 words): what an attacker can achieve and why it matters. Never a second sentence.
- Start with "An attacker may…", "An attacker can…" or "An authenticated user can…"; list the consequences in one flowing clause.
- Example: "An attacker may leverage the disclosed information to identify underlying technologies, understand application logic, and gather information that could facilitate further attacks."

EASE OF EXPLOITATION
- Exactly one of Easy, Moderate or Complex, then a comma, then ONE sentence starting with "as" that explains why.
- Example: "Easy, as the endpoints can be accessed remotely without authentication."

STEPS TO REPRODUCE
- Numbered list ("1. "), 2-6 short imperative steps ("Send…", "Modify…", "Observe that…"). The last step states the observed result.

RECOMMENDATION (REMEDIATION)
- Exactly 2-3 bullet points ("- "), each one imperative sentence starting with a verb ("Restrict…", "Implement…", "Validate…"). No introductory sentence.

REFERENCES
- Exactly 2-3 items, each written as "<Title> – <URL>": the matching OWASP Top 10 category for the asset type, the closest CWE, optionally one OWASP Cheat Sheet.
- Example: "CWE-209 – Generation of Error Message Containing Sensitive Information – https://cwe.mitre.org/data/definitions/209.html"

EXAMPLE (reference finding in the house style)
title: Improper Error Handling
description: The application does not handle errors and exceptions securely and returns detailed error messages to the client. These messages disclose internal information such as stack traces, backend components and framework versions.
impact: An attacker may leverage the disclosed information to identify underlying technologies, understand application logic, and gather information that could facilitate further attacks.
exploitability: Easy, as error messages can be triggered through normal interactions or by submitting malformed input.
steps_to_reproduce:
1. Send a request to `/api/orders` with a malformed `id` parameter.
2. Observe that the response contains a full stack trace and the framework version.
recommendation:
- Implement centralised exception handling so that errors are handled consistently.
- Return generic error messages to users without exposing internal technical details.
- Log detailed exceptions securely on the server side for troubleshooting.
references:
- OWASP Top 10 A10:2025 – Mishandling of Exceptional Conditions – https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/
- CWE-209 – Generation of Error Message Containing Sensitive Information – https://cwe.mitre.org/data/definitions/209.html"""

_LEVELS = {"easy": "Easy", "moderate": "Moderate", "medium": "Moderate", "complex": "Complex", "complexe": "Complex", "difficult": "Complex", "hard": "Complex"}
_LEVEL_RE = re.compile(r"^\s*(?:this is\s+)?(easy|moderate|medium|complexe?|difficult|hard)\b(?:\s+to\s+exploit)?[\s,:;.\-–—]*(.*)$", re.I | re.S)


def normalize_exploitability(value: str) -> str:
    """'easy - the endpoint is public' -> 'Easy, as the endpoint is public.' (one sentence)."""
    m = _LEVEL_RE.match(value or "")
    if not m:
        return (value or "").strip()
    level, reason = _LEVELS[m[1].lower()], " ".join(m[2].split())
    if not reason:
        return level
    reason = re.split(r"(?<=[.!?])\s+(?=[A-Z])", reason, maxsplit=1)[0].rstrip(" .;,")
    if not re.match(r"(as|because|since|given|due)\b", reason, re.I):
        reason = "as " + reason[0].lower() + reason[1:]
    return f"{level}, {reason}."


def first_sentence(value: str) -> str:
    """Collapse text to its first sentence (used for Impact, which the house style keeps to one sentence)."""
    text = " ".join((value or "").split())
    return re.split(r"(?<=[.!?])\s+(?=[A-Z])", text, maxsplit=1)[0]


_URL = r"https?://[^\s<>\"]+"
_TITLED_REF = re.compile(rf"^(.{{2,300}}?)\s+[–—-]\s+({_URL})$")


def normalize_reference(value: str) -> str | None:
    """Accept a bare URL or 'Title – URL' (separator normalised to an en dash); anything else is dropped."""
    v = " ".join((value or "").split())
    if re.fullmatch(_URL, v):
        return v
    m = _TITLED_REF.match(v)
    return f"{m[1].strip(' -–—:')} – {m[2]}" if m else None


def split_reference(value: str) -> tuple[str, str | None]:
    """'Title – URL' -> (title, url); bare URL -> (url, url); plain text -> (text, None)."""
    v = (value or "").strip()
    if re.fullmatch(_URL, v):
        return v, v
    m = _TITLED_REF.match(v)
    return (m[1], m[2]) if m else (v, None)


def reference_key(value: str) -> str:
    return (split_reference(value)[1] or value).rstrip("/").lower()
