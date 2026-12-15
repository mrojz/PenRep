"""Bootstrap helper.

Usage:
    python -m app.manage create-admin <username> "<Full Name>"   (prompts for password)
    python -m app.manage seed-library                              (adds starter finding templates)
    python -m app.manage migrate-roles                             (renames the old 'user' role to 'pentester')
"""
import asyncio
import getpass
import sys

from . import db
from .common import now
from .cvss import base_score
from .security import hash_password

STARTER_TEMPLATES = [
    {
        "title": "SQL Injection",
        "category": "Injection",
        "severity": "critical",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "description": "The application builds SQL queries using unsanitised user input. An attacker can alter the structure of the query by injecting SQL syntax into the affected parameter.",
        "impact": "An attacker may read, modify or delete data in the database, bypass authentication, and in some configurations execute commands on the database server.",
        "recommendation": "- Use parameterised queries / prepared statements for all database access.\n- Apply least privilege to the database account used by the application.\n- Validate input against an allow-list where possible.",
        "references": ["https://owasp.org/www-community/attacks/SQL_Injection", "https://cwe.mitre.org/data/definitions/89.html"],
        "tags": ["owasp-a03", "cwe-89"],
    },
    {
        "title": "Stored Cross-Site Scripting (XSS)",
        "category": "Injection",
        "severity": "high",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N",
        "description": "User-supplied input is stored by the application and later rendered in pages without proper output encoding, allowing script execution in other users' browsers.",
        "impact": "An attacker can execute JavaScript in the context of victims' sessions to steal data, perform actions on their behalf or deliver further attacks.",
        "recommendation": "- Apply context-aware output encoding on all user-controlled data.\n- Implement a strict Content Security Policy.\n- Validate and sanitise rich-text input with a vetted library.",
        "references": ["https://owasp.org/www-community/attacks/xss/", "https://cwe.mitre.org/data/definitions/79.html"],
        "tags": ["owasp-a03", "cwe-79"],
    },
    {
        "title": "Insecure Direct Object Reference (IDOR)",
        "category": "Access Control",
        "severity": "high",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
        "description": "The application exposes references to internal objects (such as record identifiers) and does not verify that the authenticated user is authorised to access the referenced object.",
        "impact": "Authenticated users can access or modify data belonging to other users or customers.",
        "recommendation": "- Enforce server-side authorisation checks on every object access.\n- Avoid relying on unpredictable identifiers as the only control.",
        "references": ["https://owasp.org/Top10/A01_2021-Broken_Access_Control/", "https://cwe.mitre.org/data/definitions/639.html"],
        "tags": ["owasp-a01", "cwe-639"],
    },
    {
        "title": "Missing HTTP Security Headers",
        "category": "Security Misconfiguration",
        "severity": "low",
        "cvss_vector": None,
        "description": "The application does not set one or more recommended HTTP security headers such as Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options or X-Frame-Options.",
        "impact": "Missing headers reduce defence-in-depth against attacks such as clickjacking, MIME sniffing and cross-site scripting.",
        "recommendation": "Configure the web server or application to return the recommended security headers on all responses.",
        "references": ["https://owasp.org/www-project-secure-headers/"],
        "tags": ["owasp-a05", "headers"],
    },
    {
        "title": "Weak TLS Configuration",
        "category": "Cryptography",
        "severity": "medium",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "description": "The server supports deprecated TLS protocol versions (TLS 1.0/1.1) and/or weak cipher suites.",
        "impact": "An attacker in a privileged network position may be able to downgrade or decrypt encrypted traffic.",
        "recommendation": "- Disable TLS 1.0 and 1.1; support TLS 1.2 and 1.3 only.\n- Remove weak cipher suites (RC4, 3DES, CBC with SHA1 where possible).",
        "references": ["https://wiki.mozilla.org/Security/Server_Side_TLS"],
        "tags": ["owasp-a02", "tls"],
    },
    {
        "title": "Outdated Software Component with Known Vulnerabilities",
        "category": "Vulnerable Components",
        "severity": "medium",
        "cvss_vector": None,
        "description": "The target uses a version of a software component that is affected by publicly known vulnerabilities.",
        "impact": "Attackers can leverage public exploits against the outdated component; impact depends on the specific vulnerabilities.",
        "recommendation": "Upgrade the component to the latest supported version and establish a patch management process for third-party dependencies.",
        "references": ["https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"],
        "tags": ["owasp-a06"],
    },
]


async def create_admin(username: str, full_name: str) -> None:
    await db.init_indexes()
    password = getpass.getpass("Password (min 10 chars): ")
    if len(password) < 10 or password != getpass.getpass("Confirm password: "):
        sys.exit("Passwords do not match or are too short")
    username = username.lower()
    if await db.users.find_one({"username": username}):
        await db.users.update_one(
            {"username": username},
            {"$set": {"password_hash": hash_password(password), "role": "admin", "active": True}, "$inc": {"token_version": 1}},
        )
        print(f"Updated existing user '{username}' as admin")
        return
    await db.users.insert_one({
        "username": username, "full_name": full_name, "email": None, "role": "admin",
        "password_hash": hash_password(password), "active": True, "token_version": 0, "created_at": now(),
    })
    print(f"Created admin '{username}'")


async def migrate_roles() -> None:
    """Idempotent: the old global 'user' role is now 'pentester'."""
    await db.init_indexes()
    res = await db.users.update_many({"role": "user"}, {"$set": {"role": "pentester"}})
    print(f"Updated {res.modified_count} user(s) from 'user' to 'pentester'")


async def seed_library() -> None:
    added = 0
    for t in STARTER_TEMPLATES:
        if await db.library.find_one({"title": t["title"]}):
            continue
        doc = dict(t)
        doc["cvss_score"] = base_score(t["cvss_vector"]) if t["cvss_vector"] else None
        doc.update(created_by=None, created_at=now(), updated_at=now())
        await db.library.insert_one(doc)
        added += 1
    print(f"Added {added} templates")


def main() -> None:
    if len(sys.argv) >= 3 and sys.argv[1] == "create-admin":
        asyncio.run(create_admin(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else sys.argv[2]))
    elif len(sys.argv) == 2 and sys.argv[1] == "seed-library":
        asyncio.run(seed_library())
    elif len(sys.argv) == 2 and sys.argv[1] == "migrate-roles":
        asyncio.run(migrate_roles())
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
