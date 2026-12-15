"""Demo data for the Clients (management) dashboard: 10 client companies, each with a random number of
projects and findings spread over the last year (some fixed on time, some late, some still open).

Usage:
    python -m app.demo_clients            add the demo clients (skips companies that already exist)
    python -m app.demo_clients --seed 7   different random mix
    python -m app.demo_clients --remove   delete everything this script created

Everything created is tagged with demo_seed=True on the company and project, so --remove only touches demo data.
"""
import argparse
import asyncio
import random
from datetime import UTC, date, datetime, time, timedelta

from bson import ObjectId

from . import db
from .common import get_settings, now
from .cvss import base_score
from .models import OWASP_API, OWASP_MOBILE, OWASP_WEB, SEVERITY_RANK

# (name, code, discipline): discipline is how quickly the client fixes things (0 = never, 1 = always on time).
CLIENTS = [
    ("Gulf Horizon Insurance", "GHI", 0.85),
    ("Al-Bahar Logistics", "ABL", 0.35),
    ("Desert Rose Hospitals", "DRH", 0.55),
    ("Sadu Payments", "SDP", 0.9),
    ("Murjan Real Estate", "MRE", 0.25),
    ("Qurain Telecom", "QTC", 0.6),
    ("Liwan Retail Group", "LRG", 0.45),
    ("Falcon Air Cargo", "FAC", 0.7),
    ("Dasman Capital", "DSC", 0.95),
    ("Bayan Schools", "BYS", 0.4),
]

PROJECT_KINDS = {
    "web": ["Customer portal", "Corporate website", "Partner portal", "Online booking"],
    "api": ["Open API gateway", "Mobile backend API", "Payments API"],
    "mobile": ["Mobile app (Android/iOS)", "Staff mobile app"],
    "network_internal": ["Internal network"],
    "network_external": ["External perimeter"],
    "cloud": ["Azure tenant review", "AWS landing zone review"],
}


def _v(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="H", a="H") -> str:
    return f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"


W, M, A = OWASP_WEB, OWASP_MOBILE, OWASP_API
# (title, severity, cvss vector, category, recommendation)
FINDINGS = {
    "web": [
        ("SQL injection in search", "critical", _v(), W[4], "Use parameterised queries for all database access."),
        ("Stored cross-site scripting in comments", "high", _v(pr="L", ui="R", s="C", c="L", i="L", a="N"), W[4], "Encode output by context and add a strict Content-Security-Policy."),
        ("Insecure direct object reference on invoices", "high", _v(pr="L", a="N"), W[0], "Check object ownership on every request."),
        ("Missing authorisation on admin functions", "critical", _v(pr="L"), W[0], "Enforce role checks server-side on every admin endpoint."),
        ("Weak password policy", "medium", _v(ac="H", c="L", i="L", a="N"), W[6], "Require 12+ characters and block breached passwords."),
        ("No account lockout or rate limiting on login", "medium", _v(c="L", i="L", a="N"), W[6], "Throttle login attempts per account and per IP."),
        ("Session not invalidated on logout", "low", _v(ac="H", ui="R", c="L", i="N", a="N"), W[6], "Invalidate the server-side session on logout."),
        ("Weak TLS configuration (TLS 1.0/1.1)", "medium", _v(ac="H", c="H", i="L", a="N"), W[3], "Allow only TLS 1.2+ with modern cipher suites."),
        ("Sensitive data stored unencrypted", "high", _v(pr="L", c="H", i="N", a="N"), W[3], "Encrypt sensitive fields at rest with managed keys."),
        ("Missing security headers", "low", _v(ac="H", ui="R", c="L", i="N", a="N"), W[1], "Add CSP, HSTS, X-Content-Type-Options and frame protections."),
        ("Verbose error messages reveal stack traces", "low", _v(c="L", i="N", a="N"), W[9], "Return generic errors and log details server-side."),
        ("Outdated JavaScript library with known CVEs", "medium", _v(ac="H", ui="R", c="L", i="L", a="N"), W[2], "Upgrade the library and track dependencies."),
        ("Security events not logged", "low", _v(ac="H", c="N", i="L", a="N"), W[8], "Log authentication and admin events to the SIEM."),
        ("Business logic flaw in discount codes", "medium", _v(pr="L", c="N", i="H", a="N"), W[5], "Validate business rules server-side."),
        ("Directory listing enabled", "info", None, W[1], "Disable directory listing on the web server."),
    ],
    "api": [
        ("Broken object level authorisation on /accounts/{id}", "critical", _v(pr="L", a="N"), A[0], "Check object ownership for every API call."),
        ("JWT accepted with 'none' algorithm", "critical", _v(), A[1], "Pin the expected signing algorithm and reject unsigned tokens."),
        ("Mass assignment of role field", "high", _v(pr="L", c="L", a="N"), A[2], "Allow-list writable properties per endpoint."),
        ("No rate limiting on OTP endpoint", "high", _v(c="H", i="L", a="N"), A[3], "Rate-limit OTP verification and lock after repeated failures."),
        ("Admin endpoint reachable by normal users", "high", _v(pr="L", a="N"), A[4], "Enforce function-level authorisation."),
        ("Server-side request forgery in webhook URL", "high", _v(pr="L", s="C", c="H", i="L", a="N"), A[6], "Allow-list destinations and block internal ranges."),
        ("Swagger UI exposed in production", "low", _v(c="L", i="N", a="N"), A[7], "Disable API documentation in production."),
        ("Deprecated API version still live", "medium", _v(ac="H", c="L", i="L", a="N"), A[8], "Retire old versions and keep an API inventory."),
        ("CORS allows any origin with credentials", "medium", _v(ui="R", c="H", i="N", a="N"), A[7], "Restrict CORS to trusted origins."),
    ],
    "mobile": [
        ("Hard-coded API keys in the app package", "medium", _v(av="L", c="H", i="L", a="N"), M[0], "Remove secrets from the client and rotate exposed keys."),
        ("No certificate pinning", "medium", _v(ac="H", ui="R", c="H", i="L", a="N"), M[4], "Pin the backend certificate or public key."),
        ("Sensitive data in shared preferences", "high", _v(av="L", c="H", i="N", a="N"), M[8], "Store secrets in the Android Keystore / iOS Keychain."),
        ("Biometric login can be bypassed", "high", _v(av="L", c="H", i="H", a="N"), M[2], "Bind biometric auth to a cryptographic key."),
        ("No root/jailbreak detection", "low", _v(av="L", ac="H", c="L", i="L", a="N"), M[6], "Add runtime integrity checks."),
        ("Weak encryption (AES-ECB) for local data", "medium", _v(av="L", c="H", i="N", a="N"), M[9], "Use AES-GCM with keys from the platform keystore."),
        ("Debug logging of tokens", "medium", _v(av="L", c="H", i="N", a="N"), M[5], "Strip debug logs from release builds."),
    ],
    "network": [
        ("Default credentials on management interface", "critical", _v(av="A"), "Configuration", "Change default credentials and restrict management access."),
        ("SMB signing not required", "medium", _v(av="A", ac="H", ui="R", c="H", i="H", a="N"), "Network", "Require SMB signing through Group Policy."),
        ("Unsupported operating systems", "high", _v(ac="H"), "Patch Management", "Upgrade or isolate end-of-life systems."),
        ("Missing critical security patches", "high", _v(ac="H"), "Patch Management", "Apply outstanding patches and automate patching."),
        ("LLMNR/NBT-NS poisoning possible", "medium", _v(av="A", ac="H", c="H", i="L", a="N"), "Network", "Disable LLMNR and NetBIOS name resolution."),
        ("Kerberoastable service accounts", "high", _v(pr="L", ac="H", c="H", i="H", a="N"), "Authentication", "Use long random passwords or gMSAs for service accounts."),
        ("Telnet service exposed", "medium", _v(ac="H", c="H", i="L", a="N"), "Configuration", "Disable Telnet and use SSH."),
        ("Weak SSL/TLS on internal services", "low", _v(ac="H", c="L", i="N", a="N"), "Cryptography", "Allow only TLS 1.2+."),
        ("SNMP default community string", "medium", _v(c="L", i="L", a="N"), "Configuration", "Change community strings or move to SNMPv3."),
    ],
    "cloud": [
        ("Storage account allows public access", "high", _v(c="H", i="N", a="N"), "Configuration", "Disable public blob access."),
        ("MFA not enforced for privileged roles", "high", _v(ac="H", c="H", i="H", a="N"), "Authentication", "Enforce MFA via conditional access."),
        ("Overly permissive security group (0.0.0.0/0)", "medium", _v(ac="H", c="L", i="L", a="L"), "Network", "Restrict inbound rules to known sources."),
        ("Audit logging disabled", "low", _v(ac="H", c="N", i="L", a="N"), "Logging", "Enable activity logs and forward them to the SIEM."),
        ("Unencrypted database snapshots", "medium", _v(pr="L", c="H", i="N", a="N"), "Cryptography", "Encrypt snapshots with customer-managed keys."),
    ],
}
FINDING_POOL = {
    "web": "web",
    "api": "api",
    "mobile": "mobile",
    "network_internal": "network",
    "network_external": "network",
    "cloud": "cloud",
}
ASSET_TYPE = {"web": "web", "api": "api", "mobile": "android"}


def _at(day: date, rng: random.Random) -> datetime:
    return datetime.combine(day, time(rng.randint(8, 17), rng.randint(0, 59)), UTC)


def _project_status(start: date, end: date, today: date) -> str:
    if start > today:
        return "planned"
    if end >= today:
        return "in_progress"
    if (today - end).days <= 21:
        return "reporting"
    return "completed"


def _finding_outcome(rng: random.Random, discipline: float, sev: str, created: date, due: date | None, today: date):
    """Returns (status, closed_on). Disciplined clients fix more and fix on time."""
    age = (today - created).days
    fix_chance = min(0.95, discipline * min(1.0, age / 60 + 0.2))
    if sev == "critical":
        fix_chance = min(0.98, fix_chance + 0.15)
    roll = rng.random()
    if roll < 0.03:
        return "false_positive", None
    if roll < 0.06 and sev in ("low", "info"):
        return "risk_accepted", None
    if rng.random() < fix_chance:
        window = (due - created).days if due else 60
        if rng.random() < discipline:
            days_to_fix = rng.randint(max(1, window // 5), max(2, window))
        else:
            days_to_fix = window + rng.randint(5, 60)
        closed = created + timedelta(days=days_to_fix)
        if closed < today:
            return "closed", closed
    return rng.choices(["open", "in_remediation", "ready_for_retest"], weights=[5, 3, 1])[0], None


async def seed(seed_value: int) -> None:
    rng = random.Random(seed_value)
    today = date.today()
    settings = await get_settings()
    sla = settings["sla_days"]
    staff = [u async for u in db.users.find({"active": {"$ne": False}, "role": {"$in": ["admin", "pentester"]}}, {"_id": 1})]
    managers = [u["_id"] async for u in db.users.find({"active": {"$ne": False}, "role": "manager"}, {"_id": 1})]
    if not staff:
        raise SystemExit("Create at least one admin or pentester user first (python -m app.manage create-admin ...).")

    for name, code, discipline in CLIENTS:
        if await db.companies.find_one({"name": name}):
            print(f"= {name} (exists, skipped)")
            continue
        company_id = (
            await db.companies.insert_one(
                {"name": name, "code": code, "active": True, "demo_seed": True, "created_at": now(), "updated_at": now()}
            )
        ).inserted_id
        n_projects = rng.randint(1, 5)
        kinds = rng.sample(list(PROJECT_KINDS), k=min(n_projects, len(PROJECT_KINDS)))
        total_findings = 0
        for idx, kind in enumerate(kinds, start=1):
            start = today - timedelta(days=rng.randint(-20, 330))
            end = start + timedelta(days=rng.randint(7, 25))
            status = _project_status(start, end, today)
            lead = rng.choice(staff)["_id"]
            members = [{"user_id": lead, "role": "lead"}]
            tester = rng.choice(staff)["_id"]
            if tester != lead:
                members.append({"user_id": tester, "role": "tester"})
            project = {
                "name": f"{name} \u2013 {rng.choice(PROJECT_KINDS[kind])}",
                "code": f"{code}{idx}",
                "project_type": kind,
                "status": status,
                "start_date": start.isoformat(),
                "end_date": end.isoformat(),
                "business_unit": name,
                "description": f"Demo engagement for {name}.",
                "company_id": company_id,
                "members": members,
                "project_manager_id": rng.choice(managers) if managers else None,
                "reviewer_id": None,
                "demo_seed": True,
                "created_by": lead,
                "created_at": _at(start - timedelta(days=7), rng),
                "updated_at": now(),
                "finding_seq": 0,
            }
            pid = (await db.projects.insert_one(project)).inserted_id
            if status == "planned":
                continue
            pool = FINDINGS[FINDING_POOL[kind]]
            # weaker clients get more findings
            count = min(len(pool), rng.randint(2, 6) + round((1 - discipline) * 8))
            last_day = min(end, today)
            docs = []
            for seq, (title, sev, vector, category, rec) in enumerate(rng.sample(pool, k=count), start=1):
                created = start + timedelta(days=rng.randint(0, max(0, (last_day - start).days)))
                due = created + timedelta(days=sla[sev]) if sla.get(sev) else None
                f_status, closed_on = _finding_outcome(rng, discipline, sev, created, due, today)
                retests = []
                if f_status == "closed":
                    retests.append(
                        {
                            "id": ObjectId(),
                            "date": closed_on.isoformat(),
                            "result": "fixed",
                            "poc": "Replayed the original request; the issue no longer reproduces.",
                            "notes": "",
                            "tester_id": lead,
                            "created_at": _at(closed_on, rng),
                        }
                    )
                elif f_status in ("open", "in_remediation") and rng.random() < 0.25:
                    retest_day = min(today, created + timedelta(days=rng.randint(10, 40)))
                    retests.append(
                        {
                            "id": ObjectId(),
                            "date": retest_day.isoformat(),
                            "result": "not_fixed",
                            "poc": "Replayed the original request; the issue still reproduces.",
                            "notes": "",
                            "tester_id": lead,
                            "created_at": _at(retest_day, rng),
                        }
                    )
                docs.append(
                    {
                        "project_id": pid,
                        "seq": seq,
                        "title": title,
                        "severity": sev,
                        "severity_rank": SEVERITY_RANK[sev],
                        "cvss_vector": vector,
                        "cvss_score": base_score(vector) if vector else None,
                        "status": f_status,
                        "asset_type": ASSET_TYPE.get(kind, "other"),
                        "category": category,
                        "affected_assets": [f"{code.lower()}{idx}.example.com"],
                        "description": f"{title} was identified during the {kind.replace('_', ' ')} assessment.",
                        "impact": "An attacker could use this weakness to compromise data or services.",
                        "steps_to_reproduce": "1. See the evidence for the request and response.",
                        "recommendation": rec,
                        "references": [],
                        "due_date": due.isoformat() if due else None,
                        "retests": retests,
                        "closed_at": _at(closed_on, rng) if closed_on else None,
                        "created_by": lead,
                        "created_at": _at(created, rng),
                        "updated_at": _at(closed_on or created, rng),
                    }
                )
            if docs:
                await db.findings.insert_many(docs)
                await db.projects.update_one({"_id": pid}, {"$set": {"finding_seq": len(docs)}})
            total_findings += len(docs)
        print(f"+ {name}: {len(kinds)} project(s), {total_findings} finding(s)")


async def remove() -> None:
    pids = [p["_id"] async for p in db.projects.find({"demo_seed": True}, {"_id": 1})]
    findings = await db.findings.delete_many({"project_id": {"$in": pids}})
    await db.evidence.delete_many({"project_id": {"$in": pids}})
    projects = await db.projects.delete_many({"_id": {"$in": pids}})
    companies = await db.companies.delete_many({"demo_seed": True})
    print(f"Removed {companies.deleted_count} companies, {projects.deleted_count} projects, {findings.deleted_count} findings")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--remove", action="store_true", help="delete the demo clients and their projects/findings")
    parser.add_argument("--seed", type=int, default=2026, help="random seed (default 2026)")
    args = parser.parse_args()
    asyncio.run(remove() if args.remove else seed(args.seed))


if __name__ == "__main__":
    main()
