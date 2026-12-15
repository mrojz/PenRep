"""Seed demo users, library templates, projects, findings and retests through the API.

Usage: python seed_demo.py [base_url] [admin_user] [admin_password]
Safe to re-run: existing users, templates and projects (matched by name) are skipped.
"""
import sys
from datetime import date, timedelta

import httpx

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:3000"
ADMIN = (sys.argv[2] if len(sys.argv) > 2 else "admin", sys.argv[3] if len(sys.argv) > 3 else "Pass1234!!")
DEMO_PASSWORD = "Demo#Pass2025!"
RETEST_POC = {
    "fixed": "Replayed the original request; the server now rejects it with HTTP 403 and no data is returned.",
    "not_fixed": "Replayed the original request; the server still returns the vulnerable response.",
    "partially_fixed": "The main endpoint is fixed, but the issue can still be reproduced through an alternative endpoint.",
}
H = {"X-Requested-With": "penrep"}


def client(user: str, password: str) -> httpx.Client:
    c = httpx.Client(base_url=BASE, headers=H, timeout=60)
    r = c.post("/api/auth/login", json={"username": user, "password": password})
    r.raise_for_status()
    return c


def days(n: int) -> str:
    return (date.today() + timedelta(days=n)).isoformat()


def vec(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="H", a="H") -> str:
    return f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"


COMPANIES = [
    ("Gulf Digital Bank", "GDB"),
    ("Gulf Retail Co", "GRC"),
    ("Al-Noor Telecom", "ANT"),
]

# (username, full name, email, global role, company)
USERS = [
    ("sara.alharbi", "Sara Al-Harbi", "sara.alharbi@example.com", "pentester", None),
    ("khalid.mutairi", "Khalid Al-Mutairi", "khalid.mutairi@example.com", "pentester", None),
    ("noura.alenezi", "Noura Al-Enezi", "noura.alenezi@example.com", "pentester", None),
    ("fahad.alsabah", "Fahad Al-Sabah", "fahad.alsabah@example.com", "pentester", None),
    ("yousef.alkandari", "Yousef Al-Kandari", "yousef.alkandari@example.com", "pentester", None),
    ("mariam.alrashed", "Mariam Al-Rashed", "mariam.alrashed@example.com", "pentester", None),
    ("huda.almansour", "Huda Al-Mansour", "huda.almansour@example.com", "manager", None),
    ("badr.alajmi", "Badr Al-Ajmi", "badr.alajmi@example.com", "admin", None),
    ("omar.aldosari", "Omar Al-Dosari", "omar.aldosari@gulfdigital.example.com", "developer", "Gulf Digital Bank"),
    ("dalal.alfahad", "Dalal Al-Fahad", "dalal.alfahad@gulfdigital.example.com", "developer", "Gulf Digital Bank"),
    ("reem.alfaraj", "Reem Al-Faraj", "reem.alfaraj@gulfretail.example.com", "developer", "Gulf Retail Co"),
    ("tariq.alanzi", "Tariq Al-Anzi", "tariq.alanzi@alnoor.example.com", "developer", "Al-Noor Telecom"),
]

TEMPLATES = [
    dict(title="SQL Injection", category="Injection", severity="critical", cvss_vector=vec(),
         description="The application builds SQL queries from user-controlled input without parameterization, allowing an attacker to alter query logic.",
         impact="Attackers can read, modify or delete database content, bypass authentication and in some configurations execute commands on the database host.",
         recommendation="- Use parameterized queries / prepared statements for all database access.\n- Apply least-privilege database accounts.\n- Validate input against an allow-list.",
         references=["https://owasp.org/www-community/attacks/SQL_Injection", "https://cwe.mitre.org/data/definitions/89.html"], tags=["owasp-a03", "injection"]),
    dict(title="Stored Cross-Site Scripting (XSS)", category="Injection", severity="high", cvss_vector=vec(pr="L", ui="R", s="C", c="L", i="L", a="N"),
         description="User-supplied input is stored and later rendered in pages without contextual output encoding.",
         impact="Attackers can run script in victims' browsers, steal sessions or perform actions on their behalf.",
         recommendation="- Apply context-aware output encoding.\n- Deploy a strict Content-Security-Policy.\n- Sanitize rich-text input with a vetted library.",
         references=["https://owasp.org/www-community/attacks/xss/"], tags=["xss", "owasp-a03"]),
    dict(title="Broken Access Control (IDOR)", category="Access Control", severity="high", cvss_vector=vec(pr="L", c="H", i="H", a="N"),
         description="Object identifiers in requests are not checked against the authenticated user, allowing access to other users' records.",
         impact="Disclosure or modification of other customers' data.",
         recommendation="- Enforce object-level authorization on every request.\n- Use unpredictable identifiers as defense in depth.",
         references=["https://owasp.org/Top10/A01_2021-Broken_Access_Control/"], tags=["idor", "authorization", "owasp-a01"]),
    dict(title="Weak Password Policy", category="Authentication", severity="medium", cvss_vector=vec(ac="H", c="L", i="L", a="N"),
         description="The application accepts short and commonly used passwords and does not check them against breached-password lists.",
         impact="Accounts are more susceptible to guessing and credential-stuffing attacks.",
         recommendation="- Require a minimum of 12 characters.\n- Reject known-breached passwords.\n- Enforce MFA for sensitive roles.",
         references=["https://pages.nist.gov/800-63-3/sp800-63b.html"], tags=["passwords", "authentication"]),
    dict(title="Missing Multi-Factor Authentication", category="Authentication", severity="medium", cvss_vector=vec(ac="H", c="H", i="H", a="N"),
         description="Privileged and remote-access accounts can authenticate with a password only.",
         impact="A single compromised password gives full access to the account.",
         recommendation="- Enforce MFA for all administrative and remote access.\n- Prefer phishing-resistant factors (FIDO2).",
         references=["https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html"], tags=["mfa", "authentication"]),
    dict(title="Missing Security Headers", category="Configuration", severity="low", cvss_vector=vec(ac="H", ui="R", c="L", i="N", a="N"),
         description="Responses lack headers such as Content-Security-Policy, X-Content-Type-Options, X-Frame-Options and Strict-Transport-Security.",
         impact="Increases exposure to clickjacking, MIME sniffing and protocol-downgrade attacks.",
         recommendation="Add the missing headers at the reverse proxy or application level and verify with an automated scan.",
         references=["https://owasp.org/www-project-secure-headers/"], tags=["headers", "hardening"]),
    dict(title="Verbose Error Messages / Stack Traces", category="Information Disclosure", severity="low", cvss_vector=vec(c="L", i="N", a="N"),
         description="Unhandled errors return stack traces, framework versions and internal paths to the client.",
         impact="Reveals implementation details that help an attacker plan further attacks.",
         recommendation="Return generic error messages and log details server-side only.",
         references=["https://cwe.mitre.org/data/definitions/209.html"], tags=["information-disclosure"]),
    dict(title="Insecure Direct TLS Configuration (Weak Ciphers / TLS 1.0)", category="Cryptography", severity="medium", cvss_vector=vec(ac="H", c="H", i="L", a="N"),
         description="The service still negotiates TLS 1.0/1.1 and weak cipher suites.",
         impact="Traffic may be decrypted or downgraded by a network-positioned attacker.",
         recommendation="Allow only TLS 1.2+ with modern AEAD cipher suites and enable HSTS.",
         references=["https://wiki.mozilla.org/Security/Server_Side_TLS"], tags=["tls", "crypto"]),
    dict(title="Missing Rate Limiting on Authentication", category="Authentication", severity="medium", cvss_vector=vec(c="L", i="L", a="N"),
         description="The login and OTP endpoints do not limit repeated attempts.",
         impact="Brute-force and credential-stuffing attacks are practical.",
         recommendation="Apply per-account and per-IP throttling, progressive delays and alerting.",
         references=["https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"], tags=["brute-force", "api"]),
    dict(title="Server-Side Request Forgery (SSRF)", category="Injection", severity="high", cvss_vector=vec(pr="L", s="C", c="H", i="L", a="N"),
         description="A feature fetches user-supplied URLs server-side without restricting destinations.",
         impact="Attackers can reach internal services and cloud metadata endpoints.",
         recommendation="- Allow-list destinations.\n- Block internal/link-local ranges.\n- Disable redirects and unused URL schemes.",
         references=["https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/"], tags=["ssrf", "owasp-a10"]),
    dict(title="Unrestricted File Upload", category="Input Validation", severity="high", cvss_vector=vec(pr="L", c="H", i="H", a="H"),
         description="Uploaded files are validated by extension only and are stored in a web-accessible location.",
         impact="Upload of web shells or malicious content leading to code execution.",
         recommendation="- Validate content type and magic bytes.\n- Store outside the web root with random names.\n- Scan uploads for malware.",
         references=["https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload"], tags=["upload", "rce"]),
    dict(title="Outdated Software with Known Vulnerabilities", category="Patch Management", severity="high", cvss_vector=vec(ac="H"),
         description="Components in use have publicly known vulnerabilities with available fixes.",
         impact="Exploitation can lead to compromise of the host or application.",
         recommendation="Establish a patch-management process and upgrade to supported versions.",
         references=["https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"], tags=["patching", "cve"]),
    dict(title="Default Credentials on Management Interface", category="Configuration", severity="critical", cvss_vector=vec(),
         description="An administrative interface accepts vendor default credentials.",
         impact="Full administrative control of the device or application.",
         recommendation="Change all default credentials, restrict management interfaces to a dedicated network and enforce MFA.",
         references=["https://cwe.mitre.org/data/definitions/1392.html"], tags=["default-credentials", "network"]),
    dict(title="SMB Signing Not Required", category="Network", severity="medium", cvss_vector=vec(ac="H", ui="R", c="H", i="H", a="N"),
         description="Hosts do not require SMB message signing, enabling NTLM relay attacks.",
         impact="Attackers on the network can relay credentials and gain access to other systems.",
         recommendation="Require SMB signing via Group Policy and disable NTLM where possible.",
         references=["https://learn.microsoft.com/windows-server/storage/file-server/smb-signing-overview"], tags=["smb", "active-directory"]),
    dict(title="Hard-coded Secrets in Mobile Application", category="Mobile", severity="medium", cvss_vector=vec(av="L", ac="L", pr="N", ui="N", c="H", i="L", a="N"),
         description="API keys and tokens are embedded in the application package.",
         impact="Secrets can be extracted by decompiling the app and abused against backend services.",
         recommendation="Remove secrets from the client; use short-lived tokens issued after authentication and rotate exposed keys.",
         references=["https://mas.owasp.org/MASVS/"], tags=["mobile", "secrets"]),
    dict(title="Informational: Server Version Disclosure", category="Information Disclosure", severity="info", cvss_vector=None,
         description="The Server header reveals product and version.",
         impact="Minor aid for fingerprinting.",
         recommendation="Suppress version information in response headers.",
         references=[], tags=["fingerprinting"]),
]

# Findings: (title, severity, cvss_vector, status, category, assets, description, impact, steps, recommendation, due offset days, owner, retests)
PROJECTS = [
    dict(
        lead="sara.alharbi", pm="fahad.alsabah",
        members=[("khalid.mutairi", "tester"), ("noura.alenezi", "tester"), ("yousef.alkandari", "viewer")],
        data=dict(name="Internet Banking Portal 2026", code="IBP", business_unit="Digital Banking", project_type="web", status="in_progress",
                  start_date=days(-20), end_date=days(5),
                  description="Annual grey-box assessment of the retail internet banking portal.",
                  scope="- https://ib.example.com\n- https://ib-api.example.com/v2",
                  out_of_scope="- Core banking back-end\n- Denial-of-service testing",
                  methodology="OWASP WSTG and ASVS Level 2, supplemented by manual business-logic testing.",
                  report_version="0.9"),
        findings=[
            ("SQL Injection in transaction search", "critical", vec(), "in_remediation", "Injection", ["https://ib-api.example.com/v2/transactions/search"],
             "The `q` parameter of the transaction search endpoint is concatenated into a SQL query.",
             "An attacker can extract the entire customer database.",
             "1. Log in as any customer.\n2. Send `GET /v2/transactions/search?q=' OR 1=1--`.\n3. Observe all rows returned.",
             "- Use parameterized queries.\n- Restrict database privileges.", -3, "Digital Banking Dev", [("not_fixed", "Payload still returns extra rows on the /export endpoint.")]),
            ("IDOR on account statements", "high", vec(pr="L", c="H", i="N", a="N"), "open", "Access Control", ["https://ib-api.example.com/v2/statements/{id}"],
             "Statement identifiers are sequential and ownership is not verified.",
             "Any authenticated customer can download other customers' statements.",
             "1. Request your own statement and note the id.\n2. Increment the id.\n3. Another customer's PDF is returned.",
             "Enforce object-level authorization and use random identifiers.", 12, "Digital Banking Dev", []),
            ("Stored XSS in beneficiary nickname", "medium", vec(pr="L", ui="R", s="C", c="L", i="L", a="N"), "ready_for_retest", "Injection",
             ["https://ib.example.com/beneficiaries"], "The nickname field is rendered without encoding in the confirmation dialog.",
             "Script execution in the victim's session when approving transfers.", "Add `<img src=x onerror=alert(1)>` as a nickname and open the transfer confirmation.",
             "Apply output encoding and a strict CSP.", 20, "Digital Banking Dev", []),
            ("Weak password policy", "medium", vec(ac="H", c="L", i="L", a="N"), "open", "Authentication", ["https://ib.example.com/register"],
             "Passwords of 6 characters are accepted.", "Accounts are easier to compromise.", "Register with the password `abc123`.",
             "Require 12+ characters and check against breached lists.", 30, "Identity Team", []),
            ("Missing security headers", "low", vec(ac="H", ui="R", c="L", i="N", a="N"), "closed", "Configuration", ["https://ib.example.com"],
             "CSP, X-Frame-Options and HSTS were not set.", "Clickjacking and downgrade exposure.", "Inspect the response headers.",
             "Add the headers at the reverse proxy.", -10, "Infra Team", [("fixed", "All headers present and verified with an external scan.")]),
            ("Server version disclosure", "info", None, "risk_accepted", "Information Disclosure", ["https://ib.example.com"],
             "The Server header reveals the web server version.", "Minor fingerprinting aid.", "Inspect the Server header.",
             "Suppress version information.", 0, "Infra Team", []),
        ],
    ),
    dict(
        lead="khalid.mutairi", pm="fahad.alsabah",
        members=[("noura.alenezi", "tester"), ("mariam.alrashed", "viewer")],
        data=dict(name="Corporate Network Internal Pentest", code="NET", business_unit="IT Infrastructure", project_type="network_internal", status="reporting",
                  start_date=days(-45), end_date=days(-7),
                  description="Assumed-breach internal assessment from a standard user workstation.",
                  scope="- 10.10.0.0/16 (corporate VLANs)\n- Active Directory domain corp.example.local",
                  out_of_scope="- Production OT networks", methodology="PTES with MITRE ATT&CK mapping.",
                  report_version="1.0",
                  executive_summary="The assessment identified weaknesses in Active Directory hardening that allow a standard user to escalate to domain administrator.",
                  conclusion="Addressing the critical and high findings significantly reduces the risk of full domain compromise."),
        findings=[
            ("Default credentials on backup appliance", "critical", vec(), "open", "Configuration", ["10.10.4.21"],
             "The backup management console accepts the vendor default administrator credentials.", "Full control over backups and credentials stored on the appliance.",
             "1. Browse to https://10.10.4.21.\n2. Log in with the vendor defaults.", "Change credentials and restrict management access.", -15, "IT Operations", []),
            ("SMB signing not required", "medium", vec(ac="H", ui="R", c="H", i="H", a="N"), "in_remediation", "Network", ["10.10.0.0/16"],
             "Most servers do not require SMB signing.", "NTLM relay to gain code execution on servers.", "Run an NTLM relay with Responder and ntlmrelayx.",
             "Require SMB signing by GPO.", -2, "Windows Team", [("partially_fixed", "Signing enforced on servers, still missing on 14 workstations.")]),
            ("Kerberoastable service accounts with weak passwords", "high", vec(pr="L", ac="H", c="H", i="H", a="H"), "open", "Active Directory", ["corp.example.local"],
             "Service accounts with SPNs have passwords crackable offline.", "Privilege escalation to domain admin.", "Request TGS tickets for SPN accounts and crack with hashcat.",
             "Use gMSAs or 25+ character passwords.", 7, "Windows Team", []),
            ("Outdated Windows Server 2012 R2 hosts", "high", vec(ac="H"), "open", "Patch Management", ["10.10.8.0/24"],
             "Several hosts run an unsupported operating system.", "Known vulnerabilities cannot be patched.", "Service enumeration with Nmap.",
             "Upgrade or isolate the hosts.", 25, "IT Operations", []),
            ("LLMNR/NBNS poisoning possible", "medium", vec(ac="L", pr="N", ui="N", c="H", i="L", a="N"), "false_positive", "Network", ["10.10.0.0/16"],
             "Initially reported; later confirmed LLMNR is disabled by GPO.", "None.", "n/a", "No action required.", 0, "Windows Team", []),
        ],
    ),
    dict(
        lead="noura.alenezi", pm=None,
        members=[("sara.alharbi", "tester"), ("yousef.alkandari", "viewer")],
        data=dict(name="Mobile Banking App (Android/iOS)", code="MOB", business_unit="Digital Banking", project_type="mobile", status="in_progress",
                  start_date=days(-8), end_date=days(14),
                  description="Security assessment of the mobile banking application v5.2.",
                  scope="- Android APK 5.2.0\n- iOS IPA 5.2.0\n- Supporting mobile API",
                  out_of_scope="- Third-party SDK internals", methodology="OWASP MASVS L2 / MASTG."),
        findings=[
            ("Hard-coded API key in application package", "medium", vec(av="L", c="H", i="L", a="N"), "open", "Mobile", ["com.example.bank 5.2.0"],
             "A third-party maps API key is embedded in the APK.", "Key can be abused at the organization's expense.", "Decompile with jadx and search for `AIza`.",
             "Restrict and rotate the key; proxy requests through the backend.", 21, "Mobile Team", []),
            ("Missing certificate pinning", "medium", vec(ac="H", c="H", i="H", a="N"), "open", "Mobile", ["Android & iOS"],
             "The app trusts user-installed CAs.", "Traffic can be intercepted on compromised devices.", "Install a proxy CA on the device and intercept traffic.",
             "Implement certificate pinning.", 28, "Mobile Team", []),
            ("Missing rate limiting on OTP verification", "high", vec(c="H", i="H", a="N"), "open", "Authentication", ["POST /api/v2/otp/verify"],
             "The 6-digit OTP can be brute-forced because no attempt limit is enforced.", "Account takeover.", "Send 1,000,000 requests with Burp Intruder.",
             "Limit attempts and expire the OTP after 5 failures.", 10, "Digital Banking Dev", []),
        ],
    ),
    dict(
        lead="sara.alharbi", pm=None,
        members=[("khalid.mutairi", "tester")],
        data=dict(name="Cloud Landing Zone Review", code="CLD", business_unit="Cloud Platform", project_type="cloud", status="planned",
                  start_date=days(10), end_date=days(30),
                  description="Configuration review of the new Azure landing zone.", scope="- Subscriptions: prod-core, prod-data",
                  methodology="CIS Azure Foundations Benchmark and manual review."),
        findings=[],
    ),
    dict(
        lead="khalid.mutairi", pm="fahad.alsabah",
        members=[("sara.alharbi", "tester"), ("noura.alenezi", "tester")],
        data=dict(name="Customer API Gateway 2025", code="API", business_unit="Open Banking", project_type="api", status="completed",
                  start_date=days(-120), end_date=days(-100),
                  description="Black-box assessment of the open-banking API gateway.", scope="- https://api.example.com",
                  methodology="OWASP API Security Top 10.", report_version="1.1",
                  executive_summary="The gateway was found to be generally well hardened; two high-risk issues were remediated and verified.",
                  conclusion="All reported high and critical issues were closed after retest."),
        findings=[
            ("Server-Side Request Forgery in webhook configuration", "high", vec(pr="L", s="C", c="H", i="L", a="N"), "closed", "Injection", ["POST /v1/webhooks"],
             "Webhook URLs can target internal addresses.", "Access to internal services and metadata.", "Register a webhook for http://169.254.169.254/.",
             "Allow-list destinations.", -95, "Open Banking Dev", [("not_fixed", "Redirect-based bypass still possible."), ("fixed", "Destinations validated after DNS resolution; bypass no longer works.")]),
            ("Excessive data exposure in account listing", "medium", vec(pr="L", c="L", i="N", a="N"), "closed", "Access Control", ["GET /v1/accounts"],
             "Responses include internal fields such as risk scores.", "Information leak.", "Call the endpoint and inspect the JSON.",
             "Return only the fields required by the client.", -90, "Open Banking Dev", [("fixed", "Response filtered; verified.")]),
        ],
    ),
    dict(
        lead="noura.alenezi", pm="huda.almansour", reviewer="sara.alharbi", company="Gulf Retail Co",
        members=[("khalid.mutairi", "tester"), ("reem.alfaraj", "developer"), ("yousef.alkandari", "viewer")],
        data=dict(name="Gulf Retail E-Commerce Platform", code="GRC", business_unit="E-Commerce", project_type="web", status="in_progress",
                  start_date=days(-14), end_date=days(7),
                  description="Grey-box assessment of the online store, checkout and merchant portal.",
                  scope="- https://shop.gulfretail.example.com\n- https://merchant.gulfretail.example.com",
                  out_of_scope="- Payment gateway (PCI-certified third party)", methodology="OWASP WSTG with manual business-logic testing.",
                  report_version="0.5"),
        findings=[
            ("Price tampering in checkout request", "critical", vec(pr="L", c="N", i="H", a="N"), "open", "Business Logic", ["POST /api/checkout"],
             "The unit price is taken from the client-side request body.", "Items can be purchased for any price.", "Intercept the checkout call and set `price` to 0.01.",
             "Compute prices server-side from the catalogue.", 5, "E-Commerce Dev", []),
            ("Stored XSS in product reviews", "high", vec(pr="L", ui="R", s="C", c="L", i="L", a="N"), "ready_for_retest", "Injection", ["https://shop.gulfretail.example.com/product/*"],
             "Review text is rendered without output encoding.", "Session theft of shoppers and merchants.", "Post `<img src=x onerror=alert(1)>` as a review.",
             "Encode output and sanitise rich text.", -2, "E-Commerce Dev", []),
            ("IDOR on order history", "high", vec(pr="L", c="H", i="N", a="N"), "in_remediation", "Access Control", ["GET /api/orders/{id}"],
             "Order ids are sequential and ownership is not enforced.", "Disclosure of other customers' orders and addresses.", "Change the order id in the request.",
             "Enforce object-level authorization.", 3, "E-Commerce Dev", []),
            ("Weak password policy on merchant portal", "medium", vec(ac="H", c="L", i="L", a="N"), "closed", "Authentication", ["https://merchant.gulfretail.example.com/register"],
             "Passwords of 6 characters are accepted.", "Easier account compromise.", "Register with `123456`.",
             "Enforce 12+ characters and breached-password checks.", -10, "E-Commerce Dev", [("fixed", "Policy now enforced.")]),
            ("Server version disclosure", "info", None, "risk_accepted", "Information Disclosure", ["https://shop.gulfretail.example.com"],
             "The Server header reveals the nginx version.", "Minor fingerprinting aid.", "Inspect response headers.",
             "Suppress version headers.", 30, "Infrastructure", []),
        ],
    ),
    dict(
        lead="khalid.mutairi", pm="huda.almansour", reviewer="sara.alharbi", company="Al-Noor Telecom",
        members=[("fahad.alsabah", "tester"), ("tariq.alanzi", "developer")],
        data=dict(name="Al-Noor External Perimeter Test", code="ANT", business_unit="Network Security", project_type="network_external", status="reporting",
                  start_date=days(-30), end_date=days(-2),
                  description="External network penetration test of Al-Noor Telecom's internet-facing estate.",
                  scope="- 203.0.113.0/28\n- vpn.alnoor.example.com", methodology="PTES with manual validation.",
                  report_version="0.8",
                  executive_summary="Several exposed services run outdated software; one management interface used default credentials."),
        findings=[
            ("Default credentials on router management interface", "critical", vec(), "open", "Configuration", ["203.0.113.4:8443"],
             "The management UI accepts admin/admin.", "Full control of the edge router.", "Browse to https://203.0.113.4:8443 and log in with admin/admin.",
             "Change credentials and restrict management access.", 2, "Network Ops", []),
            ("Outdated OpenSSH with known vulnerabilities", "high", vec(ac="H"), "in_remediation", "Patch Management", ["203.0.113.7:22"],
             "OpenSSH 7.4 is exposed.", "Potential remote compromise via known CVEs.", "Run `nmap -sV -p22 203.0.113.7`.",
             "Upgrade to a supported release.", 14, "Network Ops", []),
            ("TLS 1.0 enabled on VPN gateway", "medium", vec(ac="H", c="L", i="L", a="N"), "ready_for_retest", "Cryptography", ["vpn.alnoor.example.com:443"],
             "Legacy TLS protocols are accepted.", "Downgrade attacks may expose traffic.", "Run `testssl.sh vpn.alnoor.example.com`.",
             "Disable TLS 1.0/1.1.", -1, "Network Ops", [("partially_fixed", "TLS 1.0 disabled; 1.1 still enabled.")]),
            ("SMTP open relay on mail gateway", "high", vec(c="N", i="H", a="N"), "closed", "Configuration", ["203.0.113.9:25"],
             "The mail gateway relays mail for arbitrary senders.", "Spam and phishing abuse.", "Send an unauthenticated relayed message via telnet.",
             "Restrict relaying to authenticated users.", -12, "Network Ops", [("fixed", "Relay attempts now rejected.")]),
        ],
    ),
    dict(
        lead="mariam.alrashed", pm="huda.almansour", reviewer=None, company="Gulf Digital Bank",
        members=[("omar.aldosari", "developer"), ("dalal.alfahad", "developer"), ("noura.alenezi", "tester")],
        data=dict(name="Gulf Digital Wallet API", code="GDW", business_unit="Digital Payments", project_type="api", status="in_progress",
                  start_date=days(-7), end_date=days(14),
                  description="API security assessment of the new digital wallet.", scope="- https://wallet-api.gulfdigital.example.com/v1",
                  methodology="OWASP API Security Top 10."),
        findings=[
            ("Broken object level authorization on wallet transfers", "critical", vec(pr="L", c="H", i="H", a="N"), "open", "Access Control", ["POST /v1/wallets/{id}/transfer"],
             "The wallet id is not tied to the authenticated user.", "Funds can be moved out of other users' wallets.", "Send a transfer using another user's wallet id.",
             "Verify wallet ownership server-side.", 4, "Digital Payments Dev", []),
            ("Mass assignment on profile update", "medium", vec(pr="L", c="L", i="L", a="N"), "in_remediation", "Access Control", ["PUT /v1/profile"],
             "The `tier` field can be set by the client.", "Privilege escalation to premium limits.", "Add `\"tier\":\"gold\"` to the request body.",
             "Use an allow-list of writable fields.", 9, "Digital Payments Dev", []),
            ("Missing rate limiting on PIN verification", "high", vec(c="H", i="H", a="N"), "ready_for_retest", "Authentication", ["POST /v1/pin/verify"],
             "The 4-digit PIN can be brute-forced.", "Account takeover.", "Brute-force the endpoint with Burp Intruder.",
             "Limit attempts and lock the account.", -3, "Digital Payments Dev", []),
        ],
    ),
    dict(
        lead="fahad.alsabah", pm=None, reviewer=None, company="Gulf Digital Bank",
        members=[],
        data=dict(name="Red Team Exercise Q1", code="RT1", business_unit="Security", project_type="red_team", status="planned",
                  start_date=days(21), end_date=days(60),
                  description="Planned adversary-simulation exercise.", scope="- Corporate network and staff"),
        findings=[],
    ),
]


def main() -> None:
    admin = client(*ADMIN)
    existing_users = {u["username"]: u for u in admin.get("/api/users").json()}
    companies = {c["name"]: c["id"] for c in admin.get("/api/companies").json()}
    for name, code in COMPANIES:
        if name not in companies:
            r = admin.post("/api/companies", json={"name": name, "code": code})
            r.raise_for_status()
            companies[name] = r.json()["id"]
            print("company +", name)

    for username, full_name, email, role, company in USERS:
        if username in existing_users:
            continue
        body = {"username": username, "full_name": full_name, "email": email, "role": role, "password": DEMO_PASSWORD}
        if company:
            body["company_id"] = companies[company]
        r = admin.post("/api/users", json=body)
        r.raise_for_status()
        existing_users[username] = r.json()
        print("user    +", username)
    ids = {u: existing_users[u]["id"] for u in existing_users}

    lib = admin.get("/api/library").json()
    have = {t["title"] for t in lib}
    for t in TEMPLATES:
        if t["title"] in have:
            continue
        body = {k: v for k, v in t.items() if v is not None}
        admin.post("/api/library", json=body).raise_for_status()
        print("library +", t["title"])

    for spec in PROJECTS:
        lead = client(spec["lead"], DEMO_PASSWORD)
        names = {p["name"]: p for p in lead.get("/api/projects").json()}
        data = spec["data"]
        if data["name"] in names:
            print("project =", data["name"], "(exists)")
            continue
        payload = dict(data)
        payload["members"] = [{"user_id": ids[u], "role": r} for u, r in spec["members"]]
        if spec["pm"]:
            payload["project_manager_id"] = ids[spec["pm"]]
        if spec.get("reviewer"):
            payload["reviewer_id"] = ids[spec["reviewer"]]
        if spec.get("company"):
            payload["company_id"] = companies[spec["company"]]
        r = lead.post("/api/projects", json=payload)
        r.raise_for_status()
        pid = r.json()["id"]
        print("project +", data["name"])

        testers = {spec["lead"]: lead}
        for u, role in spec["members"]:
            if role == "tester":
                testers[u] = client(u, DEMO_PASSWORD)
        authors = list(testers.values())
        for n, (title, sev, cv, status, cat, assets, desc, impact, steps, rec, due, owner, retests) in enumerate(spec["findings"]):
            body = dict(title=title, severity=sev, status=status, category=cat, affected_assets=assets, description=desc, impact=impact,
                        steps_to_reproduce=steps, recommendation=rec, due_date=days(due))
            if cv:
                body["cvss_vector"] = cv
            author = authors[n % len(authors)]
            f = author.post(f"/api/projects/{pid}/findings", json=body)
            f.raise_for_status()
            fid = f.json()["id"]
            for i, (result, notes) in enumerate(retests):
                poc = RETEST_POC[result]
                author.post(f"/api/findings/{fid}/retests", json={"date": days(-5 + i), "result": result, "notes": notes, "poc": poc}).raise_for_status()
            if status in ("in_remediation", "ready_for_retest", "open", "risk_accepted", "false_positive") and retests:
                # retests move the status; restore the intended one
                author.put(f"/api/findings/{fid}", json={"status": status}).raise_for_status()
        if spec["findings"]:
            print(f"          {len(spec['findings'])} findings")

    print(f"\nDone. Demo users share the password: {DEMO_PASSWORD}")


if __name__ == "__main__":
    main()
