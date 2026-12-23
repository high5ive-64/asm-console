"""Security knowledge base for the comprehensive report: authoritative reference links, framework
mappings (CWE, OWASP Top 10 2021, MITRE ATT&CK, NIST SP 800-53 r5) and curated remediation guidance
per finding class.

Kept separate from the Typst assembly so the mappings can be reviewed and unit-tested on their own.
Nothing here is fetched at runtime; the URLs are deterministic deep links an analyst can open.
"""
from __future__ import annotations

import re
from urllib.parse import quote

# --------------------------------------------------------------------------- reference URLs

def nvd_url(cve: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve.upper()}"

KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
EPSS_URL = "https://www.first.org/epss/"

def mitre_url(tid: str) -> str:
    """T1190 -> technique page; T1584.001 -> sub-technique page."""
    tid = tid.strip().upper()
    if "." in tid:
        base, sub = tid.split(".", 1)
        return f"https://attack.mitre.org/techniques/{base}/{sub}/"
    return f"https://attack.mitre.org/techniques/{tid}/"

def cwe_url(n: int | str) -> str:
    n = str(n).upper().replace("CWE-", "")
    return f"https://cwe.mitre.org/data/definitions/{n}.html"

# OWASP Top 10 2021 categories -> (title, url)
OWASP_2021 = {
    "A01": ("A01:2021 Broken Access Control", "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"),
    "A02": ("A02:2021 Cryptographic Failures", "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"),
    "A03": ("A03:2021 Injection", "https://owasp.org/Top10/A03_2021-Injection/"),
    "A04": ("A04:2021 Insecure Design", "https://owasp.org/Top10/A04_2021-Insecure_Design/"),
    "A05": ("A05:2021 Security Misconfiguration", "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"),
    "A06": ("A06:2021 Vulnerable and Outdated Components", "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"),
    "A07": ("A07:2021 Identification and Authentication Failures", "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"),
    "A08": ("A08:2021 Software and Data Integrity Failures", "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/"),
    "A09": ("A09:2021 Security Logging and Monitoring Failures", "https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/"),
    "A10": ("A10:2021 Server-Side Request Forgery (SSRF)", "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/"),
}

def owasp_url(code: str) -> tuple[str, str]:
    return OWASP_2021.get(code, (code, "https://owasp.org/Top10/"))

# NIST SP 800-53 r5 controls -> (title, url). csf.tools hosts a stable browsable mirror per control.
_NIST = {
    "AC-3": "Access Enforcement", "AC-4": "Information Flow Enforcement", "AC-6": "Least Privilege",
    "AU-6": "Audit Record Review, Analysis, and Reporting",
    "CA-7": "Continuous Monitoring", "CA-8": "Penetration Testing",
    "CM-6": "Configuration Settings", "CM-7": "Least Functionality", "CM-8": "System Component Inventory",
    "IA-2": "Identification and Authentication (Organizational Users)",
    "IA-5": "Authenticator Management", "IA-9": "Service Identification and Authentication", "IR-4": "Incident Handling",
    "PM-5": "System Inventory", "RA-5": "Vulnerability Monitoring and Scanning",
    "SA-9": "External System Services", "SC-7": "Boundary Protection",
    "SC-8": "Transmission Confidentiality and Integrity", "SC-12": "Cryptographic Key Establishment and Management",
    "SC-13": "Cryptographic Protection", "SC-17": "Public Key Infrastructure Certificates",
    "SC-18": "Mobile Code", "SC-20": "Secure Name/Address Resolution Service (Authoritative Source)",
    "SC-23": "Session Authenticity", "SI-2": "Flaw Remediation", "SI-4": "System Monitoring",
    "SI-8": "Spam Protection", "SI-10": "Information Input Validation", "SI-11": "Error Handling",
}

def nist_control(cid: str) -> tuple[str, str, str]:
    """-> (id, title, url)."""
    cid = cid.upper()
    title = _NIST.get(cid, "")
    fam = cid.split("-")[0].lower()
    url = f"https://csf.tools/reference/nist-sp-800-53/r5/{fam}/{cid.lower()}/"
    return cid, title, url


# --------------------------------------------------------------------------- finding guidance

# Each entry: matched by a regex on the grouped finding title. Fields:
#   what  - one line: what the finding is
#   why   - why it matters (impact / attacker value)
#   fix   - concrete remediation
#   cwe   - list of CWE ids
#   owasp - OWASP Top 10 code (A0x) or None
#   nist  - list of NIST 800-53 control ids
#   refs  - list of (label, url) authoritative references
_GUIDE: list[tuple[re.Pattern, dict]] = []

def _g(pattern: str, **kw):
    _GUIDE.append((re.compile(pattern, re.I), kw))

_g(r"known-exploited vulnerability|CISA KEV",
   what="A service or product version on this asset matches a CVE on CISA's Known Exploited Vulnerabilities (KEV) catalogue — a vulnerability with confirmed in-the-wild exploitation.",
   why="KEV entries are actively exploited now, not theoretically. If the version match is real, this is a direct, high-probability breach entry point.",
   fix="Confirm the running version (the match is from a banner/fingerprint and is unverified), then patch or remove the affected service to at least the fixed version. Treat KEV items inside the CISA due-date window as emergency change.",
   cwe=[], owasp="A06", nist=["RA-5", "SI-2", "CM-8"],
   refs=[("CISA KEV catalogue", KEV_CATALOG_URL)])

_g(r"published attacker list",
   what="An IP address one of your hosts uses is on a list of attacker infrastructure published by the FBI or Cisco Talos. The list is historical: a cloud address may since have been reassigned.",
   why="Either a server of yours was taken over and used to attack others, or a DNS record points at an address that isn't yours any more, so someone else can serve content under your name.",
   fix="Check who holds the address today and since when. If it is yours, treat the server as compromised: isolate it, preserve logs, and review its outbound connections and accounts. If it belongs to a hosting or SaaS provider you use, ask them before changing anything. If nobody you use holds it, remove the DNS record. If you were given the address after the list's dates, mark the finding as a false positive.",
   cwe=[], owasp=None, nist=["SI-4", "IR-4", "CM-8"],
   refs=[("FBI FLASH-20261113-001 (ARTEX)", "https://www.ic3.gov/CSA/2026/261113.pdf"),
         ("Cisco Talos: ARTEX and beyond", "https://blog.talosintelligence.com/artex-and-beyond/")])

_FBI_ARTEX = ("FBI FLASH-20261113-001 (ARTEX)", "https://www.ic3.gov/CSA/2026/261113.pdf")

_g(r"^exposed (git repository|environment file|subversion metadata)|^credential in a public file",
   what="The web server hands a file to anyone that should never be public: a credential, a settings file, or part of a code repository. Any credential in it was not tested.",
   why="Whoever finds the file can read the passwords and keys in it, or rebuild the source code and look there. Attackers ask for these file names routinely.",
   fix="Take the file off the web server and block its name there. Then replace every credential it held, or that the repository's history holds, and check the logs for earlier downloads: removing the file does not undo a copy.",
   cwe=["CWE-538"], owasp="A05", nist=["AC-3", "CM-7"], refs=[_FBI_ARTEX])

_g(r"^apache status page",
   what="Apache's live status page is open to anyone. It usually shows visitors' addresses and the addresses they ask for, along with the server's version.",
   why="Requested addresses can contain session or password-reset tokens, and the page reveals internal names and paths.",
   fix="Limit /server-status to the server itself or your monitoring addresses (Require local, or Require ip), or remove the handler.",
   cwe=["CWE-497"], owasp="A05", nist=["AC-3", "CM-7"], refs=[("Apache: mod_status, access control", "https://httpd.apache.org/docs/2.4/mod/mod_status.html")])

_g(r"^api description is public",
   what="The site hands anyone a machine-readable description of an API: its addresses, inputs and data types. Whether the API itself lets anyone in was not tested.",
   why="It is a map for an attacker: automated tools read it and try every operation. Harmless for an API meant for the public, and a leak for an internal one.",
   fix="If the API isn't meant for the public, stop serving the description or put it behind sign-in. Either way, check that every operation in it enforces sign-in and permission on the server.",
   cwe=["CWE-200"], owasp="A05", nist=["AC-3", "CM-7"], refs=[("OWASP API9: Improper Inventory Management", "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/")])

_g(r"^graphql (query console|endpoint)",
   what="A GraphQL API answers on this host. If a query console is open, it is a page where anyone can write and send queries. No query was sent.",
   why="One GraphQL address can reach all of an application's data. A console, or a schema anyone can read, shows an attacker what to ask for.",
   fix="Turn off the console and schema introspection in production unless the API is public. Check permission on each field on the server, and limit query depth and cost.",
   cwe=["CWE-200"], owasp="A05", nist=["AC-3", "CM-7"], refs=[("OWASP: GraphQL cheat sheet", "https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html")])

_g(r"^saml sign-in metadata",
   what="The host publishes SAML metadata, which partners' systems read to set up single sign-on. It is meant to be shared; this is recorded so you know the host takes part in sign-in.",
   why="On its own it gives no access. It names the sign-in service and its certificates, which helps an attacker choose a target.",
   fix="Nothing to fix. Make sure the host is in your inventory, patched and monitored as a sign-in system.",
   cwe=["CWE-200"], owasp="A05", nist=["CM-8"], refs=[])

_g(r"^saml service does not ask for signed",
   what="The application's SAML metadata doesn't say it needs signed assertions, the statements that say who is signing in. It may still insist on a signed response, which its metadata has no way to say. No sign-in was tried.",
   why="If neither the assertion nor the response has to be signed, anyone can write their own and sign in as any user.",
   fix="Set the service to require signed assertions (WantAssertionsSigned=\"true\") and to reject anything unsigned. Then test with an unsigned assertion in a test environment.",
   cwe=["CWE-347"], owasp="A07", nist=["IA-2", "IA-8", "SC-23"], refs=[("OWASP: SAML security cheat sheet", "https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html")])

_g(r"^secret in the site's public code",
   what="A key was found in the web page or JavaScript that the site sends to every visitor. It has the format its issuer uses; it was not tested, so it may be revoked or a sample. An AWS access key ID only works with its secret key, which is often close by in the same file.",
   why="Anyone who opens the site can copy the key and use whatever access it has. Automated attack tools such as ARTEX look for keys in public web code.",
   fix="Rotate the key first: removing it from the code doesn't stop a copy already taken. Then move the call that needs it to a server, check the issuer's logs for use you don't recognise, and scan builds for keys before they are published.",
   cwe=["CWE-798", "CWE-200"], owasp="A07", nist=["IA-5", "SC-28", "SI-4"],
   refs=[_FBI_ARTEX, ("CWE-798", cwe_url(798))])

_g(r"^cognito identity pool id",
   what="The site's public code names an Amazon Cognito identity pool. The ID is not a secret, but a pool that allows guests gives temporary AWS credentials to anyone who knows it. Guest access was not tested.",
   why="If guest access is on and its role is broad, a visitor can read or change AWS resources without signing in.",
   fix="Turn off guest (unauthenticated) access on the identity pool, or cut the guest role down to the few actions the site needs.",
   cwe=["CWE-284"], owasp="A01", nist=["AC-3", "AC-6"],
   refs=[("AWS: identity pools", "https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-identity.html")])

_g(r"^(cognito user pool|microsoft entra tenant) id",
   what="The site's public code names a sign-in directory. These IDs are public by design; this is recorded so you know which directory the site uses.",
   why="On its own it gives no access. It tells an attacker where the site's accounts live.",
   fix="Nothing to fix. For a Cognito user pool, check that self sign-up is off unless the site needs it.",
   cwe=["CWE-200"], owasp="A05", nist=["CM-8"], refs=[])

_g(r"deployment site \(kudu\)",
   what="An Azure App Service app has a deployment site (Kudu) that can browse its files and run commands in it. This finding says it accepts a basic sign-in, or that you should check who can reach it.",
   why="Whoever gets the app's publishing credentials can run commands through Kudu. The FBI reports ARTEX intrusions doing this. A basic sign-in has no second factor.",
   fix="Turn off \"SCM Basic Auth Publishing Credentials\" on the app, deploy with Microsoft Entra ID instead, and restrict the deployment site to trusted networks or your deployment servers. Consider run-from-package, so deployed files can't be changed in place.",
   cwe=["CWE-284"], owasp="A05", nist=["SC-7", "AC-17", "IA-2"],
   refs=[_FBI_ARTEX, ("Microsoft: disable basic authentication", "https://learn.microsoft.com/en-us/azure/app-service/configure-basic-auth-disable")])

_g(r"certificate enrolment \(AD CS\)",
   what="The web enrolment page of a Windows certificate authority (AD CS) appears to be reachable from the internet.",
   why="The page accepts Windows (NTLM) sign-in, which can be relayed: an attacker who makes a server authenticate to them can request a certificate in its name and take over the domain.",
   fix="Restrict it to trusted networks, or remove web enrolment if nobody uses it. Require Extended Protection for Authentication and SSL on it, and turn off NTLM there.",
   cwe=["CWE-294", "CWE-284"], owasp="A05", nist=["SC-7", "IA-2", "SC-17"],
   refs=[("Microsoft KB5005413: NTLM relay attacks on AD CS", "https://support.microsoft.com/en-us/topic/kb5005413-mitigating-ntlm-relay-attacks-on-active-directory-certificate-services-ad-cs-3612b773-4043-4aa9-b23d-b87910cd3429"), _FBI_ARTEX])

_g(r"^admin (page reachable|site uses basic)",
   what="A sign-in page that administers a system (a hypervisor, backup server, firewall or similar) answers from the internet. The product is recognised from its page, not confirmed.",
   why="One weak or stolen login, or one flaw in the page itself, gives control of the system behind it. Backup servers and hypervisors reach everything they serve. A basic sign-in has no second factor.",
   fix="Restrict it to a trusted network: a VPN, a management network or an identity-aware proxy. Require multi-factor sign-in and keep the product patched.",
   cwe=["CWE-284"], owasp="A05", nist=["SC-7", "AC-17", "CM-7"],
   refs=[_FBI_ARTEX, ("CISA: reduce internet-exposed management interfaces", "https://www.cisa.gov/news-events/directives/bod-23-02-mitigating-risk-internet-exposed-management-interfaces")])

_g(r"likely-exploited vulnerability|EPSS",
   what="A CVE with a high EPSS score (FIRST's model-estimated probability of exploitation in the next 30 days) matches a version banner on this asset.",
   why="High EPSS means exploitation is probable even though it is not yet on the KEV list. Worth remediating ahead of the long tail of low-EPSS CVEs.",
   fix="Verify the version, prioritise patching above routine CVEs, and monitor whether the CVE is later added to KEV.",
   cwe=[], owasp="A06", nist=["RA-5", "SI-2"],
   refs=[("FIRST EPSS", EPSS_URL)])

_g(r"CVE.* suggested by service banners|low exploit likelihood",
   what="Service banners/fingerprints suggest CVEs with low current exploitation likelihood.",
   why="Lower priority than KEV/EPSS items, but still part of the patch backlog and useful for version hygiene.",
   fix="Fold into routine patch management; verify versions before acting as banners are often inaccurate.",
   cwe=[], owasp="A06", nist=["RA-5", "SI-2"], refs=[])

_g(r"dangling|takeover|CNAME",
   what="A DNS record (usually a CNAME) points at a third-party service target that is no longer claimed, so an attacker can register the target and serve content under your name.",
   why="Subdomain takeover gives an attacker a trusted hostname: phishing, cookie theft on the parent domain, OAuth redirect abuse, and — for an AI-agent estate — a trusted source an agent may ingest as instructions.",
   fix="Remove the dangling DNS record, or re-claim the target at the provider. Add dangling-record detection to DNS change control.",
   cwe=["CWE-350"], owasp="A05", nist=["CM-8", "SC-7", "SC-20"],
   refs=[("OWASP: Subdomain takeover", "https://owasp.org/www-community/attacks/Subdomain_takeover")])

_g(r"no dmarc|dmarc record: the domain can be spoofed",
   what="The domain publishes no DMARC record, so receivers have no policy telling them to reject spoofed mail.",
   why="Anyone can send email as the domain. This is the first enabler of brand-impersonation phishing against staff, customers and suppliers.",
   fix="Publish DMARC at p=none to observe, then move to p=quarantine and p=reject once SPF and DKIM alignment are confirmed. Pair with a monitored rua/ruf address.",
   cwe=["CWE-290"], owasp="A07", nist=["SC-8", "SI-8", "SC-20"],
   refs=[("RFC 7489 (DMARC)", "https://datatracker.ietf.org/doc/html/rfc7489"), ("M3AAWG DMARC guidance", "https://www.m3aawg.org/")])

_g(r"p=none|quarantine, not reject|dmarc policy",
   what="A DMARC record exists but is set to p=none or p=quarantine rather than p=reject, so spoofed mail is still delivered or only foldered.",
   why="A non-reject policy leaves the domain practically spoofable; p=none provides reporting only, no enforcement.",
   fix="After confirming SPF/DKIM alignment for all legitimate senders, raise the policy to p=reject (pct=100).",
   cwe=["CWE-290"], owasp="A07", nist=["SC-8", "SI-8"],
   refs=[("RFC 7489 (DMARC)", "https://datatracker.ietf.org/doc/html/rfc7489")])

_g(r"spf",
   what="The domain's SPF record is broken or exceeds the 10 DNS-lookup limit, so SPF evaluation may fail (permerror) for legitimate senders.",
   why="A failing SPF weakens DMARC enforcement and can cause legitimate mail to be rejected while still leaving room for spoofing.",
   fix="Flatten or consolidate includes to stay under 10 lookups; remove unused senders; validate with an SPF checker.",
   cwe=["CWE-290"], owasp="A07", nist=["SC-8", "SI-8"],
   refs=[("RFC 7208 (SPF)", "https://datatracker.ietf.org/doc/html/rfc7208")])

_g(r"lookalike|look-alike|typosquat|homograph",
   what="A registered domain visually or phonetically imitates the brand (typo, homoglyph or added word).",
   why="Lookalikes are staged for phishing and business-email-compromise. A lookalike with live mail servers or a live page is an imminent concern.",
   fix="Monitor and, where justified, file UDRP/takedown. Pre-emptively register high-risk permutations. Ensure DMARC p=reject limits exact-domain spoofing so attackers must fall back to lookalikes you can watch.",
   cwe=["CWE-290"], owasp="A07", nist=["SI-8", "SI-4"],
   refs=[("APWG eCrime resources", "https://apwg.org/")])

_g(r"^domain registration (has expired|expires within)",
   what="The registration of one of your root domains, meaning the right to use the name itself, has run out or will within 30 days.",
   why="When a registration lapses, the website and email on it stop. Once it is released anyone can register it, serve their own site under your name and receive your mail, including password resets.",
   fix="Sign in to the registrar and renew it. Turn on automatic renewal, check that the payment card and contact address are current, and register important domains for several years.",
   cwe=[], owasp=None, nist=["CM-8", "SC-20"],
   refs=[("ICANN: renewing and restoring domains", "https://www.icann.org/resources/pages/domain-name-renewal-expiration-faqs-2018-12-07-en")])

_g(r"^domain has no transfer lock",
   what="The registry shows no lock against moving this domain to another registrar.",
   why="Someone who gets into the registrar account or obtains the transfer code can move the domain away, and with it your website and email.",
   fix="Turn on the transfer lock (also called registrar lock) at the registrar. For your most important domains, ask about a registry lock, which needs a person to confirm each change. Protect the registrar account with MFA.",
   cwe=[], owasp=None, nist=["CM-6", "SC-20"],
   refs=[("ICANN: EPP status codes", "https://www.icann.org/resources/pages/epp-status-codes-2014-06-16-en")])

_g(r"expired certificate|expired tls",
   what="A TLS certificate in use has passed its notAfter date.",
   why="Browsers and clients reject expired certificates, breaking service and training users to click through security warnings.",
   fix="Renew and automate renewal (ACME). Alert well before expiry.",
   cwe=["CWE-298", "CWE-324"], owasp="A02", nist=["SC-12", "SC-17"],
   refs=[("Mozilla TLS guidance", "https://wiki.mozilla.org/Security/Server_Side_TLS")])

_g(r"expires within|expiring",
   what="A TLS certificate will expire within 30 days.",
   why="Impending outage and the same click-through risk as an expired certificate if renewal is missed.",
   fix="Renew now and automate renewal; add expiry monitoring to the certificate inventory.",
   cwe=["CWE-298"], owasp="A02", nist=["SC-12", "SC-17"],
   refs=[("Mozilla TLS guidance", "https://wiki.mozilla.org/Security/Server_Side_TLS")])

_g(r"legacy protocol|tls1|sslv|self-signed|mismatched|weak cipher",
   what="The TLS endpoint negotiates a legacy protocol/cipher, or presents a self-signed or mismatched certificate.",
   why="Legacy TLS (<=1.1) and weak ciphers are susceptible to downgrade and interception; self-signed/mismatched certs undermine trust and enable MITM.",
   fix="Disable TLS 1.0/1.1 and weak ciphers, prefer TLS 1.2+ with modern suites, and present a correctly-chained certificate from a trusted CA.",
   cwe=["CWE-326", "CWE-327"], owasp="A02", nist=["SC-8", "SC-13"],
   refs=[("Mozilla SSL Config Generator", "https://ssl-config.mozilla.org/")])

# These come before the secret and leak rules, whose words ("disclosure", "leak") ZAP uses in its titles too (#361).
_g(r"^(application error disclosure|information disclosure - debug error messages|x-debug-token|x-chromelogger)",
   what="A page answers with a server error, or a response carries an error message, a debug header or other output meant for developers.",
   why="Error and debug output can name the framework, its version, file paths, queries and internal hosts. A debug header can lead to a profiler or server logs that hold far more.",
   fix="Turn off debug mode in production, show visitors a generic error page with no stack trace, and keep the detail in server-side logs.",
   cwe=["CWE-209"], owasp="A05", nist=["SI-11", "CM-6"],
   refs=[("OWASP Error Handling Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html")])

_g(r"^(server leaks|x-aspnet-version|x-backend-server|in page banner)",
   what="A response names the server's software, its version or an internal detail.",
   why="It isn't a flaw on its own, but it lets an attacker match the host to known vulnerabilities without probing it.",
   fix="Remove or shorten the header or banner in the web server or framework settings. Patching the software matters more than hiding its version.",
   cwe=["CWE-200"], owasp="A05", nist=["CM-6", "CM-7"],
   refs=[("OWASP Secure Headers Project", "https://owasp.org/www-project-secure-headers/")])

_g(r"^information disclosure - suspicious comments",
   what="A page or script contains words such as TODO, bug, admin or password that can mark a developer's note.",
   why="Most are harmless. Some point to unfinished features, internal systems or test accounts.",
   fix="Read the flagged comments and strip comments from production builds. If one holds a real credential, replace that credential.",
   cwe=["CWE-615"], owasp="A05", nist=["CM-6"], refs=[("CWE-615", cwe_url(615))])

_g(r"^(big|multiple hrefs) redirect detected",
   what="A redirect was sent with an unusually large body or several links in it.",
   why="Some applications build the protected page and then redirect visitors who aren't signed in, so the content is sent anyway.",
   fix="Open the response without following the redirect. If it holds protected content, stop processing the request once the redirect is sent.",
   cwe=["CWE-201"], owasp="A01", nist=["AC-3"], refs=[("CWE-201", cwe_url(201))])

_g(r"^public .* bucket is listable",
   what="A cloud storage bucket named after the organisation lists its contents to anyone.",
   why="Anyone can see what is stored, and often download it. Backups, exports and configuration files with credentials are common finds.",
   fix="Confirm the bucket is yours, then block public access on it (and across the account if nothing there is meant to be public), and check its access logs and contents for exposed data.",
   cwe=["CWE-732"], owasp="A01", nist=["AC-3", "AC-6"],
   refs=[("Amazon S3: block public access", "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html")])

_g(r"api key in url|information disclosure|sensitive.*query string|secret",
   what="A secret (API key, token or credential) was observed in a URL / query string or otherwise disclosed.",
   why="Secrets in URLs leak into logs, referrer headers, browser history and proxy caches, and are often valid for direct API access.",
   fix="Rotate the exposed secret immediately, move secrets to headers or a server-side store, and scrub them from logs and historical URLs.",
   cwe=["CWE-598", "CWE-200"], owasp="A01", nist=["AC-3", "IA-5", "AU-6"],
   refs=[("CWE-598", cwe_url(598))])

_g(r"content security policy|\bcsp\b",
   what="No Content-Security-Policy header is set on the response.",
   why="CSP is the main defence-in-depth control against cross-site scripting and data injection; without it, an XSS flaw has no secondary containment.",
   fix="Define and roll out a restrictive CSP (start report-only), eliminating inline script where possible.",
   cwe=["CWE-693"], owasp="A05", nist=["SC-18", "SI-10"],
   refs=[("MDN: CSP", "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP")])

_g(r"hsts|strict-transport|missing.*header|x-frame|clickjack|cookie",
   what="A security-hardening response header (HSTS, X-Frame-Options/frame-ancestors, cookie flags, etc.) is missing or weak.",
   why="Missing hardening headers leave the app exposed to downgrade, clickjacking or cookie theft that a correct header would prevent.",
   fix="Add the missing headers: HSTS with a long max-age, frame-ancestors/X-Frame-Options, and Secure/HttpOnly/SameSite cookie flags.",
   cwe=["CWE-693", "CWE-1021"], owasp="A05", nist=["SC-8", "SC-23"],
   refs=[("OWASP Secure Headers Project", "https://owasp.org/www-project-secure-headers/")])

_g(r"\bxss\b|cross-site scripting",
   what="A reflected or stored cross-site scripting condition was reported.",
   why="XSS lets an attacker run script in a victim's session: session theft, action-on-behalf, and credential capture.",
   fix="Context-aware output encoding, input validation, and a strong CSP as defence-in-depth.",
   cwe=["CWE-79"], owasp="A03", nist=["SI-10"],
   refs=[("OWASP XSS Prevention Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html")])

_g(r"sql injection|sqli",
   what="A SQL injection condition was reported.",
   why="SQLi can expose or modify the entire database and sometimes gain code execution.",
   fix="Use parameterised queries / prepared statements everywhere; apply least-privilege database accounts.",
   cwe=["CWE-89"], owasp="A03", nist=["SI-10", "AC-6"],
   refs=[("OWASP SQL Injection Prevention", "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html")])

_g(r"ssrf|server-side request forgery|svg|transform|convert",
   what="A server-side request forgery condition, or a transform/convert service (image/SVG/document rendering) prone to SSRF, was identified.",
   why="SSRF lets an attacker make the server fetch internal URLs — cloud metadata (IMDS), internal admin panels, and east-west services — a classic pivot to cloud credential theft.",
   fix="Block requests to link-local/metadata and RFC1918 ranges, enforce an allowlist of fetchable destinations, require IMDSv2, and isolate transform workers.",
   cwe=["CWE-918"], owasp="A10", nist=["SC-7", "AC-4"],
   refs=[("OWASP SSRF Prevention", "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html")])

_g(r"rdp|database|mysql|postgres|mongo|redis|elastic|ssh|exposed service|risky service|open port",
   what="A sensitive service (remote access, database or admin protocol) is reachable from the internet.",
   why="Internet-exposed management and data services are prime targets for credential-stuffing, known-exploit and ransomware intrusion.",
   fix="Put the service behind a VPN/ZTNA or IP allowlist, disable internet exposure, and ensure strong authentication and patching.",
   cwe=["CWE-284"], owasp="A05", nist=["SC-7", "CM-7", "AC-3"],
   refs=[("CISA: reduce internet-exposed management interfaces", "https://www.cisa.gov/news-events/directives/bod-23-02-mitigating-risk-internet-exposed-management-interfaces")])

_g(r"leak|breach|credential|exposed on",
   what="Leaked data, exposed storage or credentials attributable to the organisation were reported by an intelligence source.",
   why="Leaked credentials and exposed stores are directly usable for account takeover and data access.",
   fix="Validate the leak, rotate any exposed credentials, lock down exposed storage, and enforce MFA on affected accounts.",
   cwe=["CWE-200"], owasp="A01", nist=["AC-3", "IA-5", "SI-4"], refs=[])

_g(r"not in the cmdb|unknown host|not yet triaged|shadow",
   what="A live host in scope is not recorded in the asset inventory / CMDB and has not been triaged.",
   why="Unmanaged ('shadow') assets are unpatched and unmonitored by definition — the attack surface you don't know you have.",
   fix="Triage ownership, add to the CMDB, and bring under standard monitoring and patching — or decommission if it should not exist.",
   cwe=[], owasp="A05", nist=["CM-8", "PM-5"], refs=[])

_g(r"agent|mcp|digital-twin|model context",
   what="An AI-agent / MCP / model-serving endpoint is exposed, with authentication that is missing or inconsistent across regions.",
   why="Agent and MCP endpoints expose tools and data to callers. Inconsistent or missing auth enables prompt injection, tool poisoning, confused-deputy abuse and excessive-agency actions under a trusted identity.",
   fix="Enforce consistent authentication on every region/replica, apply per-caller tool authorisation (e.g. Okta Cross-App-Access), rate-limit, and treat any ingested external content as untrusted input.",
   cwe=["CWE-284", "CWE-862"], owasp="A01", nist=["AC-3", "AC-6", "IA-9", "AC-4"],
   refs=[("OWASP Top 10 for LLM Applications", "https://genai.owasp.org/llm-top-10/"),
         ("MITRE ATLAS", "https://atlas.mitre.org/")])


def guidance_for(group: str, area: str = "", tool: str = "") -> dict:
    for rx, data in _GUIDE:
        if rx.search(group or ""):
            return {**data, "attack": attack_for(group, area, tool)}
    # area fallback
    fallbacks = {
        "tls": ["SC-8", "SC-13"], "email": ["SC-8", "SI-8"], "vulns": ["RA-5", "SI-2"],
        "web": ["SI-10", "SC-7"], "exposure": ["SC-7", "CM-7"], "brand": ["SI-8"],
        "surface": ["CM-8", "PM-5"], "dns": ["SC-20", "CM-8"],
    }
    return {"what": "", "why": "", "fix": "", "cwe": [], "owasp": None,
            "nist": fallbacks.get(area, []), "refs": [], "attack": attack_for(group, area, tool)}


# --------------------------------------------------------------------------- attack-path framing

# category -> (precondition, business impact, extra references)
PATH_CATEGORY = {
    "agent-abuse": (
        "An AI-agent / MCP endpoint is reachable, and its authentication is missing or inconsistent, or it ingests content from a source an attacker can influence.",
        "An attacker acts through a trusted agent identity: data exfiltration via agent tools, actions taken on behalf of the organisation, and lateral movement into systems the agent can reach.",
        [("OWASP LLM Top 10", "https://genai.owasp.org/llm-top-10/"), ("MITRE ATLAS", "https://atlas.mitre.org/")]),
    "breach": (
        "An exposed service carries a known-exploited or likely-exploited vulnerability, or a weak authentication boundary.",
        "Initial access to the environment, from which an attacker can escalate and move laterally toward sensitive data.",
        [("CISA KEV catalogue", KEV_CATALOG_URL)]),
    "exfiltration": (
        "A path exists from an external entry point to data or credentials — directly disclosed, or reachable via SSRF / over-privileged service.",
        "Loss of confidential data or credentials, with regulatory, contractual and reputational consequences.",
        [("OWASP SSRF Prevention", "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html")]),
    "lateral": (
        "Shared hosting, shared certificates or co-located services let an attacker pivot from one compromised asset to others.",
        "A single compromise widens into many: the blast radius of one foothold is amplified across co-hosted or cert-sharing assets.",
        [("MITRE ATT&CK: Lateral Movement", "https://attack.mitre.org/tactics/TA0008/")]),
    "phishing": (
        "The domain is spoofable (no DMARC reject) or a lookalike is registered, giving an attacker a credible sender or site.",
        "Credential theft and business-email-compromise against staff, customers and suppliers; a lookalike can also feed poisoned content to agents.",
        [("APWG", "https://apwg.org/")]),
    "ddos": (
        "An origin is reachable directly, bypassing the CDN/WAF that is meant to front it.",
        "Volumetric or application-layer denial of service against the unprotected origin, and WAF bypass for other attacks.",
        [("CISA DDoS guidance", "https://www.cisa.gov/news-events/news/understanding-and-responding-distributed-denial-service-attacks")]),
}

LIKELIHOOD_REASON = {
    "observed": "The enabling weakness was directly observed in this scan's evidence.",
    "plausible": "The enabling weaknesses were observed individually; the chain is a realistic composition of them.",
    "theoretical": "The components exist but the full chain was not directly evidenced; treated as a pattern to watch.",
}


# --------------------------------------------------------------------------- API surface for the UI
# The UI must never construct reference URLs itself (they drift and get guessed wrong). These helpers
# are the single source of truth: every URL the detail pane links to is built here from the canonical
# builders above, so changing a reference scheme (e.g. the NIST mirror) is a one-line change.

def mitre_links(ids: list[str]) -> list[dict]:
    """ATT&CK technique ids -> [{id, url}] for clickable chips in the kill chain, plus the technique's name and tactic when known."""
    out, seen = [], set()
    for t in ids or []:
        t = t.strip().upper()
        if not t or t in seen:
            continue
        seen.add(t)
        meta = ATTACK.get(t)
        out.append({"id": t, "url": mitre_url(t),
                    **({"name": meta[0], "tactic_id": meta[1], "tactic": meta[2]} if meta else {})})
    return out


def finding_references(guidance: dict, cves: list[str] | None = None,
                       kev: bool = False, epss: bool = False) -> list[dict]:
    """Every authoritative link for a finding, as [{label, url, kind}] with kind in
    {cve, kev, epss, nist, cwe, owasp, ref}. Deduped by URL, ordered most-specific first."""
    out: list[dict] = []
    seen: set[str] = set()

    def add(label: str, url: str | None, kind: str):
        if url and url not in seen:
            seen.add(url)
            out.append({"label": label, "url": url, "kind": kind})

    for cve in cves or []:
        add(cve.upper(), nvd_url(cve), "cve")
    if kev:
        add("CISA KEV catalogue", KEV_CATALOG_URL, "kev")
    if epss:
        add("FIRST EPSS", EPSS_URL, "epss")
    for cid in guidance.get("nist", []) or []:
        _id, title, url = nist_control(cid)
        add(f"NIST {_id}" + (f": {title}" if title else ""), url, "nist")
    for c in guidance.get("cwe", []) or []:
        add(str(c).upper(), cwe_url(c), "cwe")
    if guidance.get("owasp"):
        label, url = owasp_url(guidance["owasp"])
        add(label, url, "owasp")
    for t in guidance.get("attack", []) or []:
        meta = ATTACK.get(t)
        add(f"ATT&CK {t}" + (f": {meta[0]}" if meta else ""), mitre_url(t), "attack")
    for ref in guidance.get("refs", []) or []:
        add(ref[0], ref[1], "ref")
    return out


def path_framing(category: str, likelihood: str) -> dict:
    """Category precondition / business impact / extra references + why this likelihood, for a path."""
    pre, impact, refs = PATH_CATEGORY.get(category, ("", "", []))
    return {"precondition": pre, "impact": impact,
            "references": [{"label": l, "url": u} for l, u in refs],
            "likelihood_reason": LIKELIHOOD_REASON.get(likelihood, "")}


# Agentic/LLM risk tags on attack-path steps -> one authoritative reference each. Kept here (never in
# the UI, which must not construct URLs) so the canonical set lives server-side. Deep per-risk slugs on
# genai.owasp.org have churned between the 2023 and 2025 lists, so we link the stable catalogue index
# and name the specific risk in the label; unknown tags get no link.
_LLM_TOP10 = "https://genai.owasp.org/llm-top-10/"
_ATLAS = "https://atlas.mitre.org/"
AGENT_TAG_REF = {
    "prompt-injection":          ("OWASP LLM Top 10 - Prompt injection", _LLM_TOP10),
    "excessive-agency":          ("OWASP LLM Top 10 - Excessive agency", _LLM_TOP10),
    "sensitive-info-disclosure": ("OWASP LLM Top 10 - Sensitive information disclosure", _LLM_TOP10),
    "tool-poisoning":            ("MITRE ATLAS - AI attack techniques", _ATLAS),
    "confused-deputy":           ("MITRE ATLAS - AI attack techniques", _ATLAS),
}

def agent_tag_refs(tags: list[str]) -> list[dict]:
    """[{tag, label, url}] for each agent-risk tag we have a canonical reference for; others omitted."""
    out: list[dict] = []
    for t in tags or []:
        ref = AGENT_TAG_REF.get(t)
        if ref:
            out.append({"tag": t, "label": ref[0], "url": ref[1]})
    return out


def raw_dir_hint(tool: str) -> str:
    """Run-folder subdirectory most likely holding `tool`'s raw output, from the stage registry. Only a hint: the
    detail route verifies the directory exists before linking, and falls back to the run-folder root otherwise."""
    from .stages import tool_folder
    return tool_folder(tool)


def tech_cve_url(product: str, version: str | None = None) -> str:
    """Deterministic NVD keyword-search deep link for a detected component (and version when known).
    Passive fingerprinting gives no CPE-accurate CVE list, so this is the analyst pivot, built here
    so the UI never constructs it."""
    q = (product or "").strip()
    if version:
        q = f"{q} {version}".strip()
    return ("https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview"
            "&search_type=all&query=" + quote(q))


# --------------------------------------------------------------------------- ATT&CK mapping
# Read-time MITRE ATT&CK (Enterprise) enrichment. Each finding is mapped to the adversary
# technique the observation most directly enables, from an *external* attacker's vantage point.
# Because this is an external ASM tool, the honest mapping lives in Reconnaissance, Resource
# Development, Initial Access and Credential Access. Mapping is a signal regex on the grouped
# finding title, with the finding `area` as the fallback. Kept deliberately in one place so the
# taxonomy is reviewable and does not drift across the per-finding guidance rules above.
ATTACK: dict[str, tuple[str, str, str]] = {
    "T1595":     ("Active Scanning", "TA0043", "Reconnaissance"),
    "T1590":     ("Gather Victim Network Information", "TA0043", "Reconnaissance"),
    "T1589.001": ("Gather Victim Identity Information: Credentials", "TA0043", "Reconnaissance"),
    "T1589.002": ("Gather Victim Identity Information: Email Addresses", "TA0043", "Reconnaissance"),
    "T1596.003": ("Search Open Technical Databases: Digital Certificates", "TA0043", "Reconnaissance"),
    "T1583.001": ("Acquire Infrastructure: Domains", "TA0042", "Resource Development"),
    "T1584.001": ("Compromise Infrastructure: Domains", "TA0042", "Resource Development"),
    "T1584.004": ("Compromise Infrastructure: Server", "TA0042", "Resource Development"),
    "T1190":     ("Exploit Public-Facing Application", "TA0001", "Initial Access"),
    "T1133":     ("External Remote Services", "TA0001", "Initial Access"),
    "T1566":     ("Phishing", "TA0001", "Initial Access"),
    "T1557":     ("Adversary-in-the-Middle", "TA0006", "Credential Access"),
    # the techniques the attack-path model names (attackpaths.py): a path step shows its name and tactic on the finding page
    "T1590.002": ("Gather Victim Network Information: DNS", "TA0043", "Reconnaissance"),
    "T1592":     ("Gather Victim Host Information", "TA0043", "Reconnaissance"),
    "T1598":     ("Phishing for Information", "TA0043", "Reconnaissance"),
    "T1585.002": ("Establish Accounts: Email Accounts", "TA0042", "Resource Development"),
    "T1078":     ("Valid Accounts", "TA0001", "Initial Access"),
    "T1078.004": ("Valid Accounts: Cloud Accounts", "TA0001", "Initial Access"),
    "T1659":     ("Content Injection", "TA0001", "Initial Access"),
    "T1559":     ("Inter-Process Communication", "TA0002", "Execution"),
    "T1656":     ("Impersonation", "TA0005", "Defense Evasion"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "TA0006", "Credential Access"),
    "T1606.002": ("Forge Web Credentials: SAML Tokens", "TA0006", "Credential Access"),
    "T1552.004": ("Unsecured Credentials: Private Keys", "TA0006", "Credential Access"),
    "T1552.005": ("Unsecured Credentials: Cloud Instance Metadata API", "TA0006", "Credential Access"),
    "T1021":     ("Remote Services", "TA0008", "Lateral Movement"),
    "T1210":     ("Exploitation of Remote Services", "TA0008", "Lateral Movement"),
    "T1530":     ("Data from Cloud Storage", "TA0009", "Collection"),
    "T1213":     ("Data from Information Repositories", "TA0009", "Collection"),
    "T1071":     ("Application Layer Protocol", "TA0011", "Command and Control"),
    "T1567":     ("Exfiltration Over Web Service", "TA0010", "Exfiltration"),
    "T1498":     ("Network Denial of Service", "TA0040", "Impact"),
    "T1499":     ("Endpoint Denial of Service", "TA0040", "Impact"),
    "T1499.003": ("Endpoint Denial of Service: Application Exhaustion Flood", "TA0040", "Impact"),
}

# ATT&CK kill-chain order for display; a tactic nothing maps into is simply never shown.
_TACTIC_ORDER = ["TA0043", "TA0042", "TA0001", "TA0002", "TA0005", "TA0006", "TA0008", "TA0009", "TA0011", "TA0010", "TA0040"]

# First matching rule wins; order matters (specific exploit signals before generic ones).
_ATTACK_RULES: list[tuple[re.Pattern, list[str]]] = [
    (re.compile(r"known-exploited|CISA KEV|EPSS|likely-exploited|\bCVE\b|suggested by service banners", re.I), ["T1190"]),
    (re.compile(r"published attacker list", re.I), ["T1584.004"]),
    (re.compile(r"^domain (registration|has no transfer lock)", re.I), ["T1584.001"]),
    (re.compile(r"^secret in the site's public code|^credential in a public file|^exposed environment file", re.I), ["T1552.001"]),
    (re.compile(r"^apache status page|^api description is public|^graphql (query console|endpoint)|^saml sign-in metadata", re.I), ["T1592"]),
    (re.compile(r"^saml service does not ask for signed", re.I), ["T1606.002"]),
    (re.compile(r"^(application error disclosure|information disclosure - debug error messages|x-debug-token|x-chromelogger)|^(server leaks|x-aspnet-version|x-backend-server|in page banner)|^information disclosure - suspicious comments", re.I), ["T1592"]),
    (re.compile(r"^(big|multiple hrefs) redirect detected", re.I), ["T1190"]),
    (re.compile(r"^public .* bucket is listable", re.I), ["T1530"]),
    (re.compile(r"dangling|takeover|\bCNAME\b", re.I), ["T1584.001"]),
    (re.compile(r"lookalike|look-alike|typosquat|homograph", re.I), ["T1583.001"]),
    (re.compile(r"\bdmarc\b|\bspf\b|\bdkim\b|spoof", re.I), ["T1566"]),
    (re.compile(r"expired|expiring|legacy protocol|tls1|sslv|self-signed|mismatched|weak cipher|hsts|strict-transport|downgrade", re.I), ["T1557"]),
    (re.compile(r"api key in url|information disclosure|sensitive.*query string|secret|leak|breach|credential|exposed on", re.I), ["T1589.001"]),
    (re.compile(r"\bxss\b|cross-site scripting|sql injection|sqli|ssrf|server-side request forgery|content security policy|\bcsp\b|clickjack|\bx-frame\b|cookie", re.I), ["T1190"]),
    (re.compile(r"\brdp\b|database|mysql|postgres|mongo|redis|elastic|\bssh\b|exposed service|risky service|open port|remote access", re.I), ["T1133"]),
    (re.compile(r"not in the cmdb|unknown host|not yet triaged|shadow", re.I), ["T1595"]),
    (re.compile(r"agent|\bmcp\b|digital-twin|model context", re.I), ["T1190"]),
]

_ATTACK_AREA: dict[str, list[str]] = {
    "vulns": ["T1190"], "web": ["T1190"], "exposure": ["T1133"], "tls": ["T1557"],
    "email": ["T1566"], "brand": ["T1583.001"], "people": ["T1589.002"],
    "surface": ["T1595"], "dns": ["T1590"], "intel": ["T1589.001"],
}


def attack_for(title: str, area: str = "", tool: str = "") -> list[str]:
    """ATT&CK technique id(s) a finding maps to: a signal regex on the title, area as fallback."""
    for rx, ids in _ATTACK_RULES:
        if rx.search(title or ""):
            return ids
    return _ATTACK_AREA.get(area, [])


def attack_coverage(findings) -> dict:
    """Aggregate findings into ATT&CK tactic/technique coverage for the dashboard radar.
    `findings`: iterable of dicts with keys group/title, area, source_tool (the caller filters
    out false positives). Each finding counts once per mapped technique."""
    tcount: dict[str, int] = {}
    unmapped = 0
    for f in findings:
        ids = attack_for(f.get("group") or f.get("title") or "", f.get("area", "") or "", f.get("source_tool", "") or "")
        if not ids:
            unmapped += 1
            continue
        for t in ids:
            tcount[t] = tcount.get(t, 0) + 1
    tactics: dict[str, dict] = {}
    for tid, cnt in tcount.items():
        meta = ATTACK.get(tid)
        if not meta:
            continue
        name, ta_id, ta_name = meta
        ta = tactics.setdefault(ta_id, {"id": ta_id, "name": ta_name, "count": 0, "url": f"https://attack.mitre.org/tactics/{ta_id}/", "techniques": []})
        ta["count"] += cnt
        ta["techniques"].append({"id": tid, "name": name, "count": cnt, "url": mitre_url(tid)})
    ordered = sorted(tactics.values(), key=lambda t: _TACTIC_ORDER.index(t["id"]) if t["id"] in _TACTIC_ORDER else 99)
    for t in ordered:
        t["techniques"].sort(key=lambda x: -x["count"])
    return {"tactics": ordered, "total": sum(tcount.values()), "unmapped": unmapped}
