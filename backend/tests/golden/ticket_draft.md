# [Outsider ASM] portal.acme.com — 1 critical, 2 medium

## Description

**portal.acme.com** is on the external attack surface of acme.com (Outsider ASM scan `scan1`, 2026-12-04). It has 3 open issues: 1 critical, 2 medium.

**Exposure:** live, HTTP 200, `https://portal.acme.com`, hosted by a third party.
**Addresses:** `203.0.113.20`
**Open ports:** `80`, `443`
**Technology:** Citrix NetScaler 13.1

### Findings

**1. Known-exploited CVE-2023-4966**
- Severity: critical; risk 91 (critical) — critical severity; crown-jewel asset
- CVEs: [CVE-2023-4966](https://nvd.nist.gov/vuln/detail/CVE-2023-4966) (on CISA KEV, EPSS 0.94, CVSS 9.4)
- Version match: confirmed
- ATT&CK: [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) (Initial Access)
- First seen 2026-11-01; back after being resolved (regression)
- Evidence: `203.0.113.20:443`

**2. Missing CSP header**
- Severity: medium; risk 40 (medium) across every host it's on — medium severity
- First seen 2026-11-01
- Also on: api.acme.com

**3. Missing X-Frame-Options**
- Severity: medium; risk 38 (medium) — medium severity
- First seen 2026-11-01

...and 2 lower-risk issues, listed in the console.

## Triage

- Decision: under investigation
- Owner: Dana
- Team: Edge
- Business criticality: crown jewel
- Triage note: Customer portal

### Kill chain (MITRE ATT&CK)

1. [Initial Access](https://attack.mitre.org/tactics/TA0001/) (TA0001): [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) ×3

### Attack paths through this host

**KEV breach entry (portal.acme.com)** — attack type: breach; high severity, observed
Precondition: An exposed service has a known-exploited CVE.

1. Exploit the service: CVE-2023-4966 is on KEV. ([T1190](https://attack.mitre.org/techniques/T1190/))

Impact: Initial access.

### Hosts sharing its servers

- vpn.acme.com (1 high)
- old.acme.com

## Remediation

Recommended next steps, highest risk first.

### 1. Known-exploited CVE-2023-4966 (critical, risk 91)

Patch to the fixed version.

Why it matters: KEV entries are exploited now.

References:

- [CVE-2023-4966](https://nvd.nist.gov/vuln/detail/CVE-2023-4966)

### 2. Missing CSP header; Missing X-Frame-Options (medium, risk 40)

Add the missing headers.

Why it matters: Headers stop clickjacking.

References:

- [CWE-693](https://cwe.mitre.org/data/definitions/693.html)
- [CWE-1021](https://cwe.mitre.org/data/definitions/1021.html)

### Break the attack paths

- KEV breach entry (portal.acme.com): Patch and segment the host.

### Verify

- Re-scan after the fix to confirm the exposure has gone.
- Closing this ticket marks these findings resolved in Outsider ASM; reopening it puts them back.

## Notes

cc @dana

Links:

- [Runbook](https://wiki.acme.com/rb)

Opened from Outsider ASM.
