# Finding fields

Findings are written with `findings.record()` (`backend/asm/findings.py`), normally through `_finding` in
`scan_run/intake.py`.

| Field | Values |
|---|---|
| `area` | One already in use: `exposure`, `surface`, `vulns`, `web`, `tls`, `email`, `brand`, `people`, `intel` |
| `severity` | `critical`, `high`, `medium`, `low`, `info`. Anything else raises |
| `title` | What is wrong and on what, 500 characters at most. Digits that change between scans belong in `evidence_ref` |
| `hosts` | Every affected in-scope host. Sorted into the fingerprint, so a host joining or leaving changes it |
| `source_tool` | The key you listed in `StageDef.tools` |
| `evidence_ref` | What was observed and how. Never a secret value: a redacted fingerprint and its location |
| `evidence_file` | Path in the run folder, such as `buckets/probe-log.jsonl` |
| `confidence` | `confirmed`, `probable`, `unconfirmed`. Anything else raises |
| `kev`, `epss`, `cves`, `cvss`, `cpe` | CVE facts. CVE ids in the title or evidence are picked up automatically |

## Confidence

The planning vocabulary has four levels and the code has three. Record the code's value and say in the evidence which
planning level it was:

| Planning term | Record | Means |
|---|---|---|
| validated | `confirmed` | We saw the exposure itself: the listing, the greeting answered with no login |
| observed | `confirmed` if the observation is the problem, else `probable` | Seen directly, impact not proven |
| version-inferred | `probable` with a fingerprinted version, `unconfirmed` from a banner only | A version suggests it |
| theoretical | `unconfirmed` | Possible, nothing observed |

`p0_floor` reads this: a KEV CVE floors at 70 when `confirmed` or `probable`, and at 45 when `unconfirmed`. Adding a
fourth value is a schema, scoring and UI change with its own PR.

(`observed`, `plausible` and `theoretical` in `attackpaths.py` are likelihoods of a path, not finding confidence.)

## ATT&CK techniques

A finding has no technique column. `report_refs.attack_for(group, area, tool)` maps it to techniques when it is shown,
and `report_refs.ATTACK` holds each name and tactic. Add the mapping there, and the technique to `ATTACK` if it's new; a
test keeps it in step with `attackpaths.py`. Check each id on attack.mitre.org: advisories contain typos. The FBI's
ARTEX notice prints T11558.003 for Kerberoasting, which is T1558.003.

## Fingerprint

SHA-256 of source tool, area, title without counts, and the sorted host set. It decides whether a finding is new, still
open or resolved, so run the parser twice on changed counts and assert the fingerprint is the same.
