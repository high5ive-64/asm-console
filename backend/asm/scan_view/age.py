"""When things were first seen and how old they are: first-seen stamping across rescans, the previous scan, and SLA status.
"""
from __future__ import annotations

import json
import re
from functools import cache, partial
from pathlib import Path

from .. import findings as fmod
from ..findings import CENSYS_MARK
from ..config import run_folder
from ..db import DB
from ..scope import in_scope
from collections.abc import Callable, Collection, Iterator, Mapping
from datetime import datetime, UTC
from .grouping import SEV_ORDER, aligned_keys, finding_keys, first_match, lookup_keys
from ..stages import STAGES, bbot_pass_of, stage_of_finding


def scan_row(db: DB, sid: str):
    return db.one("SELECT * FROM scans WHERE id = ?", sid)


def previous_scan(db: DB, scan, completed: bool = False) -> str | None:
    # the most recent earlier scan of the same domain that has results (rowid breaks ties within a second);
    # completed: only one that finished, so went through stamp_first_seen and holds what was carried into it
    row = db.one("SELECT s.id FROM scans s JOIN metrics m ON m.scan_id = s.id WHERE s.root_domain = ? "
                 "AND s.rowid < (SELECT rowid FROM scans WHERE id = ?) "
                 + ("AND s.status IN ('completed', 'completed_with_errors') " if completed else "")
                 + "ORDER BY s.rowid DESC LIMIT 1",
                 scan["root_domain"], scan["id"])
    return row["id"] if row else None


def _scan_date(db: DB, sid: str) -> str:
    return db.one("SELECT COALESCE(NULLIF(finished_at, ''), created_at) AS d FROM scans WHERE id = ?", sid)["d"]  # type: ignore[index]


def stage_results(stages: Mapping) -> dict[str, str]:
    """{stage: status} from a scan's stage rows, and {"stage/pass": "partial"} for each BBOT pass of one that broke off (#434)."""
    out = {k: r["status"] for k, r in stages.items()}
    out |= {f"{k}/{p}": "partial" for k, r in stages.items() for p in json.loads(r["summary"] or "{}").get("partial_passes") or []}
    return out


def stage_statuses(db: DB, sid: str) -> dict[str, str]:
    return stage_results({r["stage_key"]: r for r in db.all("SELECT stage_key, status, summary FROM stages WHERE scan_id = ?", sid)})


# The stages that only visit hosts BBOT showed to be live, and those that work from the addresses it resolved. intel does both (#441).
NEEDS = {"web": ("tls_deep", "zap", "webfiles", "admin_pages", "api_docs", "js_keys", "agent_probe", "intel"),
         "ip": ("ports", "port_check", "service_auth", "attacker_ips", "intel")}


# The stages whose findings can depend on a Censys lookup (#406).
CENSYS_FED = ("ports", "port_check", "service_auth")
def not_asked(summary: str | None) -> set[tuple[str, str]]:
    """(stage, "censys:ip") for each of your IPs Censys gave no answer about, from the ports stage's summary (#406)."""
    return {(st, f"censys:{ip}") for ip in json.loads(summary or "{}").get("censys_unasked") or [] for st in CENSYS_FED}


def _units(f, stage: str, hosts) -> set[tuple[str, str]]:
    """What must have looked for the finding: its stage at each host, Censys's lookup of each IP it depended on, and, where a
    listing on one IP got another probed, the listed IP still being there (#453)."""
    ips: list[str] = []
    left: list[str] = []
    if f["source_tool"] in ("censys", "naabu", "service-auth"):
        ref = str(f["evidence_ref"] or "")
        if ref.startswith(CENSYS_MARK):
            listed, _, rest = ref[len(CENSYS_MARK):].partition(") ")
            ips = listed.split(", ")
            probed = rest.split(" ")[0].rpartition(":")[0]     # "ip:port ..." or "ip: port, port"
            left = [] if probed in ips else ips     # listed itself, so probed whatever becomes of the others
        elif f["source_tool"] == "censys":
            ips = [ref.rpartition(":")[0]]
    asked = {(stage, f"greeting:{fmod.greeted(f['evidence_ref'])}")} if f["source_tool"] == "service-auth" else set()
    if f["source_tool"] == "internetdb":
        asked = {(stage, f"ip:{str(f['evidence_ref']).rpartition(':')[0]}")}      # skipped when the IP was judged shared
    if f["source_tool"] == "naabu":      # "ip:port" or "ip: port, port", after any Censys mark
        ref = str(f["evidence_ref"] or "")
        ref = ref.partition(") ")[2] if ref.startswith(CENSYS_MARK) else ref
        asked = {(stage, f"ip:{ref.split(' ')[0].rpartition(':')[0]}")}
    if f["source_tool"] == "intel-cve" and f["cpe"]:      # read from a page's software, not looked up by address
        asked = {(stage, u) for h in hosts for u in (f"tech:{h}", f"tech:{h} {f['cpe']}")}      # the page, and that product (#489)
    elif f["source_tool"] == "intel-cve":
        asked = {(stage, f"ip:{fmod.found_ip(f['evidence_ref'])}")}      # the lookup of that address (#498)
    if f["source_tool"] == "intel-cve" and (cve := fmod.likely_cve(f["title"])):
        asked.add((stage, f"epss:{cve}"))      # and the score that made it likely-exploited
    if f["source_tool"] in ("webfiles", "api-docs", "admin-pages"):      # each title comes from its own request (#500)
        asked = {(stage, f"title:{h} {f['title']}") for h in hosts}
    return {(stage, h) for h in hosts} | {(stage, f"censys:{ip}") for ip in ips} | {(stage, f"left:{ip}") for ip in left} | asked


def _censys_units(f, stage: str) -> set[str]:
    return {u for _, u in _units(f, stage, []) if u.startswith("censys:")}


def own_addresses(assets) -> set[str]:
    return {ip for a in assets if not a["cdn"] for ip in json.loads(a["ips"])}


def departed(old_assets, new_assets) -> set[tuple[str, str]]:
    """(stage, "left:ip") for each address the newer scan no longer has, so nothing Censys listed there was probed elsewhere."""
    return _left(own_addresses(old_assets) - own_addresses(new_assets))


def _left(ips: Collection[str]) -> set[tuple[str, str]]:
    return {(st, f"left:{ip}") for ip in ips for st in ("port_check", "service_auth")}


def unvisited(stages: Mapping) -> set[tuple[str, str]]:
    """(stage, host) for each host a scan's stage rows say that stage had no way to check: ZAP left it out, as it can't crawl a
    private address (#356), a broken-off BBOT pass never showed it to be live or gave its address (#441), or Censys wasn't
    asked about its IP (#406), or an active probe got no answer (#455: a host, or "greeting:ip:port")."""
    said = {k: json.loads(r["summary"] or "{}") for k, r in stages.items()}
    out = {("zap", h) for h in said.get("zap", {}).get("not_crawled") or []}
    out |= unanswered(said)
    out |= {(st, h) for st, s in said.items() for h in s.get("unreached") or []}      # noted before a re-run (#445)
    out |= {(st, h) for st, s in said.items() for h in s.get("not_targeted") or []}      # not given to the stage (#467, #476): a host, "greeting:ip:port", "tech:host", "tech:host cpe", "ip:address" or "epss:CVE"
    out |= {(st, h) for st, h in _not_reached(said) if "unreached" not in said.get(st, {})}
    if "ports" in stages:
        out |= not_asked(stages["ports"]["summary"])
    return out


# The TLS and web stages: their summaries list hosts under `no_answer`.
HOST_CHECKS = ("tls", "tls_deep", "webfiles", "zap", "api_docs", "js_keys", "admin_pages")


def unanswered(said: Mapping[str, dict]) -> set[tuple[str, str]]:
    """(stage, host, "greeting:ip:port" or "title:host title") a stage asked and got no answer from (#455, #485, #500)."""
    return ({(st, h) for st in ("agent_probe", *HOST_CHECKS) for h in said.get(st, {}).get("no_answer") or []}
            | {(st, f"title:{t}") for st in HOST_CHECKS for t in said.get(st, {}).get("no_answer_titles") or []}
            | {("service_auth", f"greeting:{t}") for t in said.get("service_auth", {}).get("no_answer") or []})


def _not_reached(said: Mapping[str, dict]) -> set[tuple[str, str]]:
    """(stage, host) as the BBOT stages' summaries have it now."""
    out: set[tuple[str, str]] = set()
    # what re-enrichment got to after all counts for the stages that wait for it; intel's "web" input is tech's, which doesn't
    early = {"web": ("zap", "tls_deep", "intel"), "ip": ()}
    found = said.get("reenrich", {}).get("reached") or {}
    for s in said.values():
        for need, hosts in (s.get("not_reached") or {}).items():    # per need: an address found again doesn't show the host is live
            out |= {(st, h) for st in NEEDS[need] for h in hosts if st in early[need] or h not in found.get(need, ())}
    return out


def note_unreached(db: DB, sid: str) -> None:
    """Before a run rewrites any BBOT stage's summary, note on each finished later stage which hosts it never had a way to
    check (#445). The note goes when that stage itself runs again."""
    stages = {r["stage_key"]: r for r in db.all("SELECT stage_key, status, summary FROM stages WHERE scan_id = ?", sid)}
    said = {k: json.loads(r["summary"] or "{}") for k, r in stages.items()}
    lost = _not_reached(said)
    for key in {st for need in NEEDS.values() for st in need}:
        if key in stages and stages[key]["status"] == "done" and "unreached" not in said[key]:
            note = {**said[key], "unreached": sorted(h for st, h in lost if st == key)}
            db.run("UPDATE stages SET summary = ? WHERE scan_id = ? AND stage_key = ?", json.dumps(note), sid, key)


# The stages that send requests to hosts. They never do to a third party's (takeover's live pass included).
VISITING = frozenset(s.key for s in STAGES if s.traffic in ("light", "active") and s.key != "takeover")


def hosted_unvisited(hosts: Collection[str]) -> set[tuple[str, str]]:
    """(stage, host) for hosts a scan has on someone else's servers, however long they have been there (#398): a re-run or
    resume keeps what was found before the move, so the scan before can hold it too."""
    return {(st, h) for st in VISITING for h in hosts}


class ScanFacts:
    """What comparing a scan with another takes from its rows, read once: a look back compares each with many."""

    def __init__(self, db: DB, sid: str):
        assets = db.all("SELECT host, ips, cdn, third_party FROM assets WHERE scan_id = ?", sid)
        stages = {r["stage_key"]: r for r in db.all("SELECT stage_key, status, summary FROM stages WHERE scan_id = ?", sid)}
        self.statuses = stage_results(stages)
        self.hosts = {r["host"] for r in assets}
        self.theirs = {r["host"] for r in assets if r["third_party"]}
        self.own = own_addresses(assets)
        self.unvisited = unvisited(stages) | hosted_unvisited(self.theirs)


def moved_between(old: ScanFacts, new: ScanFacts) -> set[str | tuple[str, str]]:
    """The hosts that went to someone else's servers between two scans: the later one left them out of its checks (#395).
    And (stage, host) for one that only that stage left out, or that a visiting stage never looks at (see hosted_unvisited)."""
    return new.unvisited | _left(old.own - new.own) | (new.theirs & (old.hosts - old.theirs))


def moved_hosts(db: DB, old: str, new: str) -> set[str | tuple[str, str]]:
    return moved_between(ScanFacts(db, old), ScanFacts(db, new))


# Why a scan says nothing about an earlier finding (#517): the key -> the words the UI shows. Fixed words, never a tool's.
NOT_CHECKED = {
    "no_answer": "Its host or port gave no usable answer, or wasn't asked",
    "not_finished": "A stage it depends on didn't run or finish",
    "broke_off": "The BBOT pass that finds it broke off",
    "third_party": "Its host is on someone else's servers, which this app doesn't visit",
    "left_out": "The stage ran, but left out, or got no answer about, the host, address or lookup it depends on",
}


def why_not_checked(f, statuses: dict[str, str], moved: Collection[str | tuple[str, str]] = (),
                    silent: Collection[str | tuple[str, str]] = (), theirs: Collection[str | tuple[str, str]] = ()) -> str | None:
    """The NOT_CHECKED key for why a scan with these stage statuses didn't look for finding `f`, or None if it did.
    `moved` are the hosts it no longer visited (see moved_hosts): only the DNS and takeover checks still covered them. CVEs, for one,
    come from what a visit found.
    `silent` (see unanswered) and `theirs` (hosts on someone else's servers) are the parts of `moved` with a reason of their own.
    shortcut: judged per stage, so a source or switch turned off inside a stage that ran still counts as checked."""
    st = stage_of_finding(f)
    if st is None:
        return None
    hosts = f["hosts"] or [f["host"]]
    units = {*hosts, *_units(f, st.key, hosts)}
    if any(x in silent for x in units):
        return "no_answer"
    # only the ports stage asks Censys, so without it nothing led anything back to the port (#406)
    if statuses.get(st.key) != "done" or (statuses.get("ports") != "done" and _censys_units(f, st.key)):
        return "not_finished"
    if f"{st.key}/{bbot_pass_of(f)}" in statuses:
        return "broke_off"
    if st.key in ("dns", "takeover") or f["source_tool"] == "bbot:baddns" or bbot_pass_of(f) == "dnsonly" or not any(x in moved for x in units):
        return None
    return "third_party" if any(x in theirs for x in units) else "left_out"


def checked(f, statuses: dict[str, str], moved: Collection[str | tuple[str, str]] = ()) -> bool:
    """Whether a scan looked for finding `f`. If not, its absence from that scan isn't a fix (#327)."""
    return why_not_checked(f, statuses, moved) is None


def ticketed_hosts(db: DB, sid: str) -> set[str]:
    """The hosts with a ticket that isn't closed, as far as was last known: one whose state nobody can read counts as open."""
    scan = db.one("SELECT id, root_domain, status FROM scans WHERE id = ?", sid)
    back = previous_scan(db, scan, completed=True) if scan and scan["status"] not in ("completed", "completed_with_errors") else None
    # a scan that didn't finish was never given the earlier one's tickets (see stamp_first_seen): read them from there
    rows = {r["host"]: r for s in (back, sid) if s for r in db.all("SELECT host, ticket, ticket_state FROM triage WHERE scan_id = ?", s)}
    return {h for h, r in rows.items() if r["ticket"] and r["ticket_state"] != "closed"}


def with_tickets(db: DB, sid: str) -> list[dict]:
    """A scan's findings, each with two more facts (#402). on_ticket: it is open, and a host it is still open on has a ticket that
    isn't closed. fixed_by: how it counts once it is gone: "ticket" if one closed it or was open on it, "hand" if a person resolved
    it, else "none"."""
    linked = ticketed_hosts(db, sid)
    rows = fmod.load(db, sid)
    for f in rows:
        who = {*f["hosts_resolved_by"].values(), f["resolved_by"]}
        f["on_ticket"] = f["status"] not in fmod.CLOSED_STATUSES and not linked.isdisjoint(fmod.open_hosts(f))
        f["fixed_by"] = "ticket" if f["on_ticket"] or "ticket" in who else "hand" if "manual" in who else "none"
    return rows


def fixed_between(db: DB, old, new) -> dict:
    """finding key -> how it was last seen to be fixed in the scans between two (None: a false positive), for a comparison that skips some."""
    return {k: None if f["status"] in CARRIED_STATUSES else f["fixed_by"]
            for r in db.all("SELECT s.id FROM scans s JOIN metrics m ON m.scan_id = s.id WHERE s.root_domain = ? AND s.rowid > (SELECT rowid FROM scans "
                            "WHERE id = ?) AND s.rowid < (SELECT rowid FROM scans WHERE id = ?) ORDER BY s.rowid", new["root_domain"], old["id"], new["id"])
            for f in with_tickets(db, r["id"]) for k in finding_keys(f)}


def gone_since(before: list[tuple[dict, tuple]], here: Collection[tuple], closed: list[dict], statuses: dict[str, str],
               moved: Collection[str | tuple[str, str]], between: dict | None = None, older: list[dict] | None = None,
               silent: Collection[str | tuple[str, str]] = (), theirs: Collection[str | tuple[str, str]] = ()) -> tuple[list[tuple[dict, str]], list[tuple[dict, str]]]:
    """([(finding, how it was fixed)], [(finding this scan didn't check, its NOT_CHECKED key)]) since the scan before (#402).

    before: that scan's open findings with their keys. here: this scan's open keys. closed: its resolved and false-positive ones.
    A finding both found and resolved in this scan counts too; a false positive is neither."""
    ranked = sorted(before, key=lambda p: -SEV_ORDER[p[0]["severity"]])
    old = {k: f for f, k in ranked}      # duplicates: the most severe
    now = {k: f for k, f in sorted(zip(aligned_keys(closed, before), closed, strict=True), key=lambda p: p[1]["status"] == "resolved") if k not in here}
    fixed, unchecked = [(f, f["fixed_by"]) for f in now.values() if f["status"] == "resolved"], []
    older = older or []       # earlier_findings() that depend on Censys: an IP may not have been asked about since (#453)
    missed = {k: why for f, k in zip(older, aligned_keys(older, before), strict=True) if (why := why_not_checked(f, statuses, f["moved"], silent, theirs))}
    missed |= {k: why for f, k in ranked if (why := why_not_checked(f, statuses, moved, silent, theirs))}      # duplicates share a key: any one unchecked counts
    for k, f in old.items():
        if k in here or k in now:
            continue
        by = next((between[kk] for kk in lookup_keys(f) if kk in between), f["fixed_by"]) if between else f["fixed_by"]
        if k in missed:
            unchecked.append((f, missed[k]))
        elif by:
            fixed.append((f, by))
    return fixed, unchecked


def _still_wanted(want: str, statuses: dict[str, str]) -> list[str]:
    """What of `want` (a stage, or "stage/pass") a scan with these results didn't check, so is looked for further back."""
    if statuses.get(want.split("/")[0]) != "done":
        return [want]
    if "/" in want:
        return [want] if want in statuses else []
    return [k for k in statuses if k.startswith(want + "/")]


def left_out(db: DB, sid: str) -> set[tuple[str, str]]:
    """unvisited() for a scan that is already saved."""
    return unvisited({r["stage_key"]: r for r in db.all("SELECT stage_key, summary FROM stages WHERE scan_id = ?", sid)})


def third_party_hosts(db: DB, sid: str) -> set[str]:
    return {r["host"] for r in db.all("SELECT host FROM assets WHERE scan_id = ? AND third_party = 1", sid)}


def _had_findings(db: DB, scan) -> set[tuple[str, str]]:
    """(stage, host) for the earlier findings worth looking further back for: a visiting stage's, and any other stage's made
    while the host was not a third party's (one that was always theirs never moved, and passive checks still cover it)."""
    rows = db.all("SELECT DISTINCT f.source_tool, f.evidence_file, f.evidence_ref, f.cpe, f.title, fh.host, COALESCE(a.third_party, 0) AS theirs FROM findings f JOIN scans s ON s.id = f.scan_id "
                  "JOIN finding_hosts fh ON fh.finding_id = f.id LEFT JOIN assets a ON a.scan_id = s.id AND a.host = fh.host "
                  "WHERE s.root_domain = ? AND s.rowid < (SELECT rowid FROM scans WHERE id = ?)",
                  scan["root_domain"], scan["id"])
    return {u for r in rows if (st := stage_of_finding(r)) and r["source_tool"] != "bbot:baddns" and bbot_pass_of(r) != "dnsonly"
            and (st.key in VISITING or not r["theirs"])
            for u in _units(r, st.key, [r["host"]])}


def last_checked(db: DB, scan, want: set[str], completed: bool = False) -> Iterator[tuple[str, list[dict]]]:
    """(scan id, findings) for the scan before `scan`, then for older ones as long as a stage in `want` hasn't finished in a
    later one, or one of its BBOT passes broke off there, or it finished but left a host out (#444): from those, only that stage's,
    pass's or host's findings, and none that a later scan also holds, so the latest verdict wins."""
    seen: dict = {}      # key -> the Censys lookups a later scan's copies depended on; None: it closed them, so that stands
    stages: set[str] = set(want)
    hosts: set[tuple[str, str]] = set()      # (stage, host): the stage finished, but hasn't checked this host since
    had = _had_findings(db, scan)
    back, first = previous_scan(db, scan, completed), True
    while back:
        rows = [f for f in fmod.load(db, back) if first or ((st := stage_of_finding(f))
                                                            and (not stages.isdisjoint((st.key, f"{st.key}/{bbot_pass_of(f)}"))
                                                                 or not hosts.isdisjoint(_units(f, st.key, f["hosts"])))
                                                            # another IP's copy shares the key, and still counts (#453)
                                                            and not any(k in seen and (seen[k] is None or _censys_units(f, st.key) <= seen[k])
                                                                        for k in finding_keys(f)))]
        yield back, rows
        for f in rows:
            st = stage_of_finding(f)
            for k in lookup_keys(f):
                was = seen.get(k, set())
                seen[k] = None if was is None or f["status"] in fmod.CLOSED_STATUSES else was | (_censys_units(f, st.key) if st else set())
        theirs = third_party_hosts(db, back)      # moved away (#398): only the DNS and takeover checks still cover them
        statuses = stage_statuses(db, back)
        gone = left_out(db, back) | {(st, h) for st, h in had if h in theirs and st not in ("dns", "takeover")}
        here = own_addresses(db.all("SELECT ips, cdn FROM assets WHERE scan_id = ?", back))
        gone |= {(st, h) for st, h in had if h.startswith("left:") and h[5:] not in here}
        if statuses.get("ports") != "done":
            gone |= {(st, h) for st, h in had if h.startswith("censys:")}
        finished = {w for w in stages if "/" not in w and statuses.get(w) == "done"}
        hosts = {(st, h) for st, h in hosts if statuses.get(st) != "done" or (st, h) in gone} | {(st, h) for st, h in gone & had if st in finished}
        stages = {k for w in stages for k in _still_wanted(w, statuses)}
        back, first = previous_scan(db, {"id": back, "root_domain": scan["root_domain"]}, completed) if stages or hosts else None, False


def earlier_findings(db: DB, scan) -> list[dict]:
    """The findings of the target's earlier scans, each from the last scan that checked for it, with what has moved since (`moved`)."""
    want = {st.key for r in db.all("SELECT DISTINCT f.source_tool, f.evidence_file FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.root_domain = ? "
                                   "AND s.rowid < (SELECT rowid FROM scans WHERE id = ?)", scan["root_domain"], scan["id"]) if (st := stage_of_finding(r))}
    now = ScanFacts(db, scan["id"])
    return [{**f, "moved": moved} for back, rows in last_checked(db, scan, want) for moved in [moved_between(ScanFacts(db, back), now)] for f in rows]


def out_of_scope(db: DB, scan, hosts: Collection[str]) -> set[str]:
    """Those of `hosts` that someone took out of `scan`'s scope: excluded, as snapshot_scope reads it, or under a related domain an
    earlier scan covered and a person excluded in this one (discovery's own exclusions have no decided_at). A host only missing from
    the target list isn't: discovery may have failed."""
    rows = db.all("SELECT value, kind, decision, decided_at FROM scope_items WHERE scan_id = ?", scan["id"])
    barred = {r["value"] for r in rows if r["kind"] == "exclusion" or (r["kind"] == "subdomain" and r["decision"] == "excluded")}
    roots = {r["value"] for r in rows if r["kind"] == "related" and r["decision"] == "included"} | {scan["root_domain"]}
    covered = {r["value"] for r in db.all("SELECT DISTINCT i.value FROM scope_items i JOIN scans s ON s.id = i.scan_id WHERE s.root_domain = ? "
                                          "AND s.rowid < (SELECT rowid FROM scans WHERE id = ?) AND i.kind = 'related' AND i.decision = 'included'",
                                          scan["root_domain"], scan["id"])}
    dropped = covered & {r["value"] for r in rows if r["kind"] == "related" and r["decision"] == "excluded" and r["decided_at"]}
    return set(in_scope(hosts, barred)) | (set(in_scope(hosts, dropped)) - set(in_scope(hosts, roots)))


# The stages that only look at a web page or service by its host's name: without the name there is nothing left of what they found.
BY_NAME = frozenset({"tls", "tls_deep", "zap", "webfiles", "admin_pages", "api_docs", "js_keys", "agent_probe"})


def _goes_with_its_host(f) -> bool:
    """Whether a finding can leave the list because its host is gone (#504). Never a serious one: someone should confirm that."""
    st = stage_of_finding(f)
    return bool(st and st.key in BY_NAME and f["severity"] not in ("critical", "high") and not fmod.top_priority(f))


def host_gone(facts: Callable[[str], ScanFacts], targets: Mapping[str, Collection[str]], seen_in: str, later: list[str]) -> set[str]:
    """The hosts of scan `seen_in` that the last two of the `later` scans that looked have no record of (#504): one can be a passing DNS
    failure. A scan looked if its discovery finished with the host on its target list. A record in any scan starts the count again."""
    missed = dict.fromkeys(facts(seen_in).hosts, 0)
    for sid in later:
        now = facts(sid)
        finished = now.statuses.get("bbot_light") == "done" and not any(k.startswith("bbot_light/") for k in now.statuses)
        missed = {h: 0 if h in now.hosts else n + (finished and h in targets.get(sid, ())) for h, n in missed.items()}
    return {h for h, n in missed.items() if n > 1}


def look_back(db: DB, scan, against) -> list[dict]:
    """earlier_findings(), each with `last_seen`, the date of the scan it is from, and `waiting`: whether a comparison with the scan
    `against` lists it if this scan didn't check it either, though `against` doesn't have it open (#542). That is one from `against`
    or a scan before it that no scan has checked since, not dismissed, on a host still in scope and not gone (host_gone). One marked
    resolved counts: that is a claim for a scan to check."""
    past = earlier_findings(db, scan)
    scans = db.all("SELECT s.id, COALESCE(NULLIF(s.finished_at, ''), s.created_at) AS d, m.scan_id IS NOT NULL AS has_results FROM scans s "
                   "LEFT JOIN metrics m ON m.scan_id = s.id WHERE s.root_domain = ? ORDER BY s.rowid", scan["root_domain"])
    at, nth = {r["id"]: r["d"] for r in scans}, {r["id"]: n for n, r in enumerate(scans)}
    upto = nth[against["id"]] if nth[against["id"]] < nth[scan["id"]] else -1      # against a later scan, nothing was waiting
    gone = out_of_scope(db, scan, {h for f in past for h in f["hosts"]})
    by_scan: dict[str, list[dict]] = {}
    for f in past:
        if nth[f["scan_id"]] <= upto and f["status"] not in CARRIED_STATUSES and not (f["hosts"] and gone.issuperset(fmod.open_hosts(f) or f["hosts"])):
            by_scan.setdefault(f["scan_id"], []).append(f)
    # last_checked() looks past a scan that left a stage's host out, though it may have covered this finding there (a DNS check, say)
    facts = cache(partial(ScanFacts, db))
    targets: dict[str, set[str]] = {r["id"]: {scan["root_domain"]} for r in scans}
    if any(_goes_with_its_host(f) for rows in by_scan.values() for f in rows):
        for r in db.all("SELECT i.scan_id, i.value FROM scope_items i JOIN scans s ON s.id = i.scan_id WHERE s.root_domain = ? "
                        "AND i.kind != 'exclusion' AND i.decision = 'included'", scan["root_domain"]):
            targets[r["scan_id"]].add(r["value"])
    waiting: set[int] = set()
    for back, rows in by_scan.items():
        later = [r["id"] for r in scans[nth[back] + 1:nth[scan["id"]]] if r["has_results"]]
        if leaving := {f["id"] for f in rows if f["hosts"] and _goes_with_its_host(f)} if later else set():
            lost = host_gone(facts, targets, back, [*later, scan["id"]])
            rows = [f for f in rows if f["id"] not in leaving or not lost.issuperset(fmod.open_hosts(f) or f["hosts"])]
        for sid in later:
            if rows:
                moved = moved_between(facts(back), facts(sid))
                rows = [f for f in rows if not checked(f, facts(sid).statuses, moved)]
        waiting |= {f["id"] for f in rows}
    return [{**f, "last_seen": at[f["scan_id"]], "waiting": f["id"] in waiting} for f in past]


def is_latest(db: DB, scan) -> bool:
    return not db.one("SELECT 1 FROM scans s JOIN metrics m ON m.scan_id = s.id WHERE s.root_domain = ? "
                      "AND s.rowid > (SELECT rowid FROM scans WHERE id = ?)", scan["root_domain"], scan["id"])


def unchecked_hosts(db: DB, scan, ran: dict[str, str], findings: list[dict]) -> set[str]:
    """Hosts with an earlier finding, still open, that this scan neither has nor checked for (#414)."""
    past = earlier_findings(db, scan)
    keys = aligned_keys(past)
    here = set(aligned_keys(findings, zip(past, keys, strict=True)))
    return {h for f, k in zip(past, keys, strict=True)
            if k not in here and f["status"] not in fmod.CLOSED_STATUSES and not checked(f, ran, f["moved"]) for h in fmod.open_hosts(f)}


# Verdicts a rescan always keeps (#88). A false positive is a judgement about the finding itself; a resolve is a claim
# the new scan re-checks, so a resolved finding seen again becomes a regression instead. Verified depends: _needs_new_check.
CARRIED_STATUSES = ("false_positive",)


_PRODUCT_RE = re.compile(r"(.+?)\s+v?(\d.*)")


def _versions_at(data_dir: Path, run_dir: str) -> dict[str, dict[str, set[str]]]:
    """address -> product -> the versions a scan's CVE lookup read there, from its run files; {} when they can't be read."""
    out: dict[str, dict[str, set[str]]] = {}
    try:
        for ip, d in json.loads((run_folder(data_dir, run_dir) / "intel" / "cves.json").read_text()).items():
            at = out.setdefault(ip, {})
            for cpe in d.get("cpes") or []:      # "cpe:/a:vendor:product:version:update", or the 2.3 form
                _, vendor, product, *version = str(cpe).removeprefix("cpe:2.3:").removeprefix("cpe:/").split(":")[:5] + [""] * 3
                if version[0] not in ("", "*", "-"):
                    at.setdefault(f"{vendor}:{product}", set()).add(":".join(version).rstrip(":*-"))
            for name in d.get("products") or []:
                if m := _PRODUCT_RE.fullmatch(str(name)):
                    at.setdefault(m[1], set()).add(m[2])
    except (OSError, ValueError, AttributeError, TypeError):      # missing, not JSON, or not the shape intel writes
        return {}
    return out


def _needs_new_check(db: DB, scan, f, was, versions_at) -> bool:
    """Whether a finding verified in an earlier scan (`was`, with the row for each address in `copies`) has to be checked again (#515):
    it names another CVE, is at an added address, or the version behind it differs from the last one read for it.
    Read from a page: the finding's own CPE. Looked up by address: any product there with a version that wasn't there before, as the
    lookup doesn't say which product a CVE is about. No version now, or none before, is not a change."""
    ip = fmod.found_ip(f["evidence_ref"]) if f["source_tool"] == "intel-cve" and not f["cpe"] else ""
    if ip and ip not in was["copies"] and not was["cpe"] and not own_addresses(
            db.all("SELECT ips, cdn FROM assets WHERE scan_id = ?", scan["id"])).isdisjoint(was["copies"]):
        return True      # the address that was checked is still there, so this one was added, not moved to
    was = was["copies"].get(fmod.found_ip(f["evidence_ref"]), was)      # its own earlier row, whichever tool reported it
    if was["status"] != "verified" or not set(json.loads(f["cves"])) <= set(was["cves"]):
        return True
    if f["source_tool"] != "intel-cve":
        return False
    if f["cpe"] or was["cpe"]:
        return bool(f["cpe"] and was["cpe"] and f["cpe"].split(":")[5:7] != was["cpe"].split(":")[5:7])
    left = dict(versions_at(scan["run_dir"]).get(ip, {}))
    back: str | None = was["scan_id"]      # not the scan before: one in between may have read a version without reporting the CVE
    while left and back:      # a scan that read no version is looked past, so a change across it still counts
        old = versions_at(scan_row(db, back)["run_dir"])
        before = old.get(ip) or old.get(fmod.found_ip(was["evidence_ref"]), {})
        if any(left[p] - before[p] for p in left.keys() & before.keys()):
            return True
        left = {p: v for p, v in left.items() if p not in before}
        back = previous_scan(db, {"id": back, "root_domain": scan["root_domain"]}, completed=True)
    return False


def stamp_first_seen(db: DB, scan_id: str) -> None:
    """Set findings.first_seen and assets.first_seen for a just-completed scan: inherit the date from the
    same finding (its fingerprint, else area + normalised title + host) or host in the previous scan, else this scan's own date.
    Forward-only, so a finding present before this ran keeps whatever the prior scan recorded (or the prior
    scan's date as a floor).

    The previous verdict carries too (#88): a false positive stays one, with its reason and note; so does a verified finding,
    until the version seen changes (#515). A call someone already made on this scan wins over both. A finding
    that was resolved and is seen again is a regression, and stays one while it stays open.

    So does triage (#135), for the hosts this scan still found: decision, note, owner, team, criticality and the
    linked ticket. The ticket's last seen state comes too: the poller acts only on a change, so a ticket already
    closed doesn't re-resolve findings this scan found again, while one closing later resolves them."""
    scan = db.one("SELECT id, root_domain, created_at, finished_at, run_dir FROM scans WHERE id = ?", scan_id)
    if not scan:
        return
    now_date = scan["finished_at"] or scan["created_at"]
    prev_id = previous_scan(db, scan, completed=True)   # a cancelled scan in between was never stamped: skip it
    prev_f: dict = {}
    prev_fh: dict = {}
    prev_a: dict = {}
    # A stage that didn't finish in the previous scan says nothing about its findings: take them from the last scan where it
    # did, so a skipped or failed stage can't reset first-seen dates (the SLA clock) or drop verdicts.
    want = {st.key for r in db.all("SELECT source_tool, evidence_file FROM findings WHERE scan_id = ?", scan_id) if (st := stage_of_finding(r))}
    for back, rows in last_checked(db, scan, want, completed=True):
        date = _scan_date(db, back)
        key_of: dict = {}
        scan_f: dict = {}
        scan_fh: dict = {}
        # an older copy, kept for another IP (#453), never overrides a newer scan's verdict
        rows = [f for f in rows if prev_f.keys().isdisjoint(finding_keys(f))]
        for f in rows:
            pr = {**f, "first_seen": f["first_seen"] or date}
            ks = finding_keys(pr)
            key_of[pr["id"]] = (ks, pr["first_seen"])
            for k in ks:
                p = pr
                if k in scan_f and scan_f[k]["status"] not in fmod.CLOSED_STATUSES:   # duplicates: an open row's verdict wins
                    p = {**scan_f[k], "first_seen": pr["first_seen"]}
                    if pr["status"] == "observation":      # one copy nobody has checked: the finding isn't verified (#515)
                        p["status"] = "observation"
                copies = scan_f[k]["copies"] if k in scan_f else {}      # address -> its row, as one CVE can be found at several (#515)
                scan_f[k] = {**p, "copies": {**copies, fmod.found_ip(pr["evidence_ref"]): pr}}
        # per host (#264): when each host was first seen with the finding, so a host that joins an old finding starts fresh
        for r in db.all("SELECT finding_id, host, first_seen FROM finding_hosts WHERE finding_id IN (SELECT id FROM findings WHERE scan_id = ?)", back):
            if r["finding_id"] in key_of:
                ks, fs = key_of[r["finding_id"]]
                seen_at = r["first_seen"] or fs
                for k in ks:
                    scan_fh[(k, r["host"])] = min(seen_at, scan_fh.get((k, r["host"]), seen_at))
        prev_f, prev_fh = scan_f | prev_f, scan_fh | prev_fh
    if prev_id:
        for r in db.all("SELECT host, first_seen FROM assets WHERE scan_id = ?", prev_id):
            prev_a[r["host"]] = r["first_seen"] or _scan_date(db, prev_id)
    taken: dict = {}
    versions_at = cache(partial(_versions_at, Path(db.path).parent))      # one read per scan, dropped with this call
    with db.tx():
        for r in db.all("SELECT id, area, title, host, fingerprint, source_tool, evidence_ref, cpe, cves, note, status_at FROM findings WHERE scan_id = ? ORDER BY id", scan_id):
            k = first_match(r, prev_f, taken, lambda p: p["id"]) or ()   # the fingerprint first, then the old title key
            hit = prev_f.get(k)
            db.run("UPDATE findings SET first_seen = ? WHERE id = ?", hit["first_seen"] if hit else now_date, r["id"])
            for fh in db.all("SELECT host FROM finding_hosts WHERE finding_id = ?", r["id"]):
                db.run("UPDATE finding_hosts SET first_seen = ? WHERE finding_id = ? AND host = ?",
                       prev_fh.get((k, fh["host"]), now_date), r["id"], fh["host"])
            if not hit:
                continue
            if r["status_at"] is None and (hit["status"] in CARRIED_STATUSES or (
                    hit["status"] == "verified" and not _needs_new_check(db, scan, r, hit, versions_at))):
                db.run("UPDATE findings SET status = ?, status_reason = ?, note = ?, status_at = ? WHERE id = ?", hit["status"],
                       hit["status_reason"], hit["status"] == "verified" and r["note"] or hit["note"], hit["status_at"], r["id"])
            if hit["status"] == "resolved" or (hit["regression"] and hit["status"] not in fmod.CLOSED_STATUSES):
                db.run("UPDATE findings SET regression = 1 WHERE id = ?", r["id"])
        for r in db.all("SELECT host FROM assets WHERE scan_id = ?", scan_id):
            db.run("UPDATE assets SET first_seen = ? WHERE scan_id = ? AND host = ?", prev_a.get(r["host"], now_date), scan_id, r["host"])
        if prev_id:   # a decision already made on this scan wins
            db.run("INSERT OR IGNORE INTO triage (scan_id, host, decision, note, decided_at, owner, team, ticket, criticality, ticket_state, actions, ticket_at) "
                   "SELECT ?, host, decision, note, decided_at, owner, team, ticket, criticality, ticket_state, actions, ticket_at FROM triage "
                   "WHERE scan_id = ? AND host IN (SELECT host FROM assets WHERE scan_id = ?)", scan_id, prev_id, scan_id)
            # the hosts' SLA clocks carry on (#264); host_work stops one whose host has nothing open any more
            db.run("INSERT OR IGNORE INTO host_clock (scan_id, host, priority, since, start) SELECT ?, host, priority, since, start "
                   "FROM host_clock WHERE scan_id = ?", scan_id, prev_id)


def urgent_since(db: DB, scan, findings: list[dict]) -> dict[int, str]:
    """finding id -> the date of the first scan in the unbroken run, ending at this one, that recorded it as urgent: critical or
    high severity, or a score floor (#544). Left out: one that isn't, or a run with no finished scan. A scan without the finding
    says nothing; one holding a copy that could wait, or that was a false positive, ends the run, so a doubt gives a later date.
    Never before its last status change in the run: status_at doesn't say from what, so that may have been a dismissal undone.
    Its risk band isn't stored per scan, so a finding urgent by its band alone has no date."""
    urgent = lambda f: f["severity"] in ("critical", "high") or fmod.top_priority(f)  # noqa: E731
    live = {f["id"]: lookup_keys(f) for f in findings if urgent(f)}
    changed = {f["id"]: f["status_at"] or "" for f in findings}
    out: dict[int, str] = {}
    if not live:
        return out
    scans: dict[str, dict[tuple, tuple[bool, str]]] = {}      # scan -> finding key -> (every copy there urgent and not dismissed, last status change)
    dates: dict[str, str] = {}
    for r in db.all("SELECT f.scan_id, f.area, f.severity, f.title, f.host, f.source_tool, f.evidence_ref, f.fingerprint, f.kev, f.confidence, f.status, f.status_at, s.finished_at "
                    "FROM scans s JOIN findings f ON f.scan_id = s.id WHERE s.root_domain = ? AND s.finished_at != '' "
                    "AND s.rowid <= (SELECT rowid FROM scans WHERE id = ?) ORDER BY s.rowid DESC", scan["root_domain"], scan["id"]):
        dates[r["scan_id"]] = r["finished_at"]
        keys, yes = scans.setdefault(r["scan_id"], {}), urgent(dict(r)) and r["status"] != fmod.DISMISSED
        for k in finding_keys(r):
            ok, at = keys.get(k, (True, ""))
            keys[k] = ok and yes, max(at, r["status_at"] or "")
    for sid, keys in scans.items():
        for fid, ks in list(live.items()):
            seen = [keys[k] for k in ks if k in keys]
            if not all(ok for ok, _ in seen):
                del live[fid]
            elif seen:
                changed[fid] = max(changed[fid], *(at for _, at in seen))
                out[fid] = max(dates[sid], changed[fid])
    return out


def _age_days(iso: str | None) -> int | None:
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return max(0, (datetime.now(UTC) - dt).days)


def _priority_sla(db: DB) -> dict[str, int]:
    from ..settings_model import Settings
    return Settings.model_validate(db.get_setting("app", {})).priority_sla_days

