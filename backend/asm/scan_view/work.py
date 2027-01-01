"""The Work tab's logic (#205): which step each host is at, how urgent it is, and what the owner is asked to do.

Everything here is derived at read time from what is already stored (the triage decision, owner and ticket, the asset
score, the attack paths), so nothing new is written and the list and the brief always agree.

Order of work for a host: identify (is it ours?) -> find the owner -> escalate (ticket with the facts) -> wait on the owner.
Priority is the asset's risk band (P1 = critical .. P4 = low), then moved by what we know about the host:
  - not yet identified (no decision, or "investigating"): never below P3, so an unknown host is not buried
  - connected to a crown jewel (shares its server, or sits on an attack path with it): one band up
  - nobody owns it and its name suggests a partner, staff, mobile or legacy system: one band up from medium or high, as long as
    the crown jewel rule hasn't moved it already
  - "not ours": out of the queue; "shouldn't exist": a decommission, not a patch
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from ..findings import exposes_secret
from .age import _age_days

PRIORITIES = ("P1", "P2", "P3", "P4")
_BAND_INDEX = {"critical": 0, "high": 1, "medium": 2, "low": 3}
UNIDENTIFIED = (None, "", "investigating")


def _unidentified(decision: str | None, in_cmdb: bool) -> bool:
    """No verdict yet. A host already in the CMDB is known, so it needs no status of its own (as the identify progress counts it)."""
    return decision in UNIDENTIFIED and not (not decision and in_cmdb)


def stage_of(decision: str | None, owner: str | None, team: str | None, ticket: str | None, in_cmdb: bool = False) -> str:
    """identify | owner | escalate | waiting | closed, from what the analyst has set so far."""
    if decision == "not_ours":
        return "closed"
    if _unidentified(decision, in_cmdb):
        return "identify"
    if not (owner or team):
        return "owner"
    return "waiting" if ticket else "escalate"


def priority_of(*, band: str, decision: str | None, open_issues: int, crown_linked: bool, is_crown: bool, in_cmdb: bool = False,
                unowned_role: str | None = None) -> tuple[str | None, list[str]]:
    """(P1..P4 or None, the reasons). None only for a host that is not ours."""
    if decision == "not_ours":
        return None, ["not ours, so it is out of the queue"]
    i = _BAND_INDEX.get(band, 3)
    why = [f"asset risk is {band}"]
    if not open_issues:
        i = 3
        why = ["no open issues"]
    if is_crown:
        why.append("crown jewel")
    elif crown_linked and i > 0:
        i -= 1
        why.append("connected to a crown jewel")
    elif unowned_role and i in (1, 2):
        i -= 1
        why.append(f"nobody owns it, and its name suggests a {unowned_role} system")
    if _unidentified(decision, in_cmdb) and i > 2:
        i = 2
        why.append("not identified yet, so it is not left at the bottom")
    if decision == "should_not_exist":
        why.append("should not exist: decommission it")
    return PRIORITIES[i], why


def _dt(iso: str) -> datetime:
    d = datetime.fromisoformat(iso)
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def clock_since(stored: tuple[str, str] | None, priority: str | None, first_seen: str | None,
                sla: dict[str, int], now: datetime, start: str | None = None) -> str | None:
    """When the host's priority clock started (#264). `stored` is the last (priority, since); `first_seen` the host's
    oldest open finding. Resolving that finding doesn't move the clock; a raised priority can only bring the due date
    forward (it never resets an overdue clock). A lowered one gives the longer target from `start`, when the clock first
    began, so raising and lowering again gains no time (#383), but never an earlier due date than it had. Lowering and then raising can
    still gain some, up to the longest target from `start` (#386). None: no clock."""
    if priority is None or first_seen is None:
        return None
    if stored is None:
        return first_seen
    # shortcut: a reopened older finding doesn't pull the start back; take min(since, first_seen) if that matters
    old_pri, since = stored
    if priority == old_pri or old_pri not in sla or priority not in sla:
        return since
    moved = _dt(since) + timedelta(days=sla[old_pri] - sla[priority])      # the start that keeps today's due date
    if priority > old_pri:                                                 # lower ("P2" > "P1")
        return max(moved, _dt(start or since)).isoformat()
    return min(moved, now).isoformat()


def sla_of(priority: str | None, first_seen: str | None, sla: dict[str, int]) -> dict | None:
    """The clock: target days for the priority, age since first seen, days left (negative once overdue) and the due date."""
    age = _age_days(first_seen)
    target = sla.get(priority or "")
    if priority is None or target is None or age is None:
        return None
    due = (datetime.now(UTC) - timedelta(days=age) + timedelta(days=target)).date().isoformat()
    return {"target_days": target, "age_days": age, "left_days": target - age, "overdue": age > target, "due": due}


def host_row(host: str, hw: dict, tri) -> dict:
    """One host's place in the pipeline, for a finding: its stage, priority, owner, ticket, SLA clock and outcome (#214, #231)."""
    g = (lambda k: tri[k]) if tri else (lambda k: None)
    return {"host": host, "stage": hw["stage"], "priority": hw["priority"], "owner": g("owner"), "team": g("team"),
            "ticket": g("ticket"), "ticket_state": g("ticket_state"), "sla": hw["sla"], "outcome": hw.get("outcome")}


def work_summary(rows: list[dict]) -> dict:
    """Compact roll-up of host rows for one issue: hosts per stage, distinct owners, distinct tickets with their state, worst priority."""
    stages: dict[str, int] = {}
    for r in rows:
        stages[r["stage"]] = stages.get(r["stage"], 0) + 1
    owners = sorted({r["owner"] or r["team"] for r in rows if r["owner"] or r["team"]})
    tickets: dict[str, str | None] = {}
    for r in rows:
        if r["ticket"]:
            tickets.setdefault(r["ticket"], r["ticket_state"])
    pri = [r["priority"] for r in rows if r["priority"]]
    return {"hosts": len(rows), "stages": stages, "owners": owners,
            "tickets": [{"ticket": t, "state": st} for t, st in tickets.items()], "priority": min(pri) if pri else None}


def crown_links(crowns: set[str], paths: list[list[str]], co_hosted: dict[str, list[str]]) -> dict[str, list[str]]:
    """host -> the crown jewels it is connected to, through a shared server or a shared attack path."""
    out: dict[str, set[str]] = {}
    for c in crowns:
        for h in co_hosted.get(c, []):
            out.setdefault(h, set()).add(c)
    for nodes in paths:
        hit = [n for n in nodes if n in crowns]
        for n in nodes:
            for c in hit:
                if n != c:
                    out.setdefault(n, set()).add(c)
    return {h: sorted(v) for h, v in out.items()}


def owner_suggestions(host: str, owners: dict[str, dict], co_hosted: list[str]) -> list[dict]:
    """Owners already set on hosts that share this one's server or parent domain. Suggestions only: never applied."""
    parent = host.split(".", 1)[1] if host.count(".") >= 2 else host
    seen: dict[str, dict] = {}
    for other, who in owners.items():
        if other == host or not (who.get("owner") or who.get("team")):
            continue
        if other in co_hosted:
            why = f"{other} shares its server"
        elif other.split(".", 1)[-1] == parent or other == parent or host.endswith("." + other):
            why = f"{other} is on the same domain"
        else:
            continue
        key = who.get("owner") or who.get("team") or ""
        seen.setdefault(key, {"owner": who.get("owner"), "team": who.get("team"), "why": why})
    return list(seen.values())[:3]


def fix_text(issue: dict) -> str:
    """The one instruction that closes an issue: its curated fix, else a generic step naming it."""
    return (issue.get("guidance") or {}).get("fix") or f"Review and fix: {issue['title']}"


TAKEDOWN = "Decommission this host and remove its DNS record"
COPY_REMAINS = "If anything above exposed a password or key, replace it too: taking the host down does not undo a copy."


def owner_actions(issues: list[dict], *, decision: str | None, due: str | None) -> list[dict]:
    """What the owner is asked to do: one line per distinct fix, worst first, then the reply-by line. A host that shouldn't exist is
    taken down instead, which leaves only the fixes of what exposed a secret."""
    out: list[dict] = []
    gone = decision == "should_not_exist"
    if gone:
        out.append({"text": TAKEDOWN, "closes": [i["title"] for i in issues]})
    seen: dict[str, int] = {}
    for i in issues:
        if gone and not exposes_secret(i.get("tool"), i["title"]):
            continue
        fix = fix_text(i)
        if fix in seen:
            out[seen[fix]]["closes"].append(i["title"])
            continue
        seen[fix] = len(out)
        out.append({"text": fix, "closes": [i["title"]]})
    if gone and issues:
        out.append({"text": COPY_REMAINS, "closes": []})
    out.append({"text": f"Reply by {due} to confirm it is done or give a date" if due else "Reply to confirm it is done or give a date", "closes": []})
    return out


def parse_choices(raw: str | None) -> dict[str, list[str]]:
    """The actions a person ticked off or added, as stored in triage.actions: {"off": [fix text], "extra": [text]}."""
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    return {k: [t for t in data.get(k) or [] if isinstance(t, str) and t.strip()] for k in ("off", "extra")}


def apply_choices(actions: list[dict], choices: dict[str, list[str]]) -> list[dict]:
    """Mark each suggested action on or off, add the custom ones after them, and keep the reply-by line last and on."""
    off = set(choices["off"])
    fixes = [{**a, "on": a["text"] not in off, "custom": False} for a in actions if a["closes"]]
    extra = [{"text": t, "closes": [], "on": True, "custom": True} for t in choices["extra"]]
    reply = [{**a, "on": True, "custom": False} for a in actions if not a["closes"]]
    return fixes + extra + reply


def fix_groups(actions: dict[str, list[dict]], hosts: dict[str, dict]) -> list[dict]:
    """The Work queue grouped by fix (#212): one entry per distinct fix text across hosts, most urgent first.
    `actions` is host -> its owner_actions lines (without the reply-by line); `hosts` is host -> its work fields
    (stage, priority, owner, team, ticket, ticket_state, sla). Hosts out of the queue (no priority) are skipped."""
    by: dict[str, dict] = {}
    for h, acts in actions.items():
        meta = hosts[h]
        if meta["priority"] is None:
            continue
        for a in acts:
            e = by.setdefault(a["text"], {"fix": a["text"], "titles": [], "hosts": []})
            e["titles"] += [t for t in dict.fromkeys(a["closes"]) if t not in e["titles"]]
            e["hosts"].append({"host": h, **meta, "findings": len(a["closes"])})
    out = []
    for e in by.values():
        hs = sorted(e["hosts"], key=lambda x: (PRIORITIES.index(x["priority"]), (x["sla"] or {}).get("left_days", 9999), -x["findings"], x["host"]))
        out.append({"key": "fix-" + hashlib.sha256(e["fix"].encode()).hexdigest()[:10], "fix": e["fix"], "titles": e["titles"],
                    "priority": hs[0]["priority"], "hosts": hs,
                    "counts": {"findings": sum(x["findings"] for x in hs), "hosts": len(hs),
                               "owners": len({x["owner"] or x["team"] for x in hs if x["owner"] or x["team"]})}})
    out.sort(key=lambda f: (PRIORITIES.index(f["priority"]), min((x["sla"] or {}).get("left_days", 9999) for x in f["hosts"]), -f["counts"]["findings"], f["fix"]))
    return out


def outcome_of(ticket_state: str | None, covered: set, still_open: set, unchecked: bool = False) -> str | None:
    """Did the next scan confirm the fix? Only for a host whose ticket is closed and that had findings to confirm.

    covered: keys of the findings the ticket covered (open, or resolved by the ticket, in the previous scan).
    still_open: keys open in this scan. unchecked: a stage that reports one of covered didn't finish in this scan (#327),
    or one was resolved after this scan found it.
    verified: all of covered were checked and none is open; reopened: at least one is; else None."""
    if ticket_state != "closed" or not covered:
        return None
    return "reopened" if covered & still_open else None if unchecked else "verified"


FIXED_BY = {"ticket": "with a ticket", "hand": "by hand", "none": "with no ticket"}      # how a finding was fixed (#402)


def fixed_text(how: Iterable[str]) -> str:
    """'2 with a ticket, 1 with no ticket'."""
    n = Counter(how)
    return ", ".join(f"{n[k]} {label}" for k, label in FIXED_BY.items() if n[k])


def history_of(scans: list[tuple], keep: int = 4) -> list[dict]:
    """New versus fixed per scan, from (scan_id, date, open finding keys, how each fixed one was fixed, how many open ones a ticket
    covers) oldest first; the last `keep` rows.

    new: open here and not open in the scan before. The first scan has nothing before it, so all of its findings count as new."""
    out = []
    prev: set = set()
    for sid, date, keys, how, on_ticket in scans:
        out.append({"scan_id": sid, "date": date, "new": len(keys - prev), "fixed": len(how), "fixed_by": {k: how.count(k) for k in FIXED_BY},
                    "open": len(keys), "on_ticket": on_ticket})
        prev = keys
    return out[-keep:]
