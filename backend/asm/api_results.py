"""Milestone 5 routes: results overview (RAG, metric cards with trend, top risks), assets, findings with
analyst status, unknown-host triage, and a read-only browser of the run folder.

Everything here is computed from the database at request time, so a finding marked as a false positive or a
triage decision changes the RAG and the counts straight away.
"""
from __future__ import annotations

import json
import logging
import mimetypes
import re
from datetime import datetime, UTC
from pathlib import Path

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Route

from .config import run_folder
from .db import now
from .surface import AGENT_TAGS, classify_host, is_agent_surface
from .graph import build_graph, graph_summary, to_payload
from .attackpaths import simulate
from . import report_refs as refs
from . import findings as fmod
from .findings import STATUSES as FINDING_STATUSES
from . import risk
from .scan_view import (
    SCREENSHOT_EXT, SEV_ORDER, TRIAGE_DECISIONS, ScanView, build_assets_view, build_catalogue, build_threats, build_export_view, build_finding_view,
    build_findings_view, build_ips_view, build_triage_view, compute_changes, load_with_previous,
    group_title, overview_summary, previous_scan, scan_history, scan_row,
)
from . import eol as eolmod
from .scope import in_scope
from .signin import has_list, saved_pages
from .tenants import entra_tenants
from . import third_parties

TEXT_EXT = {".txt", ".log", ".json", ".yaml", ".yml", ".csv", ".tsv", ".md", ".xml", ".nmap", ".gnmap", ".conf", ""}
MAX_PREVIEW = 2 * 1024 * 1024




log = logging.getLogger("asm.results")


def _roots(scan, items) -> list[str]:
    """The root domains a scan of these scope items would use (scope.snapshot_scope)."""
    return [scan["root_domain"], *(r["value"] for r in items if r["kind"] == "related" and r["decision"] == "included" and not r["third_party"])]


def _excluded(items) -> list[str]:
    return [r["value"] for r in items if r["kind"] == "exclusion" or r["decision"] == "excluded"]


def _harvested_emails(run_dir) -> list[dict]:
    """Emails BBOT extracted (EMAIL_ADDRESS events), deduped. Read-time from the run folder."""
    from pathlib import Path as _P
    base = _P(run_dir) / "bbot"
    if not base.exists():
        return []
    seen: dict[str, dict] = {}
    for oj in base.glob("*/output.json"):
        try:
            for line in oj.read_text(encoding="utf-8", errors="replace").splitlines():
                if '"EMAIL_ADDRESS"' not in line:
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                if ev.get("type") != "EMAIL_ADDRESS":
                    continue
                email = str(ev.get("data") or "").strip().lower()
                if "@" not in email:
                    continue
                e = seen.setdefault(email, {"email": email, "host": ev.get("host"), "sources": set()})
                if ev.get("module"):
                    e["sources"].add(str(ev["module"]))
        except Exception:
            continue
    return sorted(({"email": e["email"], "host": e["host"], "sources": sorted(e["sources"])} for e in seen.values()),
                  key=lambda x: x["email"])


def _email_breaches(obj) -> list[str]:
    """Breach names from an XposedOrNot check-email response, whatever nesting it uses."""
    if not isinstance(obj, dict) or obj.get("Error"):
        return []
    out: list[str] = []
    b = obj.get("breaches")
    if isinstance(b, list):
        for item in b:
            if isinstance(item, list):
                out += [str(x) for x in item]
            elif isinstance(item, str):
                out.append(item)
    return out


def _xon_check_emails(emails: list[str]) -> list[dict]:
    """On-demand per-email breach check via XposedOrNot (free, rate-limited). Best-effort."""
    import time as _t
    import urllib.parse as _up
    import urllib.request as _ur
    out = []
    for em in emails:
        res = {"email": em, "breaches": [], "ok": True}
        try:
            url = "https://api.xposedornot.com/v1/check-email/" + _up.quote(em)
            req = _ur.Request(url, headers={"User-Agent": "outsider-asm/1.0", "Accept": "application/json"})
            with _ur.urlopen(req, timeout=15) as r:
                data = json.loads(r.read().decode("utf-8", "replace") or "null")
            res["breaches"] = _email_breaches(data)
        except Exception as exc:
            res["ok"] = False
            res["error"] = str(exc)[:120]
        out.append(res)
        _t.sleep(0.6)      # stay under the 2/sec cap
    return out


def _host_eq(a: str, b: str) -> bool:
    a, b = (a or '').lower().strip('.'), (b or '').lower().strip('.')
    return bool(a) and (a == b or a.endswith('.' + b) or b.endswith('.' + a))


def _email_posture(run_dir: Path) -> list[dict]:
    """Per-domain email-auth posture the email stage writes to email/posture.json."""
    p = run_dir / "email" / "posture.json"
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text())
    except Exception:
        return []
    return data if isinstance(data, list) else []


def routes(state) -> list[Route]:
    from .web import err

    def _run_dir(scan) -> Path:
        return run_folder(state.cfg.data_dir, scan["run_dir"])

    async def overview(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            view, prev = load_with_previous(db, sid)
            if view is None:
                return err(404, "scan not found")
            return JSONResponse({**view.headline(prev), "history": scan_history(db, view.scan)})
        finally:
            db.close()

    async def graph_view(request: Request) -> Response:
        sid = request.path_params["id"]
        full = request.query_params.get("full") == "1"
        db = state.db()
        try:
            if not scan_row(db, sid):
                return err(404, "scan not found")
            g = build_graph(db, sid)
            body = {"summary": graph_summary(g)}
            if full:
                body["graph"] = to_payload(g)
        finally:
            db.close()
        return JSONResponse(body)

    async def attack_paths(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            if not scan_row(db, sid):
                return err(404, "scan not found")
            out = simulate(db, sid)
        finally:
            db.close()
        # attach canonical reference URLs so the UI links MITRE techniques and category framing
        # without constructing any URL itself
        for p in out.get("paths", []):
            p["framing"] = refs.path_framing(p.get("category", ""), p.get("likelihood", ""))
            p["tag_refs"] = refs.agent_tag_refs(p.get("agent_tags", []))
            p["mitre_links"] = refs.mitre_links(p.get("mitre", []))
            for step in p.get("steps", []):
                step["mitre_links"] = refs.mitre_links(step.get("mitre", []))
        return JSONResponse(out)

    async def finding_detail(request: Request) -> Response:
        """One finding, expanded into everything the detail pane needs: the grouped siblings (the same
        issue on other hosts), curated what/why/fix guidance, every authoritative reference as a ready
        link (NIST/CWE/OWASP/CVE/KEV/EPSS — all built backend-side), and a pointer to the raw tool
        output in the run folder. No URL is constructed in the browser."""
        sid = request.path_params["id"]
        fid = request.path_params["fid"]
        db = state.db()
        try:
            return JSONResponse(build_finding_view(db, sid, fid, _run_dir, data_dir=state.cfg.data_dir))
        except LookupError as e:
            return err(404, str(e))
        finally:
            db.close()

    async def finding_paths(request: Request) -> Response:
        """Which modelled kill chains include this finding (or any host in its group). Lazily
        fetched by the finding detail so the simulation only runs when a finding is open."""
        sid = request.path_params["id"]; fid = request.path_params["fid"]
        db = state.db()
        try:
            if not scan_row(db, sid):
                return err(404, "scan not found")
            found = ScanView.load(db, sid).issue_of(fid)
            if not found:
                return err(404, "finding not found")
            members = {f["id"] for f in found[1]} | {fid}      # the same issue the detail and the list show
            sim = simulate(db, sid)
        finally:
            db.close()
        out = []
        for pth in sim["paths"]:
            step_fids = {s.get("evidence", {}).get("finding_id") for s in pth["steps"]}
            if members & {x for x in step_fids if x is not None}:
                out.append({"id": pth["id"], "title": pth["title"], "category": pth["category"],
                            "severity": pth["severity"], "likelihood": pth["likelihood"], "score": pth["score"],
                            "mitre": pth.get("mitre", []), "mitre_links": refs.mitre_links(pth.get("mitre", [])),
                            # the path's steps with the ATT&CK techniques each uses, and which step is this finding itself
                            "steps": [{"technique": s["technique"], "description": s["description"],
                                       "mitre": refs.mitre_links(s.get("mitre", [])),
                                       "here": s.get("evidence", {}).get("finding_id") in members} for s in pth["steps"]]})
        return JSONResponse({"paths": out})

    async def ips_view(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            return JSONResponse(build_ips_view(db, sid))
        except LookupError as e:
            return err(404, str(e))
        finally:
            db.close()
    async def assets(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            return JSONResponse(build_assets_view(db, sid, _run_dir))
        except LookupError as e:
            return err(404, str(e))
        finally:
            db.close()

    async def findings(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            return JSONResponse(build_findings_view(db, sid))
        except LookupError as e:
            return err(404, str(e))
        finally:
            db.close()

    async def export_json(request: Request) -> Response:
        """Machine-readable JSON of a scan (assets + findings) for external tooling."""
        sid = request.path_params["id"]
        db = state.db()
        try:
            payload = build_export_view(db, sid)
        except LookupError as e:
            return err(404, str(e))
        finally:
            db.close()
        return JSONResponse(payload, headers={"content-disposition": f'attachment; filename="outsider-asm-{sid}.json"'})

    async def findings_patch(request: Request) -> Response:
        sid = request.path_params["id"]
        try:
            data = json.loads(await request.body() or b"{}")
        except json.JSONDecodeError:
            return err(400, "invalid JSON")
        if not isinstance(data, dict):
            return err(422, "send an object with ids and what to change")
        ids = data.get("ids")
        status = data.get("status")
        note = data.get("note")
        reason = data.get("reason")
        if not isinstance(ids, list) or not ids or len(ids) > 5000 or not all(type(i) is int for i in ids):
            return err(422, "ids must be a non-empty list of finding ids")
        if status is not None and status not in FINDING_STATUSES:
            return err(422, f"status must be one of {', '.join(FINDING_STATUSES)}")
        if note is not None and (not isinstance(note, str) or len(note) > 2000):
            return err(422, "note must be text up to 2000 characters")
        note = note.strip() if note is not None else None
        if status == fmod.DISMISSED:
            if not isinstance(reason, str) or reason not in fmod.FP_REASONS:
                return err(422, f"a false positive needs a reason: one of {', '.join(fmod.FP_REASONS)}")
            if reason == "other" and not note:
                return err(422, "the reason 'other' needs a note that says what it is")
        elif reason is not None:
            return err(422, "a reason goes only with the status false_positive")
        if status is None and note is None:
            return err(422, "nothing to change")
        db = state.db()
        try:
            marks = ",".join("?" * len(ids))
            with db.tx():
                rows = [fmod.as_dict(r) for r in db.all(f"SELECT * FROM findings WHERE scan_id = ? AND id IN ({marks})", sid, *ids)]
                if refusal := fmod.dismissal_refusal(rows, ids, status, note):
                    return err(422, refusal)
                if status is not None:
                    was_resolved = [r["id"] for r in db.all(f"SELECT id FROM findings WHERE scan_id = ? AND id IN ({marks}) "
                                                            f"AND (status = 'resolved' OR {fmod.EVERY_HOST_RESOLVED})", sid, *ids)]
                    # a manual status clears any ticket link, so a reopened ticket never overrides a person's call
                    db.run(f"UPDATE findings SET status = ?, status_reason = ?, status_at = ?, resolved_by = ?, resolved_from = NULL "
                           f"WHERE scan_id = ? AND id IN ({marks})", status, reason, now(), "manual" if status == "resolved" else None, sid, *ids)
                    # keep the per-host marks in step (#139): resolved resolves every host; a resolved finding set back to
                    # open reopens them, even by way of false positive (#423); any other change (verified, false positive) keeps the progress made so far
                    if status == "resolved":
                        fmod.set_all_hosts_resolved(db, sid, ids, True)
                    elif status not in fmod.CLOSED_STATUSES and was_resolved:
                        fmod.set_all_hosts_resolved(db, sid, was_resolved, False)
                if note is not None:
                    db.run(f"UPDATE findings SET note = ? WHERE scan_id = ? AND id IN ({marks})", note or None, sid, *ids)
            n = db.one(f"SELECT COUNT(*) AS n FROM findings WHERE scan_id = ? AND id IN ({marks})", sid, *ids)["n"]
        finally:
            db.close()
        return JSONResponse({"updated": n})

    async def finding_host_patch(request: Request) -> Response:
        """Resolve or reopen one host of a multi-host finding by hand (#139): {"host": ..., "resolved": bool}."""
        sid, fid = request.path_params["id"], request.path_params["fid"]
        try:
            data = json.loads(await request.body() or b"{}")
        except json.JSONDecodeError:
            return err(400, "invalid JSON")
        host, resolved = data.get("host"), data.get("resolved")
        if not isinstance(host, str) or not host or len(host) > 253 or not isinstance(resolved, bool):
            return err(422, "host (text) and resolved (true or false) are required")
        db = state.db()
        try:
            out = fmod.set_host_resolved(db, sid, fid, host, resolved)
        finally:
            db.close()
        return err(404, "this finding doesn't cover that host") if out is None else JSONResponse(out)

    async def triage_list(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            return JSONResponse(build_triage_view(db, sid))
        except LookupError as e:
            return err(404, str(e))
        finally:
            db.close()
    async def triage_put(request: Request) -> Response:
        sid = request.path_params["id"]
        try:
            data = json.loads(await request.body() or b"{}")
        except json.JSONDecodeError:
            return err(400, "invalid JSON")
        hosts = data.get("hosts")
        if not isinstance(hosts, list) or not hosts or len(hosts) > 5000 or not all(isinstance(h, str) for h in hosts):
            return err(422, "hosts must be a non-empty list")
        has_decision, has_note = "decision" in data, "note" in data
        decision, note = data.get("decision"), data.get("note")
        if has_decision and decision is not None and decision not in TRIAGE_DECISIONS:
            return err(422, "unknown decision")
        if has_note and note is not None and (not isinstance(note, str) or len(note) > 2000):
            return err(422, "note must be text up to 2000 characters")
        for fld in ("owner", "team", "ticket"):
            v = data.get(fld)
            if fld in data and v is not None and (not isinstance(v, str) or len(v) > 200):
                return err(422, f"{fld} must be text up to 200 characters")
        crit_v = data.get("criticality")
        if "criticality" in data and crit_v is not None and crit_v not in risk.CRITICALITIES:
            return err(422, "unknown criticality")
        acts = data.get("actions")
        if "actions" in data and acts is not None:
            ok = (isinstance(acts, dict) and set(acts) <= {"off", "extra"} and all(
                isinstance(acts.get(k, []), list) and len(acts.get(k, [])) <= 30
                and all(isinstance(t, str) and 0 < len(t.strip()) <= 500 for t in acts.get(k, [])) for k in ("off", "extra")))
            if not ok:
                return err(422, "actions must be {off: [...], extra: [...]}, each up to 30 texts of up to 500 characters")
            acts = {k: [t.strip() for t in dict.fromkeys(acts.get(k, []))] for k in ("off", "extra")}
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            allowed = {r["value"] for r in db.all("SELECT value FROM scope_items WHERE scan_id = ? AND kind IN ('root','subdomain')", sid)}
            allowed.add(scan["root_domain"])
            bad = [h for h in hosts if h not in allowed]
            if bad:
                return err(422, f"not in this scan's scope: {', '.join(bad[:5])}")
            def _txt(present, raw, cur_val):
                if not present:
                    return cur_val
                return (raw.strip() or None) if isinstance(raw, str) else (None if raw is None else raw)
            reopened = 0
            with db.tx():
                for h in hosts:
                    cur = db.one("SELECT decision, note, owner, team, ticket, criticality, actions FROM triage WHERE scan_id = ? AND host = ?", sid, h)
                    dec = decision if has_decision else (cur["decision"] if cur else None)
                    ac = (json.dumps(acts) if acts and (acts["off"] or acts["extra"]) else None) if "actions" in data else (cur["actions"] if cur else None)
                    nt = _txt(has_note, note, cur["note"] if cur else None)
                    ow = _txt("owner" in data, data.get("owner"), cur["owner"] if cur else None)
                    tm = _txt("team" in data, data.get("team"), cur["team"] if cur else None)
                    tk = _txt("ticket" in data, data.get("ticket"), cur["ticket"] if cur else None)
                    cv = _txt("criticality" in data, data.get("criticality"), cur["criticality"] if cur else None)
                    db.run("INSERT INTO triage (scan_id, host, decision, note, owner, team, ticket, criticality, actions, decided_at, ticket_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                           "ON CONFLICT(scan_id, host) DO UPDATE SET decision = excluded.decision, note = excluded.note, "
                           "owner = excluded.owner, team = excluded.team, ticket = excluded.ticket, "
                           "ticket_state = CASE WHEN triage.ticket IS excluded.ticket THEN triage.ticket_state END, "
                           "ticket_at = CASE WHEN triage.ticket IS excluded.ticket THEN triage.ticket_at ELSE excluded.ticket_at END, "
                           "criticality = excluded.criticality, actions = excluded.actions, decided_at = excluded.decided_at",
                           sid, h, dec, nt, ow, tm, tk, cv, ac, now(), now() if tk else None)
                    if cur and cur["ticket"] != tk:      # another ticket, or none: the old one's fixes no longer stand (#424)
                        reopened += fmod.reopen_ticket_resolved(db, sid, h)
        finally:
            db.close()
        return JSONResponse({"updated": len(hosts), "reopened": reopened})

    async def triage_cmdb(request: Request) -> Response:
        """Record hosts as known assets in the CMDB (and mark them so in this scan)."""
        sid = request.path_params["id"]
        try:
            data = json.loads(await request.body() or b"{}")
        except json.JSONDecodeError:
            return err(400, "invalid JSON")
        hosts = data.get("hosts")
        if not isinstance(hosts, list) or not hosts or len(hosts) > 5000 or not all(isinstance(h, str) for h in hosts):
            return err(422, "hosts must be a non-empty list")
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            allowed = {r["value"] for r in db.all("SELECT value FROM scope_items WHERE scan_id = ? AND kind IN ('root','subdomain')", sid)}
            allowed.add(scan["root_domain"])
            hosts = [h for h in hosts if h in allowed]
            with db.tx():
                for h in hosts:
                    db.run("INSERT INTO cmdb_entries (value, kind, imported_at) VALUES (?, 'host', ?) ON CONFLICT(value) DO NOTHING", h, now())
                    db.run("UPDATE assets SET in_cmdb = 1 WHERE scan_id = ? AND host = ?", sid, h)
        finally:
            db.close()
        return JSONResponse({"added": len(hosts)})

    creating: set[tuple[str, str]] = set()   # (scan, host) with a create in flight; shortcut: one process only
    MAX_TITLE, MAX_SECTION, MAX_NOTE, MAX_LINKS = 250, 20_000, 5_000, 20

    def _ticket_host(db, sid: str, host) -> Response | None:
        """None when `host` is in this scan's scope, else the error response."""
        if not isinstance(host, str) or not host:
            return err(422, "host is required")
        scan = scan_row(db, sid)
        if not scan:
            return err(404, "scan not found")
        allowed = {r["value"] for r in db.all("SELECT value FROM scope_items WHERE scan_id = ? AND kind IN ('root','subdomain')", sid)}
        allowed.add(scan["root_domain"])
        return None if host in allowed else err(422, "not in this scan's scope")

    def _notes_links(data: dict) -> tuple[str, list[dict]] | Response:
        """The operator's note and links from a request: strings within limits, links http(s) only."""
        note, links = data.get("note") or "", data.get("links") or []
        if not isinstance(note, str) or len(note) > MAX_NOTE:
            return err(422, f"note must be text of at most {MAX_NOTE} characters")
        if not isinstance(links, list) or len(links) > MAX_LINKS:
            return err(422, f"links must be a list of at most {MAX_LINKS}")
        out = []
        for link in links:
            url = link.get("url") if isinstance(link, dict) else None
            label = link.get("label") or "" if isinstance(link, dict) else ""
            if not isinstance(url, str) or not re.match(r"^https?://\S+$", url) or len(url) > 2000 \
                    or not isinstance(label, str) or len(label) > 200:
                return err(422, "each link needs an http(s) url (and an optional label of at most 200 characters)")
            out.append({"url": url, "label": label.strip()})
        return note, out

    def _ticket_draft(db, sid: str, host: str) -> dict:
        from .scan_view import build_ticket_context
        from .tickets import draft
        return draft.build(build_ticket_context(db, sid, host))

    async def ticket_draft(request: Request) -> Response:
        """The ticket a host would get (#169): title and the Description / Triage / Remediation sections, for the
        operator to review and edit before Create. Also which provider it would go to and the statuses it supports."""
        from . import tickets
        from .secrets_store import SecretStore
        sid, host = request.path_params["id"], request.query_params.get("host")
        db = state.db()
        try:
            bad = _ticket_host(db, sid, host)
            if bad:
                return bad
            out = await run_in_threadpool(_ticket_draft, db, sid, host)
            provider = tickets.get_provider(tickets.load_creds(SecretStore(db, state.master_key)))
        finally:
            db.close()
        return JSONResponse({**out, "host": host, "provider": provider.key if provider else None,
                             "statuses": list(provider.STATUSES) if provider else [],
                             "limits": {"title": MAX_TITLE, "section": MAX_SECTION, "note": MAX_NOTE, "links": MAX_LINKS}})

    async def triage_brief(request: Request) -> Response:
        """A host's remediation brief (#194): the issues, exploitability, attack paths, shared servers and fix, with the
        host's priority score. Read-only; the Work tab shows it once the host is identified."""
        from .scan_view import build_brief
        sid, host = request.path_params["id"], request.query_params.get("host")
        db = state.db()
        try:
            bad = _ticket_host(db, sid, host)
            if bad:
                return bad
            out = await run_in_threadpool(build_brief, db, sid, host)
        finally:
            db.close()
        return JSONResponse(out)

    async def create_ticket(request: Request) -> Response:
        """Mobilize: open a ticket (GitHub, Jira or ServiceNow) for a host and link it on triage.ticket. The body is
        the reviewed draft when the request carries `sections` (and optional `title`, `note`, `links`), else the
        draft as generated."""
        from . import tickets
        from .secrets_store import SecretStore
        from .tickets import draft
        sid = request.path_params["id"]
        try:
            data = json.loads(await request.body() or b"{}")
        except json.JSONDecodeError:
            return err(400, "invalid JSON")
        if not isinstance(data, dict):
            return err(400, "expected a JSON object")
        host = data.get("host")
        title, sections = data.get("title"), data.get("sections")
        if title is not None and (not isinstance(title, str) or not title.strip() or len(title) > MAX_TITLE):
            return err(422, f"title must be text of 1 to {MAX_TITLE} characters")
        if sections is not None and (not isinstance(sections, dict) or set(sections) - {"description", "triage", "remediation"}
                                     or any(not isinstance(v, str) or len(v) > MAX_SECTION for v in sections.values())):
            return err(422, f"sections are description, triage and remediation, each text of at most {MAX_SECTION} characters")
        extra = _notes_links(data)
        if isinstance(extra, Response):
            return extra
        note, links = extra
        db = state.db()
        try:
            bad = _ticket_host(db, sid, host)
            if bad:
                return bad
            creds = tickets.load_creds(SecretStore(db, state.master_key))
            provider = tickets.get_provider(creds)
            if not provider:
                return err(409, "Add a GitHub, Jira or ServiceNow connection in Settings → Ticketing first")
            linked = db.one("SELECT ticket FROM triage WHERE scan_id = ? AND host = ?", sid, host)
            if linked and linked["ticket"]:      # a retry or double click must not open a second external ticket
                return err(409, f"{host} already has a ticket: {linked['ticket']}", ticket=linked["ticket"])
            if (sid, host) in creating:
                return err(409, f"A ticket for {host} is already being created")
            generated = await run_in_threadpool(_ticket_draft, db, sid, host)
        finally:
            db.close()
        body = draft.document(sections if sections is not None else generated["sections"], note, links)
        creating.add((sid, host))
        try:
            # blocking HTTP (up to the provider timeout): off the event loop so other requests keep flowing
            res = await run_in_threadpool(provider.create_issue, creds, title=(title or generated["title"]).strip(), body=body)
        except tickets.ConnectorError as e:
            return err(e.status, e.message)
        finally:
            creating.discard((sid, host))
        db = state.db()
        try:
            with db.tx():
                old = db.one("SELECT ticket FROM triage WHERE scan_id = ? AND host = ?", sid, host)
                db.run("INSERT INTO triage (scan_id, host, ticket, decided_at, ticket_at) VALUES (?, ?, ?, ?, ?) "
                       "ON CONFLICT(scan_id, host) DO UPDATE SET ticket = excluded.ticket, ticket_state = NULL, ticket_at = excluded.ticket_at",
                       sid, host, res["url"], now(), now())
                if old:      # linked meanwhile, or unlinked before #424: whatever that resolved no longer stands
                    fmod.reopen_ticket_resolved(db, sid, host)
        finally:
            db.close()
        return JSONResponse({"ticket": res["url"], "ref": res["ref"], "provider": res["provider"]}, status_code=201)

    def _linked(db, sid: str, host: str):
        """(provider, creds, url) for the host's linked ticket, or the error response."""
        from . import tickets
        from .secrets_store import SecretStore
        row = db.one("SELECT ticket FROM triage WHERE scan_id = ? AND host = ?", sid, host)
        url = row["ticket"] if row else None
        if not url:
            return err(409, f"{host} has no linked ticket")
        provider = tickets.get_provider(url=url)
        if provider is None:
            return err(409, "This ticket was typed in, not opened from here: update it in your ticketing tool")
        creds = tickets.load_creds(SecretStore(db, state.master_key))
        if not any(creds.get(k) for k in provider.cred_keys):
            return err(409, f"Add the {provider.key} connection in Settings → Ticketing first")
        return provider, creds, url

    async def _ticket_body(request: Request) -> tuple[str, str, dict] | Response:
        sid = request.path_params["id"]
        try:
            data = json.loads(await request.body() or b"{}")
        except json.JSONDecodeError:
            return err(400, "invalid JSON")
        if not isinstance(data, dict):
            return err(400, "expected a JSON object")
        return sid, data.get("host"), data

    async def ticket_comment(request: Request) -> Response:
        """Post the operator's note and links on the host's ticket as a comment (a work note on ServiceNow).
        The ticket's description is never rewritten, so edits made in the ticketing tool are kept."""
        from . import tickets
        from .tickets import draft
        got = await _ticket_body(request)
        if isinstance(got, Response):
            return got
        sid, host, data = got
        extra = _notes_links(data)
        if isinstance(extra, Response):
            return extra
        body = draft.notes_block(*extra)
        if not body:
            return err(422, "add a note or a link")
        db = state.db()
        try:
            linked = _ticket_host(db, sid, host) or _linked(db, sid, host)
        finally:
            db.close()
        if isinstance(linked, Response):
            return linked
        provider, creds, url = linked
        try:
            await run_in_threadpool(provider.add_comment, creds, url, body)
        except tickets.ConnectorError as e:
            return err(e.status, e.message)
        return JSONResponse({"ticket": url, "commented": True}, status_code=201)

    async def ticket_state(request: Request) -> Response:
        """Close, reopen or set in progress the host's ticket from the console. The result goes through
        findings.apply_ticket_state, so closing here resolves the host's findings exactly as closing it in the
        ticketing tool does (and reopening puts them back)."""
        from . import tickets
        got = await _ticket_body(request)
        if isinstance(got, Response):
            return got
        sid, host, data = got
        status, note = data.get("status"), data.get("note") or ""
        if status not in ("open", "in_progress", "closed"):
            return err(422, "status must be open, in_progress or closed")
        if not isinstance(note, str) or len(note) > MAX_NOTE:
            return err(422, f"note must be text of at most {MAX_NOTE} characters")
        db = state.db()
        try:
            linked = _ticket_host(db, sid, host) or _linked(db, sid, host)
        finally:
            db.close()
        if isinstance(linked, Response):
            return linked
        provider, creds, url = linked
        if status not in provider.STATUSES:
            return err(422, f"{provider.key} tickets can't be set to {status.replace('_', ' ')}")
        try:
            st = await run_in_threadpool(provider.set_status, creds, url, status, note)
        except tickets.ConnectorError as e:
            return err(e.status, e.message)
        db = state.db()
        try:
            moved = fmod.apply_ticket_state(db, sid, host, st, expect_ticket=url)   # re-linked meanwhile: ignore
        finally:
            db.close()
        return JSONResponse({"state": st, "ticket": url, **moved})

    async def ticket_status(request: Request) -> Response:
        """Poll the linked ticket's open/closed state for a host. A change from the last state seen resolves the
        host's open findings (closed) or puts the ticket-resolved ones back (reopened): findings.apply_ticket_state."""
        from . import tickets
        from .secrets_store import SecretStore
        sid = request.path_params["id"]
        host = request.query_params.get("host")
        if not host:
            return err(422, "host is required")
        db = state.db()
        try:
            row = db.one("SELECT ticket FROM triage WHERE scan_id = ? AND host = ?", sid, host)
            url = row["ticket"] if row else None
            creds = tickets.load_creds(SecretStore(db, state.master_key))
        finally:
            db.close()
        if not url:
            return JSONResponse({"state": "none", "ticket": None})
        provider = tickets.get_provider(url=url)
        st = await run_in_threadpool(provider.issue_status, creds, url) if provider else "unknown"
        db = state.db()
        try:
            moved = fmod.apply_ticket_state(db, sid, host, st, expect_ticket=url)   # re-linked meanwhile: ignore
        finally:
            db.close()
        return JSONResponse({"state": st, "ticket": url, "statuses": list(provider.STATUSES) if provider else [], **moved})

    def _safe_path(scan, rel: str) -> Path:
        root = _run_dir(scan)
        rel = (rel or "").lstrip("/")
        if "\x00" in rel or any(part == ".." for part in Path(rel).parts):
            raise PermissionError("bad path")
        p = (root / rel).resolve()
        if p != root and root not in p.parents:
            raise PermissionError("outside the run folder")
        return p

    async def files_list(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
        finally:
            db.close()
        if not scan:
            return err(404, "scan not found")
        try:
            p = _safe_path(scan, request.query_params.get("path", ""))
        except PermissionError as e:
            return err(403, str(e))
        if not p.exists():
            return err(404, "not found")
        if not p.is_dir():
            return err(400, "not a folder")
        root = _run_dir(scan)
        entries = []
        for c in sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
            if c.is_symlink():
                continue
            st = c.stat()
            entries.append({"name": c.name, "path": str(c.relative_to(root)), "dir": c.is_dir(), "size": st.st_size if c.is_file() else None,
                            "modified": datetime.fromtimestamp(st.st_mtime, UTC).isoformat(timespec="seconds"),
                            "children": sum(1 for _ in c.iterdir()) if c.is_dir() else None})
        return JSONResponse({"path": str(p.relative_to(root)) if p != root else "", "entries": entries})

    async def files_raw(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
        finally:
            db.close()
        if not scan:
            return err(404, "scan not found")
        try:
            p = _safe_path(scan, request.query_params.get("path", ""))
        except PermissionError as e:
            return err(403, str(e))
        if not p.is_file() or p.is_symlink():
            return err(404, "not found")
        ext = p.suffix.lower()
        download = request.query_params.get("download") == "1"
        headers = {"X-Content-Type-Options": "nosniff",
                   # tool output can contain hostile content from scanned sites: never let it run in this origin
                   "Content-Security-Policy": "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'"}
        if ext in SCREENSHOT_EXT and not download:
            return FileResponse(p, media_type=mimetypes.types_map.get(ext, "image/jpeg"), headers=headers)
        if ext in TEXT_EXT and not download:
            if p.stat().st_size > MAX_PREVIEW:
                return err(413, "too large to preview; download it instead")
            return Response(p.read_bytes(), media_type="text/plain; charset=utf-8", headers=headers)
        # anything else (HTML reports, archives…) downloads as an attachment, never renders here
        return FileResponse(p, media_type="application/octet-stream", filename=p.name,
                            headers={**headers, "Content-Disposition": f'attachment; filename="{p.name}"'})

    async def history(request: Request) -> Response:
        """RAG and a few headline numbers for every scan that has results (Home page)."""
        db = state.db()
        try:
            ids = [r["scan_id"] for r in db.all("SELECT scan_id FROM metrics")]
            out = {}
            for sid in ids:
                try:
                    o = overview_summary(db, sid)
                except Exception:   # one broken scan mustn't blank the Home page, but it must be visible in the log
                    log.exception("history: couldn't build the overview of scan %s", sid)
                    continue
                out[sid] = {"rag": o["rag"], "values": o["values"], "severity": o["severity"]}
        finally:
            db.close()
        return JSONResponse({"scans": out})

    async def series(request: Request) -> Response:
        """Ordered per-target history for the trend chart: oldest-to-newest finished scans of
        the same root domain (this one included), each with its RAG and headline severity counts.
        Read-only; derived from compute_overview so it always matches the overview numbers."""
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            rows = db.all(   # the newest 12, then oldest-first for the chart
                "SELECT s.id, s.finished_at FROM scans s JOIN metrics m ON m.scan_id = s.id "
                "WHERE s.root_domain = ? ORDER BY s.rowid DESC LIMIT 12", scan["root_domain"])[::-1]
            out = []
            for r in rows:
                try:
                    o = overview_summary(db, r["id"])
                except Exception:
                    log.exception("series: couldn't build the overview of scan %s", r["id"])
                    continue
                sev = o["severity"] or {}
                out.append({
                    "id": r["id"],
                    "finished_at": r["finished_at"],
                    "rag": o["rag"],
                    "severity": sev,
                    "high_critical": (sev.get("critical", 0) or 0) + (sev.get("high", 0) or 0),
                    "medium": sev.get("medium", 0) or 0,
                    "low": sev.get("low", 0) or 0,
                    "hosts_in_scope": (o["values"] or {}).get("hosts_in_scope", 0) or 0,
                })
        finally:
            db.close()
        return JSONResponse({"root_domain": scan["root_domain"], "series": out})

    async def mitre(request: Request) -> Response:
        """MITRE ATT&CK tactic/technique coverage for this scan: read-only, derived from the
        scan's findings via report_refs.attack_coverage (false positives excluded)."""
        sid = request.path_params["id"]
        db = state.db()
        try:
            if not scan_row(db, sid):
                return err(404, "scan not found")
            rows = db.all("SELECT area, severity, title, source_tool FROM findings "
                          f"WHERE scan_id = ? AND {fmod.OPEN_SQL}", sid)
            cov = refs.attack_coverage([dict(r) for r in rows])
        finally:
            db.close()
        return JSONResponse(cov)

    NOT_COMPARABLE = "can only compare with another finished scan of the same domain"

    def _comparable(db, scan) -> list[dict]:
        """The scans this one can be compared with: finished ones of the same domain, never another client's."""
        return [dict(r) for r in db.all(
            "SELECT s.id, s.finished_at, s.status FROM scans s JOIN metrics m ON m.scan_id = s.id "
            "WHERE s.root_domain = ? AND s.id != ? ORDER BY s.rowid DESC", scan["root_domain"], scan["id"])]

    async def changes(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            options = _comparable(db, scan)
            against = request.query_params.get("against") or previous_scan(db, scan)
            if against and against not in {o["id"] for o in options}:
                return err(422, NOT_COMPARABLE)
            if not against:
                return JSONResponse({"against": None, "options": options})
            out = compute_changes(db, sid, against)
        finally:
            db.close()
        return JSONResponse(out | {"options": options})

    async def search(request: Request) -> Response:
        sid = request.path_params["id"]
        q = (request.query_params.get("q") or "").strip().lower()
        db = state.db()
        try:
            if not scan_row(db, sid):
                return err(404, "scan not found")
            if len(q) < 2:
                return JSONResponse({"q": q, "hosts": [], "ips": [], "findings": []})
            assets = db.all("SELECT host, ips, is_live FROM assets WHERE scan_id = ?", sid)
            hosts, ipset = [], {}
            for a in assets:
                ips = json.loads(a["ips"] or "[]")
                if q in a["host"].lower():
                    hosts.append({"host": a["host"], "live": bool(a["is_live"]),
                                  "agent": is_agent_surface(a["host"])})
                for ip in ips:
                    if q in ip.lower():
                        ipset.setdefault(ip, {"ip": ip, "hosts": []})["hosts"].append(a["host"])
            hosts.sort(key=lambda h: (not h["live"], h["host"]))
            ips = sorted(ipset.values(), key=lambda e: (-len(e["hosts"]), e["ip"]))
            fseen, findings = set(), []
            for r in db.all("SELECT area, severity, title, host, source_tool FROM findings "
                            f"WHERE scan_id = ? AND {fmod.OPEN_SQL}", sid):
                g = group_title(r["title"])
                if q in g.lower() or q in (r["host"] or "").lower():
                    key = (r["severity"], g)
                    if key in fseen:
                        continue
                    fseen.add(key)
                    findings.append({"severity": r["severity"], "group": g, "area": r["area"], "host": r["host"]})
            findings.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["group"]))
        finally:
            db.close()
        return JSONResponse({"q": q, "hosts": hosts[:8], "ips": ips[:8], "findings": findings[:8],
                             "more": {"hosts": max(0, len(hosts) - 8), "ips": max(0, len(ips) - 8), "findings": max(0, len(findings) - 8)}})

    async def report_preview(request: Request) -> Response:
        from . import reports
        sid = request.path_params["id"]
        kind = request.query_params.get("kind", "master")
        against = request.query_params.get("against") or None
        if kind not in reports.REPORT_KINDS:
            return err(422, f"unknown report kind: {kind}")
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            if against and against not in {o["id"] for o in _comparable(db, scan)}:
                return err(422, NOT_COMPARABLE)
            body = reports.preview(db, sid, kind, against, data_dir=state.cfg.data_dir)
        finally:
            db.close()
        return JSONResponse({**body, "kinds": [{"kind": k, "title": reports.KIND_TITLES[k]} for k in reports.REPORT_KINDS]})

    async def report_build(request: Request) -> Response:
        from . import reports
        sid = request.path_params["id"]
        kind = request.query_params.get("kind", "master")
        redacted = request.query_params.get("redacted") in ("1", "true", "yes")
        against = request.query_params.get("against") or None
        if kind not in reports.REPORT_KINDS:
            return err(422, f"unknown report kind: {kind}")
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            if against and against not in {o["id"] for o in _comparable(db, scan)}:
                return err(422, NOT_COMPARABLE)
            out_dir = _run_dir(scan) / "reports"
            try:
                path = reports.build(db, sid, kind, redacted=redacted, against=against, out_dir=out_dir,
                                     data_dir=state.cfg.data_dir)
            except reports.ReportError as e:
                return err(503, str(e))
        finally:
            db.close()
        media = "application/zip" if kind == "share-zip" else "application/pdf"
        disposition = "attachment" if kind == "share-zip" else "inline"
        return FileResponse(path, media_type=media, filename=path.name,
                            content_disposition_type=disposition)

    async def tech_eol(request: Request) -> Response:
        name = request.query_params.get("name", "")
        version = request.query_params.get("version") or None
        if not name:
            return err(400, "name required")
        res = await run_in_threadpool(eolmod.assess, state.cfg.data_dir, name, version)
        return JSONResponse(res)

    async def emails_view(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            flagged = db.one("SELECT COUNT(*) AS n FROM findings WHERE scan_id = ? AND source_tool IN ('xposedornot', 'hibp')", sid)["n"] > 0
        finally:
            db.close()
        emails = _harvested_emails(_run_dir(scan))
        return JSONResponse({"emails": emails, "count": len(emails), "flagged": bool(flagged)})

    async def sign_in_pages(request: Request) -> Response:
        """The hosts whose front page asks people to sign in (#381)."""
        db = state.db()
        try:
            scan = scan_row(db, request.path_params["id"])
        finally:
            db.close()
        if not scan:
            return err(404, "scan not found")
        return JSONResponse({"pages": await run_in_threadpool(saved_pages, _run_dir(scan))})

    async def catalogue_view(request: Request) -> Response:
        """Every kind of exposure and threat the app looks for, each found, clean, or with why it can't tell (#594, #597)."""
        db = state.db()
        try:
            view = ScanView.load(db, request.path_params["id"])
            try:
                paths = simulate(db, request.path_params["id"]) if view else {}
            except Exception:                 # no graph to build them from: the rest of the page still holds
                paths = {"paths": [], "failed": 1}
        finally:
            db.close()
        if view is None:
            return err(404, "scan not found")
        run_dir = _run_dir(view.scan)
        shared: set[str] | None = set()
        try:
            listed = json.loads((run_dir / "services" / "shared_ips.json").read_text(encoding="utf-8"))
            shared = {str(ip) for ip in listed} if isinstance(listed, list) else None
        except FileNotFoundError:          # the scan never listed any
            pass
        except (OSError, ValueError):
            shared = None
        pages = await run_in_threadpool(saved_pages, run_dir) if has_list(run_dir) else None
        return JSONResponse({**build_catalogue(view, pages, shared), "threats": build_threats(view, paths, shared)})

    async def tenants_view(request: Request) -> Response:
        """Microsoft tenants BBOT found, each with its domains that this scan's scope leaves out."""
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            items = db.all("SELECT value, kind, decision, third_party FROM scope_items WHERE scan_id = ?", sid)
        finally:
            db.close()
        roots = _roots(scan, items)
        out = []
        for t in await run_in_threadpool(entra_tenants, _run_dir(scan)):
            covered = set(in_scope(t["domains"], roots, _excluded(items)))
            missing = [d for d in t["domains"] if d not in covered]
            out.append({**t, "domains": len(t["domains"]), "not_in_scope": missing[:30], "not_in_scope_total": len(missing)})
        return JSONResponse({"tenants": out})

    async def third_parties_view(request: Request) -> Response:
        """The outside suppliers this scan's sites and domains rely on."""
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
            if not scan:
                return err(404, "scan not found")
            items = db.all("SELECT value, kind, decision, third_party FROM scope_items WHERE scan_id = ?", sid)
            refs, dns = third_parties.stored(db, sid)
        finally:
            db.close()
        return JSONResponse({"parties": await run_in_threadpool(third_parties.third_parties, _roots(scan, items), refs, dns, _excluded(items))})

    async def emails_check(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
        finally:
            db.close()
        if not scan:
            return err(404, "scan not found")
        emails = [e["email"] for e in _harvested_emails(_run_dir(scan))][:20]   # cap for the daily rate limit
        if not emails:
            return JSONResponse({"results": [], "checked": 0, "note": "no emails harvested"})
        results = await run_in_threadpool(_xon_check_emails, emails)
        exposed = sum(1 for r in results if r.get("breaches"))
        return JSONResponse({"results": results, "checked": len(emails), "exposed": exposed})

    async def email_posture_view(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            scan = scan_row(db, sid)
        finally:
            db.close()
        if not scan:
            return err(404, "scan not found")
        posture = _email_posture(_run_dir(scan))
        return JSONResponse({"domains": posture, "count": len(posture)})

    async def agents_view(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            view = ScanView.load(db, sid)
            if view is None:
                return err(404, "scan not found")
            assets = view.assets
            sev_by_host = view.severity_by_host()
            risky = view.risky_ports_by_host()
        finally:
            db.close()
        inv = []
        for a in assets:
            kinds = [t for t in classify_host(a["host"]) if t in AGENT_TAGS]
            if not kinds:
                continue
            tls = json.loads(a["tls"] or "{}")
            https = bool(a["web_url"]) and str(a["web_url"]).startswith("https://")
            tls_state = ("none" if a["is_live"] and not https
                         else "weak" if https and (tls.get("expired") or tls.get("self_signed") or tls.get("mismatched"))
                         else "ok" if https else "n/a")
            inv.append({
                "host": a["host"], "kinds": kinds, "web_url": a["web_url"],
                "is_live": bool(a["is_live"]), "http_status": a["http_status"],
                "tls": tls_state, "behind_edge": bool(a["cdn"]),
                "risky_ports": sorted(risky.get(a["host"], [])),
                "findings": sev_by_host.get(a["host"], {}),
            })
        inv.sort(key=lambda x: (not x["is_live"], -sum(x["findings"].values()), x["host"]))
        return JSONResponse({"agents": inv, "count": len(inv)})

    async def dns_view(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            if not scan_row(db, sid):
                return err(404, "scan not found")
            rows = db.all("SELECT host, rtype, value FROM dns_records WHERE scan_id = ? ORDER BY host, rtype, value", sid)
        finally:
            db.close()
        recs = [dict(r) for r in rows]
        types: dict[str, int] = {}
        for r in recs:
            types[r["rtype"]] = types.get(r["rtype"], 0) + 1
        return JSONResponse({"records": recs, "types": types, "total": len(recs),
                             "hosts": sorted({r["host"] for r in recs})})

    async def endpoints_view(request: Request) -> Response:
        sid = request.path_params["id"]
        host = request.query_params.get("host")
        db = state.db()
        try:
            scan = scan_row(db, sid)
        finally:
            db.close()
        if not scan:
            return err(404, "scan not found")
        from urllib.parse import urlsplit
        run_dir = _run_dir(scan)
        sources = [("interesting", "urls/interesting.txt"),
                   ("url", "urls/historical.txt"), ("url", "urls/gau_inscope.txt")]
        by_host: dict[str, dict] = {}
        total = 0
        for kind, rel in sources:
            p = run_dir / rel
            if not p.exists():
                continue
            try:
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                continue
            for u in lines:
                u = u.strip()
                if not u.startswith("http"):
                    continue
                try:
                    h = (urlsplit(u).hostname or "").lower()
                except Exception:
                    continue
                if not h:
                    continue
                if host and not _host_eq(h, host):
                    continue
                d = by_host.setdefault(h, {"interesting": [], "urls": [], "_seen": set()})
                if u in d["_seen"]:
                    continue
                d["_seen"].add(u)
                total += 1
                (d["interesting"] if kind == "interesting" else d["urls"]).append(u)
                if total > 60000:
                    break
        # ZAP's spider surfaces deep endpoints (exposed backups, admin paths, .git/.env) that gau/BBOT miss.
        zpath = run_dir / "zap" / "zap-estate.json"
        if zpath.exists():
            _SENS = re.compile(r"\.(sql|bak|backup|old|csv|xls[xm]?|zip|tar|gz|tgz|7z|env|git|pem|key|p12|pfx|log|dump|sqlite)(\?|$)"
                               r"|/(admin|backup|private|internal|secret|config|\.git|\.env|\.svn|phpinfo)", re.I)
            try:
                z = json.loads(zpath.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                z = None
            for site in ((z or {}).get("site") or []):
                for al in site.get("alerts", []) or []:
                    for ins in al.get("instances", []) or []:
                        u = (ins.get("uri") or "").strip()
                        if not u.startswith("http"):
                            continue
                        try:
                            h = (urlsplit(u).hostname or "").lower()
                        except Exception:
                            continue
                        if not h or (host and not _host_eq(h, host)):
                            continue
                        d = by_host.setdefault(h, {"interesting": [], "urls": [], "_seen": set()})
                        if u in d["_seen"]:
                            continue
                        d["_seen"].add(u)
                        total += 1
                        (d["interesting"] if _SENS.search(u) else d["urls"]).append(u)
        # robots.txt paths (written by the webfiles stage): their own recon-worthy bucket
        rpath = run_dir / "urls" / "robots.txt"
        if rpath.exists():
            try:
                for u in rpath.read_text(encoding="utf-8", errors="replace").splitlines():
                    u = u.strip()
                    if not u.startswith("http"):
                        continue
                    try:
                        h = (urlsplit(u).hostname or "").lower()
                    except Exception:
                        continue
                    if not h or (host and not _host_eq(h, host)):
                        continue
                    d = by_host.setdefault(h, {"interesting": [], "urls": [], "robots": [], "_seen": set()})
                    rb = d.setdefault("robots", [])
                    if u not in rb:
                        rb.append(u)
                        total += 1
            except Exception:
                pass
        if host:
            d = by_host.get(host.lower()) or next((v for k, v in by_host.items() if _host_eq(k, host)), {"interesting": [], "urls": [], "robots": []})
            return JSONResponse({"host": host,
                                 "interesting": d["interesting"][:200], "urls": d["urls"][:500], "robots": d.get("robots", [])[:200],
                                 "counts": {"interesting": len(d["interesting"]), "urls": len(d["urls"]), "robots": len(d.get("robots", []))}})
        summary = [{"host": h, "total": len(v["interesting"]) + len(v["urls"]) + len(v.get("robots", [])), "interesting": len(v["interesting"]), "robots": len(v.get("robots", []))}
                   for h, v in by_host.items()]
        summary.sort(key=lambda x: -x["total"])
        return JSONResponse({"hosts": summary[:500], "total": total})

    return [

        Route("/api/scans/{id:str}/search", search, methods=["GET"]),
        Route("/api/tech/eol", tech_eol, methods=["GET"]),
        Route("/api/scans/{id:str}/emails", emails_view, methods=["GET"]),
        Route("/api/scans/{id:str}/sign-in-pages", sign_in_pages, methods=["GET"]),
        Route("/api/scans/{id:str}/catalogue", catalogue_view, methods=["GET"]),
        Route("/api/scans/{id:str}/tenants", tenants_view, methods=["GET"]),
        Route("/api/scans/{id:str}/third-parties", third_parties_view, methods=["GET"]),
        Route("/api/scans/{id:str}/emails/check", emails_check, methods=["POST"]),
        Route("/api/scans/{id:str}/email-posture", email_posture_view, methods=["GET"]),
        Route("/api/scans/{id:str}/agents", agents_view, methods=["GET"]),
        Route("/api/scans/{id:str}/dns", dns_view, methods=["GET"]),
        Route("/api/scans/{id:str}/endpoints", endpoints_view, methods=["GET"]),
        Route("/api/scans/{id:str}/report/preview", report_preview, methods=["GET"]),
        Route("/api/scans/{id:str}/report", report_build, methods=["GET"]),
        Route("/api/scans/{id:str}/changes", changes, methods=["GET"]),
        Route("/api/scans/{id:str}/overview", overview, methods=["GET"]),
        Route("/api/scans/{id:str}/assets", assets, methods=["GET"]),
        Route("/api/scans/{id:str}/ips", ips_view, methods=["GET"]),
        Route("/api/scans/{id:str}/graph", graph_view, methods=["GET"]),
        Route("/api/scans/{id:str}/attack-paths", attack_paths, methods=["GET"]),
        Route("/api/scans/{id:str}/findings", findings, methods=["GET"]),
        Route("/api/scans/{id:str}/export.json", export_json, methods=["GET"]),
        Route("/api/scans/{id:str}/findings", findings_patch, methods=["PATCH"]),
        Route("/api/scans/{id:str}/findings/{fid:int}", finding_detail, methods=["GET"]),
        Route("/api/scans/{id:str}/findings/{fid:int}/hosts", finding_host_patch, methods=["PATCH"]),
        Route("/api/scans/{id:str}/findings/{fid:int}/paths", finding_paths, methods=["GET"]),
        Route("/api/scans/{id:str}/triage", triage_list, methods=["GET"]),
        Route("/api/scans/{id:str}/triage", triage_put, methods=["PUT"]),
        Route("/api/scans/{id:str}/triage/cmdb", triage_cmdb, methods=["POST"]),
        Route("/api/scans/{id:str}/triage/ticket", create_ticket, methods=["POST"]),
        Route("/api/scans/{id:str}/triage/brief", triage_brief, methods=["GET"]),
        Route("/api/scans/{id:str}/triage/ticket-draft", ticket_draft, methods=["GET"]),
        Route("/api/scans/{id:str}/triage/ticket-comment", ticket_comment, methods=["POST"]),
        Route("/api/scans/{id:str}/triage/ticket-state", ticket_state, methods=["POST"]),
        Route("/api/scans/{id:str}/triage/ticket-status", ticket_status, methods=["GET"]),
        Route("/api/scans/{id:str}/files", files_list, methods=["GET"]),
        Route("/api/scans/{id:str}/files/raw", files_raw, methods=["GET"]),
        Route("/api/scans/{id:str}/series", series, methods=["GET"]),
        Route("/api/scans/{id:str}/mitre", mitre, methods=["GET"]),
        Route("/api/history", history, methods=["GET"]),
    ]
