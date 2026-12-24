"""Local AI providers (M7) — read-only text generation from a scan's own data.

v1 supports LOCAL providers only: Ollama, LM Studio, and any OpenAI-compatible
local server. The operator's scan data stays on their machine / LAN.

Guardrails (see README "Security"):
  * Read-only. The model is given scan FACTS and asked for text. It is never
    given tools, functions or actions to call, and nothing it returns triggers a
    scan or any other side effect — a human reviews and approves the output.
  * Bounded egress. The request goes ONLY to the operator-configured provider
    base_url (never a URL derived from scan content), and this build refuses a
    base_url that is not loopback/private. That is a deliberate, narrow exception
    to the public-only SSRF guard the discovery client uses — here the whole
    point is to reach a local model, and the destination is operator config.
  * No secret egress. Prompts are built from result data (which holds no keys)
    and are additionally masked against the secret store as a backstop.
  * Optional redaction pseudonymises hosts / IPs / emails before sending.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict

from .db import DB, now
from .findings import open_hosts
from .redaction import AI_INPUT, for_scan
from . import reports as reports_mod
from .secrets_store import SecretStore, mask

LOCAL_KINDS = {"ollama", "lmstudio", "openai_compat"}
HOSTED_KINDS = {"anthropic", "openai", "gemini"}
FEATURES = ("board_narrative", "appendix", "triage_hints")
GEN_TIMEOUT = 180


class AIError(ValueError):
    pass


# --------------------------------------------------------------- provider store
def list_providers(db: DB) -> list[dict]:
    return [dict(r) for r in db.all(
        "SELECT id, kind, label, base_url, secret_name, is_local, enabled FROM ai_providers ORDER BY label")]


def get_provider(db: DB, pid: str) -> dict | None:
    r = db.one("SELECT id, kind, label, base_url, secret_name, is_local, enabled FROM ai_providers WHERE id = ?", pid)
    return dict(r) if r else None


def add_provider(db: DB, pid: str, kind: str, label: str, base_url: str, secret_name: str | None = None) -> None:
    if kind not in LOCAL_KINDS:
        raise AIError("this build supports local providers only (ollama, lmstudio, openai_compat)")
    validate_local_base_url(base_url)
    with db.tx():
        db.run("INSERT INTO ai_providers (id, kind, label, base_url, secret_name, is_local, enabled) "
               "VALUES (?, ?, ?, ?, ?, 1, 1)", pid, kind, label, base_url, secret_name)


def delete_provider(db: DB, pid: str) -> None:
    with db.tx():
        db.run("DELETE FROM ai_providers WHERE id = ?", pid)
        db.run("UPDATE ai_feature_models SET provider_id = NULL WHERE provider_id = ?", pid)


_UNSET = object()


def update_provider(db: DB, pid: str, *, base_url: str | None = None, label: str | None = None,
                    kind: str | None = None, secret_name=_UNSET) -> None:
    """Patch an existing provider in place (used by the simple settings form)."""
    sets, args = [], []
    if base_url is not None:
        validate_local_base_url(base_url)
        sets.append("base_url = ?"); args.append(base_url)
    if label is not None:
        sets.append("label = ?"); args.append(label)
    if kind is not None:
        if kind not in LOCAL_KINDS:
            raise AIError("this build supports local providers only (ollama, lmstudio, openai_compat)")
        sets.append("kind = ?"); args.append(kind)
    if secret_name is not _UNSET:
        sets.append("secret_name = ?"); args.append(secret_name)
    if not sets:
        return
    args.append(pid)
    with db.tx():
        db.run(f"UPDATE ai_providers SET {', '.join(sets)} WHERE id = ?", *args)


# ------------------------------------------------------- auto-run after a scan
AUTORUN_KEY = "ai_autorun"


def get_autorun(db: DB) -> bool:
    return bool(db.get_setting(AUTORUN_KEY, False))


def set_autorun(db: DB, on: bool) -> None:
    db.set_setting(AUTORUN_KEY, bool(on))


def autorun_scan(db: DB, sid: str, secrets: SecretStore, data_dir=None) -> list[tuple[str, bool, str]]:
    """Generate every assigned AI feature for a finished scan. Never raises — a model
    that is down or unconfigured must not break the scan. Outputs are NOT approved;
    a human still approves the board narrative before it can enter a report."""
    results: list[tuple[str, bool, str]] = []
    feats = get_features(db)
    for feature in FEATURES:
        a = feats.get(feature, {})
        pid, model = a.get("provider_id"), a.get("model")
        if not pid or not model:
            continue
        prov = get_provider(db, pid)
        if not prov:
            continue
        try:
            content = generate(db, sid, feature, prov, model, secrets, data_dir=data_dir, redact=False)
            save_output(db, sid, feature, content, pid, model, False)
            results.append((feature, True, ""))
        except Exception as e:  # noqa: BLE001 - deliberately swallow; report per-feature
            results.append((feature, False, str(e)))
    return results


# ---------------------------------------------------- per-finding risk explainer

SYSTEM_FINDING = (
    "You are a security analyst explaining ONE external attack-surface finding to the engineers who will "
    "fix it. Use ONLY the facts given — never invent hosts, CVEs, versions or details. The facts include "
    "the finding's existing what/why summary, its already-written remediation guidance, the mapped "
    "reference frameworks (NIST / CWE / OWASP / CISA / KEV / EPSS) and every affected host. BUILD ON that "
    "material: tailor it to the specific affected host(s) and do NOT contradict it or merely repeat it "
    "verbatim; you may cite the mapped frameworks by name. In 2-4 short sentences of plain English, "
    "explain what the issue is, why it matters here, and the concrete impact. Then, on a final line "
    "beginning 'Fix first: ', give a one-line priority verdict — how urgently to act and why, taking "
    "account of the severity, the number of affected hosts and any known-exploited (KEV) or EPSS signal, "
    "and point to the existing remediation. No headings, no bullet lists, no markdown. This is advisory "
    "and a human will review it.")


def resolve_assigned(db: DB):
    """The provider+model to use for ad-hoc generation (per-finding explainer): the first feature that
    has one assigned. The simple settings form assigns every feature to one model, so this 'just works'."""
    feats = get_features(db)
    for f in FEATURES:
        a = feats.get(f, {})
        pid, model = a.get("provider_id"), a.get("model")
        if pid and model:
            prov = get_provider(db, pid)
            if prov:
                return prov, model
    return None


def _finding_input(db: DB, sid: str, fid: int) -> str:
    from .scan_view import ScanView, affected_hosts, member_facts     # local import: avoids any import cycle
    view = ScanView.load(db, sid)
    found = view.issue_of(fid) if view else None
    if not found:
        raise AIError("finding not found")
    r, members = found
    from . import report_refs as refs

    title, area, tool, group = r["title"], r["area"], r["source_tool"], r["group"]
    facts = member_facts(members)
    hosts, cves, kev, epss = sorted(affected_hosts(members)), facts["cves"], facts["kev"], facts["epss"]
    guide = refs.guidance_for(group, area, tool)
    references = refs.finding_references(guide, cves=cves, kev=kev, epss=epss)

    lines = [f"Finding: {group}", f"Severity: {r['severity']}", f"Category: {area}", f"Detected by: {tool}"]
    if hosts:
        lines.append(f"Affected hosts ({len(hosts)}): " + ", ".join(hosts[:12]) + (" …" if len(hosts) > 12 else ""))
    else:
        lines.append("Affected host: (domain-wide)")
    if cves:
        lines.append("CVEs: " + ", ".join(cves))
    if kev:
        lines.append("On CISA KEV — known to be exploited in the wild.")
    if epss:
        lines.append("Elevated EPSS — statistically likely to be exploited.")
    if guide.get("what"):
        lines.append("Existing summary (what this is): " + guide["what"])
    if guide.get("why"):
        lines.append("Existing summary (why it matters): " + guide["why"])
    if guide.get("fix"):
        lines.append("Existing remediation guidance: " + guide["fix"])
    if references:
        names = ", ".join(x["label"] for x in references[:8] if x.get("label"))
        if names:
            lines.append("Mapped references: " + names)
    ev = (r["evidence_ref"] or "").strip()
    if ev and ev != title:
        lines.append("Evidence sample: " + ev[:200])
    return "\n".join(lines)


def explain_finding(db: DB, sid: str, fid: int, provider: dict, model: str, secrets: SecretStore) -> str:
    user = _finding_input(db, sid, fid)
    return chat(provider, secrets, model, SYSTEM_FINDING, user, max_tokens=500)


# ---------------------------------------------------- ticket remediation steps (#169)

SYSTEM_TICKET = (
    "You are a security engineer writing the remediation plan for ONE host's external attack-surface ticket. "
    "Use ONLY the facts given: never invent hosts, CVEs, versions or products. Each issue comes with built-in "
    "remediation guidance; BUILD ON it, making the steps specific to this host (its technology, open ports, exposure "
    "and the attack paths through it) and ordering them by risk, highest first. Output 3 to 8 steps, one per line, "
    "each starting with its number and a full stop ('1. '). No headings, no other text, no markdown. This is "
    "advisory and a human will review it before it is sent.")
TICKET_AI_HEADING = "### Suggested by AI (advisory: review before sending)"


def _ticket_input(db: DB, sid: str, host: str) -> str:
    from .scan_view import build_ticket_context     # local import: avoids any import cycle
    ctx = build_ticket_context(db, sid, host)
    a, t = ctx["asset"] or {}, ctx["triage"]
    lines = [f"Host: {host}", f"Business criticality: {t.get('criticality') or 'standard'}"]
    if a:
        lines.append("Exposure: " + ", ".join(x for x in (
            "live" if a.get("is_live") else "not live", a.get("web_url") or "",
            "ports " + ", ".join(str(p.get("port", p) if isinstance(p, dict) else p) for p in a.get("ports") or []) if a.get("ports") else "",
            "technology " + ", ".join(a.get("tech") or [])[:300] if a.get("tech") else "") if x))
    for i, f in enumerate(ctx["issues"][:15], 1):
        sig = ", ".join(x for x in ("CISA KEV" if f["kev"] else "", ", ".join(f["cves"][:5])) if x)
        lines.append(f"Issue {i}: {f['title']} (severity {f['severity']}, risk {f['risk']}{'; ' + sig if sig else ''})")
        if f["guidance"].get("fix"):
            lines.append(f"  Built-in guidance: {f['guidance']['fix']}")
    for p in ctx["paths"][:5]:
        lines.append(f"Attack path: {p['title']} ({p['category']}). Recommendation: {p['recommendation']}")
    return "\n".join(lines)


def suggest_ticket_steps(db: DB, sid: str, host: str, provider: dict, model: str, secrets: SecretStore) -> str:
    """Numbered remediation steps for a host's ticket, as a Markdown block under an advisory heading. The model's
    words are escaped like any scan value: it read scan data, so it can't be trusted to add links or @mentions."""
    from .tickets.compose import esc
    raw = chat(provider, secrets, model, SYSTEM_TICKET, _ticket_input(db, sid, host), max_tokens=700)
    steps = [m.group(1) for m in (re.match(r"^\s*\d+[.)]\s+(.+)$", line) for line in raw.splitlines()) if m]
    if not steps:
        raise AIError("the model didn't return numbered steps; try again or write them yourself")
    return "\n".join([TICKET_AI_HEADING, ""] + [f"{i}. {esc(s)}" for i, s in enumerate(steps[:10], 1)])


def save_finding_ai(db: DB, sid: str, fid: int, content: str, provider_id: str | None, model: str | None) -> None:
    with db.tx():
        db.run("INSERT INTO ai_findings (scan_id, finding_id, content, provider_id, model, created_at) "
               "VALUES (?, ?, ?, ?, ?, ?) "
               "ON CONFLICT(scan_id, finding_id) DO UPDATE SET content = excluded.content, "
               "provider_id = excluded.provider_id, model = excluded.model, created_at = excluded.created_at",
               sid, fid, content, provider_id, model, now())


def get_finding_ai(db: DB, sid: str, fid: int) -> dict | None:
    r = db.one("SELECT content, provider_id, model, created_at FROM ai_findings WHERE scan_id = ? AND finding_id = ?", sid, fid)
    return dict(r) if r else None


def get_features(db: DB) -> dict:
    rows = {r["feature"]: dict(r) for r in db.all("SELECT feature, provider_id, model FROM ai_feature_models")}
    return {f: rows.get(f, {"feature": f, "provider_id": None, "model": None}) for f in FEATURES}


def set_feature(db: DB, feature: str, provider_id: str | None, model: str | None) -> None:
    if feature not in FEATURES:
        raise AIError(f"unknown feature {feature!r}")
    with db.tx():
        db.run("INSERT INTO ai_feature_models (feature, provider_id, model) VALUES (?, ?, ?) "
               "ON CONFLICT(feature) DO UPDATE SET provider_id = excluded.provider_id, model = excluded.model",
               feature, provider_id, model)


# ------------------------------------------------------------------ host safety
def _host_is_local(host: str) -> bool:
    host = (host or "").strip().lower()
    if not host:
        return False
    if host == "localhost" or host == "host.docker.internal" or host.endswith((".local", ".internal")):
        return True
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        pass
    try:
        addrs = {i[4][0] for i in socket.getaddrinfo(host, None)}
    except OSError:
        return False
    if not addrs:
        return False
    for a in addrs:
        try:
            if ipaddress.ip_address(a).is_global:
                return False
        except ValueError:
            return False
    return True


def validate_local_base_url(base_url: str) -> None:
    parts = urllib.parse.urlsplit((base_url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise AIError("provider base_url must be an http(s) URL")
    if not _host_is_local(parts.hostname):
        raise AIError("local providers only: base_url must point to a loopback or private host "
                      "(e.g. http://host.docker.internal:11434 for Ollama, http://host.docker.internal:1234 for LM Studio)")


# --------------------------------------------------------------------- client
def chat(provider: dict, secrets: SecretStore, model: str, system: str, user: str,
         *, timeout: int = GEN_TIMEOUT, max_tokens: int = 1400) -> str:
    """One read-only chat completion against a local OpenAI-compatible endpoint."""
    if provider.get("kind") not in LOCAL_KINDS:
        raise AIError(f"provider kind {provider.get('kind')!r} is not supported in this build (local only)")
    base = (provider["base_url"] or "").rstrip("/")
    validate_local_base_url(base)
    url = base + "/v1/chat/completions"

    secret_values = secrets.all_values()
    system = mask(system, secret_values)
    user = mask(user, secret_values)

    headers = {"Content-Type": "application/json"}
    key = secrets.get(provider["secret_name"]) if provider.get("secret_name") else None
    if key:
        headers["Authorization"] = f"Bearer {key}"
    body = {
        "model": model,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "stream": False, "temperature": 0.2, "max_tokens": max_tokens,
    }
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
    try:
        # Deliberately NOT the public-only SSRF opener: a local model lives on a private host,
        # and the destination is operator-configured, not derived from scan content.
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (local, operator-configured)
            payload = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        # The model answered, but rejected the request. Its body carries the real
        # reason (LM Studio/Ollama most often: no model loaded, or a model-name
        # mismatch). Surface it instead of the bare "Bad Request" reason phrase.
        detail = ""
        try:
            raw = e.read().decode("utf-8", "replace")
            doc = json.loads(raw)
            err = doc.get("error")
            detail = (err.get("message") if isinstance(err, dict) else err) or doc.get("message") or raw
        except Exception:
            detail = ""
        detail = mask((detail or "").strip(), secret_values)
        msg = f"the AI provider at {base} returned HTTP {e.code} {e.reason}"
        if detail:
            msg += f": {detail[:300]}"
        if e.code in (400, 404) and (not detail or "model" in detail.lower()):
            msg += (f" (check that a model is loaded in the provider and that its id "
                    f"matches {model!r})")
        raise AIError(msg) from e
    except urllib.error.URLError as e:
        raise AIError(f"could not reach the AI provider at {base}: {getattr(e, 'reason', e)}") from e
    except (ValueError, OSError) as e:
        raise AIError(f"AI provider error: {e}") from None
    try:
        choice = payload["choices"][0]
        msg = choice.get("message") or {}
        content = msg.get("content")
        if isinstance(content, list):  # some servers return content as parts
            content = "".join(part.get("text", "") for part in content if isinstance(part, dict))
        content = (content or "").strip()
        if not content:
            # Reasoning models (e.g. Gemma via LM Studio) stream their prose into a
            # separate reasoning channel and leave "content" empty. Fall back to it.
            rc = msg.get("reasoning_content") or msg.get("reasoning") or ""
            content = str(rc).strip()
    except (KeyError, IndexError, TypeError) as e:
        raise AIError("unexpected response from the AI provider") from e
    if not content:
        reason = ""
        try:
            reason = payload["choices"][0].get("finish_reason") or ""
        except Exception:
            reason = ""
        hint = (" (the model ran out of output tokens before replying — raise the limit, or "
                "use a non-reasoning instruct model)" if reason == "length"
                else " (the model returned nothing — it may have declined the prompt; try a "
                     "different local model)")
        raise AIError(f"the AI provider returned an empty response{hint}")
    return content


def test_provider(provider: dict, secrets: SecretStore, model: str) -> dict:
    # Enough room that models which emit a little preamble still return text.
    out = chat(provider, secrets, model, "You are a connectivity check.",
               "Reply with the single word: OK", max_tokens=512, timeout=30)
    return {"ok": True, "sample": out[:120]}


def list_models(provider: dict, secrets: SecretStore) -> list[str]:
    """Ask a local OpenAI-compatible server which models it has loaded (GET /v1/models)."""
    base = (provider.get("base_url") or "").rstrip("/")
    validate_local_base_url(base)
    headers = {}
    key = secrets.get(provider["secret_name"]) if provider.get("secret_name") else None
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(base + "/v1/models", headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:  # noqa: S310 (local, operator-configured)
            payload = json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        raise AIError(f"the AI provider at {base} returned HTTP {e.code} {e.reason} for /v1/models") from e
    except urllib.error.URLError as e:
        raise AIError(f"could not reach the AI provider at {base}: {getattr(e, 'reason', e)}") from e
    except (ValueError, OSError) as e:
        raise AIError(f"AI provider error: {e}") from None
    data = payload.get("data") if isinstance(payload, dict) else None
    out: list[str] = []
    if isinstance(data, list):
        for m in data:
            mid = m.get("id") if isinstance(m, dict) else None
            if mid:
                out.append(str(mid))
    return out


# ---------------------------------------------------------------- prompt builders
SYSTEM = {
    "board_narrative": (
        "You are a security analyst writing a short executive summary of an external attack-surface scan "
        "for a board / leadership audience. Use ONLY the facts given below — never invent hosts, IPs, CVEs, "
        "counts or vendors, and never contradict the numbers. Be concrete and businesslike. Write 2-3 short "
        "paragraphs, no headings and no bullet lists, and end with the single most important action. Name the "
        "specific affected hosts and CVE IDs where the facts include them, written exactly as given. This is "
        "advisory and a human will review it before use."),
    "appendix": (
        "You are a security engineer writing a technical appendix for an external attack-surface scan, for the "
        "engineers who will remediate. Use ONLY the facts given — never invent findings, hosts or CVEs. Group by "
        "theme, reference the findings provided, and give practical, specific remediation. For every item, name "
        "the exact affected host(s) and any CVE IDs from the facts, written exactly as given. Use short Markdown "
        "sections. This is advisory and a human will review it."),
    "triage_hints": (
        "You help triage unknown internet-facing hosts from an external scan. For EACH host listed, suggest the "
        "most likely classification and a one-line reason, using ONLY the evidence provided — never invent "
        "evidence. Classification must be exactly one of: ours_unrecorded, third_party_ours, should_not_exist. "
        "Output STRICT JSON only: an array of objects {\"host\":..., \"suggestion\":..., \"reason\":...}. "
        "No text outside the JSON array."),
}


def _board_input(d: dict) -> str:
    ov = d["overview"]
    psum = d["paths"]["summary"]
    sev = ov.get("severity", {})
    v = ov.get("values", {})
    lines = [f"Target: {d['scan']['root_domain']}",
             f"Overall rating (RAG): {str(ov.get('rag', '')).upper()}",
             "Reasons for the rating:"]
    for r in ov.get("reasons", [])[:10]:
        lines.append(f"  - [{r.get('level')}] {r.get('text')}")
    lines.append("Top risks:")
    for t in ov.get("top_risks", [])[:8]:
        lines.append(f"  - [{t.get('severity')}] {t.get('title')} ({t.get('area', '')})")
    lines.append(f"Finding counts: critical {sev.get('critical', 0)}, high {sev.get('high', 0)}, "
                 f"medium {sev.get('medium', 0)}, low {sev.get('low', 0)}.")
    lines.append(f"Hosts in scope: {v.get('hosts_in_scope', 0)}; unknown/untriaged: {v.get('unknown_hosts', 0)}; "
                 f"KEV CVEs (verify): {v.get('kev_cves', 0)}; AI-agent/MCP surface: {v.get('agent_surface', 0)}.")
    lines.append(f"Attack paths modelled: {psum.get('total', 0)} ({psum.get('agent_related', 0)} agent-related).")
    counts: dict[str, int] = {}
    for f in d["findings"]:
        if f["severity"] in ("critical", "high", "medium"):
            for h in open_hosts(f):
                counts[h] = counts.get(h, 0) + 1
    if counts:
        top = sorted(counts.items(), key=lambda kv: -kv[1])[:6]
        lines.append("Most-affected hosts: " + ", ".join(f"{h} ({n})" for h, n in top))
    return "\n".join(lines)


def _appendix_input(d: dict) -> str:
    by = defaultdict(list)
    for f in d["findings"]:
        if f["severity"] in ("critical", "high", "medium"):
            by[f["area"]].append(f)
    lines = [f"Target: {d['scan']['root_domain']}", "Material findings by area:"]
    for area in sorted(by):
        lines.append(f"[{area}] ({len(by[area])} findings)")
        for f in by[area][:8]:
            lines.append(f"  - [{f['severity']}] {f['title']} ({f.get('host') or '-'}; {f['source_tool']})")
    lines.append("Modelled attack paths:")
    for p in d["paths"]["paths"][:12]:
        lines.append(f"  - [{p['severity']}] {p['title']} ({p['category']}, {p['likelihood']})")
    return "\n".join(lines)


def _triage_input(db: DB, sid: str) -> str:
    rows = db.all("SELECT host, is_live, http_status, tech, cdn, third_party, ports "
                  "FROM assets WHERE scan_id = ? AND in_cmdb = 0 ORDER BY is_live DESC, host", sid)
    out = []
    for a in rows[:40]:
        ev = ["live" if a["is_live"] else "not live"]
        if a["http_status"]:
            ev.append(f"HTTP {a['http_status']}")
        try:
            tech = json.loads(a["tech"]) if a["tech"] else []
        except (ValueError, TypeError):
            tech = []
        if tech:
            ev.append("tech: " + ", ".join(str(t) for t in tech[:5]))
        try:
            ports = json.loads(a["ports"]) if a["ports"] else []
        except (ValueError, TypeError):
            ports = []
        if ports:
            ev.append("ports: " + ", ".join(str(p) for p in ports[:8]))
        if a["cdn"]:
            ev.append("behind CDN")
        if a["third_party"]:
            ev.append("third-party infrastructure")
        out.append(f"- {a['host']}: {'; '.join(ev)}")
    if not out:
        return "No unknown (not-in-CMDB) hosts to triage."
    return "Unknown (not-in-CMDB) hosts and their evidence:\n" + "\n".join(out)


def build_input(db: DB, sid: str, feature: str, d: dict) -> str:
    if feature == "triage_hints":
        return _triage_input(db, sid)
    if feature == "appendix":
        return _appendix_input(d)
    return _board_input(d)


def generate(db: DB, sid: str, feature: str, provider: dict, model: str, secrets: SecretStore,
             *, data_dir=None, redact: bool = False) -> str:
    if feature not in FEATURES:
        raise AIError(f"unknown feature {feature!r}")
    d = reports_mod.collect(db, sid, data_dir=data_dir)
    user = build_input(db, sid, feature, d)
    R = for_scan(AI_INPUT if redact else None, d)
    user = R.document(user)
    max_tokens = 2500 if feature == "board_narrative" else 3000
    # the model only ever sees pseudonyms; its answer is stored with the real names put back
    return R.restore(chat(provider, secrets, model, SYSTEM[feature], user, max_tokens=max_tokens))


# ---------------------------------------------------------------- stored outputs
def save_output(db: DB, sid: str, feature: str, content: str, provider_id: str | None,
                model: str | None, redacted: bool) -> None:
    with db.tx():
        db.run("INSERT INTO ai_outputs (scan_id, feature, content, provider_id, model, redacted, approved, created_at) "
               "VALUES (?, ?, ?, ?, ?, ?, 0, ?) "
               "ON CONFLICT(scan_id, feature) DO UPDATE SET content = excluded.content, "
               "provider_id = excluded.provider_id, model = excluded.model, redacted = excluded.redacted, "
               "approved = 0, created_at = excluded.created_at",
               sid, feature, content, provider_id, model, 1 if redacted else 0, now())


def list_outputs(db: DB, sid: str) -> list[dict]:
    return [dict(r) for r in db.all(
        "SELECT feature, content, provider_id, model, redacted, approved, created_at "
        "FROM ai_outputs WHERE scan_id = ? ORDER BY feature", sid)]


def get_output(db: DB, sid: str, feature: str) -> dict | None:
    r = db.one("SELECT feature, content, provider_id, model, redacted, approved, created_at "
               "FROM ai_outputs WHERE scan_id = ? AND feature = ?", sid, feature)
    return dict(r) if r else None


def approve_output(db: DB, sid: str, feature: str, approved: bool = True) -> None:
    with db.tx():
        db.run("UPDATE ai_outputs SET approved = ? WHERE scan_id = ? AND feature = ?",
               1 if approved else 0, sid, feature)
