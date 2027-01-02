// The Findings tab (Risk): findings grouped into issues, with filters and per-host status.
import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError, Finding, FindingsResponse, Issue as ScanIssue, NavLink } from "../../api";
import { toolLabel } from "../../stages";
import { invalidateScan, refreshScan, useScan } from "../../scanData";
import { fmtHosts, hostsOf, matchesStatus, openHostsOf, overdueText } from "../../transforms";
import { Chip, Button, Empty, fmtDate, LoadError, SortTh, useToast } from "../../components/ui";
import { Sort, sortRows } from "../../tableSort";
import { DismissForm, FpReasonText } from "./DismissForm";
import { WorkChips } from "./WorkState";
import { Dot, Glance, SEV_COLOR, sevSegs } from "../../components/Glance";
import { AREA_LABEL, EmailPostureCard, Evidence, FactChips, HostProgress, NotCheckedNote, NoteBox, REGRESSION_TIP, RiskChip, SEVS, SEV_TONE, STATUS_LABEL, TAG_LABEL, agePhrase, isClosed, useUrlFilter } from "./shared";

type Group = { key: string; title: string; severity: string; area: string; tool: string; items: Finding[] };

export function FindingsTab(props: { scanId: string; initial: Record<string, string | boolean>; onOpen: (id: number, sibs?: number[], view?: "triage") => void; go: (l: NavLink) => void }) {
  const [all, setAll] = useState<Finding[] | null>(null);
  const [issues, setIssues] = useState<Map<string, ScanIssue>>(new Map());
  const [hostSort, setHostSort] = useState<Sort<"host" | "risk"> | null>(null); // the order of hosts inside each issue (#109)
  // a finding opens on its own page (the list's issues are its previous / next)
  const init = props.initial;
  const [q, setQ] = useUrlFilter("q", typeof init.q === "string" ? init.q : "");
  const [area, setArea] = useUrlFilter("area", typeof init.area === "string" ? init.area : "");
  // the severity chips, in the URL as "critical,high" (the form a dashboard link already uses)
  const [sevParam, setSevParam] = useUrlFilter("severity", typeof init.severity === "string" ? init.severity : "");
  const sev = useMemo(() => new Set(sevParam ? sevParam.split(",") : []), [sevParam]);
  const setSev = (n: Set<string>) => setSevParam(SEVS.filter((s) => n.has(s)).join(","));
  const [tool, setTool] = useUrlFilter("tool", typeof init.tool === "string" ? init.tool : "");
  // what a tag or issue means is decided by the server; this tab only matches it
  const [tag, setTag] = useState(typeof init.tag === "string" ? init.tag : "");
  const [issueKey, setIssueKey] = useState(typeof init.issue === "string" ? init.issue : "");
  const [conf] = useState(typeof init.confidence === "string" ? init.confidence : "");
  const [attack, setAttack] = useState(typeof init.attack === "string" ? init.attack : "");
  // "open" is the default, so it stays out of the URL
  const [statusParam, setStatusParam] = useUrlFilter("status", typeof init.status === "string" ? init.status : "");
  const status = statusParam || "open";
  const setStatus = (v: string) => setStatusParam(v === "open" ? "" : v);
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [dismiss, setDismiss] = useState<{ at: string; items: Finding[] } | null>(null); // the findings the false-positive form is open for, and where
  const summary = useRef<HTMLParagraphElement>(null);
  const toast = useToast();
  // the shared scan cache, so a change made elsewhere (a host resolved in the drawer, #139) refreshes this list too
  const shared = useScan<FindingsResponse>(props.scanId, "/findings");
  const err = shared.error;
  useEffect(() => {
    if (!shared.data) return;
    setAll(shared.data.findings);
    setIssues(new Map((shared.data.issues ?? []).map((i) => [i.key, i])));
  }, [shared.data]);
  const load = useCallback(async () => refreshScan(props.scanId, ["/findings"]), [props.scanId]);

  const groups = useMemo(() => {
    if (!all) return [];
    const ql = q.trim().toLowerCase();
    const items = all.filter(
      (f) =>
        (!area || f.area === area) &&
        (!sev.size || sev.has(f.severity)) &&
        (!tool || f.source_tool === tool) &&
        (!tag || (f.tags ?? []).includes(tag)) &&
        (!issueKey || f.issue === issueKey) &&
        matchesStatus(f, status) &&
        (!conf || f.version_confidence === conf) &&
        (!attack || (f.attack ?? []).includes(attack)) &&
        (!ql || f.title.toLowerCase().includes(ql) || hostsOf(f).some((h) => h.toLowerCase().includes(ql)))
    );
    // one row per issue, at the issue's severity as the server grouped it (false-positive-only issues
    // aren't issues server-side, so those rows keep their findings' own severity)
    const m = new Map<string, Group>();
    for (const f of items) {
      const k = f.issue ?? `${f.area}|${f.group}`;
      if (!m.has(k)) m.set(k, { key: k, title: f.group, severity: issues.get(k)?.severity ?? f.severity, area: f.area, tool: f.source_tool, items: [] });
      m.get(k)!.items.push(f);
    }
    return [...m.values()].sort((a, b) => SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity) || b.items.length - a.items.length);
  }, [all, issues, q, area, sev, tool, tag, issueKey, status, conf, attack]);

  const openDetail = (id: number, view?: "triage") => props.onOpen(id, groups.map((g) => g.items[0].id), view);

  if (!all) return err ? <LoadError what="the findings" error={err} onRetry={load} /> : <Empty>Loading…</Empty>;
  const areas = [...new Set(all.map((f) => f.area))];
  const tools = [...new Set(all.map((f) => f.source_tool))];
  const total = groups.reduce((n, g) => n + g.items.length, 0);

  const patch = async (ids: number[], body: { status?: string; note?: string }) => {
    try {
      await api(`/api/scans/${props.scanId}/findings`, { method: "PATCH", json: { ids, ...body } });
      invalidateScan(props.scanId); // status changes move counts, issues and paths on every tab
      setAll((cur) => cur!.map((f) => (ids.includes(f.id) ? { ...f, ...(body.status ? { status: body.status as Finding["status"] } : {}), ...(body.note !== undefined ? { note: body.note || null } : {}) } : f)));
      if (body.status) load().catch(() => undefined); // a false positive can change an issue's worst severity
      toast(body.status ? `${ids.length} finding${ids.length === 1 ? "" : "s"} marked ${STATUS_LABEL[body.status].toLowerCase()}` : "Note saved", "good");
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't save", "bad");
      return false;
    }
  };

  const dismissForm = (at: string) => dismiss?.at === at && (
    <DismissForm key={at} scanId={props.scanId} items={dismiss.items} after={summary} onOpen={(id) => openDetail(id)} onClose={() => setDismiss(null)} />
  );

  const live = all.filter((f) => !isClosed(f)), flip = (s: string) => { const n = new Set(sev); if (!n.delete(s)) n.add(s); setSev(n); };
  return (
    <div className="stack">
      <Glance bare name="Open findings by severity" segs={sevSegs((s) => live.filter((f) => f.severity === s).length)} on={(s) => sev.has(s)} onPick={(s) => { flip(s); setStatus("open"); }}>
        <b>{live.length}</b> open finding{live.length === 1 ? "" : "s"}, {live.filter((f) => f.severity === "critical" || f.severity === "high").length} of them critical or high.
      </Glance>
      <div className="toolbar wrap">
        <input className="search" aria-label="Search findings" placeholder="Search title or host…" value={q} onChange={(e) => setQ(e.target.value)} />
        <span className="chips">
          {SEVS.map((s) => (
            <button
              key={s}
              className={`chip sev-${s} ${sev.has(s) ? "on" : ""}`}
              aria-pressed={sev.has(s)}
              onClick={() => flip(s)}
            >
              <Dot color={SEV_COLOR[s]} />{s} <span className="chip-n">{live.filter((f) => f.severity === s).length}</span>
            </button>
          ))}
        </span>
        {attack && <button className="chip on" onClick={() => setAttack("")} title="Clear ATT&CK technique filter">ATT&CK {attack} ✕</button>}
        {tag && <button className="chip on" onClick={() => setTag("")} title="Clear filter">{TAG_LABEL[tag] ?? tag.replace(/_/g, " ")} ✕</button>}
        {!tag && all.some((f) => f.regression && !isClosed(f)) && (
          <button className="chip" onClick={() => setTag("regression")} title={REGRESSION_TIP}>
            Regressions <span className="chip-n">{all.filter((f) => f.regression && !isClosed(f)).length}</span>
          </button>
        )}
        {issueKey && <button className="chip on" onClick={() => setIssueKey("")} title="Clear filter">{issues.get(issueKey)?.title ?? "One issue"} ✕</button>}
        <select value={area} onChange={(e) => setArea(e.target.value)} aria-label="Area">
          <option value="">All areas</option>
          {areas.map((a) => (
            <option key={a} value={a}>
              {AREA_LABEL[a] ?? a}
            </option>
          ))}
        </select>
        {/* keyed on the labels: Chromium keeps a select's first measured width, so remount when the stage registry renames them */}
        <select key={tools.map((t) => toolLabel(t)).join("|")} value={tool} onChange={(e) => setTool(e.target.value)} aria-label="Source">
          <option value="">All sources</option>
          {tools.map((t) => (
            <option key={t} value={t}>
              {toolLabel(t)}
            </option>
          ))}
        </select>
        <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
          <option value="open">Open (not false positive or resolved)</option>
          <option value="open-ticket">Open, with a ticket</option>
          <option value="open-no-ticket">Open, no ticket on any host</option>
          <option value="observation">Observation</option>
          <option value="verified">Verified</option>
          <option value="false_positive">False positive</option>
          <option value="resolved">Resolved</option>
          <option value="resolved-ticket">Resolved by ticket</option>
          <option value="resolved-hand">Resolved by hand</option>
          <option value="all">All statuses</option>
        </select>
        {(q || area || sev.size || tool || tag || issueKey || status !== "open") && (
          <button
            className="linklike small"
            onClick={() => {
              setQ("");
              setArea("");
              setSev(new Set());
              setTool("");
              setTag("");
              setIssueKey("");
              setStatus("open");
            }}
          >
            Clear filters
          </button>
        )}
      </div>
      <p className="muted small" ref={summary} tabIndex={-1}>
        {groups.length} issue{groups.length === 1 ? "" : "s"} ({total} finding{total === 1 ? "" : "s"}). Set a status on a whole issue or on single hosts; false
        positives and resolved findings drop out of the RAG and the counts.
      </p>
      {err !== undefined && <LoadError compact what="the latest findings" error={err} onRetry={load} />}
      <NotCheckedNote scanId={props.scanId} go={props.go} />
      <div className="fgroups">
        {groups.map((g) => {
          const isOpen = open.has(g.key);
          const ids = g.items.map((f) => f.id);
          const st = g.items.reduce<Record<string, number>>((m, f) => ({ ...m, [f.status]: (m[f.status] ?? 0) + 1 }), {});
          return (
            <div key={g.key} className={`fgroup ${isOpen ? "open" : ""}`}>
              {/* the title's button covers the whole row, so a stage chip can be its own control beside it (#242) */}
              <div className="fgroup-head fissue-head">
                <Chip tone={SEV_TONE[g.severity]}>{g.severity}</Chip>
                <button
                  type="button"
                  className="fgroup-toggle fgroup-title"
                  aria-expanded={isOpen}
                  onClick={() => {
                    const n = new Set(open);
                    if (n.has(g.key)) n.delete(g.key);
                    else n.add(g.key);
                    setOpen(n);
                  }}
                >
                  {g.title}
                </button>
                <span className="fgroup-facts">
                  <span className="muted small">
                    {g.items.length === 1 ? fmtHosts(openHostsOf(g.items[0])) : `${g.items.length} hosts`} · {AREA_LABEL[g.area] ?? g.area} · {toolLabel(g.tool)}
                  </span>
                  <WorkChips work={issues.get(g.key)?.work} onStage={() => openDetail(g.items[0].id, "triage")} />
                  <span className="small nowrap fstatus">
                    {Object.entries(st)
                      .map(([k, n]) => `${n} ${STATUS_LABEL[k].toLowerCase()}`)
                      .join(" · ")}
                  </span>
                </span>
                <span className="chev" aria-hidden="true">{isOpen ? "▾" : "▸"}</span>
              </div>
              {isOpen && (
                <div className="fgroup-body">
                  <div className="inline wrap">
                    <Button small onClick={() => openDetail(g.items[0].id)}>Open finding ›</Button>
                    <span className="small muted">Mark all {g.items.length}:</span>
                    {(["verified", "observation", "resolved", "false_positive"] as const).map((s) => (
                      <Button key={s} small kind={s === "false_positive" ? "ghost" : "secondary"} onClick={() => (s === "false_positive" ? setDismiss({ at: g.key, items: g.items }) : patch(ids, { status: s }))}>
                        {STATUS_LABEL[s]}{s === "false_positive" && "…"}
                      </Button>
                    ))}
                    <NoteBox initial={g.items.every((f) => f.note === g.items[0].note) ? g.items[0].note ?? "" : ""} placeholder="Note for all hosts in this issue" onSave={(n) => patch(ids, { note: n })} />
                  </div>
                  {dismissForm(g.key)}
                  <table className="table compact stack-sm">
                    <thead>
                      <tr>
                        <SortTh k="host" sort={hostSort} onSort={setHostSort}>Host</SortTh>
                        <SortTh k="risk" sort={hostSort} onSort={setHostSort} first="desc">Risk</SortTh>
                        <th>Why</th>
                        <th>Detail</th>
                        <th>Evidence</th>
                        <th>Status</th>
                        <th>Note</th>
                      </tr>
                    </thead>
                    <tbody>
                      {sortRows(g.items, hostSort, { host: (f) => fmtHosts(hostsOf(f)), risk: (f) => f.risk ?? 0 }).map((f) => (
                        <Fragment key={f.id}>
                        <tr>
                          <td data-label="Host" className="mono small" title={hostsOf(f).join("\n")}>{fmtHosts(hostsOf(f)) || "-"}</td>
                          <td data-label="Risk" className="risk-cell"><RiskChip score={f.risk} band={f.risk_band} reasons={f.risk_reasons} /></td>
                          <td data-label="Why" className="why-cell">{f.risk_reasons?.length ? f.risk_reasons.join(" · ") : <span className="muted">—</span>}</td>
                          <td data-label="Detail" className="small detail-cell">
                            {detailOf(f.title, g.title)}
                            <FactChips f={f} />
                            <HostProgress f={f} />
                            {f.first_seen && <div className="muted small" title="When this finding was first seen for the target">First seen {fmtDate(f.first_seen)} ({agePhrase(f.first_seen)})</div>}
                            {overdueText(f) && <span className="chip sev-critical" title="Open longer than the remediation SLA set in Settings">{overdueText(f)}</span>}
                            <button className="linklike small" style={{ display: "block", marginTop: 2 }} onClick={() => openDetail(f.id)}>
                              Details, references &amp; raw ›
                            </button>
                          </td>
                          <td data-label="Evidence" className="small mono">
                            <Evidence scanId={props.scanId} f={f} />
                          </td>
                          <td data-label="Status">
                            <select value={f.status} onChange={(e) => (e.target.value === "false_positive" ? setDismiss({ at: String(f.id), items: [f] }) : patch([f.id], { status: e.target.value }))} aria-label={`Status for ${f.host}`}>
                              {Object.entries(STATUS_LABEL).map(([k, v]) => (
                                <option key={k} value={k}>
                                  {v}
                                </option>
                              ))}
                            </select>
                            {f.status === "false_positive" && <div className="small muted"><FpReasonText scanId={props.scanId} reason={f.status_reason} /></div>}
                            {f.status === "resolved" && f.fixed_by === "ticket" && <span className="small muted" title="Resolved when the host's linked ticket closed; reopening the ticket puts it back"> by ticket</span>}
                            {f.status === "resolved" && f.fixed_by === "hand" && <span className="small muted" title="Marked resolved by a person"> by hand</span>}
                          </td>
                          <td data-label="Note">
                            <NoteBox initial={f.note ?? ""} placeholder="Add a note" onSave={(n) => patch([f.id], { note: n })} compact />
                          </td>
                        </tr>
                        {dismiss?.at === String(f.id) && <tr><td colSpan={7}>{dismissForm(String(f.id))}</td></tr>}
                        </Fragment>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          );
        })}
        {groups.length === 0 && <Empty>No findings match these filters.</Empty>}
      </div>
      <EmailPostureCard scanId={props.scanId} go={props.go} />
    </div>
  );
}

function detailOf(title: string, group: string): string {
  if (title === group) return "";
  const rest = title.startsWith(group) ? title.slice(group.length).replace(/^[\s.:]+/, "") : title;
  return rest.replace(/^\((\d+) instances\)$/, "$1 instances");
}
