// The Host decisions tab (Work, ?tab=triage): decide, assign and ticket unknown hosts.
import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError, AiOutput, TriageHost, WorkFix } from "../../api";
import { usePrefs } from "../../designs";
import { invalidateScan } from "../../scanData";
import { Chip, Button, Empty, LoadError, OutcomeChip, SortTh, useToast } from "../../components/ui";
import { Sort, sortRows } from "../../tableSort";
import { Glance, shade } from "../../components/Glance";
import { AiTriageHints } from "./AiCards";
import { TicketPanel, TicketState, ticketLabel } from "./TicketPanel";
import { matchesWork, missingIdentity, narrowFixes, priorityRank, priorityTone, urgentFirst, WORK_STAGES } from "../../transforms";
import { FixLens, Lens, LensSwitch, useLens } from "./FixLens";
import { HostWindow } from "./HostWindow";
import { SlaBar } from "./SlaBar";
import { TriageWorkflow, WfInput } from "./HostWorkflow";
import { WorkFilterBar } from "./WorkDashboard";
import { AssetStatus, CRIT_LABEL, HostEvidencePanel, NoteBox, OpenEntity, parseTriageHints, useUrlFilter } from "./shared";

/** Needs a decision: not decided yet, and not already known from the CMDB. */
const isUndecided = (h: TriageHost) => !h.decision && !h.in_cmdb;

function TicketField({ ticket, state }: { ticket: string; state: string | null | undefined }) {
  return (
    <div className="wf-field">
      <span className="wf-label">Ticket</span>
      <span className="wf-ticket-val">
        {ticket.startsWith("http")
          ? <a className="linklike mono" href={ticket} target="_blank" rel="noreferrer">{ticketLabel(ticket)}</a>
          : <span className="mono">{ticket}</span>}
        <TicketState state={state} />
      </span>
    </div>
  );
}

/** Stage 1 of the Work tab (#194): how many hosts have a status, an owner and a criticality. */
function IdentifyProgress({ hosts }: { hosts: TriageHost[] }) {
  const done = hosts.filter((h) => missingIdentity(h).length === 0).length;
  const pct = hosts.length ? Math.round((done / hosts.length) * 100) : 0;
  return (
    <div className="identify-progress" role="group" aria-label="Identification progress">
      <div className="ip-head"><b>{done} of {hosts.length}</b> hosts identified <span className="muted small">· status, owner and criticality set; then each opens a remediation brief</span></div>
      <div className="ip-bar" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label={`${pct}% identified`}><span style={{ width: `${pct}%` }} /></div>
    </div>
  );
}

const stageColor = (i: number) => (WORK_STAGES[i].id === "closed" ? "var(--good)" : shade(i));

/** The order of work (#205): how many hosts are at each step. A step is a filter; overdue is counted from the SLA clock. */
function StageStrip({ hosts, stage, onStage, lens, onLens, late, onLate }: { late: boolean; onLate: () => void; hosts: TriageHost[]; stage: string; onStage: (s: string) => void; lens: Lens; onLens: (l: Lens) => void }) {
  const n = (s: string) => hosts.filter((h) => h.work?.stage === s).length;
  const overdue = hosts.filter((h) => h.work?.sla?.overdue && h.work.stage !== "closed").length;
  return (
    <div className="stage-strip" role="group" aria-label="Order of work">
      <span className="stage-label" aria-hidden="true">Work</span>
      <LensSwitch lens={lens} onLens={onLens} />
      <button type="button" className={`chip ${stage === "all" ? "on" : ""}`} onClick={() => onStage("all")}>Any step <span className="chip-n">{hosts.length}</span></button>
      {WORK_STAGES.map((s, i) => (
        <button key={s.id} type="button" className={`chip ${stage === s.id ? "on" : ""}`} onClick={() => onStage(stage === s.id ? "all" : s.id)} title={s.next}>
          {s.id !== "closed" && s.id !== "waiting" ? `${i + 1} ` : ""}{s.label} <span className="chip-n">{n(s.id)}</span>
        </button>
      ))}
      {overdue > 0 && <button type="button" className="tag tag-bad stage-overdue" aria-pressed={late} title="Past the SLA for their priority" onClick={onLate}>{overdue} overdue</button>}
    </div>
  );
}

/** The Next step cell: where the host is in the order of work as a pill, what it asks, and a real button to open the brief (named "Brief anyway" until identified). With `onDecide`, the host window takes the place of the row's own fields. */
function NextStep({ h, onBrief, onIdentify, identifying, onDecide }: { h: TriageHost; onBrief: () => void; onIdentify: () => void; identifying: boolean; onDecide?: () => void }) {
  const missing = missingIdentity(h);
  const step = WORK_STAGES.find((s) => s.id === h.work?.stage);
  const label = missing.length ? "Brief anyway" : h.work?.stage === "escalate" ? "Escalate ›" : "Brief ›";
  return (
    <div className="next-step brief-link small">
      {step && <span className={`step-pill step-${step.id}`}>{step.id === "identify" || step.id === "owner" || step.id === "escalate" ? `${WORK_STAGES.indexOf(step) + 1} ` : ""}{step.label}</span>}
      <OutcomeChip outcome={h.work?.outcome} />
      {step && <div className="muted">{step.next}</div>}
      {missing.length > 0 && <div className="muted" title={`Needs ${missing.join(", ")}`}>Needs {missing.join(", ")}</div>}
      <div className="next-actions">
        <button type="button" className="btn btn-secondary btn-sm" onClick={onBrief}
          title={missing.length ? "Open the brief before it is identified" : "Open the remediation brief for this host"}>{label}</button>
        {onDecide
          ? <button type="button" className="btn btn-secondary btn-sm hw-decide" aria-haspopup="dialog" aria-label={`Decide… ${h.host}`} onClick={onDecide}>Decide…</button>
          : <button type="button" className="linklike" aria-expanded={identifying} onClick={onIdentify}>{identifying ? "Hide identify" : "Identify ▸"}</button>}
      </div>
    </div>
  );
}

/** Criticality, owner and team for any host, not only an Investigating one (that stays where it was). */
function IdentifyFields({ h, save }: { h: TriageHost; save: (hs: string[], body: { owner?: string; team?: string; criticality?: string }) => void }) {
  return (
    <div className="triage-wf identify-fields">
      <label className="wf-field">
        <span className="wf-label">Criticality</span>
        <select className="wf-input" value={h.criticality ?? ""} aria-label={`Criticality for ${h.host}`} onChange={(e) => e.target.value && save([h.host], { criticality: e.target.value })}>
          <option value="">Not set</option>
          <option value="crown_jewel">Crown jewel</option>
          <option value="standard">Standard</option>
          <option value="low">Low</option>
        </select>
      </label>
      <WfInput label="Owner" value={h.owner ?? ""} placeholder="name / email" onSave={(v) => save([h.host], { owner: v })} />
      <WfInput label="Team" value={h.team ?? ""} placeholder="team" onSave={(v) => save([h.host], { team: v })} />
      <span className="muted small">Asset status is the column to the right.</span>
    </div>
  );
}

export function TriageTab(props: { scanId: string; initial: Record<string, string | boolean>; onEntity: OpenEntity }) {
  const [hosts, setHosts] = useState<TriageHost[] | null>(null);
  const [decisions, setDecisions] = useState<Record<string, string>>({});
  const [show, setShow] = useUrlFilter("decision", typeof props.initial.decision === "string" ? props.initial.decision : "all");
  const [q, setQ] = useUrlFilter("q", typeof props.initial.q === "string" ? props.initial.q : "");
  const [liveOnly, setLiveOnly] = useState(false);
  const [hideCmdb, setHideCmdb] = useState(props.initial.hide_cmdb === true);   // with stage=identify, exactly the hosts the "unknown hosts" count holds
  const [stage, setStage] = useState<string>(typeof props.initial.stage === "string" ? props.initial.stage : "all");
  // set by a Work dashboard tile (#215): overdue, due within 3 days, or one owner ("none" = no owner)
  const [wf, setWf] = useState({ overdue: props.initial.overdue === true, due: props.initial.due === true, priority: typeof props.initial.priority === "string" ? props.initial.priority : "", owner: typeof props.initial.owner === "string" ? props.initial.owner : "" });
  const [lens, setLens] = useLens(["hide_cmdb", "stage", "overdue", "due", "priority", "owner"].some((k) => props.initial[k]) ? "host" : undefined);   // a link that counts hosts: By fix leaves out those with no findings
  const [fixes, setFixes] = useState<WorkFix[]>([]);
  const [sort, setSort] = useState<Sort<"host" | "issues" | "status" | "priority"> | null>(null); // null: most issues first (#109)
  const [ticketF, setTicketF] = useUrlFilter("ticket", typeof props.initial.ticket === "string" ? props.initial.ticket : "");   // "" any, or open / closed
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [ticketHost, setTicketHost] = useState<string | null>(null);   // the host whose ticket panel is open (#169)
  const work = usePrefs().work !== false;   // the new Work screens: a row shows the answers, and HostWindow changes them
  const [deciding, setDeciding] = useState<string | null>(null);
  const [bulk, setBulk] = useState("");
  const [pending, setPending] = useState<{ text: string; run: () => void } | null>(null);
  // one host needs no confirmation; several get "Set N hosts to …?" first
  const ask = (text: string, run: () => void) => (sel.size > 1 ? setPending({ text, run }) : run());
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [ident, setIdent] = useState<Set<string>>(new Set());   // rows whose identify fields (criticality, owner, team) are open (#194)
  const toast = useToast();
  const asked = useRef(0);      // only the newest answer counts: one asked for before a save can arrive after it
  const load = useCallback(
    () => {
      const n = ++asked.current;
      return api<{ hosts: TriageHost[]; decisions: Record<string, string>; fixes?: WorkFix[] }>(`/api/scans/${props.scanId}/triage`).then((r) => {
        if (n !== asked.current) return;
        setErr(null);
        setHosts(r.hosts);
        setFixes(r.fixes ?? []);
        setDecisions(r.decisions);
      }).catch((e) => { if (n === asked.current) setErr(e); });
    },
    [props.scanId]
  );
  const [err, setErr] = useState<unknown>(null);
  useEffect(() => {
    load();
  }, [load]);
  // a ticket poll that resolved or reopened findings moves counts on every tab, and this list's issue counts and ticket states
  const onTicketChange = useCallback(() => { invalidateScan(props.scanId); load(); }, [props.scanId, load]);
  const [aiHint, setAiHint] = useState<AiOutput | null | undefined>(undefined);
  const [aiBusy, setAiBusy] = useState(false);
  const loadAi = useCallback(() => {
    api<{ outputs: AiOutput[] }>(`/api/scans/${props.scanId}/ai`)
      .then((r) => setAiHint(r.outputs.find((o) => o.feature === "triage_hints") ?? null))
      .catch(() => setAiHint(null));
  }, [props.scanId]);
  useEffect(() => { loadAi(); }, [loadAi]);
  const genAi = async () => {
    setAiBusy(true);
    try {
      await api(`/api/scans/${props.scanId}/ai/triage_hints`, { method: "POST", json: {} });
      toast("Generated", "good");
      loadAi();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Generation failed", "bad");
    } finally {
      setAiBusy(false);
    }
  };
  const aiMap = useMemo(() => {
    const m: Record<string, { suggestion: string; reason: string }> = {};
    if (aiHint) for (const r of parseTriageHints(aiHint.content)) m[r.host] = { suggestion: r.suggestion, reason: r.reason };
    return m;
  }, [aiHint]);
  const rows = useMemo(() => {
    if (!hosts) return [];
    const ql = q.trim().toLowerCase();
    return hosts
      .filter((h) => (show === "all" ? true : show === "undecided" ? isUndecided(h) : h.decision === show))
      .filter((h) => matchesWork(h, { stage, ...wf }))
      .filter((h) => !liveOnly || h.is_live)
      .filter((h) => !hideCmdb || !h.in_cmdb)
      .filter((h) => !ticketF || h.ticket_state === ticketF)
      .filter((h) => !ql || h.host.includes(ql))
      // most urgent first (#205): priority, then the least time left on its SLA, then the most issues
      .sort(urgentFirst);
  }, [hosts, show, stage, wf, q, liveOnly, hideCmdb, ticketF]);
  const fixRows = useMemo(() => narrowFixes(fixes, new Set(rows.map((h) => h.host)),
    new Map(rows.map((h) => [h.host, { owner: h.owner ?? null, team: h.team ?? null, ticket: h.ticket ?? null, ticket_state: h.ticket_state ?? null }]))), [fixes, rows]);
  const sorted = sortRows(rows, sort, { host: (h) => h.host, issues: (h) => h.issues, priority: (h) => priorityRank(h.work?.priority), status: (h) => h.decision ?? (h.in_cmdb ? "In CMDB" : "Needs review") });
  if (!hosts) return err ? <LoadError what="the hosts to triage" error={err} onRetry={load} /> : <Empty>Loading…</Empty>;

  const save = async (hs: string[], body: { decision?: string | null; note?: string; owner?: string; team?: string; ticket?: string; criticality?: string }) => {
    try {
      const r = await api<{ reopened?: number }>(`/api/scans/${props.scanId}/triage`, { method: "PUT", json: { hosts: hs, ...body } });
      invalidateScan(props.scanId); // scope decisions change assets and the overview
      setHosts((cur) => cur!.map((h) => (hs.includes(h.host) ? { ...h,
        ...("decision" in body ? { decision: body.decision ?? null } : {}),
        ...("note" in body ? { note: body.note || null } : {}),
        ...("owner" in body ? { owner: body.owner || null } : {}),
        ...("team" in body ? { team: body.team || null } : {}),
        ...("ticket" in body ? { ticket: body.ticket || null } : {}),
        ...("criticality" in body ? { criticality: body.criticality || null } : {}) } : h)));
      if ("decision" in body) toast(`${hs.length} host${hs.length === 1 ? "" : "s"}: ${body.decision ? decisions[body.decision] : "decision cleared"}`, "good");
      if (r.reopened) toast(`Ticket link changed: ${r.reopened} finding${r.reopened === 1 ? "" : "s"} back to ${r.reopened === 1 ? "its" : "their"} earlier status`);
      if ("ticket" in body) void load();   // issue counts, priority and outcome follow the link
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't save", "bad");
    }
  };
  const ticketCreated = (host: string, ticket: string) => {
    invalidateScan(props.scanId);
    setHosts((cur) => cur!.map((h) => (h.host === host ? { ...h, ticket, ticket_state: null } : h)));
  };
  const toCmdb = async (hs: string[]) => {
    try {
      const r = await api<{ added: number }>(`/api/scans/${props.scanId}/triage/cmdb`, { method: "POST", json: { hosts: hs } });
      toast(`${r.added} host${r.added === 1 ? "" : "s"} added to the CMDB`, "good");
      setSel(new Set());
      invalidateScan(props.scanId);
      load();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't add", "bad");
    }
  };
  const shown = hideCmdb ? hosts.filter((h) => !h.in_cmdb) : hosts;   // chip counts follow the CMDB toggle
  const counts = { all: shown.length, undecided: shown.filter(isUndecided).length } as Record<string, number>;
  for (const k of Object.keys(decisions)) counts[k] = shown.filter((h) => h.decision === k).length;
  const highSug = hosts.filter((h) => !h.decision && h.suggestion && h.suggestion.confidence === "high");
  const acceptAllHigh = async () => {
    const byDec: Record<string, string[]> = {};
    for (const h of hosts) if (!h.decision && h.suggestion?.confidence === "high") (byDec[h.suggestion.decision] ??= []).push(h.host);
    for (const [dec, hs] of Object.entries(byDec)) await save(hs, { decision: dec });
  };

  return (
    <div className="stack">
      <Glance name="Hosts by step" on={(k) => k === stage} onPick={(k) => setStage(k === stage ? "all" : k)}
        segs={WORK_STAGES.map((s, i) => ({ key: s.id, label: s.label, color: stageColor(i), value: hosts.filter((h) => h.work?.stage === s.id).length }))}>
        <b>{hosts.filter((h) => h.work?.stage !== "closed").length} of {hosts.length}</b> hosts in this scan still have a step to do.
      </Glance>
      <p className="mb-0">A host decision says whose the host is, how critical it is and who fixes it. It applies to all the host&rsquo;s findings but doesn&rsquo;t close any of them. When the next scan completes, it carries over if that scan found the host again.</p>
      <p className="muted small">
        Every host in scope, with its asset status. Hosts not in your CMDB need a status: until they get one they count as unknown assets (amber),
        and each carries a suggestion from the scan evidence to confirm or override. "Add to CMDB" records a host as known for future scans.
        Hosts already in your CMDB are marked "in CMDB" so their tickets and notes stay in view; hide them to focus on what needs review.
        The status you set here is what Inventory shows.
      </p>
      <AiTriageHints hint={aiHint} busy={aiBusy} decisions={decisions} onGenerate={genAi} onAccept={(host, dec) => save([host], { decision: dec })} />
      {highSug.length > 0 && (
        <div className="suggest-bar">
          <span><strong>{highSug.length}</strong> host{highSug.length === 1 ? "" : "s"} needing review have a high-confidence suggestion.</span>
          <Button small kind="primary" onClick={acceptAllHigh}>Accept all high-confidence</Button>
          <span className="muted small">You can still change any of them afterwards.</span>
        </div>
      )}
      {work && !!err && <LoadError compact what="the hosts again, so this list may be out of date" error={err} onRetry={load} />}
      <IdentifyProgress hosts={hosts} />
      <StageStrip hosts={hosts} stage={stage} onStage={setStage} lens={lens} onLens={setLens} late={wf.overdue} onLate={() => { setWf({ ...wf, overdue: !wf.overdue }); setLens("host"); }} />
      <WorkFilterBar stage={stage} wf={wf} onStage={setStage} onWf={setWf} />
      <div className="toolbar wrap">
        <input className="search" placeholder="Filter" aria-label="Filter hosts" value={q} onChange={(e) => setQ(e.target.value)} />
        <span className="chips">
          {["undecided", ...Object.keys(decisions), "all"].map((k) => (
            <button key={k} className={`chip ${show === k ? "on" : ""}`} onClick={() => setShow(k)}>
              {k === "all" ? "All" : k === "undecided" ? "Needs review" : decisions[k]} <span className="chip-n">{counts[k] ?? 0}</span>
            </button>
          ))}
        </span>
        <label className="check small">
          <input type="checkbox" checked={liveOnly} onChange={(e) => setLiveOnly(e.target.checked)} /> Live only
        </label>
        <label className="check small">
          <input type="checkbox" checked={hideCmdb} onChange={(e) => setHideCmdb(e.target.checked)} /> Hide hosts already in CMDB
          <span className="chip-n">{hosts.filter((h) => h.in_cmdb).length}</span>
        </label>
        <select value={ticketF} onChange={(e) => setTicketF(e.target.value)} aria-label="Ticket status">
          <option value="">Any ticket status</option>
          {["open", "closed"].map((s) => (
            <option key={s} value={s}>Ticket {s} ({hosts.filter((h) => h.ticket_state === s).length})</option>
          ))}
        </select>
      </div>
      {sel.size > 0 && (
        <div className="bulkbar">
          <strong>{sel.size} selected</strong>
          <select value={bulk} onChange={(e) => setBulk(e.target.value)} aria-label="Asset status for selected">
            <option value="">Set asset status…</option>
            {Object.entries(decisions).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
          {pending ? (
            // a change to several hosts at once has no undo, so it's said back before it happens (#110)
            <span className="bulk-confirm" role="alert">
              {pending.text}
              <Button small kind="primary" onClick={() => { pending.run(); setPending(null); }}>Confirm</Button>
              <button className="linklike small" onClick={() => setPending(null)}>Cancel</button>
            </span>
          ) : (
            <>
              <Button small kind="primary" disabled={!bulk} onClick={() => ask(`Set ${sel.size} hosts to “${decisions[bulk]}”?`, () => save([...sel], { decision: bulk }))}>
                Apply
              </Button>
              <Button small onClick={() => ask(`Add ${sel.size} hosts to the CMDB?`, () => toCmdb([...sel]))}>
                Add to CMDB
              </Button>
              <button className="linklike small" onClick={() => setSel(new Set())}>
                Clear selection
              </button>
            </>
          )}
        </div>
      )}
      {lens === "fix" && <FixLens fixes={fixRows} hosts={hosts} onBrief={(h) => props.onEntity("brief", h)} onTicket={setTicketHost} />}
      {lens === "host" && <div className="table-wrap">
        <table className="table triage stack-sm">
          <thead>
            <tr>
              <th>
                <input
                  type="checkbox"
                  aria-label="Select all shown"
                  checked={rows.length > 0 && rows.every((r) => sel.has(r.host))}
                  onChange={(e) => setSel(e.target.checked ? new Set([...sel, ...rows.map((r) => r.host)]) : new Set([...sel].filter((h) => !rows.some((r) => r.host === h))))}
                />
              </th>
              <SortTh k="priority" sort={sort} onSort={setSort}>Priority</SortTh>
              <SortTh k="host" sort={sort} onSort={setSort}>Host and why</SortTh>
              <th>Next step</th>
              <th>SLA</th>
              <SortTh k="issues" sort={sort} onSort={setSort} first="desc">Issues</SortTh>
              <SortTh k="status" sort={sort} onSort={setSort}>Asset status</SortTh>
              <th>Note</th>
            </tr>
          </thead>
          <tbody>
            {sorted.slice(0, 400).map((h) => (
              <Fragment key={h.host}>
              <tr>
                <td>
                  <input
                    type="checkbox"
                    checked={sel.has(h.host)}
                    onChange={(e) => {
                      const n = new Set(sel);
                      if (e.target.checked) n.add(h.host);
                      else n.delete(h.host);
                      setSel(n);
                    }}
                    aria-label={`Select ${h.host}`}
                  />
                </td>
                <td data-label="Priority" className="pri-cell">
                  {h.work?.priority
                    ? <span className={`tag tag-${priorityTone(h.work.priority)} tag-strong`} title={h.work.why.join(" · ")}>{h.work.priority}</span>
                    : <span className="muted small">{h.work?.stage === "closed" ? "out of queue" : ""}</span>}
                </td>
                <td data-label="Host">
                  <span className="mono">{h.host}</span>{h.in_cmdb && <> <Chip tone="good">in CMDB</Chip></>}
                  <div className="muted small host-why">{(h.work?.why.length ? h.work.why : h.reasons).slice(0, 3).join(" · ")}</div>
                  <div className="muted small" title="How the scan saw this host">
                    {h.is_live ? `live${h.http_status ? ` (${h.http_status})` : ""}` : h.group.replace(/_/g, " ")}{h.third_party ? " · third-party hosted" : ""}{h.cdn ? " · CDN" : ""}
                  </div>
                  {h.detail && (
                    <button className="linklike small triage-toggle" onClick={() => setOpen((cur) => { const n = new Set(cur); if (n.has(h.host)) n.delete(h.host); else n.add(h.host); return n; })}>
                      {open.has(h.host) ? "Hide evidence" : "Evidence ▸"}
                    </button>
                  )}
                </td>
                <td data-label="Next step">
                  <NextStep h={h} onBrief={() => props.onEntity("brief", h.host)} onIdentify={() => setIdent((cur) => { const n = new Set(cur); if (n.has(h.host)) n.delete(h.host); else n.add(h.host); return n; })} identifying={ident.has(h.host)} onDecide={work ? (() => setDeciding(h.host)) : undefined} />
                </td>
                <td data-label="SLA" className="sla-cell"><SlaBar w={h.work} /></td>
                <td data-label="Issues">{h.issues ? <Chip tone="warn">{h.issues}</Chip> : ""}</td>
                <td data-label="Asset status">
                  {work ? <AssetStatus inCmdb={!!h.in_cmdb} status={h.decision} suggestion={h.suggestion} labels={decisions} /> : <select value={h.decision ?? ""} onChange={(e) => save([h.host], { decision: e.target.value || null })} aria-label={`Asset status for ${h.host}`}>
                    <option value="">{h.in_cmdb ? "In CMDB" : "Needs review"}</option>
                    {Object.entries(decisions).map(([k, v]) => (
                      <option key={k} value={k}>
                        {v}
                      </option>
                    ))}
                  </select>}
                  {!work && !h.decision && h.suggestion && (
                    <div className="suggest" title={h.suggestion.reasons.join(" · ")}>
                      <span className="sg-line">
                        <span className={`sg-dot sg-${h.suggestion.confidence}`} aria-hidden="true" />
                        <span className="sg-txt">Suggested: <b>{decisions[h.suggestion.decision] ?? h.suggestion.decision}</b> · {h.suggestion.confidence}</span>
                        <button className="linklike small sg-accept" onClick={() => save([h.host], { decision: h.suggestion!.decision })}>Accept</button>
                      </span>
                      {h.suggestion.reasons[0] && <span className="sg-why muted">{h.suggestion.reasons[0]}</span>}
                    </div>
                  )}
                  {isUndecided(h) && aiMap[h.host] && (
                    <div className="suggest">
                      <span className="sg-line">
                        <span className="sg-dot sg-ai" aria-hidden="true" />
                        <span className="sg-txt">AI: <b>{decisions[aiMap[h.host].suggestion] ?? aiMap[h.host].suggestion}</b></span>
                        {!work && decisions[aiMap[h.host].suggestion] && (
                          <button className="linklike small sg-accept" onClick={() => save([h.host], { decision: aiMap[h.host].suggestion })}>Accept</button>
                        )}
                      </span>
                      {aiMap[h.host].reason && <span className="sg-why muted">{aiMap[h.host].reason}</span>}
                    </div>
                  )}
                </td>
                <td data-label="Note">
                  {h.decision === "investigating" && !work
                    ? <TriageWorkflow h={h} save={save} openTicket={setTicketHost} scanId={props.scanId} onTicketChange={onTicketChange} />
                    : (
                      <div className="triage-wf">
                        {/* owner, team and criticality are edited once a host is Investigating; until then, show what's set (by hand or a CMDB sync, #36) */}
                        {(h.owner || h.team || (h.criticality && h.criticality !== "standard")) && (
                          <span className="muted small wf-known">
                            {[h.owner, h.team, h.criticality && h.criticality !== "standard" ? CRIT_LABEL[h.criticality] : null].filter(Boolean)
                              .map((t, i) => <Fragment key={i}>{i > 0 && " · "}<span className="nowrap">{t}</span></Fragment>)}
                          </span>
                        )}
                        {h.ticket && <TicketField ticket={h.ticket} state={h.ticket_state} />}
                        {work ? h.note && <span className="small hw-note">{h.note}</span>
                          : <NoteBox initial={h.note ?? ""} placeholder="Owner, ticket…" onSave={(n) => save([h.host], { note: n })} compact />}
                      </div>
                    )}
                </td>
              </tr>
              {ident.has(h.host) && (
                <tr className="triage-detail-row">
                  <td />
                  <td colSpan={7}><IdentifyFields h={h} save={save} /></td>
                </tr>
              )}
              {open.has(h.host) && h.detail && (
                <tr className="triage-detail-row">
                  <td />
                  <td colSpan={7}><HostEvidencePanel d={h.detail} /></td>
                </tr>
              )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>}
      {lens === "host" && rows.length > 400 && <p className="muted small">Showing the first 400 of {rows.length}; use the filters to narrow down.</p>}
      {deciding && <HostWindow key={deciding} scanId={props.scanId} host={deciding} onClose={() => setDeciding(null)} onSaved={load} />}
      {ticketHost && (() => {
        const th = hosts.find((x) => x.host === ticketHost);
        const linked = th?.ticket && th.ticket.startsWith("http") ? th.ticket : null;
        return (
          <TicketPanel scanId={props.scanId} host={ticketHost} ticket={linked} ticketLabel={linked ? ticketLabel(linked) : ""}
            ticketState={th?.ticket_state} onCreated={(t) => ticketCreated(ticketHost, t)} onChanged={onTicketChange}
            onClose={() => setTicketHost(null)} />
        );
      })()}
    </div>
  );
}

// ---- files ----------------------------------------------------------------------------------
