// The Work dashboard (#215): where the queue stands, counted in the browser from the Host decisions list, each tile a way into it.
import { useEffect, useMemo } from "react";
import { Changes, NavLink, Overview, Scan, TriageHost } from "../../api";
import { handover } from "../../handover";
import { invalidateScan, useScan } from "../../scanData";
import { Button, Card, Empty, LoadError, useToast } from "../../components/ui";
import { countFixed, fixedText, priorityTone, slaText, trendModel, WORK_STAGES, workDashboard, WorkFilter } from "../../transforms";
import { OpenEntity, pickTriage } from "./shared";

/** The dashboard filters Host decisions was opened with, as clearable chips: the tile you came from stays visible and undoable. */
export type WfState = { overdue: boolean; due: boolean; priority: string; owner: string };
export function WorkFilterBar(props: { stage: string; wf: WfState; onStage: (s: string) => void; onWf: (w: WfState) => void }) {
  const { stage, wf } = props;
  const chips: { label: string; clear: () => void }[] = [];
  if (stage === "open") chips.push({ label: "In the queue", clear: () => props.onStage("all") });
  if (wf.overdue) chips.push({ label: "Overdue", clear: () => props.onWf({ ...wf, overdue: false }) });
  if (wf.due) chips.push({ label: "Due in 3 days", clear: () => props.onWf({ ...wf, due: false }) });
  if (wf.priority) chips.push({ label: `Priority ${wf.priority}`, clear: () => props.onWf({ ...wf, priority: "" }) });
  if (wf.owner) chips.push({ label: wf.owner === "none" ? "No owner" : `Owner ${wf.owner}`, clear: () => props.onWf({ ...wf, owner: "" }) });
  if (!chips.length) return null;
  return (
    <div className="stage-strip" role="group" aria-label="Dashboard filters">
      <span className="stage-label" aria-hidden="true">From dashboard</span>
      {chips.map((c) => <button key={c.label} type="button" className="chip on" onClick={c.clear} aria-label={`Clear filter: ${c.label}`}>{c.label} ✕</button>)}
    </div>
  );
}

type Loaded<T> = { data: T | undefined; error: unknown; reload: () => void };
/** The note for whoever takes over, as text to paste elsewhere (src/handover.ts). It is shown, and can be copied, only once every part has loaded. */
function HandoverCard(props: { scanId: string; hosts: TriageHost[]; changes: Loaded<Changes>; overview: Loaded<Overview> }) {
  const { hosts, changes, overview } = props;
  const scan = useScan<Scan>(props.scanId, "");
  const toast = useToast();
  const parts: [string, Loaded<unknown>][] = [["the scan", scan], ["the overview", overview], ["what changed", changes]];
  const failed = parts.filter(([, p]) => p.error);
  const note = scan.data && overview.data && changes.data ? handover(scan.data, overview.data, changes.data, hosts) : null;
  const copy = async () => {
    try { await navigator.clipboard.writeText(note!); toast("Handover note copied", "good"); }
    catch { toast("Couldn't copy. Select the note and copy it instead", "bad"); }
  };
  return (
    <Card title="Hand over this shift" actions={<Button small onClick={copy} disabled={!note}>Copy</Button>}>
      <p className="muted small mt-0">It holds real host names, owners and tickets, and what is weak on each host, so be careful where you paste it. It leaves out evidence and your notes.</p>
      {failed.map(([what, p]) => <LoadError key={what} compact what={what} error={p.error} onRetry={p.reload} />)}
      {note ? <pre className="wd-note" tabIndex={0} role="region" aria-label="Handover note">{note}</pre>
        : <p className="muted small m-0" role="status">{failed.length ? "Copy is off because part of the note is missing." : "Loading… Copy is off until the whole note is here."}</p>}
    </Card>
  );
}

export function WorkDashboard(props: { scanId: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const { scanId } = props;
  const triaged = useScan(scanId, "/triage", pickTriage), changes = useScan<Changes>(scanId, "/changes"), overview = useScan<Overview>(scanId, "/overview");
  useEffect(() => invalidateScan(scanId, ["/triage", "/changes", "/overview"]), [scanId]);   // the lists these numbers open fetch afresh, so they do too
  const hosts = triaged.data;
  const fixed = changes.data?.against ? changes.data.findings?.resolved ?? null : null;   // null: not known, or no earlier scan to compare with
  const d = useMemo(() => (hosts ? workDashboard(hosts) : null), [hosts]);
  if (triaged.error) return <LoadError what="the work queue" error={triaged.error} onRetry={triaged.reload} />;
  if (!d) return <Empty>Loading…</Empty>;
  const triage = (filter: WorkFilter) => props.go({ tab: "triage", filter: Object.fromEntries(Object.entries(filter).filter(([, v]) => v !== undefined && v !== false)) as Record<string, string | boolean> });
  const kpi = (id: string, n: string | number, label: string, sub: string, onClick: (() => void) | null, tone = "") => {
    const body = <><span className="wd-kpi-n">{n}</span><span className="wd-kpi-l">{label}</span><span className="wd-kpi-s muted small">{sub}</span></>;
    return onClick ? <button type="button" className={`wd-kpi ${tone}`} data-kpi={id} onClick={onClick}>{body}</button> : <div className="wd-kpi" data-kpi={id}>{body}</div>;
  };
  const widest = Math.max(1, ...d.stages.map((s) => s.n));
  const trend = trendModel(overview.data?.history ?? []);
  return (
    <div className="stack work-dash">
      <div className="wd-kpis">
        {kpi("queue", d.open, "In the queue", "hosts not closed", () => triage({ stage: "open" }))}
        {kpi("overdue", d.overdue, "Overdue", d.overdue ? `oldest ${d.oldestOverdue} d` : "none past the SLA", () => triage({ overdue: true }), d.overdue ? "wd-bad" : "")}
        {kpi("due", d.dueSoon, "Due in 3 days", "not yet overdue", () => triage({ due: true }), d.dueSoon ? "wd-warn" : "")}
        {kpi("noowner", d.noOwner, "No owner", "nobody to escalate to", () => triage({ owner: "none" }), d.noOwner ? "wd-warn" : "")}
        {kpi("waiting", d.waiting, "Waiting on owner", "ticket sent, no fix yet", () => triage({ stage: "waiting" }))}
        {kpi("fixed", fixed?.length ?? "–", "Fixed since last scan", changes.error ? "couldn't load what changed" : !changes.data ? "loading…" : fixed ? fixedText(countFixed(fixed)) || "findings resolved" : changes.data.against ? "not known" : "no earlier scan to compare",
          fixed && (() => props.go({ tab: "changes", filter: {} })), fixed?.length ? "wd-good" : "")}
      </div>
      <div className="grid-2">
        <Card title="Do next" actions={<button type="button" className="linklike small" onClick={() => triage({ stage: "open" })}>Whole queue ›</button>}>
          {d.next.length === 0 ? <p className="muted small">No open host among those this scan found.</p> : (
            <ul className="wd-next">
              {d.next.map((h) => {
                const step = WORK_STAGES.find((s) => s.id === h.work?.stage);
                return (
                  <li key={h.host}>
                    {h.work?.priority && <span className={`tag tag-${priorityTone(h.work.priority)} tag-strong`}>{h.work.priority}</span>}
                    <span className="wd-next-main">
                      <span className="mono">{h.host}</span>
                      <span className={`small ${h.work?.sla?.overdue ? "sla-over" : "muted"}`}>{slaText(h.work?.sla ?? undefined)}</span>
                    </span>
                    <span className="wd-next-act">
                      {step && <span className={`step-pill step-${step.id}`}>{step.label}</span>}
                      <button type="button" className="btn btn-secondary btn-sm" aria-label={`Open the brief for ${h.host}`} onClick={() => props.onEntity("brief", h.host)}>{h.work?.stage === "escalate" ? "Escalate ›" : "Brief ›"}</button>
                    </span>
                  </li>
                );
              })}
            </ul>
          )}
        </Card>
        <Card title="Workload by owner">
          <ul className="wd-list">
            <li>
              <div className={`wd-owner ${d.noOwner ? "wd-owner-none" : ""}`}>
                <span className="wd-row-l">No owner</span>
                <span className="wd-row-n">{d.noOwner}</span>
                <span className="muted small wd-row-s">open</span>
                <button type="button" className="btn btn-secondary btn-sm" disabled={!d.noOwner} onClick={() => triage({ owner: "none" })}>Assign ›</button>
              </div>
            </li>
            {d.owners.map((o) => (
              <li key={o.owner}>
                <button type="button" className="wd-row wd-owner" onClick={() => triage({ owner: o.owner })}>
                  <span className="wd-row-l">{o.owner}{o.team && <span className="muted small wd-team"> · {o.team}</span>}</span>
                  <span className="wd-row-n">{o.open}</span>
                  <span className="muted small wd-row-s">open</span>
                  <span className={`small ${o.overdue ? "sla-over" : "muted"}`}>{o.overdue} overdue</span>
                </button>
              </li>
            ))}
            {d.owners.length === 0 && <li className="muted small">No host has an owner yet.</li>}
          </ul>
        </Card>
      </div>
      <div className="grid-2">
        <Card title="Order of work">
          <ul className="wd-list">
            {d.stages.map((s, i) => (
              <li key={s.id}>
                <button type="button" className="wd-row" onClick={() => triage({ stage: s.id })}>
                  <span className="wd-row-l">{s.id !== "closed" && s.id !== "waiting" ? `${i + 1} ` : ""}{s.label}</span>
                  <span className="wd-track" aria-hidden="true"><span className={`wd-fill wd-stage-${s.id}`} style={{ width: `${(s.n / widest) * 100}%` }} /></span>
                  <span className="wd-row-n">{s.n}</span>
                  {s.bottleneck && <span className="tag tag-warn wd-bn" title="The longest open step">bottleneck</span>}
                </button>
              </li>
            ))}
          </ul>
        </Card>
        <Card title="SLA health by priority" actions={<span className="wd-legend small muted"><i className="wd-sw wd-ok" />on track <i className="wd-sw wd-soon" />due soon <i className="wd-sw wd-over" />overdue</span>}>
          <ul className="wd-list">
            {d.health.map((h) => (
              <li key={h.p}>
                <button type="button" className="wd-row" onClick={() => triage({ priority: h.p })}>
                  <span className={`tag tag-${priorityTone(h.p)} tag-strong`}>{h.p}</span>
                  <span className="wd-track wd-stack" aria-hidden="true">
                    {h.total > 0 && (["ok", "soon", "over"] as const).map((k) => h[k] > 0 && <span key={k} className={`wd-seg wd-${k}`} style={{ width: `${(h[k] / h.total) * 100}%` }} />)}
                  </span>
                  <span className="wd-row-n">{h.total}</span>
                  <span className="muted small wd-row-s">{h.over ? `${h.over} overdue` : h.soon ? `${h.soon} due soon` : !h.total ? "none" : h.ok === h.total ? "on track" : h.ok ? `${h.ok} on track` : "no clock yet"}</span>
                </button>
              </li>
            ))}
          </ul>
        </Card>
      </div>
      {trend.bars.length > 0 && (
        <Card title="New versus fixed, last four scans" actions={<span className="wd-legend small muted"><i className="wd-sw wd-over" />new <i className="wd-sw wd-ok" />fixed</span>}>
          <svg className="wd-trend" viewBox={`0 -14 ${trend.bars.length * 80} 144`} role="img" aria-label={trend.summary}>
            {trend.bars.map((b, i) => (
              <g key={b.id} transform={`translate(${i * 80 + 12} 0)`}>
                <rect className="wd-bar-new" x={0} y={104 - b.newH} width={24} height={b.newH} rx={2} />
                <rect className="wd-bar-fixed" x={28} y={104 - b.fixedH} width={24} height={b.fixedH} rx={2} />
                <text className="wd-bar-n" x={12} y={100 - b.newH} textAnchor="middle">{b.new}</text>
                <text className="wd-bar-n" x={40} y={100 - b.fixedH} textAnchor="middle">{b.fixed}</text>
                <text className="wd-bar-l" x={26} y={122} textAnchor="middle">{b.label}</text>
              </g>
            ))}
          </svg>
        </Card>
      )}
      <HandoverCard scanId={scanId} hosts={hosts!} changes={changes} overview={overview} />
    </div>
  );
}
