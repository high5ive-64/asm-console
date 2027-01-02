// The top of the Risk dashboard: the verdict, the numbers behind it, the likeliest attack path, the trend, observed against
// theoretical findings, and the services the internet can reach. Numbers and charts first; the explainers sit below and each number
// opens the explainer, the list, or the tab it comes from. Everything is counted from data the other tabs already load.
import type { ReactNode } from "react";
import { Asset, AttackPath, Changes, Finding, NavLink, Overview, ScanHistoryPoint } from "../../api";
import { gap, RATING_WORD, STOPPED, verdict } from "../../briefing";
import { Button, Card, Empty } from "../../components/ui";
import { countFixed, fixedText, observedVsTheoretical, openLine, servicesSummary } from "../../transforms";
import { LikelihoodChip, PathChain, SevChip, useCrowns } from "./AttackPathCards";
import { scanFindings } from "./ChangeGlance";
import { CAT_LABEL, clickRow, everyFinding, OpenEntity, pushView } from "./shared";

const RAG_GLYPH: Record<string, string> = { red: "✖", amber: "!", green: "✔", unsure: "?" };
const cap = (s: string) => s[0].toUpperCase() + s.slice(1);
export const day = (d: string | null | undefined) => (d ? new Date(d).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" }) : "unknown");

export type Reveal = (id: "why" | "new" | "sla") => void;

/** `why_missing`'s words for a source someone chose not to run. It didn't break; a green rating counts it among the checks that didn't run. */
const LEFT_OUT = ["turned off for this scan", "not part of this scan"];

export function Hero(props: {
  o: Overview; open: Record<string, number>; changes: Changes | null; changesError?: unknown; overdue: number; overdueTicketed: number; oldest: number | null; pathCount: number;
  go: (l: NavLink) => void; reveal: Reveal;
}) {
  const { o, open, changes } = props;
  const fired = o.reasons ?? [], redRules = fired.filter((r) => r.level === "red").length;
  const lead = fired[0];
  const sources = o.sources ?? [], missing = sources.filter((s) => !s.ok && !LEFT_OUT.includes(s.why ?? "")).length;
  const v = verdict(o, changes ?? undefined), lost = !changes && !!props.changesError;
  // a green rating also owns up to what was left out on purpose: "no rule fired" covers only what was checked
  const gaps = o.rag === "green" && gap(o, changes ?? undefined), off = gaps ? o.didnt_run?.length ?? 0 : 0;
  const caveat = [STOPPED[o.status] ?? (o.partial && "the scan finished with errors"), missing > 0 && `${missing} of ${sources.length} sources didn't run or didn't finish`,
    off > 0 && `${off} check${off === 1 ? "" : "s"} didn't run`, lost && "which earlier findings weren't checked couldn't be loaded"].filter(Boolean).join(", and ") || (gaps && "not everything was checked");
  const against = changes?.against ?? null;
  const newN = against ? changes?.findings?.new.length ?? 0 : null;
  const gone = changes?.findings?.resolved ?? [];
  const big = (id: string, n: number | string, label: ReactNode, sub: string, onClick: () => void, tone = "") => (
    <button type="button" className={`rt-big ${tone}`} data-big={id} onClick={onClick}>
      <span className="rt-big-n">{n}</span><span className="rt-big-l">{label}</span><span className="rt-big-s muted small">{sub}</span>
    </button>
  );
  const sevLink = (severity: string) => () => props.go({ tab: "findings", filter: { severity } });
  return (
    <section className="card rt-hero" aria-label="Verdict" data-testid="rd-hero">
      <div className="rt-hero-l">
        <button type="button" className={`rt-rag rt-rag-${v.tone}`} onClick={() => props.reveal("why")} aria-label={`Rating: ${v.word} Show why`}>
          <span aria-hidden="true">{RAG_GLYPH[v.tone]}</span>{v.word.replace(/\.$/, "")}
        </button>
        <h2 className="rt-headline">{lead ? <>{cap(lead.text)}{fired.length > 1 ? <span className="muted"> and {fired.length - 1} more rule{fired.length === 2 ? "" : "s"} fired</span> : null}</> : "No rating rule fired."}</h2>
        {caveat && <p className="small m-0" data-testid="rd-caveat"><b>This rating may be missing something:</b> {caveat}. <button type="button" className="linklike small" onClick={() => props.reveal("why")}>See what wasn't checked</button></p>}
        <div className="chips">
          {redRules > 0 && <button type="button" className="chip" onClick={() => props.reveal("why")}>{redRules} red rule{redRules === 1 ? "" : "s"}</button>}
          {(open.critical ?? 0) > 0 && <button type="button" className="chip" onClick={sevLink("critical")}>{open.critical} critical</button>}
          {props.pathCount > 0 && <button type="button" className="chip" onClick={() => document.getElementById("rd-path")?.scrollIntoView({ behavior: "smooth" })}>{props.pathCount} attack path{props.pathCount === 1 ? "" : "s"}</button>}
          {props.overdue > 0 && <button type="button" className="chip" onClick={() => props.reveal("sla")}>{props.overdue} past SLA</button>}
        </div>
        {o.what_if && <p className="small muted rt-whatif">Close the {o.what_if.rules} {o.what_if.level} rule{o.what_if.rules === 1 ? "" : "s"} ({o.what_if.findings} item{o.what_if.findings === 1 ? "" : "s"}) and this becomes <b>{RATING_WORD[o.what_if.becomes]}</b>.</p>}
        {Object.values(open).some((n) => n > 0) && <div><Button kind="primary" small onClick={() => props.go({ tab: "findings", filter: everyFinding() })}>Work on these in Findings</Button></div>}
      </div>
      <div className="rt-hero-r">
        {big("critical", open.critical ?? 0, <SevChip severity="critical" />, "open now", sevLink("critical"), open.critical ? "rt-bad" : "")}
        {big("high", open.high ?? 0, <SevChip severity="high" />, "open now", sevLink("high"), open.high ? "rt-warn" : "")}
        {big("new", newN ?? "–", "New threats", against ? `since ${day(against.finished_at)} · ${gone.length} resolved${gone.length ? `: ${fixedText(countFixed(gone))}` : ""}` : lost ? "the comparison couldn't be loaded" : changes ? "no earlier scan to compare" : "loading…", () => props.reveal("new"))}
        {big("sla", props.overdue, "Breaching SLA", props.overdue ? `oldest ${props.oldest} days · ${props.overdueTicketed} with an open ticket` : "none past the SLA", () => props.reveal("sla"), props.overdue ? "rt-bad" : "")}
      </div>
    </section>
  );
}

export function FeaturedPath(props: { paths: AttackPath[]; total: number; scanId: string; onEntity: OpenEntity }) {
  const crowns = useCrowns(props.scanId);
  const p = props.paths[0];
  const all = () => pushView({ tab: "overview", sec: "exposure", filter: { map: "paths" } });
  return (
    <Card title={<span id="rd-path">Attack path{props.total > 1 ? ` · most likely of ${props.total}` : ""}</span>}
      actions={props.total > 0 ? <button type="button" className="linklike small" onClick={all}>See all {props.total} attack path{props.total === 1 ? "" : "s"} →</button> : undefined}>
      {!p ? <p><b>No attack path found.</b> <span className="small muted">Nothing in this scan chains into one yet. That is not a guarantee: only what the scan saw is considered.</span></p> : (
        <div className="stack">
          <div className="rt-pathhead">
            <button type="button" className="pc-title linklike" onClick={() => props.onEntity("path", p.id)}>{p.title}</button>
            <div className="pc-meta"><SevChip severity={p.severity} /><LikelihoodChip likelihood={p.likelihood} /><span className="muted small">{CAT_LABEL[p.category] ?? p.category}</span></div>
          </div>
          <PathChain p={p} crowns={crowns} onEntity={props.onEntity} />
          <p className="small muted">{p.likelihood === "observed" ? "Solid line: the weakness was seen." : "Dashed line: inferred from what the scan saw."} Select a step for the path, its evidence and the fix.</p>
        </div>
      )}
    </Card>
  );
}

export function TrendCard(props: { scanId: string; history: ScanHistoryPoint[] }) {
  const W = 640, H = 170, { pts, path } = openLine(props.history, W, H, 36);
  if (pts.length < 2) return <Card title="Open findings over time"><Empty>A trend needs at least two scans of this target.</Empty></Card>;
  const last = pts[pts.length - 1].p, first = pts[0].p;
  const label = `Open findings per scan, from ${first.open} on ${day(first.date)} to ${last.open} on ${day(last.date)}. ${props.history.map((p) => `${day(p.date)}: ${p.open} open, ${p.new} new, ${p.fixed} fixed${p.fixed ? ` (${fixedText(p.fixed_by)})` : ""}`).join("; ")}`;
  return (
    <Card title="Open findings over time" actions={<span className="small muted">last {pts.length} scans · ✔ findings fixed</span>}>
      <svg className="rt-trend" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={label}>
        <path d={path} fill="none" stroke="var(--accent)" strokeWidth="2.4" strokeLinejoin="round" />
        {pts.map(({ x, y, p }, i) => (
          <g key={p.scan_id} className={scanFindings(p.scan_id, props.scanId) && "rt-trend-pt"} onClick={scanFindings(p.scan_id, props.scanId)}>{/* a mouse shortcut: the table under it has the buttons */}
            {p.fixed > 0 && <line x1={x} x2={x} y1={14} y2={H - 22} stroke="var(--good)" strokeDasharray="3 3" />}
            <circle cx={x} cy={y} r={i === pts.length - 1 ? 5 : 3.5} fill={i === pts.length - 1 ? "var(--accent)" : "var(--panel)"} stroke="var(--accent)" strokeWidth="2" />
            <text x={x} y={y - 10} textAnchor="middle" className="rt-trend-n">{p.open}</text>
            {p.fixed > 0 && <text x={x} y={11} textAnchor="middle" className="rt-trend-fix">✔ {p.fixed}</text>}
            <text x={x} y={H - 6} textAnchor="middle" className="rt-trend-l">{day(p.date)}</text>
          </g>
        ))}
      </svg>
      <div className="table-wrap" role="region" aria-label="Each scan's findings" tabIndex={0}>
        <table className="table compact rt-trend-table small">
          <caption className="sr-only">Each scan's findings: open, new and how the fixed ones were fixed</caption>
          <thead>
            <tr><th rowSpan={2} scope="col">Scan</th><th colSpan={2} scope="colgroup">Open</th><th rowSpan={2} scope="col">New</th><th colSpan={3} scope="colgroup">Fixed</th></tr>
            <tr><th scope="col">ticket</th><th scope="col">no ticket</th><th scope="col">ticket</th><th scope="col">by hand</th><th scope="col">no ticket</th></tr>
          </thead>
          <tbody>
            {props.history.map((p) => (
              <tr key={p.scan_id} onClick={clickRow}>
                <th scope="row">{scanFindings(p.scan_id, props.scanId) ? <button type="button" className="linklike row-open" aria-label={`${day(p.date)}: open that scan's findings`} onClick={scanFindings(p.scan_id, props.scanId)}>{day(p.date)}</button> : day(p.date)}</th><td>{p.on_ticket}</td><td>{p.open - p.on_ticket}</td><td className={p.new ? "rt-up" : "muted"}>{p.new}</td>
                {(["ticket", "hand", "none"] as const).map((k) => <td key={k} className={p.fixed_by[k] ? "rt-down" : "muted"}>{p.fixed_by[k]}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="small muted">“No ticket” means the finding is gone and nothing here says who fixed it. Findings a scan didn't check, and false positives, aren't counted as fixed.</p>
    </Card>
  );
}

export function ObservedCard(props: { findings: Finding[]; go: (l: NavLink) => void }) {
  const ot = observedVsTheoretical(props.findings), top = Math.max(1, ...ot.rows.map((r) => r.observed + r.theoretical));
  return (
    <Card title="Observed vs theoretical">
      <div className="rt-ot">
        {ot.rows.map((r) => (
          <button type="button" key={r.severity} className="rt-ot-row" onClick={() => props.go({ tab: "findings", filter: { severity: r.severity } })} title={`Open ${r.severity} findings`}>
            <span className="rt-ot-sev"><SevChip severity={r.severity} /></span>
            <span className="rt-ot-bars" role="img" aria-label={`${cap(r.severity)}: ${r.observed} observed, ${r.theoretical} theoretical`}>
              <i className="rt-obs" style={{ width: `${(r.observed / top) * 100}%` }} /><i className="rt-theo" style={{ width: `${(r.theoretical / top) * 100}%` }} />
            </span>
            <span className="small"><b>{r.observed}</b> obs · <b>{r.theoretical}</b> theo</span>
          </button>
        ))}
      </div>
      <div className="rt-key small muted"><span><i className="rt-obs" />◉ Observed: the scan saw it</span><span><i className="rt-theo" />◌ Theoretical: a version-based CVE not yet confirmed</span></div>
      <p className="small muted"><b>{ot.observed}</b> of {ot.observed + ot.theoretical} open findings are observed directly.</p>
    </Card>
  );
}

export function ServicesCard(props: { assets: Asset[]; onEntity: OpenEntity; go: (l: NavLink) => void }) {
  const s = servicesSummary(props.assets);
  if (s.total === 0) return <Card title="What the internet can see"><Empty>No live services were found on the external surface.</Empty></Card>;
  const clear = s.total - s.withIssues, widest = Math.max(1, ...s.kinds.map((k) => k.total));
  return (
    <Card title="What the internet can see" actions={<button type="button" className="linklike small" onClick={() => props.go({ tab: "assets", filter: {} })}>All assets →</button>}>
      <div className="rt-svc">
        <div>
          <div className="rt-svc-n">{s.total} <span className="muted">services on {s.hostCount} hosts</span></div>
          <div className="rt-svc-bar" role="img" aria-label={`${s.withIssues} of ${s.total} services are on a host with findings, ${clear} are clear`}>
            {s.withIssues > 0 && <span className="rt-svc-bad" style={{ flex: s.withIssues }}><span aria-hidden="true">▲ </span>{s.withIssues}</span>}
            {clear > 0 && <span className="rt-svc-ok" style={{ flex: clear }}>{clear} clear</span>}
          </div>
          <div className="rt-kinds">
            {s.kinds.map((k) => (
              <div className="rt-kind" key={k.kind}>
                <span>{k.kind}</span>
                <span className="rt-kind-bar" role="img" aria-label={`${k.kind}: ${k.total} services, ${k.withIssues} on hosts with findings`}>
                  <i style={{ width: `${(k.total / widest) * 100}%` }} /><u style={{ width: `${(k.withIssues / widest) * 100}%` }} />
                </span>
                <span className="small">{k.total}{k.withIssues ? ` · ${k.withIssues}▲` : ""}</span>
              </div>
            ))}
          </div>
          <p className="small muted">A service counts as having an issue when its host has an open finding.</p>
        </div>
        <div>
          <h4 className="rt-h">{s.hosts.length} host{s.hosts.length === 1 ? "" : "s"} with issues, worst first</h4>
          {s.hosts.length === 0 ? <p className="small muted">None of the reachable hosts has an open finding.</p> : (
            <ul className="rd-list">
              {s.hosts.slice(0, 8).map((h) => (
                <li key={h.host}>
                  <button type="button" className="reflink linklike ta-left" onClick={() => props.onEntity("host", h.host, s.hosts.map((x) => x.host))}>
                    <SevChip severity={h.severity} /><span className="mono">{h.host}</span>
                    <span className="muted small">:{h.ports.slice(0, 4).join(", ")}{h.ports.length > 4 ? ` +${h.ports.length - 4}` : ""}</span>
                  </button>
                </li>
              ))}
              {s.hosts.length > 8 && <li className="small muted">…and {s.hosts.length - 8} more in Assets</li>}
            </ul>
          )}
        </div>
      </div>
    </Card>
  );
}
