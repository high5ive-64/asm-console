// The briefing at the top of the Overview: the verdict, the three things to start with, what changed since the last scan, and what
// the scan couldn't see. Its sentences are built in src/briefing.ts. It adds no request: everything comes from the shared scan cache.
import { Changes, NavLink, Overview, WorkSummary } from "../../api";
import { type Line, type Part, sinceLast, unseen, verdict } from "../../briefing";
import { useScan } from "../../scanData";
import { Chip, Empty, LoadError } from "../../components/ui";
import { day } from "./RiskTop";
import { everyFinding, NotCheckedNote, SEV_TONE } from "./shared";
import { WorkChips } from "./WorkState";

export type WorkRow = { severity: string; title: string; meta: string; onClick: () => void; work?: WorkSummary };

/** The rows of the app's worst-first list: the briefing draws the first three, "Next in line" the rest. */
export function WorkRows({ rows }: { rows: WorkRow[] }) {
  return (
    <ul className="worklist">
      {rows.map((it, i) => (
        <li key={i}>
          <button className="wl-row" onClick={it.onClick}>
            <span className={`wl-accent sev-bg-${SEV_TONE[it.severity]}`} aria-hidden="true" />
            <Chip tone={SEV_TONE[it.severity]}>{it.severity}</Chip>
            <span className="wl-title">{it.title}</span>
            <span className="muted small wl-meta">{it.meta}</span>
            <WorkChips work={it.work} />
            <span className="wl-chev">›</span>
          </button>
        </li>
      ))}
    </ul>
  );
}

/** `rows` is null while the findings load; `all` is set when no list follows below, so the way to Findings stays. */
export function Briefing(props: {
  scanId: string; o: Overview; rows: WorkRow[] | null; all: boolean; error: unknown; retry: () => void; go: (l: NavLink) => void; toCoverage: () => void;
}) {
  const { o, go } = props;
  const { data: changes, error, reload } = useScan<Changes>(props.scanId, "/changes");
  const v = verdict(o, changes);
  const say = (parts: Part[]) => parts.map((p, i) => {
    if (typeof p === "string") return p;
    const { text, to } = p;
    return <button key={i} type="button" className="linklike" onClick={() => (to === "coverage" ? props.toCoverage() : go(to))}>{text}</button>;
  });
  const list = (label: string, lines: Line[]) => (
    <ul className="brief-list" aria-label={label}>
      {lines.map((l, i) => <li key={i}><span className={l.mark === "✓" ? "brief-ok" : l.mark === "–" ? "muted" : "brief-warn"} aria-hidden="true">{l.mark}</span><span>{say(l.parts)}</span></li>)}
    </ul>
  );
  const since = changes?.against?.finished_at ? day(changes.against.finished_at) : "the last scan";
  return (
    <section className="card ov-brief" aria-label="Briefing">
      <div className="card-body">
        <div>
          <h2><span className={`rag-text-${v.tone}`}>{v.word}</span> {say(v.why)}</h2>
          {v.next.length > 0 && <p className="muted m-0">{say(v.next)}</p>}
          <h3>Start here</h3>
          {props.error ? <LoadError compact what="the findings" error={props.error} onRetry={props.retry} />
            : !props.rows ? <Empty>Loading…</Empty>
            : props.rows.length ? <WorkRows rows={props.rows} />
            : <p className="m-0">Nothing above low severity in what this scan checked.</p>}
          {props.all && <button type="button" className="linklike small wl-more" onClick={() => go({ tab: "findings", filter: everyFinding() })}>All findings →</button>}
        </div>
        <div>
          <h3>Since {since}{o.status === "running" ? ", so far" : ""}</h3>
          {error ? <LoadError compact what="what changed, or what this scan didn't check" error={error} onRetry={reload} />
            : !changes ? <p className="muted m-0">Loading…</p> : list("What changed", sinceLast(changes))}
          <h3>Can you trust this?</h3>
          {list("What this scan couldn't see", unseen(o, changes))}
          {!error && <NotCheckedNote scanId={props.scanId} go={go} />}
        </div>
      </div>
    </section>
  );
}
