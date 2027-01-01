// The Findings tab with "Try the new Work screens" on: one list per view of workQueue(), in its order and with its reason, plus
// Everything, which is today's list. A row opens the finding's page and a host's name its window; nothing is saved from here.
import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import type { Changes, FindingsResponse, NavLink, Overview, Scan, TriageHost, WorkFix } from "../../api";
import { gap } from "../../briefing";
import { Button, Chip, Empty, LoadError } from "../../components/ui";
import { around, capGroups, groupRows, GROUPS, matches, notLookedAt, ownersOf, rowHosts, VIEWS, viewOf } from "../../queueView";
import { useScan } from "../../scanData";
import { useStages } from "../../stages";
import { fmtHosts, SEVS } from "../../transforms";
import { Placed, QueueHost, QueueView, workQueue } from "../../workQueue";
import { SevChip } from "./AttackPathCards";
import { HostNames, HostWindow } from "./HostWindow";
import { leaveList, listPlace, NotCheckedNote, readView, RiskChip, View, viewUrl } from "./shared";

type Filter = View["filter"];
interface ListProps { scanId: string; initial: Filter; onOpen: (id: number, sibs?: number[], view?: "triage") => void; go: (l: NavLink) => void }

const STEP = 200;   // rows drawn at a time
const day = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;
const text = (v: string | boolean | undefined) => (typeof v === "string" ? v : "");

function Row({ p, rowKey, hosts, onOpen, onHost }: { p: Placed; rowKey: string; hosts: ReadonlyMap<string, QueueHost>; onOpen: (id: number, row: string) => void; onHost: (host: string) => void }) {
  const f = "id" in p.item ? p.item : null, old = "id" in p.item ? null : p.item;
  const on = rowHosts(p, hosts), { names, none } = ownersOf(on, hosts);
  const uid = useId();   // two rows can have the same title: the button is described by what tells them apart
  const more = f?.cves?.filter((c) => !f.title.includes(c)) ?? [];
  // the soonest host clock; work that is done with has none to show
  const sla = p.view === "fix" || p.view === "dismissed" ? undefined
    : on.flatMap((h) => hosts.get(h)?.work?.sla ?? []).sort((a, b) => a.left_days - b.left_days)[0];
  return (
    <li className="fgroup">
      <div className={`fgroup-head fissue-head q-row${f ? "" : " q-still"}`}>
        <span id={`${uid}-sev`}><SevChip severity={p.item.severity} /></span>
        <div className="q-main">
          {f ? <button type="button" className="fgroup-toggle fgroup-title q-title" data-row={rowKey} aria-describedby={`${uid}-sev ${uid}-why`} onClick={() => onOpen(f.id, rowKey)}>{f.title}</button>
            : <span className="q-title" data-row={rowKey} tabIndex={-1}>{p.item.title}</span>}
          <span id={`${uid}-why`} className="small muted"><b className="q-why">{p.reason}</b>{on.length > 0 && <> · {f ? <HostNames hosts={on} known={(h) => hosts.has(h)} onOpen={onHost} /> : <span className="mono" title={on.length > 3 ? on.join("\n") : undefined}>{fmtHosts(on)}</span>}</>}</span>
          {more.length > 0 && <span className="small muted">{more.slice(0, 3).join(", ")}{more.length > 3 && ` +${more.length - 3}`}</span>}
          {old && <span className="small muted">From an earlier scan{old.last_seen && `, last seen ${day(old.last_seen)}`}</span>}
        </div>
        <span className="fgroup-facts small">
          {f?.kev && <Chip tone="bad">Known exploited</Chip>}
          {f && <RiskChip score={f.risk} band={f.risk_band} reasons={f.risk_reasons} />}
          <span className={names.length ? "" : "muted"} title={names.length > 1 ? names.join(", ") : undefined}>
            {names.length === 0 ? "No owner" : `${names[0]}${names.length > 1 ? ` +${names.length - 1}` : ""}${none ? `, no owner on ${plural(none, "host")}` : ""}`}
          </span>
          {sla && <span className={sla.overdue ? "sla-over" : "muted"}>{sla.overdue ? "Late, was due" : "Due"} {day(sla.due)}</span>}
        </span>
        {f && <span className="chev" aria-hidden="true">›</span>}
      </div>
    </li>
  );
}

/** Needs you with nothing in it: says what the scan didn't look at, never that all is well (#517). */
function NothingToDo({ scanId, changes, notChecked, plan, show }: { scanId: string; changes: Changes | undefined; notChecked: number; plan: number; show: (v: QueueView) => void }) {
  const o = useScan<Overview>(scanId, "/overview"), stages = useStages();
  if (o.refreshing || (!o.data && !o.error)) return <Empty>Loading…</Empty>;
  const gaps = o.data ? notLookedAt(o.data, changes, stages) : [];
  const but = notChecked || (o.data && gap(o.data, changes)) ? ", but this scan didn't look at everything" : o.error ? ", but this scan may not have looked at everything" : " in what this scan checked";
  return (
    <div className="empty q-empty">
      <h3>Nothing here needs you{but}</h3>
      {o.error !== undefined && <LoadError compact what="what this scan looked at" error={o.error} onRetry={o.reload} />}
      {(gaps.length > 0 || notChecked > 0) && (
        <ul>
          {notChecked > 0 && <li><button type="button" className="linklike" onClick={() => show("not_checked")}>{plural(notChecked, "earlier finding")} {notChecked === 1 ? "wasn't" : "weren't"} checked</button>: neither fixed nor confirmed</li>}
          {gaps.map((g) => <li key={g}>{g}</li>)}
        </ul>
      )}
      {plan > 0 && <p><button type="button" className="linklike" onClick={() => show("plan")}>{plural(plan, "finding")} can wait</button> for planned work.</p>}
    </div>
  );
}

export function WorkQueue(props: { scan: Scan; initial: Filter; onOpen: ListProps["onOpen"]; go: (l: NavLink) => void; everything: (p: ListProps) => ReactNode }) {
  const { scan, onOpen } = props;
  const [filter, setFilter] = useState<Filter>(() => ({ ...props.initial, view: viewOf(props.initial) }));
  const [place] = useState(() => { const p = listPlace(scan.id); return p?.row && JSON.stringify(p.filter) === JSON.stringify(props.initial) ? p : null; });
  const [shown, setShown] = useState(place?.shown ?? STEP);
  const [host, setHost] = useState<string | null>(null);   // the host whose window is open
  const view = viewOf(filter), severity = text(filter.severity), q = text(filter.q), group = text(filter.group);
  // like the other tabs' filters: kept in the address without a history entry each
  useEffect(() => window.history.replaceState(window.history.state, "", viewUrl({ tab: "findings", filter })), [filter]);
  const put = (patch: Filter) => { setFilter({ ...filter, ...patch }); setShown(STEP); };

  const findings = useScan<FindingsResponse>(scan.id, "/findings");
  const triage = useScan<{ hosts: TriageHost[]; fixes?: WorkFix[] }>(scan.id, "/triage");
  const changes = useScan<Changes>(scan.id, "/changes");
  const sources = [
    { what: "the findings", ...findings }, { what: "owners and due dates", ...triage }, { what: "what this scan didn't check", ...changes },
  ];
  const hosts = useMemo(() => new Map((triage.data?.hosts ?? []).map((h) => [h.host, h])), [triage.data]);
  const queue = useMemo(
    () => (findings.data && triage.data && changes.data ? workQueue(findings.data.findings, triage.data.hosts, new Date(), changes.data.findings?.not_checked) : null),
    [findings.data, triage.data, changes.data]);
  const all = queue && view !== "all" ? queue[view] : null;
  const list = useMemo(() => (all ?? []).filter((p) => matches(p, severity, q)), [all, severity, q]);
  const groups = useMemo(() => groupRows(list, group, hosts, triage.data?.fixes ?? []), [list, group, hosts, triage.data]);
  const lines = groups.reduce((n, g) => n + g.total, 0);

  const ready = all !== null, back = useRef(place);
  const top = useRef<HTMLDivElement>(null), before = useRef<Set<string> | null>(null);
  const showView = (v: QueueView | "all") => {
    top.current?.querySelector<HTMLElement>(`[data-view="${v}"]`)?.focus();   // a link further down goes away with its view
    if (v === view) return;
    const f = readView().filter;   // today's list keeps its filters in the address: the two both have carry over, the rest stay behind
    setFilter({ view: v, severity: text(f.severity), q: text(f.q), group: text(f.group) });
    setShown(STEP);
    back.current = null;
  };
  useLayoutEffect(() => {   // back from a finding: the same row, at the same height
    if (!ready || !back.current) return;
    document.querySelector<HTMLElement>(`[data-row="${CSS.escape(back.current.row)}"]`)?.focus({ preventScroll: true });
    window.scrollTo(0, back.current.y);
    back.current = null;
  }, [ready]);
  const drawn = capGroups(groups, shown), left = lines - drawn.reduce((n, g) => n + g.rows.length, 0);
  useLayoutEffect(() => {   // the last "Show more" goes away: on to the first row it brought
    if (!before.current) return;
    const was = before.current;
    before.current = null;
    if (!left) [...document.querySelectorAll<HTMLElement>("[data-row]")].find((e) => !was.has(e.dataset.row!))?.focus({ preventScroll: true });
  }, [shown, left]);
  const showMore = () => {
    before.current = new Set([...document.querySelectorAll<HTMLElement>("[data-row]")].map((e) => e.dataset.row!));
    setShown(shown + STEP);
  };
  const leave = (row: string, id: number, all: number[], v?: "triage") => {
    const ids = around(all, id);
    leaveList({ scanId: scan.id, filter: readView().filter, row, shown, y: window.scrollY, opened: id, ids });
    onOpen(id, ids, v);
  };
  const open = (id: number, row: string) => leave(row, id, [...new Set(groups.flatMap((g) => g.rows.flatMap((p) => ("id" in p.item ? [p.item.id] : []))))]);

  const busy = sources.some((s) => s.refreshing);   // after a change: the list stays, the numbers wait for the new answers
  const count = (n: number) => (busy ? "…" : n);
  const failed = sources.filter((s) => s.error !== undefined);
  const sevs = new Set(severity ? severity.split(",") : []);
  return (
    <div className="stack" ref={top}>
      <div className="chips" role="group" aria-label="Views">
        {VIEWS.map((v) => (
          <button key={v.id} type="button" data-view={v.id} className={`chip ${view === v.id ? "on" : ""}`} aria-pressed={view === v.id} onClick={() => showView(v.id)}>
            {v.label}{queue && <> <span className="chip-n">{count(queue[v.id].length)}</span></>}
          </button>
        ))}
        <button type="button" data-view="all" className={`chip ${view === "all" ? "on" : ""}`} aria-pressed={view === "all"} onClick={() => showView("all")}>Everything</button>
      </div>
      {host && <HostWindow key={host} scanId={scan.id} host={host} onClose={() => setHost(null)} />}
      {view === "all" ? (
        <>
          {/* today's list says itself when the other two don't load */}
          {triage.error !== undefined && <LoadError compact what="owners and due dates" error={triage.error} onRetry={triage.reload} />}
          {props.everything({ scanId: scan.id, initial: filter, go: props.go, onOpen: (id, sibs, v) => leave("", id, sibs ?? [id], v) })}
        </>
      ) : failed.length ? failed.map((s) => <LoadError key={s.what} what={s.what} error={s.error} onRetry={s.reload} />)
      : !all || !queue ? <Empty>Loading…</Empty> : (
        <>
          <div className="toolbar wrap">
            <input className="search" aria-label="Search findings" placeholder="Search title or host…" value={q} onChange={(e) => put({ q: e.target.value })} />
            <span className="chips">
              {SEVS.map((s) => (
                <button key={s} type="button" className={`chip sev-${s} ${sevs.has(s) ? "on" : ""}`} aria-pressed={sevs.has(s)}
                  onClick={() => put({ severity: SEVS.filter((x) => (x === s ? !sevs.has(x) : sevs.has(x))).join(",") })}>
                  {s} <span className="chip-n">{count(all.filter((p) => p.item.severity === s).length)}</span>
                </button>
              ))}
            </span>
            <select value={group} onChange={(e) => put({ group: e.target.value })} aria-label="Group by">
              {GROUPS.map(([k, label]) => <option key={k} value={k}>{label}</option>)}
            </select>
            {(q || severity) && <button type="button" className="linklike small" onClick={() => { top.current?.querySelector<HTMLElement>("input.search")?.focus(); put({ q: "", severity: "" }); }}>Clear filters</button>}
          </div>
          <p className="muted small" role="status">
            {busy ? "Updating… " : q || severity ? `${list.length} of ${plural(all.length, "finding")}. ` : ""}{VIEWS.find((v) => v.id === view)!.about}
            {lines > list.length && " A finding on several is listed under each."}
          </p>
          {view !== "not_checked" && !(view === "needs" && !all.length) && <NotCheckedNote scanId={scan.id} go={() => showView("not_checked")} />}
          {drawn.map((g) => (
            <section key={g.name ?? ""} className="q-group">
              {g.name !== null && <h3>{g.name} <small>{busy ? "…" : plural(g.total, "finding")}</small></h3>}
              <ul className="fgroups">
                {g.rows.map((p, i) => {
                  const key = `${g.name ?? ""}|${"id" in p.item ? p.item.id : `old-${i}`}`;
                  return <Row key={key} rowKey={key} p={p} hosts={hosts} onOpen={open} onHost={setHost} />;
                })}
              </ul>
            </section>
          ))}
          {left > 0 && <div><Button small kind="ghost" onClick={showMore}>Show more{busy ? "" : ` (${left} left)`}</Button></div>}
          {!list.length && (
            all.length ? <Empty>No findings here match these filters.</Empty>
            : busy ? <Empty>Loading…</Empty>
            : view === "needs" ? <NothingToDo scanId={scan.id} changes={changes.data} notChecked={queue.not_checked.length} plan={queue.plan.length} show={showView} />
            : view === "not_checked" && !changes.data?.against ? <Empty>There is no earlier scan to compare with, so this can't be known yet.</Empty>
            : <Empty>Nothing in this view.</Empty>
          )}
        </>
      )}
    </div>
  );
}
