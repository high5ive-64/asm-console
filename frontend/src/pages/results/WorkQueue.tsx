// The Findings tab with "Try the new Work screens" on: one list per view of workQueue(), in its order and with its reason, plus
// Everything, which is today's list. On a wide screen the current row is open in ReadingPane.tsx beside it, and keys move through it. What is
// saved goes through DecisionPanel.tsx: one finding in the pane, or the selected ones above the list. A host's name opens its window.
import { memo, useEffect, useEffectEvent, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { Dispatch, MouseEvent, ReactNode, SetStateAction } from "react";
import { createPortal } from "react-dom";
import type { Changes, Finding, FindingsResponse, NavLink, Overview, Scan, TriageHost, WorkFix } from "../../api";
import { capabilities } from "../../api";
import { gap } from "../../briefing";
import { Button, Chip, Empty, LoadError, useMenu, useToast } from "../../components/ui";
import { Choice, choicesFor, Decided, leaveOut } from "../../decision";
import { usePrefs } from "../../designs";
import { around, beside, capGroups, groupRows, GROUPS, matches, nameRows, notLookedAt, ownersOf, rowHosts, VIEWS, viewOf } from "../../queueView";
import { invalidateScan, useScan } from "../../scanData";
import type { ListPlace } from "../../viewState";
import { useStages } from "../../stages";
import { fmtHosts, SEVS } from "../../transforms";
import { Placed, QueueHost, QueueView, workQueue } from "../../workQueue";
import { Dot, Glance, SEV_COLOR, sevSegs } from "../../components/Glance";
import { SevChip } from "./AttackPathCards";
import { DecisionPanel, Draft, KEY, OpenTicket } from "./DecisionPanel";
import type { FindingDraft } from "./FindingPage";
import { useMediaQuery } from "./EntityDrawer";
import { HostNames, HostWindow } from "./HostWindow";
import { KeysList, ReadingPane } from "./ReadingPane";
import { TicketPanel, ticketLabel } from "./TicketPanel";
import { leaveList, listPlace, NotCheckedNote, readView, RiskChip, View, viewUrl } from "./shared";

type Filter = View["filter"];
interface ListProps { scanId: string; initial: Filter; onOpen: (id: number, sibs?: number[], view?: "triage") => void; go: (l: NavLink) => void }

const STEP = 200;   // rows drawn at a time
const day = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;
const text = (v: string | boolean | undefined) => (typeof v === "string" ? v : "");

const idOf = (p: Placed | undefined): number | null => (p && "id" in p.item ? p.item.id : null);
const NO_ROWS: Placed[] = [];
const BLANK: Draft = { choice: null, reason: "", note: "" };
const OVER = '[role="dialog"], [role="alertdialog"], dialog[open], .more-panel';   // what is open over the list
/** The row being read. `order` is the list when it was last in it, so the next one is known after it has gone; `where` is the view and filters. */
interface Current { key: string; p: Placed; order: string[]; where: string }
/** What a row tells the list. It never changes, so moving the current row draws two rows again, not all of them. */
interface RowActs { focus: (row: string) => void; press: (row: string) => void; click: (id: number, row: string, e: MouseEvent) => void; select: (id: number) => void; host: (host: string) => void; decide: () => void }

const Row = memo(function Row({ p, rowKey, hosts, current, selected, noted, keys, acts }: { p: Placed; rowKey: string; hosts: ReadonlyMap<string, QueueHost>; current: boolean; selected: boolean; noted: boolean; keys: boolean; acts: RowActs }) {
  const f = "id" in p.item ? p.item : null, old = "id" in p.item ? null : p.item;
  const oldUrl = old?.finding_id !== undefined && old.scan_id && capabilities().files ? `/scans/${old.scan_id}?tab=finding&id=${old.finding_id}` : undefined;
  const on = rowHosts(p, hosts), { names, none } = ownersOf(on, hosts);
  const uid = useId();   // two rows can have the same title: the button is described by what tells them apart
  const more = f?.cves?.filter((c) => !f.title.includes(c)) ?? [];
  // the soonest host clock; work that is done with has none to show
  const sla = p.view === "fix" || p.view === "dismissed" ? undefined
    : on.flatMap((h) => hosts.get(h)?.work?.sla ?? []).sort((a, b) => a.left_days - b.left_days)[0];
  return (
    <li className="fgroup" onFocus={() => acts.focus(rowKey)}>
      <div className={`fgroup-head fissue-head q-row${f ? "" : " q-still"}${current ? " q-cur" : ""}`}>
        {f ? <label className="q-pick"><input type="checkbox" checked={selected} aria-label={`Select ${f.title}`} aria-describedby={`${uid}-why`} aria-keyshortcuts={keys && current ? "x" : undefined} onChange={() => acts.select(f.id)} /></label> : <span />}
        <span id={`${uid}-sev`}><SevChip severity={p.item.severity} /></span>
        <div className="q-main">
          {f ? <button type="button" className="fgroup-toggle fgroup-title q-title" data-row={rowKey} aria-current={current || undefined} aria-describedby={`${uid}-sev ${uid}-why`}
            onMouseDown={() => acts.press(rowKey)} onClick={(e) => acts.click(f.id, rowKey, e)}>{f.title}</button>
            : <span className="q-title" data-row={rowKey} aria-current={current || undefined} tabIndex={-1}>{p.item.title}</span>}
          <span id={`${uid}-why`} className="small muted"><b className="q-why">{p.reason}</b>{on.length > 0 && <> · {f ? <HostNames hosts={on} known={(h) => hosts.has(h)} onOpen={acts.host} /> : <span className="mono" title={on.length > 3 ? on.join("\n") : undefined}>{fmtHosts(on)}</span>}</>}</span>
          {more.length > 0 && <span className="small muted">{more.slice(0, 3).join(", ")}{more.length > 3 && ` +${more.length - 3}`}</span>}
          {noted && <span className="small q-noted">Your note here isn't saved yet.</span>}
          {f && current && <button type="button" className="linklike small q-go" onClick={acts.decide}>Go to the decision</button>}
          {old && <span className="small muted">{oldUrl ? <a href={oldUrl} target="_blank" rel="noreferrer" aria-label={`Open “${old.title}” in the earlier scan, in a new tab`} title="Opens in a new tab">From an earlier scan</a> : "From an earlier scan"}{old.last_seen && `, last seen ${day(old.last_seen)}`}</span>}{/* a new tab: the list keeps its place and any unsaved notes */}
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
});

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

export function WorkQueue(props: { scan: Scan; initial: Filter; onOpen: ListProps["onOpen"]; go: (l: NavLink) => void; last: Decided | null; onLast: (d: Decided | null) => void; drafts: Record<number, FindingDraft>; onDraft: (id: number) => Dispatch<SetStateAction<FindingDraft | null>>; everything: (p: ListProps) => ReactNode }) {
  const { scan, onOpen } = props;
  const [filter, setFilter] = useState<Filter>(() => ({ ...props.initial, view: viewOf(props.initial) }));
  const [place] = useState(() => { const p = listPlace(scan.id); return p?.row && JSON.stringify(p.filter) === JSON.stringify(props.initial) ? p : null; });
  const [shown, setShown] = useState(place?.shown ?? STEP);
  const [cur, setCur] = useState<Current | null>(null);
  const [sel, setSel] = useState<ReadonlySet<number>>(new Set()), [dropped, setDropped] = useState(0), [batchDraft, setBatchDraft] = useState<Draft & { earlier?: true }>(BLANK);      // `earlier`: its note was written for another selection
  const [done, setDone] = useState<{ ids: number[]; left?: true; batch?: true } | null>(place && { ids: [place.opened], left: true }), [said, setSaid] = useState<{ n: number; text: string } | null>(null), [undoShown, setUndoShown] = useState(false);
  const select = (ids: number[]) => { setSel(new Set(ids)); setDropped(0); if (!ids.length) setBatchDraft((d) => (d.note.trim() ? { ...BLANK, note: d.note, earlier: true } : BLANK)); };
  const [host, setHost] = useState<string | null>(null);   // the host whose window is open
  const [ticket, setTicket] = useState<(OpenTicket & { id: number }) | null>(null);   // and the ticket, held here so that the pane can go while it is being written
  const view = viewOf(filter), severity = text(filter.severity), q = text(filter.q), group = text(filter.group);
  // like the other tabs' filters: kept in the address without a history entry each
  useEffect(() => window.history.replaceState(window.history.state, "", viewUrl({ tab: "findings", filter })), [filter]);
  const put = (patch: Filter) => {
    setFilter({ ...filter, ...patch });
    setShown(STEP);
    if (!("group" in patch)) select([]);
  };

  const findings = useScan<FindingsResponse>(scan.id, "/findings");
  const triage = useScan<{ hosts: TriageHost[]; fixes?: WorkFix[] }>(scan.id, "/triage");
  const changes = useScan<Changes>(scan.id, "/changes");
  const sources = [
    { what: "the findings", ...findings }, { what: "owners and due dates", ...triage }, { what: "what this scan didn't check", ...changes },
  ];
  const busy = sources.some((s) => s.refreshing);   // after a change: the list stays as it is until every new answer is in, then changes once
  const failed = sources.filter((s) => s.error !== undefined);
  const [kept, setKept] = useState<{ queue: Record<QueueView, Placed[]>; hosts: ReadonlyMap<string, QueueHost>; fixes: WorkFix[] } | null>(null);
  const settled = !busy || !kept;
  const now = useMemo(() => (settled && findings.data && triage.data && changes.data ? {
    queue: workQueue(findings.data.findings, triage.data.hosts, new Date(), changes.data.findings?.not_checked),
    hosts: new Map(triage.data.hosts.map((h) => [h.host, h])), fixes: triage.data.fixes ?? [],
  } : null), [settled, findings.data, triage.data, changes.data]);
  if (now && now !== kept) setKept(now);
  const data = now ?? (failed.length ? null : kept), queue = data?.queue ?? null;
  const all = queue && view !== "all" ? queue[view] : null;
  const list = useMemo(() => (all ?? NO_ROWS).filter((p) => matches(p, severity, q)), [all, severity, q]);
  const groups = useMemo(() => (data ? groupRows(list, group, data.hosts, data.fixes) : []), [list, group, data]);
  const named = useMemo(() => nameRows(groups), [groups]);
  const rows = useMemo(() => new Map(named.flat().map((r) => [r.key, r.p])), [named]);
  const order = useMemo(() => [...rows.keys()], [rows]);
  const byId = useMemo(() => new Map((findings.data?.findings ?? []).map((f) => [f.id, f])), [findings.data]);
  const lines = order.length;

  const ready = all !== null, [from, setFrom] = useState(place);
  const top = useRef<HTMLDivElement>(null), before = useRef<Set<string> | null>(null);
  const showView = (v: QueueView | "all") => {
    top.current?.querySelector<HTMLElement>(`[data-view="${v}"]`)?.focus();   // a link further down goes away with its view
    if (v === view) return;
    const f = readView().filter;   // today's list keeps its filters in the address: the two both have carry over, the rest stay behind
    setFilter({ view: v, severity: text(f.severity), q: text(f.q), group: text(f.group) });
    setShown(STEP);
    select([]);
    setCur(null);
    setFrom(null);
  };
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
  const ids = () => [...new Set([...rows.values()].flatMap((p) => idOf(p) ?? []))];
  const open = (id: number, row: string) => leave(row, id, ids());
  /** Not ours, from the pane: the host's window, or for a host without one the page the finding page sends it to. */
  const openHost = (id: number, row: string, host: string) => {
    if (data?.hosts.has(host)) return setHost(host);
    const sibs = around(ids(), id);
    leaveList({ scanId: scan.id, filter: readView().filter, row, shown, y: window.scrollY, opened: id, ids: sibs });
    props.go({ tab: "finding", filter: { id: String(id), view: "triage", host, ...(sibs.length > 1 ? { sibs: sibs.join(",") } : {}) } });
  };

  // ---- the current row. It changes only when the reader moves, decides or filters, never because the list was read again.
  const wide = useMediaQuery("(min-width: 1200px)") && view !== "all", keys = usePrefs().keys !== false, toast = useToast();
  const where = JSON.stringify([view, severity, q, group]), curId = idOf(cur?.p);
  const at = !cur ? undefined : rows.has(cur.key) ? cur.key : curId === null ? undefined : order.find((k) => idOf(rows.get(k)) === curId);
  const row = (key: string): Current => ({ key, p: rows.get(key)!, order, where });
  /** The row a finding was opened from, or if it has left the view the one after it, else before. */
  const rowOf = (p: ListPlace) => {
    const i = p.ids.indexOf(p.opened), of = (id: number) => order.find((k) => idOf(rows.get(k)) === id);
    return rows.has(p.row) ? p.row : [p.opened, ...p.ids.slice(i + 1), ...p.ids.slice(0, Math.max(i, 0)).reverse()].map(of).find((k) => k !== undefined);
  };
  if (data && view !== "all") {
    if (cur && at !== undefined) { if (cur.key !== at || cur.order !== order || cur.where !== where) setCur(row(at)); }
    else if (cur ? cur.where !== where : wide && lines > 0) setCur(wide && lines > 0 ? row(order[0]) : null);
    const still = [...sel].filter((id) => list.some((p) => idOf(p) === id));
    if (still.length !== sel.size) { select(still); setDropped(dropped + sel.size - still.length); }
  }
  const moveTo = (key: string) => { if (rows.has(key)) setCur((c) => (c?.key === key ? c : row(key))); };
  const wanted = useRef<string | null>(null);
  const focusRow = (key: string) => {
    const e = document.querySelector<HTMLElement>(`[data-row="${CSS.escape(key)}"]`);
    wanted.current = e ? null : key;      // not drawn yet: after the next draw
    e?.focus({ preventScroll: true });
    e?.scrollIntoView({ block: "nearest" });
  };
  useLayoutEffect(() => { if (wanted.current) focusRow(wanted.current); });
  const goTo = (key: string) => {
    let n = shown;
    while (n < lines && !capGroups(groups, n).some((g, i) => named[i].slice(0, g.rows.length).some((l) => l.key === key))) n += STEP;
    setShown(n);
    moveTo(key);
    focusRow(key);
  };
  const draft = curId === null ? undefined : props.drafts[curId];
  const choose = (id: number, choice: Choice | null) => props.onDraft(id)((d) => (choice ? { ...BLANK, ...d, id, choice } : null));
  const shownId = wide && cur ? curId : null, wasShown = useRef<number | null>(null);
  const leftPane = useEffectEvent((id: number) => {      // the pane has moved off a finding: what was only opened is closed, what was typed is kept
    const note = props.drafts[id]?.note.trim();
    if (!note) props.onDraft(id)(null);
    else toast(`Your note on ${byId.get(id)?.title ?? "that finding"} is kept until you go back and save or cancel it.`);
  });
  useEffect(() => {
    const id = wasShown.current;
    wasShown.current = shownId;
    if (id !== null && id !== shownId) leftPane(id);
  }, [shownId]);
  const ticketChanged = () => { invalidateScan(scan.id); if (ticket) setDone({ ids: [ticket.id], left: true }); };
  const closeTicket = () => {
    if (!ticket) return;
    props.onDraft(ticket.id)((d) => (d?.note.trim() ? { ...d, choice: null } : null));
    setTicket(null);
    const box = paneBox.current?.querySelector<HTMLElement>(".dc");
    if (box) box.focus();
    else if (at !== undefined) focusRow(at);      // the pane went while it was open
  };
  const noteKept = !sel.size && !!batchDraft.note.trim();
  useEffect(() => { if (noteKept) toast("Your note for the selection is kept. Select findings again to use it."); }, [noteKept, toast]);

  // ---- after something was saved here: once the list is right again, on to the next if the current one left
  const settle = useEffectEvent(() => {
    if (!done || busy || !data || document.querySelector(OVER)) return;      // not under an open ticket or host window
    setDone(null);
    const on = document.activeElement, free = on === document.body || !!on?.closest(".q-pane, .q-batch") || (!!done.left && !!on?.matches("[role=tab]"));      // the tab: where a host's window leaves it when its opener has gone
    const say = (text: string) => setSaid({ n: (said?.n ?? 0) + 1, text });
    if (cur && at === undefined && curId !== null && done.ids.includes(curId)) {
      const next = beside(cur.order, cur.key, 1, (k) => rows.has(k)) ?? beside(cur.order, cur.key, -1, (k) => rows.has(k)) ?? order[0];
      say(done.left ? `${cur.p.item.title} left this view.` : props.last?.text ?? "");
      if (next === undefined) { setCur(null); if (free) top.current?.querySelector<HTMLElement>(`[data-view="${view}"]`)?.focus(); }
      else if (free) goTo(next);
      else moveTo(next);
      return;
    }
    if (done.batch && !inPane && !sel.size) say(props.last?.text ?? "");      // a panel that is still there says it itself
    if (on === document.body) {
      if (at !== undefined) focusRow(at);
      else top.current?.querySelector<HTMLElement>(`[data-view="${view}"]`)?.focus();
    }
  });
  useEffect(() => { settle(); });      // after the host window has given the focus back

  // ---- keys
  const menu = useMenu(true), undo = useRef<(() => void) | null>(null), batchBox = useRef<HTMLDivElement>(null), paneBox = useRef<HTMLDivElement>(null);
  const picked = [...sel].flatMap((id) => byId.get(id) ?? []), f: Finding | undefined = curId === null ? undefined : byId.get(curId);
  const ask = (c: Choice) => {
    const inBatch = sel.size > 0, items = inBatch ? leaveOut(picked, true).items : f ? [f] : [];
    if (inBatch && (c === "host" || c === "send")) return toast("Not ours and Send to owner are for one finding at a time. Clear the selection first.");
    if (!inBatch && !cur) return toast("Choose a finding first.");
    if (!inBatch && !f) return toast("This scan didn't check it, so there is nothing to decide.");
    if (!inBatch && !wide) return toast("Open the finding to decide on it.");
    if (!choicesFor(items).includes(c)) return toast("That choice doesn't fit what is here now.");
    const was = inBatch ? batchDraft.choice : draft?.choice, box = (inBatch ? batchBox : paneBox).current;
    if (was || document.activeElement === document.body) box?.querySelector<HTMLElement>(was === c ? ".dc-box[tabindex], .dc-box form" : ".dc")?.focus();      // open already; or else closing it gives the focus to the panel, not to one that has gone or to nothing
    if (inBatch) setBatchDraft({ ...batchDraft, choice: c });
    else choose(curId!, c);
  };
  const onKey = useEffectEvent((e: KeyboardEvent) => {
    const t = e.target instanceof HTMLElement ? e.target : document.body, k = e.key.toLowerCase();
    if (!keys || !data || view === "all" || e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey || (e.shiftKey && k !== "?") || e.isComposing || e.keyCode === 229
      || t.isContentEditable || t.matches("textarea, select, input:not([type=checkbox], [type=radio])") || document.querySelector(OVER)) return;
    if (e.repeat && k !== "j" && k !== "k") return;
    const reasons = t.closest("form.dismiss")?.querySelectorAll<HTMLInputElement>("input[type=radio]");
    const choice = (Object.keys(KEY) as Choice[]).find((c) => KEY[c] === k);
    if (k === "enter") {
      if (curId !== null && cur && !t.closest("button, a, summary, input, .dc-box")) { e.preventDefault(); open(curId, cur.key); }
      return;
    }
    if (reasons && /^[1-9]$/.test(k)) { const r = reasons[Number(k) - 1]; r?.click(); r?.focus(); return; }
    if (!choice && !["j", "k", "x", "u", "?"].includes(k)) return;
    e.preventDefault();
    if (k === "?") return menu.setOpen(true);
    if (k === "u") return undo.current ? undo.current() : toast("Nothing to undo here.");
    if (k === "x") return curId !== null && at !== undefined ? toggle(curId) : toast(cur ? "This one can't be selected." : "Choose a finding first.");
    if ([...document.querySelectorAll<HTMLTextAreaElement>(".q-batch textarea")].some((a) => a.value.trim())) return toast("Save or cancel what you are writing first.");
    if (choice) return ask(choice);
    const next = cur ? beside(cur.order, cur.key, k === "j" ? 1 : -1, (x) => rows.has(x)) : order[0];
    if (next !== undefined) goTo(next);
  });
  useEffect(() => {
    const on = (e: KeyboardEvent) => onKey(e);
    document.addEventListener("keydown", on);
    return () => document.removeEventListener("keydown", on);
  }, []);

  // ---- the selection
  const toggle = (id: number) => { select(sel.has(id) ? [...sel].filter((x) => x !== id) : [...sel, id]); };
  const add = (ps: { p: Placed }[]) => { select([...sel, ...ps.flatMap(({ p }) => idOf(p) ?? [])]); };
  const pressed = useRef(false);
  const click = (id: number, key: string, e: MouseEvent) => {      // the mouse chooses first and opens the one already chosen; Enter and Space open (detail 0)
    if (wide && e.detail > 0 && !pressed.current) moveTo(key);
    else open(id, key);
  };
  const live = useRef({ moveTo, toggle, click, cur });
  useLayoutEffect(() => { live.current = { moveTo, toggle, click, cur }; });
  const comeBack = useEffectEvent(() => {   // back from a finding: the same row, at the same height. After the line above, as the focus moves the current row
    if (!ready || !from) return;
    const key = rowOf(from);
    if (key !== undefined) document.querySelector<HTMLElement>(`[data-row="${CSS.escape(key)}"]`)?.focus({ preventScroll: true });
    window.scrollTo(0, from.y);
    setFrom(null);
  });
  useLayoutEffect(() => { if (ready) comeBack(); }, [ready]);
  const acts = useMemo<RowActs>(() => ({
    focus: (key) => live.current.moveTo(key),
    press: (key) => { pressed.current = live.current.cur?.key === key; },
    click: (id, key, e) => live.current.click(id, key, e),
    select: (id) => live.current.toggle(id),
    host: setHost,
    decide: () => paneBox.current?.querySelector<HTMLElement>(".dc")?.focus(),
  }), []);

  const count = (n: number) => (busy ? "…" : n);
  const sevs = new Set(severity ? severity.split(",") : []);
  const flip = (s: string) => put({ severity: SEVS.filter((x) => (x === s ? !sevs.has(x) : sevs.has(x))).join(",") });
  const drawnRows = drawn.map((g, i) => named[i].slice(0, g.rows.length));
  const selectable = new Set(drawnRows.flat().flatMap((l) => idOf(l.p) ?? [])).size;
  const hidden = [...sel].filter((id) => !drawnRows.some((g) => g.some((l) => idOf(l.p) === id))).length;
  const pickAll = useRef<HTMLButtonElement>(null), others = f ? (findings.data?.findings ?? []).filter((x) => x.issue === f.issue && x.id !== f.id).length : 0;
  const showPane = wide && !!cur, panel = { scanId: scan.id, keys, onLast: props.onLast };
  // Undo is in one place: with the selection, else in the pane, else above the list. That last one stays once shown, to say how the undo went.
  const inPane = showPane && !sel.size && (!!f || !!props.last), above = !sel.size && !inPane && (!!props.last || undoShown);
  if (above && !undoShown) setUndoShown(true);
  const seen = (id: number) => { const key = order.find((k) => idOf(rows.get(k)) === id); if (key !== undefined && wide) goTo(key); else open(id, key ?? ""); };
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
      {host && <HostWindow key={host} scanId={scan.id} host={host} onSaved={() => { if (curId !== null) setDone({ ids: [curId], left: true }); }} onClose={() => setHost(null)} />}
      {ticket && createPortal(
        <TicketPanel scanId={scan.id} host={ticket.host} ticket={ticket.url} ticketLabel={ticket.url ? ticketLabel(ticket.url) : ""} ticketState={triage.data?.hosts.find((h) => h.host === ticket.host)?.ticket_state}
          onCreated={(url) => { setTicket({ ...ticket, url }); ticketChanged(); }} onChanged={ticketChanged} onPolled={ticketChanged} onClose={closeTicket} />, document.body)}
      {view === "all" ? (
        <>
          {/* today's list says itself when the other two don't load */}
          {triage.error !== undefined && <LoadError compact what="owners and due dates" error={triage.error} onRetry={triage.reload} />}
          {props.everything({ scanId: scan.id, initial: filter, go: props.go, onOpen: (id, sibs, v) => leave("", id, sibs ?? [id], v) })}
        </>
      ) : failed.length ? (
        <>
          {failed.map((s) => <LoadError key={s.what} what={s.what} error={s.error} onRetry={s.reload} />)}
          {(!!draft?.note.trim() || !!batchDraft.note.trim()) && <p className="small">What you typed is kept.</p>}
        </>
      )
      : !all || !queue ? <Empty>Loading…</Empty> : (
        <>
          {!busy && <Glance bare name="Findings by severity" segs={sevSegs((s) => all.filter((p) => p.item.severity === s).length)} on={(s) => sevs.has(s)} onPick={flip}>
            <b>{all.filter((p) => p.item.severity === "critical" || p.item.severity === "high").length} of {all.length}</b> here {all.length === 1 ? "is" : "are"} critical or high.
          </Glance>}
          <div className="toolbar wrap">
            <input className="search" aria-label="Search findings" placeholder="Search title or host…" value={q} onChange={(e) => put({ q: e.target.value })} />
            <span className="chips">
              {SEVS.map((s) => (
                <button key={s} type="button" className={`chip sev-${s} ${sevs.has(s) ? "on" : ""}`} aria-pressed={sevs.has(s)}
                  onClick={() => flip(s)}>
                  <Dot color={SEV_COLOR[s]} />{s} <span className="chip-n">{count(all.filter((p) => p.item.severity === s).length)}</span>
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
          <span className="sr-only" role="status">{said && <span key={said.n}>{said.text}</span>}</span>
          {view !== "not_checked" && !(view === "needs" && !all.length) && <NotCheckedNote scanId={scan.id} go={() => showView("not_checked")} />}
          <div className="inline wrap small q-tools">
            {selectable > 0 && <button ref={pickAll} type="button" className="btn btn-ghost btn-sm" onClick={() => add(drawnRows.flat())}>Select all {selectable} shown</button>}
            <span role="status">{sel.size > 0 && `${sel.size} selected.`}{hidden > 0 && ` ${hidden} of them ${hidden === 1 ? "isn't" : "aren't"} shown here yet.`}{dropped > 0 && ` ${dropped} left this list, so ${dropped === 1 ? "it is" : "they are"} no longer selected.`}</span>
            {sel.size > 0 && <Button small kind="ghost" onClick={() => { select([]); pickAll.current?.focus(); }}>Clear selection</Button>}
            <span className="more q-help">
              <button ref={menu.btn} type="button" className="btn btn-ghost btn-sm" aria-expanded={menu.open} aria-haspopup="dialog" aria-keyshortcuts={keys ? "?" : undefined} onClick={() => menu.setOpen(!menu.open)}>Keys{keys && <> <kbd className="kbd" aria-hidden="true">?</kbd></>}</button>
              {menu.open && <KeysList box={menu.box} btn={menu.btn} />}
            </span>
          </div>
          {(sel.size > 0 || above) && (
            <div ref={batchBox} className={`q-batch${keys ? " q-digits" : ""}`}>
              <DecisionPanel key={sel.size ? "batch" : "undo"} {...panel} batch={sel.size > 0} note={batchDraft.earlier && batchDraft.choice === "fp" ? "The note below was kept from an earlier selection." : undefined} findings={picked} choice={batchDraft.choice} onChoice={(c) => setBatchDraft(c ? { ...batchDraft, choice: c } : BLANK)} draft={batchDraft} onDraft={(x) => setBatchDraft({ ...batchDraft, ...x })} last={props.last} undoRef={undo}
                onSaved={(saved) => {      // not always these: a lost reply for another finding can be settled here
                  if (saved.some((id) => sel.has(id))) {
                    setBatchDraft(BLANK);
                    setSel((now) => new Set([...now].filter((id) => !sel.has(id))));      // `sel` as it was when this was pressed: one ticked since stays
                  }
                  setDone({ ids: saved, batch: true });
                }} onChanged={() => undefined} onOpen={seen} onHost={() => undefined} />
            </div>
          )}
          <div className={showPane ? "q-cols" : undefined}>
            <div className="stack q-list">
              {drawn.map((g, i) => (
                <section key={g.name ?? ""} className="q-group">
                  {g.name !== null && <div className="q-group-head"><h3>{g.name} <small>{busy ? "…" : plural(g.total, "finding")}</small></h3>
                    {drawnRows[i].some((l) => idOf(l.p) !== null) && <button type="button" className="linklike small" aria-label={`Select all ${drawnRows[i].filter((l) => idOf(l.p) !== null).length} shown in ${g.name}`} onClick={() => add(drawnRows[i])}>Select all {drawnRows[i].filter((l) => idOf(l.p) !== null).length} shown</button>}</div>}
                  <ul className="fgroups">
                    {drawnRows[i].map(({ key, p }) => <Row key={key} rowKey={key} p={p} hosts={data!.hosts} current={wide && key === at} selected={sel.has(idOf(p) ?? -1)} noted={!!props.drafts[idOf(p) ?? -1]?.note.trim()} keys={keys} acts={acts} />)}
                  </ul>
                </section>
              ))}
              {left > 0 && <div><Button small kind="ghost" onClick={showMore}>Show more{busy ? "" : ` (${left} left)`}</Button></div>}
            </div>
            {showPane && (
              <div ref={paneBox} className={keys && !sel.size ? "q-digits" : undefined}>
                <ReadingPane scanId={scan.id} p={f ? { ...cur.p, item: f } as Placed : cur.p} view={VIEWS.find((v) => v.id === view)!.label} hosts={rowHosts(cur.p, data!.hosts)} gone={at === undefined} keys={keys} onOpen={(id) => open(id, cur.key)}>
                  {(f || inPane) && (
                    <DecisionPanel key={curId ?? "none"} {...panel} keys={keys && !sel.size} findings={f ? [f] : []} choice={draft?.choice ?? null} onChoice={(c) => { if (curId !== null) choose(curId, c); }} draft={draft ?? BLANK} onDraft={(x) => { if (curId !== null) props.onDraft(curId)({ ...BLANK, ...draft, ...x, id: curId }); }} last={inPane ? props.last : null} undoRef={inPane ? undo : undefined}
                      note={others ? `This covers only this finding, not the other ${others} in its issue.` : undefined}
                      onSaved={(saved) => setDone({ ids: saved })} onChanged={() => undefined} onTicket={(t) => { if (curId !== null) setTicket({ ...t, id: curId }); }}
                      onOpen={seen} onHost={(h) => { props.onDraft(curId!)((d) => (d?.note.trim() ? { ...d, choice: null } : null)); openHost(curId!, cur.key, h); }} />
                  )}
                </ReadingPane>
              </div>
            )}
          </div>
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
