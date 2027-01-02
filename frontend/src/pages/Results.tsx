import { Dispatch, KeyboardEvent, ReactNode, SetStateAction, useCallback, useContext, useEffect, useRef, useState } from "react";
import { api, capabilities, NavLink, ResultsTab, Scan, SearchResponse } from "../api";
import type { Decided } from "../decision";
import { usePrefs } from "../designs";
import { invalidateScan, refreshScan } from "../scanData";
import { useStages } from "../stages";
import { Chip, Button, ErrorBoundary, MoreMenu, useNarrow } from "../components/ui";
import { AiScanTab } from "./results/Ai";
import { AssetsTab } from "./results/Assets";
import { AttackPathsTab } from "./results/AttackPaths";
import { ChangesTab } from "./results/Changes";
import { DnsTab } from "./results/Dns";
import { EntityDrawer } from "./results/EntityDrawer";
import { FilesTab } from "./results/Files";
import { FindingDraft, FindingPage } from "./results/FindingPage";
import { FindingsTab } from "./results/Findings";
import { IpsTab } from "./results/Ips";
import { OverviewTab, ScheduleControl } from "./results/Overview";
import { RiskDashboard } from "./results/RiskDashboard";
import { HostPage } from "./results/HostPage";
import { ReportsTab } from "./results/Reports";
import { TriageTab } from "./results/Triage";
import { WorkDashboard } from "./results/WorkDashboard";
import { WorkQueue } from "./results/WorkQueue";
import { Entity, EntityKind, OvSec, SEV_TONE, SectionsCtx, SeriesPoint, readView, setResultsOpen, tabLabel, viewUrl } from "./results/shared";

const SECTIONS: { key: string; label: string; tabs: ResultsTab[] }[] = [
  { key: "overview", label: "Overview", tabs: ["overview", "changes"] },
  { key: "inventory", label: "Inventory", tabs: ["assets", "ips", "dns", "host"] },
  { key: "risk", label: "Risk", tabs: ["risk", "paths"] },
  // a finding has its own page, with no sub-tab
  { key: "work", label: "Work", tabs: ["dashboard", "findings", "triage", "finding"] },
  { key: "outputs", label: "Outputs", tabs: ["ai", "reports", "files"] },
];

const NO_SUBTAB: ResultsTab[] = ["finding", "host"];
/** A page with no sub-tab of its own lights the one it was opened from. */
const PARENT: Partial<Record<ResultsTab, ResultsTab>> = { finding: "findings", host: "assets" };

/** Left, Right, Home and End move the focus along a tab bar, which is one Tab stop; Enter or Space opens the tab. */
const moveTab = (e: KeyboardEvent<HTMLElement>) => {
  const tabs = [...e.currentTarget.querySelectorAll<HTMLElement>("[role=tab]")], i = tabs.indexOf(e.target as HTMLElement);
  const to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: -1 }[e.key];
  if (to === undefined || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;   // Alt+Left is the browser's Back
  e.preventDefault();
  tabs.at(to % tabs.length)?.focus();
};

/** `head` is the scan's title and `actions` what its More menu holds; the header puts both in one row with the search (#518).
 *  `children` go between that row and the tabs. */
export function Results(props: { scan: Scan; head: ReactNode; actions?: ReactNode; onRun?: () => void; children?: ReactNode }) {
  const narrow = useNarrow();
  const prefs = usePrefs(), work = prefs.work !== false;
  const split = useContext(SectionsCtx) && prefs.layout !== "chapters";   // the sidebar opens one Overview section at a time
  useStages(); // tool labels come from the stage registry; re-render once it has loaded
  const [view0] = useState(readView);
  const [tab, setTab] = useState<ResultsTab>(view0.tab);
  const [filter, setFilter] = useState<Record<string, string | boolean>>(view0.filter);
  const [sec, setSec] = useState<OvSec>(view0.sec ?? "posture");
  useEffect(() => { setResultsOpen(true); return () => setResultsOpen(false); }, []);
  const shown = useRef({ tab: view0.tab, filter: JSON.stringify(view0.filter) });
  const [last, setLast] = useState<Decided | null>(null);   // what Undo puts back; it outlives the page it was decided on
  const [drafts, setDrafts] = useState<Record<number, FindingDraft>>({});   // and so does what is open and typed, for each finding
  const putDraft = (id: number): Dispatch<SetStateAction<FindingDraft | null>> => (x) => setDrafts(({ [id]: was, ...rest }) => {
    const draft = typeof x === "function" ? x(was ?? null) : x;
    return draft ? { ...rest, [id]: draft } : rest;
  });
  const [nav, setNav] = useState(0); // remounts the tab so a new link or tab click starts from its own filters
  const go = useCallback((l: NavLink) => {
    setFilter(l.filter ?? {});
    setTab(l.tab);
    shown.current = { tab: l.tab, filter: JSON.stringify(l.filter ?? {}) };
    setSec("posture");
    setNav((n) => n + 1);
    const url = viewUrl({ tab: l.tab, filter: l.filter ?? {} });
    if (url !== window.location.pathname + window.location.search + window.location.hash) window.history.pushState({}, "", url);
    window.dispatchEvent(new Event("asm-view"));   // the sidebar follows (#181)
    window.scrollTo({ top: 0 });
  }, []);
  // detail pane: a back-stack of entities (finding / host / path), so every drill-in pops out here and
  // keeps a breadcrumb trail back to the overview
  const [detail, setDetail] = useState<Entity[]>([]);
  useEffect(() => {   // Back / Forward between views of this scan, and the sidebar choosing a section (#181)
    const onPop = (e: PopStateEvent) => {
      const v = readView();
      if (!e.isTrusted) setDetail([]);   // a link in a drawer leads out of it (pushView). The Back button leaves it open: it may hold unsaved typing
      setSec(v.sec ?? "posture");
      const f = JSON.stringify(v.filter);
      if (v.tab === shown.current.tab && f === shown.current.filter) return;   // only the Overview section changed: no remount
      shown.current = { tab: v.tab, filter: f };
      setTab(v.tab);
      setFilter(v.filter);
      setNav((n) => n + 1);
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  const openEntity = useCallback((kind: EntityKind, id: string | number, sibs?: (string | number)[]) => {
    const e: Entity = { kind, id: String(id), sibs: sibs && sibs.length > 1 ? sibs.map(String) : undefined };
    setDetail((s) => (s.length && s[s.length - 1].kind === e.kind && s[s.length - 1].id === e.id ? s : [...s, e]));
  }, []);
  // a finding opens on its own page; the list it came from rides along as previous / next (capped to keep the URL short)
  const openFinding = useCallback((id: number, sibs?: number[], view?: "triage") => go({ tab: "finding", filter: { id: String(id), ...(view ? { view } : {}), ...(sibs && sibs.length > 1 ? { sibs: sibs.slice(0, 200).join(",") } : {}) } }), [go]);
  const closeDetail = useCallback(() => setDetail([]), []);
  const backDetail = useCallback(() => setDetail((s) => s.slice(0, -1)), []);
  const navSibling = useCallback((id: string) => {
    setDetail((s) => (s.length ? [...s.slice(0, -1), { ...s[s.length - 1], id }] : s));
  }, []);
  const goFromDrawer = useCallback((l: NavLink) => { setDetail([]); go(l); }, [go]);
  const running = props.scan.status === "running";
  // stages change the shared answers (scanData): fetch them again on opening the results, on each tab while the scan runs, and when it ends
  const runNav = running ? nav : 0;
  const ran = useRef(running);
  useEffect(() => {   // when it ends, a request still under way may have been answered before the last stage saved
    (ran.current && !running ? invalidateScan : refreshScan)(props.scan.id);
    ran.current = running;
  }, [running, runNav, props.scan.id]);
  const changes = (series?: SeriesPoint[] | null) => <ChangesTab key={nav} scanId={props.scan.id} go={go} onEntity={openEntity} series={series} />;
  const activeSection = SECTIONS.find((sec) => sec.tabs.includes(tab)) ?? SECTIONS[0];
  const share = (close?: () => void) => (
    <>
      <Button kind="secondary" small onClick={() => { close?.(); go({ tab: "reports", filter: {} }); }}>
        Export report
      </Button>
      <ScheduleControl scanId={props.scan.id} root={props.scan.root_domain} />
    </>
  );
  return (
    <div className="stack">
      <div className="results-header">
        {props.head}
        {narrow && <MoreMenu>{(close) => <>{share(close)}{props.actions}</>}</MoreMenu>}
        <GlobalSearch scanId={props.scan.id} go={go} />
        {!narrow && <div className="inline header-tools">{share()}{props.actions && <MoreMenu>{() => props.actions}</MoreMenu>}</div>}
      </div>
      {props.children}
      {running && <div className="banner banner-info">The scan is still running: these results are partial and fill in as stages finish.</div>}
      <nav className="sections" aria-label="Sections">
        {SECTIONS.map((sec) => (
          <button
            key={sec.key}
            className={activeSection.key === sec.key ? "section on" : "section"}
            onClick={() => go({ tab: sec.tabs[0], filter: {} })}
          >
            {sec.label}
          </button>
        ))}
      </nav>
      {!(split && activeSection.key === "overview") && activeSection.tabs.filter((k) => !NO_SUBTAB.includes(k)).length > 1 && (
        <nav className="tabs subtabs" role="tablist" aria-label={activeSection.label} onKeyDown={moveTab}>
          {activeSection.tabs
            .filter((k) => (k !== "files" || capabilities().files) && !NO_SUBTAB.includes(k))
            .map((k) => (
              <button
                key={k}
                role="tab"
                aria-selected={tab === k || PARENT[tab] === k}
                tabIndex={tab === k || PARENT[tab] === k ? 0 : -1}
                className={tab === k || PARENT[tab] === k ? "tab on" : "tab"}
                onClick={() => go({ tab: k, filter: {} })}
              >
                {tabLabel(k)}
              </button>
            ))}
        </nav>
      )}
      <ErrorBoundary resetKey={tab}>
      {tab === "overview" && <OverviewTab key={nav} scanId={props.scan.id} go={go} onEntity={openEntity} sec={sec} changes={changes} onRun={props.onRun} />}
      {tab === "risk" && <RiskDashboard key={nav} scanId={props.scan.id} go={go} onEntity={openEntity} />}
      {tab === "ai" && <AiScanTab key={nav} scanId={props.scan.id} go={go} />}
      {tab === "changes" && (split ? <OverviewTab key={nav} scanId={props.scan.id} go={go} onEntity={openEntity} sec="change" changes={changes} /> : changes())}
      {tab === "assets" && <AssetsTab key={nav} scanId={props.scan.id} initial={filter} onEntity={openEntity} go={go} />}
      {tab === "host" && <HostPage key={nav} scanId={props.scan.id} host={String(filter.id ?? "")} go={go} onEntity={openEntity} onOpen={openFinding} />}
      {tab === "ips" && <IpsTab key={nav} scanId={props.scan.id} initial={filter} onEntity={openEntity} />}
      {tab === "paths" && <AttackPathsTab key={nav} scanId={props.scan.id} go={go} />}
      {tab === "findings" && !work && <FindingsTab key={nav} scanId={props.scan.id} initial={filter} onOpen={openFinding} go={go} />}
      {tab === "findings" && work && <WorkQueue key={nav} scan={props.scan} initial={filter} onOpen={openFinding} go={go} last={last} onLast={setLast} drafts={drafts} onDraft={putDraft} everything={(p) => <FindingsTab {...p} />} />}
      {tab === "finding" && <FindingPage key={nav} scanId={props.scan.id} initial={filter} go={go} onEntity={openEntity} last={last} onLast={setLast} draft={drafts[Number(filter.id)] ?? null} onDraft={putDraft(Number(filter.id))} />}
      {tab === "dashboard" && <WorkDashboard key={nav} scanId={props.scan.id} go={go} onEntity={openEntity} />}
      {tab === "triage" && <TriageTab key={nav} scanId={props.scan.id} initial={filter} onEntity={openEntity} />}
      {tab === "dns" && <DnsTab key={nav} scanId={props.scan.id} initial={filter} onEntity={openEntity} />}
      {tab === "files" && <FilesTab key={nav} scanId={props.scan.id} initial={filter} />}
      {tab === "reports" && <ReportsTab key={nav} scanId={props.scan.id} go={go} />}
      </ErrorBoundary>
      {detail.length > 0 && (
        <EntityDrawer
          scanId={props.scan.id}
          stack={detail}
          go={goFromDrawer}
          onEntity={openEntity}
          onNav={navSibling}
          onBack={backDetail}
          onClose={closeDetail}
        />
      )}
    </div>
  );
}

// ---- global search ----------------------------------------------------------------------
function GlobalSearch(props: { scanId: string; go: (l: NavLink) => void }) {
  const [q, setQ] = useState("");
  const [res, setRes] = useState<SearchResponse | null>(null);
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    if (timer.current) clearTimeout(timer.current);
    const ql = q.trim();
    if (ql.length < 2) {
      setRes(null);
      return;
    }
    timer.current = setTimeout(() => {
      api<SearchResponse>(`/api/scans/${props.scanId}/search?q=${encodeURIComponent(ql)}`)
        .then((r) => {
          setRes(r);
          setOpen(true);
        })
        .catch(() => setRes(null));
    }, 180);
    return () => { if (timer.current) clearTimeout(timer.current); };
  }, [q, props.scanId]);
  useEffect(() => {
    const onDoc = (e: MouseEvent) => {
      if (box.current && !box.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, []);
  const pick = (l: NavLink) => {
    setOpen(false);
    setQ("");
    setRes(null);
    props.go(l);
  };
  const total = res ? res.hosts.length + res.ips.length + res.findings.length : 0;
  return (
    <div className="gsearch" ref={box}>
      <input
        className="search gsearch-input"
        placeholder="Search this scan — host, IP or finding…"
        value={q}
        onChange={(e) => setQ(e.target.value)}
        onFocus={() => res && setOpen(true)}
        onKeyDown={(e) => e.key === "Escape" && setOpen(false)}
        aria-label="Search this scan"
      />
      {open && res && (
        <div className="gsearch-panel" role="listbox">
          {total === 0 && <div className="gsearch-empty muted small">No hosts, IPs or findings match “{res.q}”.</div>}
          {res.hosts.length > 0 && (
            <div className="gsearch-group">
              <div className="gsearch-head">Hosts</div>
              {res.hosts.map((h) => (
                <button key={h.host} className="gsearch-item" onClick={() => pick({ tab: "assets", filter: { q: h.host } })}>
                  <span className="mono">{h.host}</span>
                  {h.agent && <Chip tone="warn">agent</Chip>}
                  {h.live && <Chip tone="info">live</Chip>}
                </button>
              ))}
              {res.more?.hosts ? <div className="gsearch-more muted small">+{res.more.hosts} more hosts</div> : null}
            </div>
          )}
          {res.ips.length > 0 && (
            <div className="gsearch-group">
              <div className="gsearch-head">IPs</div>
              {res.ips.map((e) => (
                <button key={e.ip} className="gsearch-item" onClick={() => pick({ tab: "ips", filter: { q: e.ip } })}>
                  <span className="mono">{e.ip}</span>
                  <span className="muted small">{e.hosts.length} host{e.hosts.length === 1 ? "" : "s"}</span>
                </button>
              ))}
              {res.more?.ips ? <div className="gsearch-more muted small">+{res.more.ips} more IPs</div> : null}
            </div>
          )}
          {res.findings.length > 0 && (
            <div className="gsearch-group">
              <div className="gsearch-head">Findings</div>
              {res.findings.map((f, i) => (
                <button key={i} className="gsearch-item" onClick={() => pick({ tab: "findings", filter: { q: f.group } })}>
                  <Chip tone={SEV_TONE[f.severity] ?? "muted"}>{f.severity}</Chip>
                  <span className="gsearch-ftitle">{f.group}</span>
                  {f.host && <span className="muted small mono">{f.host}</span>}
                </button>
              ))}
              {res.more?.findings ? <div className="gsearch-more muted small">+{res.more.findings} more findings</div> : null}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ---- overview ---------------------------------------------------------------------------
