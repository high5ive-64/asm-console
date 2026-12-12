import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AreaTrend, StackedBars, Radar, Heatmap } from "../components/Charts";
import { navigate } from "../router";
import { api, apiBlob, capabilities, scanFileUrl, ApiError, AiOutput, AttackPath, AttackPathsResponse, Asset, ChangeFinding, Changes, DnsResponse, EmailsResponse, EmailCheckResult, EmailPostureResponse, EndpointsResponse, EolInfo, FindingDetail, FindingEvidence, GraphSummary, IpsResponse, FileEntry, Finding, FindingsResponse, HostEvidence, Issue as ScanIssue, MitreLink, NavLink, Overview, RefLink, ReportPreview, ResultsTab, AgentsResponse, Scan, Schedule, SearchResponse, TriageHost } from "../api";
import { toolLabel, useStages } from "../stages";
import { invalidateScan, useScan } from "../scanData";
import { Tile, cveOf, fmtHosts, hostsOf, overdueText, rankIssues, tilesOf } from "../transforms";
import { AiMark, Badge, Button, Card, Empty, ErrorBoundary, fmtDate, LoadError, SortTh, useToast } from "../components/ui";
import { ipKey, Sort, sortRows } from "../tableSort";
import { ValidUntilEdit } from "../components/ValidUntilEdit";
import { SCHEDULE_END_DATE_RULE, scheduleBlockText } from "../scheduleText";

const TABS: { key: ResultsTab; label: string }[] = [
  { key: "overview", label: "Overview" },
  { key: "ai", label: "AI" },
  { key: "changes", label: "Changes" },
  { key: "assets", label: "Assets" },
  { key: "ips", label: "IPs" },
  { key: "dns", label: "DNS" },
  { key: "paths", label: "Attack paths" },
  { key: "findings", label: "Findings" },
  { key: "triage", label: "Triage" },
  { key: "files", label: "Files" },
  { key: "reports", label: "Reports" },
];
const SECTIONS: { key: string; label: string; tabs: ResultsTab[] }[] = [
  { key: "overview", label: "Overview", tabs: ["overview"] },
  { key: "inventory", label: "Inventory", tabs: ["assets", "ips", "dns"] },
  { key: "risk", label: "Risk", tabs: ["findings", "paths"] },
  { key: "work", label: "Work", tabs: ["triage", "changes"] },
  { key: "outputs", label: "Outputs", tabs: ["ai", "reports", "files"] },
];
const tabLabel = (k: ResultsTab): string => TABS.find((t) => t.key === k)?.label ?? k;
const SEV_TONE: Record<string, "bad" | "warn" | "info" | "muted"> = { critical: "bad", high: "bad", medium: "warn", low: "info", info: "muted" };
const SEVS = ["critical", "high", "medium", "low", "info"];
const AREA_LABEL: Record<string, string> = {
  exposure: "Exposure",
  web: "Web",
  tls: "TLS",
  email: "Email",
  brand: "Brand",
  people: "People",
  vulns: "Vulnerabilities",
  surface: "Unknown assets",
  intel: "Threat intel",
};
const STATUS_LABEL: Record<string, string> = { observation: "Observation", verified: "Verified", false_positive: "False positive", resolved: "Resolved" };
/** False positives and resolved findings: still listed, but out of counts, charts and the open filter. */
const isClosed = (f: Finding) => f.status === "false_positive" || f.status === "resolved";
// shared scan resources (scanData.ts): one cached request each, read by every tab and drawer
const NONE: never[] = [];
const pickAssets = (r: { assets: Asset[] }) => r.assets;
const pickFindings = (r: FindingsResponse) => r.findings;
const pickIssues = (r: FindingsResponse) => r.issues ?? NONE;
const pickPaths = (r: AttackPathsResponse) => r.paths;
const pickSeries = (r: { series: SeriesPoint[] }) => r.series;

// run-folder file URLs come from the data source (null where it can't serve files, e.g. a snapshot)
const fileUrl = (scanId: string, path: string, download = false) => scanFileUrl(scanId, path, download) ?? undefined;

type EntityKind = "finding" | "host" | "path" | "more" | "tech" | "port" | "exposed" | "step";
interface Entity { kind: EntityKind; id: string; sibs?: string[] }
type OpenEntity = (kind: EntityKind, id: string | number, sibs?: (string | number)[]) => void;

// internet-exposed port → service name, and which ports are high-risk to expose
const PORT_SVC: Record<number, string> = {
  21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC",
  139: "NetBIOS", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP", 636: "LDAPS",
  993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle", 2049: "NFS", 3306: "MySQL", 3389: "RDP",
  5432: "Postgres", 5900: "VNC", 5984: "CouchDB", 6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt",
  9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
};
const RISKY_PORTS = new Set([21, 22, 23, 25, 110, 111, 135, 139, 143, 389, 445, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 5984, 6379, 9200, 11211, 27017]);
type PortRow = { port: number; service: string; count: number; risky: boolean; web: boolean; hosts: string[] };
function portGroups(assets: Asset[]): PortRow[] {
  const byPort = new Map<number, Set<string>>();
  for (const a of assets) for (const p of a.ports) (byPort.get(p) ?? byPort.set(p, new Set()).get(p)!).add(a.host);
  return [...byPort.entries()]
    .map(([port, hosts]) => ({ port, service: PORT_SVC[port] ?? "", count: hosts.size, risky: RISKY_PORTS.has(port), web: port === 80 || port === 443, hosts: [...hosts] }))
    .sort((a, b) => Number(b.risky) - Number(a.risky) || b.count - a.count);
}

// parse a trailing dotted version out of a tech string ("jQuery Migrate 3.0.1" -> "3.0.1"); null when
// the passive fingerprint carried no version
function parseVer(ts: string): string | null {
  const m = ts.match(/\s(v?\d+(?:\.\d+)+[a-z0-9.\-]*)\s*$/i);
  return m ? m[1].replace(/^v/i, "") : null;
}
// worst finding severity present on a host (from its severity counts), "" if clean
function hostSeverity(a: Asset): string {
  for (const s of SEVS) if (((a.findings as Record<string, number>)[s] ?? 0) > 0) return s;
  return "";
}
/** Display names for the server's finding tags (the filter a dashboard link applies). */
const TAG_LABEL: Record<string, string> = {
  takeover: "Possible takeover", risky_service: "Risky services", kev: "On CISA KEV", likely_exploited: "Likely exploited",
  leak: "Leaks", cert_expired: "Expired certificates", cert_expiring: "Expiring certificates", cert_expiry: "Certificates expired or expiring",
  spf_broken: "SPF over the lookup limit", dmarc_weak: "No DMARC reject", live_lookalike: "Live lookalikes",
  lookalike_mx: "Lookalikes worth watching", zap_high: "ZAP high-risk", zap_medium: "ZAP medium", netblock_own: "Org-owned netblocks",
  regression: "Regressions",
};
const REGRESSION_TIP = "Resolved in an earlier scan and found again";

/** The CVE a single-CVE finding is about (KEV / EPSS hits); null for findings listing several or none. */

// #106: the Results tab and its filters live in the query string (?tab=triage&decision=undecided), so a reload,
// Back/Forward or a copied link keeps the view. "true" stands for a boolean filter (an on chip).
type View = { tab: ResultsTab; filter: Record<string, string | boolean> };
function readView(): View {
  const p = new URLSearchParams(window.location.search);
  const t = p.get("tab");
  const filter: Record<string, string | boolean> = {};
  p.forEach((v, k) => { if (k !== "tab") filter[k] = v === "true" ? true : v; });
  return { tab: TABS.some((x) => x.key === t) ? (t as ResultsTab) : "overview", filter };
}
function viewUrl(v: View): string {
  const p = new URLSearchParams();
  if (v.tab !== "overview") p.set("tab", v.tab);
  for (const [k, val] of Object.entries(v.filter)) if (val !== false && val !== "") p.set(k, String(val));
  const s = p.toString();
  return window.location.pathname + (s ? `?${s}` : "");
}

/** A tab's own filter, kept in the URL (replaceState: typing doesn't add history entries) so a reload keeps it. */
function useUrlFilter(key: string, init: string): [string, (v: string) => void] {
  const [v, setV] = useState(init);
  const set = useCallback((nv: string) => {
    setV(nv);
    const u = new URL(window.location.href);
    if (nv) u.searchParams.set(key, nv);
    else u.searchParams.delete(key);
    window.history.replaceState(window.history.state, "", u);
  }, [key]);
  return [v, set];
}

export function Results(props: { scan: Scan }) {
  useStages(); // tool labels come from the stage registry; re-render once it has loaded
  const [view0] = useState(readView);
  const [tab, setTab] = useState<ResultsTab>(view0.tab);
  const [filter, setFilter] = useState<Record<string, string | boolean>>(view0.filter);
  const [nav, setNav] = useState(0); // remounts the tab so a new link or tab click starts from its own filters
  const go = useCallback((l: NavLink) => {
    setFilter(l.filter ?? {});
    setTab(l.tab);
    setNav((n) => n + 1);
    const url = viewUrl({ tab: l.tab, filter: l.filter ?? {} });
    if (url !== window.location.pathname + window.location.search) window.history.pushState({}, "", url);
    window.scrollTo({ top: 0 });
  }, []);
  useEffect(() => {   // Back / Forward between views of this scan
    const onPop = () => {
      const v = readView();
      setTab(v.tab);
      setFilter(v.filter);
      setNav((n) => n + 1);
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  // detail pane: a back-stack of entities (finding / host / path), so every drill-in pops out here and
  // keeps a breadcrumb trail back to the overview
  const [detail, setDetail] = useState<Entity[]>([]);
  const openEntity = useCallback((kind: EntityKind, id: string | number, sibs?: (string | number)[]) => {
    const e: Entity = { kind, id: String(id), sibs: sibs && sibs.length > 1 ? sibs.map(String) : undefined };
    setDetail((s) => (s.length && s[s.length - 1].kind === e.kind && s[s.length - 1].id === e.id ? s : [...s, e]));
  }, []);
  const openFinding = useCallback((id: number) => openEntity("finding", id), [openEntity]);
  const closeDetail = useCallback(() => setDetail([]), []);
  const backDetail = useCallback(() => setDetail((s) => s.slice(0, -1)), []);
  const navSibling = useCallback((id: string) => {
    setDetail((s) => (s.length ? [...s.slice(0, -1), { ...s[s.length - 1], id }] : s));
  }, []);
  const goFromDrawer = useCallback((l: NavLink) => { setDetail([]); go(l); }, [go]);
  const running = props.scan.status === "running";
  const activeSection = SECTIONS.find((sec) => sec.tabs.includes(tab)) ?? SECTIONS[0];
  return (
    <div className="stack">
      {running && <div className="banner banner-info">The scan is still running: these results are partial and fill in as stages finish.</div>}
      <div className="results-header">
        <GlobalSearch scanId={props.scan.id} go={go} />
        <Button kind="secondary" small onClick={() => go({ tab: "reports", filter: {} })}>
          Export report
        </Button>
        <ScheduleControl scanId={props.scan.id} root={props.scan.root_domain} />
      </div>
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
      {activeSection.tabs.length > 1 && (
        <nav className="tabs subtabs" role="tablist">
          {activeSection.tabs
            .filter((k) => k !== "files" || capabilities().files)
            .map((k) => (
              <button
                key={k}
                role="tab"
                aria-selected={tab === k}
                className={tab === k ? "tab on" : "tab"}
                onClick={() => go({ tab: k, filter: {} })}
              >
                {tabLabel(k)}
              </button>
            ))}
        </nav>
      )}
      <ErrorBoundary resetKey={tab}>
      {tab === "overview" && <OverviewTab key={nav} scanId={props.scan.id} go={go} onEntity={openEntity} />}
      {tab === "ai" && <AiScanTab key={nav} scanId={props.scan.id} go={go} />}
      {tab === "changes" && <ChangesTab key={nav} scanId={props.scan.id} go={go} />}
      {tab === "assets" && <AssetsTab key={nav} scanId={props.scan.id} initial={filter} go={go} onEntity={openEntity} />}
      {tab === "ips" && <IpsTab key={nav} scanId={props.scan.id} go={go} initial={filter} />}
      {tab === "paths" && <AttackPathsTab key={nav} scanId={props.scan.id} go={go} />}
      {tab === "findings" && <FindingsTab key={nav} scanId={props.scan.id} initial={filter} onOpen={openFinding} onEntity={openEntity} go={go} />}
      {tab === "triage" && <TriageTab key={nav} scanId={props.scan.id} initial={filter} />}
      {tab === "dns" && <DnsTab key={nav} scanId={props.scan.id} />}
      {tab === "files" && <FilesTab key={nav} scanId={props.scan.id} initial={filter} />}
      {tab === "reports" && <ReportsTab key={nav} scanId={props.scan.id} />}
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
                  {h.agent && <Badge tone="warn">agent</Badge>}
                  {h.live && <Badge tone="info">live</Badge>}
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
                  <Badge tone={SEV_TONE[f.severity] ?? "muted"}>{f.severity}</Badge>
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

// colour an at-a-glance tile when its number is worth noticing — red for exposure/exploitation, amber
// for hygiene gaps, blue for the agent surface; plain when zero or neutral
const TILE_BAD = new Set(["takeover_risks", "risky_services", "high_findings", "kev_cves"]);
const TILE_WARN = new Set(["unknown_hosts", "medium_findings", "expiring_certs", "dmarc_missing", "lookalikes_with_mail", "likely_exploited", "open_ports"]);
const TILE_INFO = new Set(["agent_surface"]);
function tileTone(key: string, value: number): "" | "bad" | "warn" | "info" {
  if (value <= 0) return "";
  if (TILE_BAD.has(key)) return "bad";
  if (TILE_WARN.has(key)) return "warn";
  if (TILE_INFO.has(key)) return "info";
  return "";
}

const VCONF_LABEL: Record<string, string> = { confirmed: "Confirmed", probable: "Probable", unconfirmed: "Unconfirmed" };
const VCONF_SUB: Record<string, string> = { confirmed: "version in affected range — act now", probable: "version fingerprinted — verify the build", unconfirmed: "no version — fingerprint first" };
const VCONF_TONE: Record<string, string> = { confirmed: "bad", probable: "warn", unconfirmed: "muted" };

function ConfBadge(props: { c: string }) {
  return <span className={`vconf-badge vconf-${VCONF_TONE[props.c] ?? "muted"}`}>{VCONF_LABEL[props.c] ?? props.c}</span>;
}

/** The facts a finding carries as fields: on CISA KEV, its EPSS score, and how sure the version match is. */
const CRIT_LABEL: Record<string, string> = { crown_jewel: "Crown jewel", standard: "Standard", low: "Low" };
function RiskChip({ score, band, reasons }: { score?: number; band?: string; reasons?: string[] }) {
  if (score == null || !band) return null;
  return <span className={`chip risk-${band}`} title={reasons && reasons.length ? `Why: ${reasons.join(", ")}` : undefined}>risk {score} · {band}</span>;
}
function ageLabel(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const t = new Date(iso).getTime();
  if (isNaN(t)) return null;
  const days = Math.floor((Date.now() - t) / 86400000);
  if (days <= 0) return "today";
  if (days === 1) return "1d";
  if (days < 30) return `${days}d`;
  if (days < 365) return `${Math.floor(days / 30)}mo`;
  return `${Math.floor(days / 365)}y`;
}
function agePhrase(iso: string | null | undefined): string {
  const a = ageLabel(iso);
  return !a ? "\u2014" : a === "today" ? "today" : `${a} ago`;
}

/** "2 of 3 hosts resolved" on an open finding that covers several hosts (#139); the rest are named on hover. */
function HostProgress(props: { f: Finding }) {
  const { f } = props;
  const hosts = hostsOf(f);
  const done = f.hosts_resolved ?? [];
  if (hosts.length < 2 || !done.length || isClosed(f)) return null;
  return (
    <div className="small host-progress" title={`Still open on: ${hosts.filter((h) => !done.includes(h)).join(", ")}`}>
      {done.length} of {hosts.length} hosts resolved
    </div>
  );
}

function FactChips(props: { f: Finding }) {
  const { f } = props;
  if (!f.kev && f.epss == null && f.cvss == null && !f.version_confidence && !f.exploit && !f.regression) return null;
  return (
    <span className="inline wrap" style={{ gap: 4, marginTop: 2 }}>
      {!!f.regression && <span className="exposed-flag" title={REGRESSION_TIP}>Regression</span>}
      {f.exploit === "act_now" && <span className="exposed-flag" title="On KEV or high EPSS and high severity — prioritise">Act now</span>}
      {f.exploit === "verify" && <span className="chip sev-medium" title="Exploited or likely, but lower severity — verify">Verify</span>}
      {f.kev && <span className="exposed-flag">CISA KEV</span>}
      {f.cvss != null && <span className="chip" title="NVD CVSS base score">CVSS {f.cvss.toFixed(1)}</span>}
      {f.epss != null && <span className="chip" title="FIRST EPSS: probability of exploitation in the next 30 days">EPSS {Math.round(f.epss * 100)}%</span>}
      {f.version_confidence && <ConfBadge c={f.version_confidence} />}
    </span>
  );
}

function VulnMatrix(props: { m: Overview["vuln_matrix"]; go: (l: NavLink) => void }) {
  const vm = props.m;
  if (!vm) return null;
  const sevs = ["critical", "high", "medium", "low", "info"].filter((s) => vm.order.some((c) => (vm.matrix[c]?.[s] ?? 0) > 0));
  if (sevs.length === 0) return null;
  return (
    <Card title="CVE confidence">
      <p className="muted small" style={{ marginTop: 0 }}>Version-based CVEs by how sure we are the host is actually affected — so the act-now cases don't drown in the maybes.</p>
      <table className="table compact vmx">
        <thead><tr><th>Confidence</th>{sevs.map((s) => <th key={s} className="vmx-sev">{s}</th>)}</tr></thead>
        <tbody>
          {vm.order.map((c) => {
            const rowTotal = sevs.reduce((n, s) => n + (vm.matrix[c]?.[s] ?? 0), 0);
            if (rowTotal === 0) return null;
            return (
              <tr key={c}>
                <td><ConfBadge c={c} /><div className="muted small">{VCONF_SUB[c]}</div></td>
                {sevs.map((s) => {
                  const n = vm.matrix[c]?.[s] ?? 0;
                  const act = c === "confirmed" && (s === "critical" || s === "high") && n > 0;
                  return (
                    <td key={s} className={"vmx-cell" + (act ? " vmx-act" : "")}>
                      {n > 0
                        ? <button className="linklike" onClick={() => props.go({ tab: "findings", filter: { area: "vulns", confidence: c } })} title={`${VCONF_LABEL[c]} · ${s}`}>{n}</button>
                        : <span className="muted">·</span>}
                    </td>
                  );
                })}
              </tr>
            );
          })}
        </tbody>
      </table>
      {vm.act_now > 0 && (
        <p className="small" style={{ marginTop: 8 }}><strong className="vconf-bad-text">{vm.act_now} confirmed vulnerable</strong> — patch or mitigate now. The rest need the running version verified before acting.</p>
      )}
    </Card>
  );
}

/** An optional card's data: null while loading, plus the load error and a retry (#107). */
function useCardData<T>(url: string): { data: T | null; err: unknown; retry: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [tries, setTries] = useState(0);
  useEffect(() => {
    let on = true;
    setErr(null);
    api<T>(url).then((r) => { if (on) setData(r); }).catch((e) => { if (on) setErr(e); });
    return () => { on = false; };
  }, [url, tries]);
  return { data, err, retry: useCallback(() => setTries((n) => n + 1), []) };
}

/** An optional card that failed to load: its frame and a one-line error with Retry, instead of vanishing (#107). */
function CardLoadError(props: { title: string; what: string; err: unknown; retry: () => void }) {
  return (
    <Card title={props.title}>
      <LoadError compact what={props.what} error={props.err} onRetry={props.retry} />
    </Card>
  );
}

function AgentSurfaceCard({ scanId, onEntity, go }: { scanId: string; onEntity: OpenEntity; go: (l: NavLink) => void }) {
  const { data, err, retry } = useCardData<AgentsResponse>(`/api/scans/${scanId}/agents`);
  if (err) return <CardLoadError title="Agent / NHI surface" what="the agent surface" err={err} retry={retry} />;
  if (!data) return null;
  if (data.count === 0) {
    return (
      <Card title="Agent / NHI surface">
        <p className="muted small" style={{ marginTop: 0 }}>No AI-agent, MCP, model or digital-twin hosts on the external surface in this scan.</p>
      </Card>
    );
  }
  const tlsTone = (t: string): "good" | "warn" | "bad" | "muted" => (t === "none" ? "bad" : t === "weak" ? "warn" : t === "ok" ? "good" : "muted");
  return (
    <Card title={`Agent / NHI surface (${data.count})`} actions={<Button small kind="ghost" onClick={() => go({ tab: "assets", filter: { tag: "agent" } })}>View assets</Button>}>
      <p className="muted small" style={{ marginTop: 0 }}>Non-human identities on the external surface — hosts whose names mark them as AI-agent, MCP, model or digital-twin infrastructure. Each is an identity to inventory and an endpoint to check for authentication, rate limits and tool scope.</p>
      <div className="table-wrap">
        <table className="table agent-table">
          <thead><tr><th>Host</th><th>Type</th><th>Reachable</th><th>TLS</th><th>Exposure</th></tr></thead>
          <tbody>
            {data.agents.map((a) => {
              const fcount = Object.values(a.findings).reduce((x, y) => x + y, 0);
              return (
                <tr key={a.host} className={fcount > 0 || a.tls === "none" ? "row-agent" : ""}>
                  <td><button type="button" className="chip mono chip-btn" onClick={() => onEntity("host", a.host)}>{a.host}</button></td>
                  <td>{a.kinds.map((k) => <Badge key={k} tone="warn">{k}</Badge>)}</td>
                  <td className="small">{a.is_live ? (a.http_status ? `yes (${a.http_status})` : "yes") : "no"}</td>
                  <td><Badge tone={tlsTone(a.tls)}>{a.tls}</Badge></td>
                  <td className="small">
                    {a.risky_ports.length > 0 && <span className="mono">{a.risky_ports.join(", ")} </span>}
                    {fcount > 0 ? <Badge tone="bad">{fcount} finding{fcount === 1 ? "" : "s"}</Badge> : (a.risky_ports.length === 0 && <span className="muted">clear</span>)}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function ScheduleControl({ scanId, root }: { scanId: string; root: string }) {
  const [sched, setSched] = useState<Schedule | null>(null);
  const [open, setOpen] = useState(false);
  const toast = useToast();
  const load = () => api<{ schedules: Schedule[] }>("/api/schedules")
    .then((r) => setSched(r.schedules.find((s) => s.root_domain === root) ?? null)).catch(() => {});
  useEffect(() => { load(); }, [root]);  // eslint-disable-line react-hooks/exhaustive-deps
  const create = async (h: number) => {
    setOpen(false);
    try {
      await api(`/api/scans/${scanId}/schedule`, { method: "POST", json: { interval_hours: h } });
      toast(`Scheduled: every ${h % 24 === 0 ? `${h / 24}d` : `${h}h`}`, "good");
      load();
    } catch (e) { toast(e instanceof ApiError ? e.message : "Couldn't create the schedule", "bad"); }
  };
  const remove = async () => {
    if (!sched) return;
    setOpen(false);
    try {
      await api(`/api/schedules/${sched.id}`, { method: "DELETE" });
      toast("Schedule turned off", "info");
      load();
    } catch (e) { toast(e instanceof ApiError ? e.message : "Couldn't turn off the schedule", "bad"); }
  };
  const runNow = async () => {
    if (!sched) return;
    setOpen(false);
    try {
      const r = await api<{ started: string }>(`/api/schedules/${sched.id}/run`, { method: "POST" });
      toast("Scan started", "good");
      load();
      if (r.started) navigate(`/scans/${r.started}`);
    } catch (e) { toast(e instanceof ApiError ? e.message : "Couldn't start the scan", "bad"); load(); }
  };
  const block = sched?.last_block_reason
    ? scheduleBlockText(sched.last_block_reason, sched.last_blocked_at ? fmtDate(sched.last_blocked_at) : "") : null;
  const label = sched ? `every ${sched.interval_hours % 24 === 0 ? `${sched.interval_hours / 24}d` : `${sched.interval_hours}h`}` : "off";
  const rel = (iso: string | null): string => {
    if (!iso) return "—";
    const ms = new Date(iso).getTime() - Date.now();
    if (ms <= 0) return "due now";
    const h = Math.round(ms / 3.6e6);
    return h < 24 ? `in ${h}h` : `in ${Math.round(h / 24)}d`;
  };
  return (
    <div className="sched-control">
      <Button kind={sched ? "primary" : "secondary"} small onClick={() => setOpen((o) => !o)}>
        {sched ? `Scheduled: ${label}${block ? ` · ${block.tag}` : ""}` : "Schedule"} ▾
      </Button>
      {open && (
        <div className="sched-menu">
          {sched ? (
            <>
              <div className="sched-info">
                <div>Next run <strong>{rel(sched.next_run_at)}</strong></div>
                <div className="muted small">{sched.next_run_at ? fmtDate(sched.next_run_at) : "not scheduled"}</div>
                {sched.last_run_at && <div className="muted small">Last run {fmtDate(sched.last_run_at)}</div>}
                {block && <div className="warn-text small">{block.text}</div>}
                <div className="small sched-auth">
                  <div className="muted">Schedule authorised until</div>
                  <ValidUntilEdit scanId={sched.template_scan_id} value={sched.valid_until} min={sched.approved_on} required
                    onSaved={() => { toast("Schedule authorisation updated", "good"); load(); }} />
                  <div className="muted">
                    {sched.template_scan_id === scanId ? "Changes this scan's authorisation, which the schedule copies."
                      : "Changes the authorisation of the scan the schedule copies, not this scan's."} {SCHEDULE_END_DATE_RULE}
                  </div>
                </div>
              </div>
              <div className="sched-sep" />
              <button className="sched-item" onClick={() => create(24)}>Every 24 hours{sched.interval_hours === 24 ? " ✓" : ""}</button>
              <button className="sched-item" onClick={() => create(24 * 7)}>Every 7 days{sched.interval_hours === 168 ? " ✓" : ""}</button>
              <div className="sched-sep" />
              <button className="sched-item" onClick={runNow}>Run now</button>
              <button className="sched-item sched-danger" onClick={remove}>Turn off schedule</button>
            </>
          ) : (
            <>
              <div className="sched-info muted small">Not scheduled — re-run this target automatically. {SCHEDULE_END_DATE_RULE}</div>
              <button className="sched-item" onClick={() => create(24)}>Every 24 hours</button>
              <button className="sched-item" onClick={() => create(24 * 7)}>Every 7 days</button>
            </>
          )}
        </div>
      )}
    </div>
  );
}

function EmailPostureCard({ scanId, go }: { scanId: string; go: (l: NavLink) => void }) {
  const { data, err, retry } = useCardData<EmailPostureResponse>(`/api/scans/${scanId}/email-posture`);
  if (err) return <CardLoadError title="Email security posture" what="the email posture" err={err} retry={retry} />;
  if (!data) return null;
  if (data.count === 0) {
    return (
      <Card title="Email security posture">
        <p className="muted small" style={{ marginTop: 0 }}>No email-authentication data was collected in this scan.</p>
      </Card>
    );
  }
  const yn = (v: boolean | null) => (v ? <span className="ep-mark ep-ok">✓</span> : <span className="ep-mark ep-off">✗</span>);
  const pol = (p: string | null) =>
    p === "reject" ? <span className="ep-mark ep-ok">reject</span>
    : p === "quarantine" ? <span className="ep-mark ep-warn">quarantine</span>
    : p === "none" ? <span className="ep-mark ep-warn">none</span>
    : <span className="ep-mark ep-off">—</span>;
  return (
    <Card title="Email security posture">
      <p className="muted small" style={{ marginTop: 0 }}>Per-domain spoofing defences — ✓ configured, ✗ missing; the DMARC columns show the policy.</p>
      <div className="ep-scroll">
        <table className="eptable">
          <thead>
            <tr><th>Domain</th><th>SPF</th><th>DMARC</th><th>Subdomain</th><th>MTA-STS</th><th>TLS-RPT</th><th>BIMI</th><th>DNSSEC</th></tr>
          </thead>
          <tbody>
            {data.domains.map((d) => (
              <tr key={d.domain}>
                <td className="mono"><button type="button" className="linklike mono" onClick={() => go({ tab: "findings", filter: { area: "email", q: d.domain } })} title="See this domain's email findings">{d.domain}</button>{d.mx.length ? <span className="muted small"> · {d.mx.length} MX</span> : null}</td>
                <td>{d.spf ? ((d.spf_lookups ?? 0) > 10 ? <span className="ep-mark ep-warn" title={`${d.spf_lookups} DNS lookups (limit 10)`}>✓ &gt;10</span> : <span className="ep-mark ep-ok">✓</span>) : <span className="ep-mark ep-off">✗</span>}</td>
                <td>{pol(d.dmarc_policy)}</td>
                <td>{pol(d.dmarc_sp)}</td>
                <td>{d.mta_sts ? <span className="ep-mark ep-ok" title={d.mta_sts_mode ?? undefined}>✓{d.mta_sts_mode === "testing" ? " test" : ""}</span> : <span className="ep-mark ep-off">✗</span>}</td>
                <td>{yn(d.tls_rpt)}</td>
                <td>{yn(d.bimi)}</td>
                <td>{yn(d.dnssec)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function DiscoveredEmails(props: { scanId: string }) {
  const { data, err, retry } = useCardData<EmailsResponse>(`/api/scans/${props.scanId}/emails`);
  const [checking, setChecking] = useState(false);
  const [results, setResults] = useState<EmailCheckResult[] | null>(null);
  if (err) return <CardLoadError title="Discovered emails" what="the discovered emails" err={err} retry={retry} />;
  if (!data) return null;
  if (data.count === 0) {
    return (
      <Card title="Discovered emails (0)">
        <p className="muted small" style={{ marginTop: 0 }}>No email addresses were extracted from pages, DNS or certificates in this scan.</p>
      </Card>
    );
  }
  const byEmail: Record<string, EmailCheckResult> = {};
  for (const r of results ?? []) byEmail[r.email] = r;
  const run = async () => {
    setChecking(true);
    try {
      const r = await api<{ results: EmailCheckResult[] }>(`/api/scans/${props.scanId}/emails/check`, { method: "POST" });
      setResults(r.results);
    } catch {
      setResults([]);
    }
    setChecking(false);
  };
  return (
    <Card title={`Discovered emails (${data.count})`}>
      <p className="muted small" style={{ marginTop: 0 }}>
        Addresses BBOT extracted from pages, DNS and certificates.
        {data.flagged ? " This domain shows breach exposure — you can run a per-address breach check (XposedOrNot)." : " A per-address breach check unlocks once the domain shows breach exposure."}
      </p>
      <div className="email-list">
        {data.emails.map((e) => {
          const r = byEmail[e.email];
          return (
            <div key={e.email} className="email-row">
              <span className="mono">{e.email}</span>
              {e.sources.length > 0 && <span className="muted small">{e.sources.join(", ")}</span>}
              {r && (r.breaches.length > 0
                ? <span className="vconf-badge vconf-bad" title={r.breaches.join(", ")}>{r.breaches.length} breach{r.breaches.length === 1 ? "" : "es"}: {r.breaches.slice(0, 3).join(", ")}{r.breaches.length > 3 ? "…" : ""}</span>
                : r.ok ? <span className="vconf-badge vconf-muted">not found</span> : <span className="muted small">check failed</span>)}
            </div>
          );
        })}
      </div>
      {data.flagged && (
        <div style={{ marginTop: 10 }}>
          <Button small kind="secondary" disabled={checking} onClick={run}>
            {checking ? "Checking…" : results ? "Re-check" : "Deep breach check on these emails →"}
          </Button>
          {results && <span className="muted small" style={{ marginLeft: 10 }}>{results.filter((x) => x.breaches.length).length} of {results.length} exposed.</span>}
        </div>
      )}
    </Card>
  );
}

type SeriesPoint = { finished_at: string | null; high_critical: number; medium: number; low: number; hosts_in_scope: number; rag: string; severity?: Record<string, number> };

function TrendCard({ series }: { series: SeriesPoint[] | null }) {
  if (!series) return null;
  const points = series.map((s) => ({ label: s.finished_at ? fmtDate(s.finished_at) : "—", value: s.high_critical + s.medium + s.low }));
  const latest = points.length ? points[points.length - 1].value : 0;
  const diff = points.length ? latest - points[0].value : 0;
  return (
    <Card title="Findings — trend" className="gpanel-card">
      {points.length < 2 ? (
        <Empty>Only one scan so far — run another to chart the trend.</Empty>
      ) : (
        <div className="trendwrap">
          <div className="trend-head">
            <span className="trend-now">{latest.toLocaleString()}</span>
            <span className={`trend-delta ${diff > 0 ? "worse" : diff < 0 ? "better" : ""}`}>
              {diff === 0 ? "no change" : `${diff > 0 ? "▲" : "▼"} ${Math.abs(diff).toLocaleString()} since ${points[0].label}`}
            </span>
          </div>
          <AreaTrend points={points} stroke="var(--g1)" fillFrom="var(--g1)" fillTo="var(--g2)" />
          <div className="trend-axis small muted">
            <span>{points[0].label}</span>
            <span>{points[points.length - 1].label}</span>
          </div>
        </div>
      )}
    </Card>
  );
}

type Src = { short: string; name: string; ok: boolean; active?: boolean; detail?: string };
/** The coverage card's sources, as the server derived them from the stage registry (it always sends them). */
function sourcesOf(o: Overview): { passive: Src[]; active: Src[] } {
  const all = (o.sources ?? []) as Src[];
  return { passive: all.filter((x) => !x.active), active: all.filter((x) => x.active) };
}

function CoverageCard({ o, assets, findings }: { o: Overview; assets: Asset[] | null; findings: Finding[] | null }) {
  const { passive, active } = sourcesOf(o);
  const ok = passive.filter((x) => x.ok).length;
  const pct = Math.round((ok / passive.length) * 100);
  const chip = (x: Src) => <span key={x.short} className={`chip-ico${x.ok ? "" : " off"}`} title={x.detail ?? x.name}>{x.short}</span>;
  return (
    <Card title="Coverage & sources">
      <div className="covprog"><span style={{ width: `${pct}%` }} /></div>
      <p className="muted small" style={{ margin: "0 0 6px" }}>{ok} of {passive.length} passive sources · confidence {pct > 85 ? "high" : "medium"}</p>
      <div className="chainlbl">Passive discovery</div>
      <div className="chain">{passive.map((x, i) => <Fragment key={x.short}>{i ? <span className="clink" /> : null}{chip(x)}</Fragment>)}</div>
      <div className="chainlbl">Active (opt-in)</div>
      <div className="chain">{active.length ? active.map(chip) : <span className="chip-ico off">—</span>}</div>
      {assets && assets.some((a) => a.is_live) && (() => {
        const live = assets.filter((a) => a.is_live);
        const have = live.filter((a) => a.security_txt);
        return <div className="covgap">security.txt: {have.length} of {live.length} live hosts</div>;
      })()}
      {o.not_collected.length > 0 && <div className="covgap">Not collected: {o.not_collected.join("; ")}</div>}
    </Card>
  );
}

function VulnTrendsCard({ series }: { series: SeriesPoint[] | null }) {
  if (!series || series.length < 2) return null;
  const bars = series.map((s) => {
    const sev = s.severity || {};
    const critical = sev.critical ?? 0;
    const high = sev.high ?? Math.max(0, s.high_critical - critical);
    const medium = sev.medium ?? s.medium ?? 0;
    const low = sev.low ?? s.low ?? 0;
    return {
      label: s.finished_at ? fmtDate(s.finished_at) : "—",
      total: critical + high + medium + low,
      segments: [
        { key: "low", value: low, className: "seg-low" },
        { key: "medium", value: medium, className: "seg-med" },
        { key: "high", value: high, className: "seg-high" },
        { key: "critical", value: critical, className: "seg-crit" },
      ],
    };
  });
  return (
    <Card title="Findings over time — by severity">
      <StackedBars bars={bars} />
      <div className="chart-legend small muted">
        <span><i className="lg seg-crit" />critical</span>
        <span><i className="lg seg-high" />high</span>
        <span><i className="lg seg-med" />medium</span>
        <span><i className="lg seg-low" />low</span>
      </div>
    </Card>
  );
}

type MitreTechnique = { id: string; name: string; count: number; url: string };
type MitreTactic = { id: string; name: string; count: number; url: string; techniques: MitreTechnique[] };
type MitreCoverage = { tactics: MitreTactic[]; total: number; unmapped: number };

function RadarCard({ scanId, go }: { scanId: string; go: (l: NavLink) => void }) {
  const { data: cov, err, retry } = useCardData<MitreCoverage>(`/api/scans/${scanId}/mitre`);
  if (err) return <CardLoadError title="ATT&CK coverage" what="the ATT&CK coverage" err={err} retry={retry} />;
  if (!cov || cov.tactics.length === 0) return null;
  const axes = cov.tactics.map((t) => ({ label: t.name, value: t.count }));
  return (
    <Card title="ATT&CK coverage">
      {axes.length >= 3 && <Radar axes={axes} />}
      <ul className="mitre-tactics">
        {cov.tactics.map((t) => (
          <li key={t.id} className="mitre-tactic">
            <div className="mitre-tactic-head">
              <span className="mitre-ta">{t.name}</span>
              <span className="mitre-ta-n">{t.count}</span>
            </div>
            <div className="mitre-techs">
              {t.techniques.map((tech) => (
                <button key={tech.id} className="chip mitre chip-btn" onClick={() => go({ tab: "findings", filter: { attack: tech.id } })} title={`${tech.name} — show the ${tech.count} finding${tech.count === 1 ? "" : "s"}`}>{tech.id} · {tech.count}</button>
              ))}
            </div>
          </li>
        ))}
      </ul>
      {cov.unmapped > 0 && <p className="muted small" style={{ marginTop: 8 }}>{cov.unmapped} finding{cov.unmapped === 1 ? "" : "s"} not mapped to a technique.</p>}
    </Card>
  );
}

function ExposureClassCard({ assets, findings }: { assets: Asset[] | null; findings: Finding[] | null }) {
  const rows = useMemo(() => {
    const A = assets ?? [];
    const tot = Math.max(1, (findings ?? []).filter((f) => !isClosed(f)).length);
    const bucket = (test: (a: Asset) => boolean) => {
      const arr = A.filter(test);
      const iss = arr.reduce((n, a) => n + Object.values(a.findings || {}).reduce((m, x) => m + (x || 0), 0), 0);
      return { n: arr.length, iss, pct: Math.min(100, Math.round((iss / tot) * 100)) };
    };
    return [
      { lbl: "Own hosts", ...bucket((a) => !a.third_party && !a.cdn) },
      { lbl: "Third-party", ...bucket((a) => a.third_party) },
      { lbl: "Behind CDN", ...bucket((a) => a.cdn) },
    ];
  }, [assets, findings]);
  if (!assets) return null;
  return (
    <Card title="Exposure by asset class">
      {rows.map((r) => (
        <div key={r.lbl} className="exrow">
          <div className="exlbl">{r.lbl}<span className="exn">{r.n} host{r.n === 1 ? "" : "s"} · {r.iss} issues</span></div>
          <div className="expct">{r.pct}%</div>
          <div className="exbar"><span style={{ width: `${Math.max(4, r.pct)}%` }} /></div>
        </div>
      ))}
    </Card>
  );
}

function ScanCoverageCard({ o, assets, findings }: { o: Overview; assets: Asset[] | null; findings: Finding[] | null }) {
  const { passive, active } = sourcesOf(o);
  const all = [...passive, ...active];
  const ok = passive.filter((x) => x.ok).length;
  const pct = Math.round((ok / passive.length) * 100);
  const failed = o.failed_stages ?? [];
  return (
    <Card title="Scan coverage & not collected">
      <div className="covprog"><span style={{ width: `${pct}%` }} /></div>
      <p className="muted small" style={{ margin: "0 0 10px" }}>{ok} of {passive.length} passive sources collected · confidence {pct > 85 ? "high" : "medium"}</p>
      <div className="cov">
        {all.map((x) => (
          <div key={x.short} className="src" title={x.detail ?? x.name}>
            <span className="d" style={{ background: x.ok ? "var(--good)" : "var(--neutral)" }} />
            {x.name}{x.active ? <span className="faint small"> — off by default (passive mode)</span> : null}
          </div>
        ))}
      </div>
      {o.not_collected.length > 0 && <div className="gap">Not collected in this run: {o.not_collected.join("; ")}</div>}
      {failed.length > 0 && <p className="small" style={{ marginTop: 8 }}><strong className="vconf-bad-text">{failed.length} stage{failed.length === 1 ? "" : "s"} failed</strong> — re-run to complete coverage.</p>}
    </Card>
  );
}

function HeatmapCard({ findings, go }: { findings: Finding[] | null; go: (l: NavLink) => void }) {
  const AREAS = ["exposure", "web", "tls", "email", "brand", "people", "vulns", "surface", "intel"];
  const SEV = ["critical", "high", "medium", "low"];
  const data = useMemo(() => {
    const m: Record<string, Record<string, number>> = {};
    for (const f of findings || []) {
      if (isClosed(f)) continue;
      (m[f.area] ||= {})[f.severity] = ((m[f.area] || {})[f.severity] || 0) + 1;
    }
    return m;
  }, [findings]);
  if (!findings) return null;
  const rowsKeys = AREAS.filter((a) => data[a] && SEV.some((sv) => (data[a][sv] || 0) > 0));
  if (rowsKeys.length === 0) return null;
  const toneFor = (ci: number) => ["var(--bad)", "var(--high)", "var(--warn)", "var(--good)"][ci];
  return (
    <Card title="Findings by area × severity">
      <Heatmap
        rows={rowsKeys.map((a) => AREA_LABEL[a] ?? a)}
        cols={SEV}
        value={(ri, ci) => data[rowsKeys[ri]]?.[SEV[ci]] ?? 0}
        tone={toneFor}
        onCell={(ri, ci) => go({ tab: "findings", filter: { area: rowsKeys[ri], severity: SEV[ci] } })}
        fmtTitle={(ri, ci, v) => `${v} ${SEV[ci]} in ${AREA_LABEL[rowsKeys[ri]] ?? rowsKeys[ri]} — click to open`}
      />
    </Card>
  );
}

function KpiCards({ o, series, scanId, go }: { o: Overview; series: SeriesPoint[] | null; scanId: string; go: (l: NavLink) => void }) {
  const paths = useScan<AttackPathsResponse>(scanId, "/attack-paths").data ?? null;
  const v = o.values || {};
  const sev = o.severity || {};
  const total = Object.values(sev).reduce((n, x) => n + (x || 0), 0);
  const ragLabel: Record<string, string> = { red: "At risk", amber: "Needs attention", green: "Looks clear" };
  const ragReason: Record<string, string> = { red: "RED · needs action", amber: "AMBER · needs attention", green: "GREEN · nothing significant" };
  let newDelta = 0;
  if (series && series.length >= 2) {
    const tot = (sp: SeriesPoint) => sp.high_critical + sp.medium + sp.low;
    newDelta = tot(series[series.length - 1]) - tot(series[series.length - 2]);
  }
  const bc = paths?.summary.by_category ?? {};
  type KRow = [string, number];
  const cards: { ico: string; title: string; big: string | React.JSX.Element; up: boolean; trend: string; rows: KRow[]; tab?: ResultsTab }[] = [
    { ico: "◎", title: "Security posture", big: <span className={`rag-text-${o.rag}`}>{ragLabel[o.rag] ?? o.rag}</span>, up: false, trend: ragReason[o.rag] ?? o.rag.toUpperCase(),
      rows: [["High / critical", (sev.critical ?? 0) + (sev.high ?? 0)], ["KEV CVEs", v.kev_cves ?? 0], ["Risky services", v.risky_services ?? 0]] },
    { ico: "⚑", title: "Findings", big: total.toLocaleString(), up: true, trend: `${newDelta >= 0 ? "+" : ""}${newDelta.toLocaleString()} new vs last scan`,
      rows: [["Critical", sev.critical ?? 0], ["High", sev.high ?? 0], ["Medium", sev.medium ?? 0]], tab: "findings" },
    { ico: "▣", title: "Assets in scope", big: (v.hosts_in_scope ?? 0).toLocaleString(), up: true, trend: `${(v.live_web_hosts ?? 0).toLocaleString()} live web`,
      rows: [["Untriaged", v.unknown_hosts ?? 0], ["Own public IPs", v.own_public_ips ?? 0], ["Open ports", v.open_ports ?? 0]], tab: "assets" },
    { ico: "⛓", title: "Attack paths", big: (paths?.summary.total ?? 0).toLocaleString(), up: false, trend: `${paths?.summary.agent_related ?? 0} agent-related`,
      rows: [["Breach / initial", bc["breach"] ?? 0], ["Phishing", bc["phishing"] ?? 0], ["Denial of service", bc["ddos"] ?? 0]], tab: "paths" },
  ];
  return (
    <div className="kpigrid">
      {cards.map((c) => (
        <button key={c.title} className={`kpibig${c.tab ? "" : " kpibig-static"}`} onClick={() => c.tab && go({ tab: c.tab, filter: {} })}>
          <div className="kh"><span className="kico">{c.ico}</span><span className="kt">{c.title}</span></div>
          <div className="kv">{c.big}</div>
          <div className={`ktr ${c.up ? "up" : "dn"}`}>{c.up ? "▲" : "▼"} {c.trend}</div>
          <div className="krows">{c.rows.map(([k, val]) => <div key={k} className="kr"><span>{k}</span><b>{val.toLocaleString()}</b></div>)}</div>
        </button>
      ))}
    </div>
  );
}

function OverviewSkeleton() {
  return (
    <div className="stack" aria-busy="true" aria-label="Loading overview">
      <div className="skeleton" style={{ height: 92, borderRadius: "var(--radius-panel)" }} />
      <div className="ov-trends">
        <div className="card"><div className="skeleton sk-card" /></div>
        <div className="card"><div className="skeleton sk-card" /></div>
      </div>
      <div className="ov-charts">
        {[0, 1, 2].map((i) => <div key={i} className="card"><div className="skeleton sk-card" /></div>)}
      </div>
    </div>
  );
}

function OverviewTab(props: { scanId: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const o = useScan<Overview>(props.scanId, "/overview").data ?? null;
  const findings = useScan(props.scanId, "/findings", pickFindings, NONE).data ?? null;
  const issues = useScan(props.scanId, "/findings", pickIssues, NONE).data ?? null;
  const assets = useScan(props.scanId, "/assets", pickAssets, NONE).data ?? null;
  const series = useScan(props.scanId, "/series", pickSeries, NONE).data ?? null;
  const [scanWindow, setScanWindow] = useState<string>("4");
  const [allTech, setAllTech] = useState(false);
  const toast = useToast();
  const rerun = async () => {
    try {
      const r = await api<{ started: string }>(`/api/scans/${props.scanId}/rescan`, { method: "POST" });
      toast("Scan started", "good");
      navigate(`/scans/${r.started}`);
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't start the scan", "bad");
      // only a missing authorisation is fixed by starting over; an expired one needs a fresh approval, so just say why
      if (e instanceof ApiError && e.status === 409 && /no completed authorisation/.test(e.message)) navigate("/scans/new");
    }
  };
  if (!o) return <OverviewSkeleton />;
  const winSeries = scanWindow === "all" || !series ? series : series.slice(-Number(scanWindow));
  return (
    <div className="stack">
      {o.partial && (
        <div className="incomplete-banner">
          <strong>Incomplete scan.</strong>{" "}
          {(o.failed_stages?.length ?? 0) > 0
            ? `${o.failed_stages!.length} stage${o.failed_stages!.length === 1 ? "" : "s"} failed (${o.failed_stages!.map((s) => s.replace(/_/g, " ")).join(", ")}).`
            : "Some stages didn't complete."}{" "}
          Findings and the rating below may understate risk — re-run the failed stage(s).
        </div>
      )}
      <AiOverviewTeaser scanId={props.scanId} go={props.go} />
      <div className="filterbar">
        <select className="fb-sel" value={scanWindow} onChange={(e) => setScanWindow(e.target.value)} aria-label="Scan window">
          <option value="4">Last 4 scans</option>
          <option value="8">Last 8 scans</option>
          <option value="all">All scans</option>
        </select>
        <span className="fb-spacer" />
        <Button small kind="secondary" onClick={() => props.go({ tab: "reports", filter: {} })}>Share</Button>
        <Button small kind="primary" onClick={rerun}>▶ Re-run scan</Button>
      </div>
      <KpiCards o={o} series={series} scanId={props.scanId} go={props.go} />

      {/* Attack surface: full-width map above the worklist */}
      <SurfaceMap scanId={props.scanId} issues={issues} go={props.go} onEntity={props.onEntity} />
      <Worklist o={o} issues={issues} go={props.go} onEntity={props.onEntity} />

      <HeatmapCard findings={findings} go={props.go} />

      <div className="ov-trends">
        <ExposedServices assets={assets} onEntity={props.onEntity} />
        <RadarCard scanId={props.scanId} go={props.go} />
      </div>

      <div className="ov-charts">
        <VulnTrendsCard series={winSeries} />
        <CoverageCard o={o} assets={assets} findings={findings} />
        <ExposureClassCard assets={assets} findings={findings} />
      </div>

      {o.previous && <WhatChanged scanId={props.scanId} go={props.go} />}

      <TrendCard series={winSeries} />

      <h2 className="sec-head">At a glance</h2>
      <div className="metrics-compact kpi-row">
        {o.cards.map((c) => {
          const tone = tileTone(c.key, c.value);
          const exposed = c.key === "open_ports" || c.key === "risky_services";
          return (
            <button key={c.key} className={`mcard-c kpi${tone ? " tone-" + tone : ""}`} onClick={() => (exposed ? props.onEntity("exposed", "") : props.go(c.link))} title={exposed ? "See the exposed services" : "Open the source of this number"}>
              <span className="mcard-c-value">{c.value.toLocaleString()}</span>
              <span className="mcard-c-label">{c.label}</span>
              {c.previous !== null && c.trend && (() => {
                const up = c.value > (c.previous ?? 0);
                const delta = Math.abs(c.value - (c.previous ?? 0));
                const word = c.trend === "better" ? "better than last scan" : c.trend === "worse" ? "worse than last scan" : "changed since last scan";
                return (
                  <span className={`mcard-c-trend trend-${c.trend}`} title={`Was ${(c.previous ?? 0).toLocaleString()} last scan — ${word}`} aria-label={`${up ? "up" : "down"} ${delta.toLocaleString()} vs last scan, ${word}`}>
                    {up ? "▲" : "▼"} {delta.toLocaleString()} vs last
                  </span>
                );
              })()}
            </button>
          );
        })}
      </div>

      <div className="ov-pair">
        {o.vuln_matrix && <VulnMatrix m={o.vuln_matrix} go={props.go} />}
        <ScanCoverageCard o={o} assets={assets} findings={findings} />
      </div>
      <EmailPostureCard scanId={props.scanId} go={props.go} />
      <DiscoveredEmails scanId={props.scanId} />
      <AgentSurfaceCard scanId={props.scanId} onEntity={props.onEntity} go={props.go} />

      <details className="secondary-detail">
        <summary>Technologies</summary>
        <div className="secondary-body">
          {o.tech && o.tech.length > 0 && (
            <Card title="Technologies">
              <p className="muted small" style={{ marginTop: 0 }}>Click a technology to see the hosts and versions running it, and any issues linked to it.</p>
              <div className="techbars">
                {(allTech ? o.tech : o.tech.slice(0, 18)).map((t) => (
                  <button key={t.name} className="techbar techbar-btn" onClick={() => props.onEntity("tech", t.name)} title={`Drill into ${t.name}`}>
                    <span className="techbar-name mono small">{t.name}</span>
                    <span className="techbar-track"><span className="techbar-fill" style={{ width: `${Math.round((t.count / o.tech[0].count) * 100)}%` }} /></span>
                    <span className="techbar-n small muted">{t.count}</span>
                  </button>
                ))}
              </div>
              {o.tech.length > 18 && (
                <button className="linklike small" style={{ marginTop: 8 }} onClick={() => setAllTech((v) => !v)}>
                  {allTech ? "Show fewer" : `Show all ${o.tech.length} technologies →`}
                </button>
              )}
            </Card>
          )}
          {!(o.tech && o.tech.length > 0) && (
            <p className="muted small">No technology fingerprints in this scan.</p>
          )}
        </div>
      </details>
    </div>
  );
}

type WorkRow = { severity: string; title: string; meta: string; onClick: () => void; fid?: number };

// the hero of the Overview: a single worst-first list that unifies finding groups with non-finding
// actions (unknown hosts to triage, the agent surface to review). Each row drills into the detail pane
// or the relevant workflow.
function Worklist(props: { o: Overview; issues: ScanIssue[] | null; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const v = props.o.values || {};
  const items = useMemo<WorkRow[]>(() => {
    const fitems: WorkRow[] = props.issues
      ? rankIssues(tilesOf(props.issues), 2, 9999).head.map((i) => ({
          severity: i.severity, title: i.title, meta: `${i.count} host${i.count === 1 ? "" : "s"} · ${AREA_LABEL[i.area] ?? i.area}`,
          fid: i.fid, onClick: () => props.onEntity("finding", i.fid),
        }))
      : [];
    const actions: WorkRow[] = [];
    if (v.unknown_hosts) actions.push({ severity: "medium", title: `${v.unknown_hosts.toLocaleString()} hosts not in the CMDB — triage them`, meta: "unknown assets", onClick: () => props.go({ tab: "triage", filter: { decision: "undecided" } }) });
    if (v.agent_surface) actions.push({ severity: "medium", title: `${v.agent_surface} AI-agent / MCP host${v.agent_surface === 1 ? "" : "s"} exposed — review auth & rate limits`, meta: "agent surface", onClick: () => props.go({ tab: "assets", filter: { tag: "agent" } }) });
    return [...actions, ...fitems].sort((a, b) => SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity));
  }, [props.issues, props.o]);
  const CAPW = 14;
  const head = items.slice(0, CAPW);
  const extra = items.length - head.length;
  const fidOrder = head.filter((it) => it.fid !== undefined).map((it) => it.fid as number);
  return (
    <Card className="ov-worklist" title="Needs attention — worst first" actions={<Button small kind="ghost" onClick={() => props.go({ tab: "findings", filter: {} })}>All findings</Button>}>
      {props.issues === null ? (
        <Empty>Loading…</Empty>
      ) : items.length === 0 ? (
        <Empty>Nothing above low severity — nice.</Empty>
      ) : (
        <>
          <ul className="worklist">
            {head.map((it, i) => (
              <li key={i}>
                <button className="wl-row" onClick={it.fid !== undefined ? () => props.onEntity("finding", it.fid as number, fidOrder) : it.onClick}>
                  <span className={`wl-accent sev-bg-${SEV_TONE[it.severity]}`} aria-hidden="true" />
                  <Badge tone={SEV_TONE[it.severity]}>{it.severity}</Badge>
                  <span className="wl-title">{it.title}</span>
                  <span className="muted small wl-meta">{it.meta}</span>
                  <span className="wl-chev">›</span>
                </button>
              </li>
            ))}
          </ul>
          {extra > 0 && (
            <button className="linklike small wl-more" onClick={() => props.go({ tab: "findings", filter: {} })}>+{extra} more — view all in Findings →</button>
          )}
        </>
      )}
    </Card>
  );
}

// ---- changes since another scan ------------------------------------------------------------------

function WhatChanged(props: { scanId: string; go: (l: NavLink) => void }) {
  const { data: c, err, retry } = useCardData<Changes>(`/api/scans/${props.scanId}/changes`);
  if (err) return <CardLoadError title="What changed" what="the changes" err={err} retry={retry} />;
  if (!c?.against || !c.headline) return null;
  const nNew = c.findings?.new.length ?? 0;
  const nRes = c.findings?.resolved.length ?? 0;
  return (
    <Card
      title={`What changed since ${fmtDate(c.against.finished_at)}`}
      actions={
        <Button small kind="ghost" onClick={() => props.go({ tab: "changes", filter: {} })}>
          Details
        </Button>
      }
    >
      <ul className="headline">
        {c.headline.map((h, i) => (
          <li key={i}>{h}</li>
        ))}
      </ul>
      <div className="change-stats">
        <ChangeStat n={c.hosts?.added.length ?? 0} label="new hosts" bad />
        <ChangeStat n={c.ports?.opened.length ?? 0} label="ports opened" bad />
        <ChangeStat n={nNew} label="new findings" bad />
        <ChangeStat n={nRes} label="resolved" />
      </div>
    </Card>
  );
}

function ChangeStat(props: { n: number; label: string; bad?: boolean }) {
  return (
    <div className={`change-stat ${props.n ? (props.bad ? "up" : "down") : ""}`}>
      <span className="change-n">{props.n}</span>
      <span className="small muted">{props.label}</span>
    </div>
  );
}

/** A long list rendered `step` rows at a time, with "Show more (N left)" instead of a silent cut-off (#108). */
function Capped<T>({ items, step, children }: { items: T[]; step: number; children: (shown: T[]) => React.ReactNode }) {
  const [n, setN] = useState(step);
  return (
    <>
      {children(items.slice(0, n))}
      {items.length > n && (
        <Button small kind="ghost" onClick={() => setN(n + step)}>Show more ({items.length - n} left)</Button>
      )}
    </>
  );
}

function ChangesTab(props: { scanId: string; go: (l: NavLink) => void }) {
  const [against, setAgainst] = useState<string>("");
  const [c, setC] = useState<Changes | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [tries, setTries] = useState(0);
  useEffect(() => {
    setC(null);
    setErr(null);
    api<Changes>(`/api/scans/${props.scanId}/changes${against ? `?against=${encodeURIComponent(against)}` : ""}`).then(setC).catch(setErr);
  }, [props.scanId, against, tries]);
  if (err) return <LoadError what="the changes" error={err} onRetry={() => setTries((n) => n + 1)} />;
  if (!c) return <Empty>Loading…</Empty>;
  if (!c.against) return <Empty>No earlier finished scan of this domain to compare with. Run another scan later to see what changed.</Empty>;
  const list = (title: string, items: ChangeFinding[], tone: "new" | "gone" | "moved") => (
    <Card title={`${title} (${items.length})`}>
      {items.length === 0 ? (
        <p className="muted small">None.</p>
      ) : (
        <Capped items={items} step={300}>{(shown) => (
        <ul className="risk-list">
          {shown.map((f, i) => (
            <li key={i}>
              <button className="risk" onClick={() => props.go({ tab: "findings", filter: { q: f.host ?? f.title } })} disabled={tone === "gone"}>
                <Badge tone={SEV_TONE[f.severity]}>{f.was ? `${f.was} → ${f.severity}` : f.severity}</Badge>
                <span className="risk-title">{f.title}</span>
                <span className="muted small">
                  {f.host ?? ""} · {toolLabel(f.tool)}
                </span>
              </button>
            </li>
          ))}
        </ul>
        )}</Capped>
      )}
    </Card>
  );
  const hostList = (title: string, items: string[]) => (
    <Card title={`${title} (${items.length})`}>
      {items.length === 0 ? (
        <p className="muted small">None.</p>
      ) : (
        <Capped items={items} step={200}>{(shown) => (
        <ul className="chips">
          {shown.map((h) => (
            <li key={h} className="chip mono">
              {h}
            </li>
          ))}
        </ul>
        )}</Capped>
      )}
    </Card>
  );
  return (
    <div className="stack">
      <div className="toolbar wrap">
        <label className="small">
          Compare with{" "}
          <select value={against || c.against.id} onChange={(e) => setAgainst(e.target.value)}>
            {c.options.map((o) => (
              <option key={o.id} value={o.id}>
                {fmtDate(o.finished_at)} ({o.status.replace(/_/g, " ")})
              </option>
            ))}
          </select>
        </label>
        {c.rag && (
          <span className="small">
            Status: <span className={`rag-pill rag-pill-${c.rag.before}`}>{c.rag.before}</span> →{" "}
            <span className={`rag-pill rag-pill-${c.rag.after}`}>{c.rag.after}</span>
          </span>
        )}
      </div>
      <Card title="Summary">
        <ul className="headline">
          {c.headline?.map((h, i) => (
            <li key={i}>{h}</li>
          ))}
        </ul>
        {c.metrics && Object.keys(c.metrics).length > 0 && (
          <table className="table compact gap-top">
            <thead>
              <tr>
                <th>Measure</th>
                <th>Before</th>
                <th>Now</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(c.metrics).map(([k, v]) => (
                <tr key={k}>
                  <td>{k.replace(/_/g, " ")}</td>
                  <td>{v.before ?? "—"}</td>
                  <td>{v.after}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      {c.findings?.new.some((f) => f.regression) && list("Regressions: resolved before, found again", c.findings.new.filter((f) => f.regression), "new")}
      {list("New findings", (c.findings?.new ?? []).filter((f) => !f.regression), "new")}
      {list("Resolved findings", c.findings?.resolved ?? [], "gone")}
      {(c.findings?.changed.length ?? 0) > 0 && list("Severity changed", c.findings!.changed, "moved")}
      {c.dns && c.dns.length > 0 && (
        <Card title={`DNS changes on existing hosts (${c.dns.length})`}>
          <Capped items={c.dns} step={400}>{(shown) => (
          <table className="table compact">
            <thead>
              <tr>
                <th>Host</th>
                <th>Type</th>
                <th>Record</th>
                <th>Change</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((d, i) => (
                <tr key={i}>
                  <td className="mono">{d.host}</td>
                  <td>{d.type}</td>
                  <td className="mono small">{d.value}</td>
                  <td className={d.change === "added" ? "warn-text" : "muted"}>{d.change}</td>
                </tr>
              ))}
            </tbody>
          </table>
          )}</Capped>
        </Card>
      )}
      <div className="grid-2">
        {hostList("Hosts that appeared", c.hosts?.added ?? [])}
        {hostList("Hosts that disappeared", c.hosts?.removed ?? [])}
        {hostList("Newly live", c.live?.added ?? [])}
        {hostList("No longer live", c.live?.removed ?? [])}
        {hostList("Ports newly open", (c.ports?.opened ?? []).map((p) => `${p.host}:${p.port}`))}
        {hostList("Ports closed", (c.ports?.closed ?? []).map((p) => `${p.host}:${p.port}`))}
      </div>
    </div>
  );
}

// ---- assets -------------------------------------------------------------------------------

/** An asset's status, shown the same way in Inventory as it is set in Triage: in the CMDB, a triage
 *  status, or needing review (with the evidence-based suggestion, if there is one). */
function AssetStatus({ inCmdb, status, suggestion, labels }: {
  inCmdb: boolean; status: string | null | undefined; labels: Record<string, string>;
  suggestion?: { decision: string; confidence: string; reasons: string[] } | null;
}) {
  if (status) return <span className={`cat cat-${status}`}>{labels[status] ?? status}{inCmdb && <span className="cat-note"> · in CMDB</span>}</span>;
  if (inCmdb) return <span className="cat cat-cmdb">In CMDB</span>;
  return (
    <span className="cat-stack">
      <span className="cat cat-review">Needs review</span>
      {suggestion && (
        <span className="cat-suggest" title={suggestion.reasons.join(" · ")}>
          <span className={`sg-dot sg-${suggestion.confidence}`} aria-hidden="true" />
          suggested: {labels[suggestion.decision] ?? suggestion.decision}
        </span>
      )}
    </span>
  );
}

/** A certificate as one chip: expired is bad, a self-signed or mismatched certificate or under 30 days left is warn. */
function TlsChip({ expiry, flags }: { expiry: string | null | undefined; flags: string[] }) {
  if (!expiry && !flags.length) return null;
  const days = expiry ? Math.floor((new Date(expiry).getTime() - Date.now()) / 86400000) : NaN;
  const expired = flags.includes("expired") || days < 0;
  const other = flags.filter((f) => f !== "expired").map((f) => f.replace("_", "-"));
  const label = expired ? "expired" : other.length ? other[0] : isNaN(days) ? "certificate" : `${days} d left`;
  const tone = expired ? "bad" : other.length || days < 30 ? "warn" : "muted";
  return <span className={`chip chip-sm tone-${tone}`} title={[expiry && `Certificate expires ${expiry}`, ...flags].filter(Boolean).join(" · ")}>{label}</span>;
}

/** Where a host is served from: third-party hosting, CDN / WAF, or the cloud provider. */
function HostingChips({ a }: { a: Asset }) {
  const edge = a.cdn ? (a.edge?.waf ? `WAF ${a.edge.waf}` : a.edge?.cdn ? `CDN ${a.edge.cdn}` : "CDN") : a.edge?.cloud ?? null;
  return (
    <>
      {a.third_party && <span className="chip chip-sm tone-muted" title="Hosted by a third party">3rd party</span>}
      {edge && <span className="chip chip-sm tone-muted">{edge}</span>}
    </>
  );
}

const ASSET_FILTERS: { key: string; label: string; test: (a: Asset) => boolean }[] = [
  { key: "live", label: "Live web", test: (a) => a.is_live },
  { key: "issues", label: "Has issues", test: (a) => (a.findings.critical ?? 0) + (a.findings.high ?? 0) + (a.findings.medium ?? 0) > 0 },
  { key: "ports", label: "Open ports", test: (a) => a.ports.length > 0 },
  { key: "risky", label: "Risky ports", test: (a) => a.risky_ports.length > 0 },
  { key: "third_party", label: "Third-party hosted", test: (a) => a.third_party },
  { key: "cdn", label: "Behind CDN", test: (a) => a.cdn },
  { key: "shots", label: "Has screenshot", test: (a) => !!a.screenshot },
  { key: "agent", label: "AI-agent / MCP", test: (a) => (a.tags ?? []).some((t) => ["mcp", "agent", "ai", "twin"].includes(t)) },
];

/** An asset's status as Triage files it (#104): the status set there, else "cmdb" or "undecided" (Needs review). */
const assetStatusKey = (a: Asset) => a.triage || (a.in_cmdb ? "cmdb" : "undecided");

function AssetsTab(props: { scanId: string; initial: Record<string, string | boolean>; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const [assets, setAssets] = useState<Asset[] | null>(null);
  const [on, setOn] = useState<Set<string>>(
    new Set([
      ...Object.keys(props.initial).filter((k) => props.initial[k] === true),
      ...(props.initial.tag === "agent" ? ["agent"] : []),
    ])
  );
  const [q, setQ] = useUrlFilter("q", typeof props.initial.q === "string" ? props.initial.q : "");
  const [status, setStatus] = useUrlFilter("status", typeof props.initial.status === "string" ? props.initial.status : "");
  const [sort, setSort] = useState<"host" | "issues" | "expiry">("issues");
  const [open, setOpen] = useState<string | null>(null);
  const [limit, setLimit] = useState(100);
  const [decisions, setDecisions] = useState<Record<string, string>>({});
  const [err, setErr] = useState<unknown>(null);
  const [tries, setTries] = useState(0);
  useEffect(() => {
    setErr(null);
    api<{ assets: Asset[]; decisions?: Record<string, string> }>(`/api/scans/${props.scanId}/assets`).then((r) => {
      setAssets(r.assets);
      if (r.decisions) setDecisions(r.decisions);
    }).catch(setErr);
  }, [props.scanId, tries]);
  const rows = useMemo(() => {
    if (!assets) return [];
    const ql = q.trim().toLowerCase();
    const sevScore = (a: Asset) => (a.findings.critical ?? 0) * 1000 + (a.findings.high ?? 0) * 100 + (a.findings.medium ?? 0) * 10 + (a.findings.low ?? 0);
    return assets
      .filter((a) => ASSET_FILTERS.every((f) => !on.has(f.key) || f.test(a)))
      .filter((a) => !status || assetStatusKey(a) === status)
      .filter((a) => !ql || a.host.includes(ql) || a.ips.some((ip) => ip.includes(ql)) || a.tech.some((t) => t.toLowerCase().includes(ql)))
      .sort((a, b) =>
        sort === "host" ? a.host.localeCompare(b.host) : sort === "expiry" ? (a.tls_expiry ?? "9999").localeCompare(b.tls_expiry ?? "9999") : sevScore(b) - sevScore(a) || a.host.localeCompare(b.host)
      );
  }, [assets, on, q, sort, status]);
  if (err) return <LoadError what="the assets" error={err} onRetry={() => setTries((n) => n + 1)} />;
  if (!assets) return <Empty>Loading…</Empty>;
  const toggle = (k: string) => {
    const n = new Set(on);
    if (n.has(k)) n.delete(k);
    else n.add(k);
    setOn(n);
  };
  return (
    <div className="stack">
      <div className="toolbar wrap">
        <input className="search" placeholder="Search" aria-label="Search this scan by host, IP or technology" value={q} onChange={(e) => setQ(e.target.value)} />
        <span className="chips">
          {ASSET_FILTERS.map((f) => (
            <button key={f.key} className={`chip ${on.has(f.key) ? "on" : ""}`} onClick={() => toggle(f.key)}>
              {f.label} <span className="chip-n">{assets.filter(f.test).length}</span>
            </button>
          ))}
        </span>
        <label className="small muted">
          Asset status{" "}
          <select aria-label="Asset status" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All ({assets.length})</option>
            {["undecided", ...Object.keys(decisions), "cmdb"].map((k) => (
              <option key={k} value={k}>
                {k === "undecided" ? "Needs review" : k === "cmdb" ? "In CMDB" : decisions[k]} ({assets.filter((a) => assetStatusKey(a) === k).length})
              </option>
            ))}
          </select>
        </label>
        <span className="spacer" />
        <label className="small muted">
          Sort{" "}
          <select value={sort} onChange={(e) => setSort(e.target.value as typeof sort)}>
            <option value="issues">Most issues</option>
            <option value="host">Host name</option>
            <option value="expiry">Certificate expiry</option>
          </select>
        </label>
      </div>
      <p className="muted small">
        {rows.length} of {assets.length} assets
      </p>
      <div className="table-wrap">
        <table className="table assets stack-sm">
          <thead>
            <tr>
              <th />
              <th>Host</th>
              <th>Risk</th>
              <th>Technology</th>
              <th>Ports</th>
              <th>TLS</th>
              <th>Asset status</th>
              <th>Hosting</th>
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, limit).map((a) => (
              <Fragment key={a.host}>
                <tr className={open === a.host ? "sel" : ""} tabIndex={0} role="button" aria-expanded={open === a.host} onClick={() => setOpen(open === a.host ? null : a.host)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setOpen(open === a.host ? null : a.host); } }}>
                  <td className="thumb-cell">
                    {a.screenshot && fileUrl(props.scanId, a.screenshot) ? <img className="thumb" src={fileUrl(props.scanId, a.screenshot)} alt="" loading="lazy" /> : <span className="thumb none" />}
                  </td>
                  <td data-label="Host">
                    <span className="mono">{a.host}</span>
                    <div className="muted small mono nowrap">
                      {[a.ips.length ? a.ips[0] + (a.ips.length > 1 ? ` +${a.ips.length - 1}` : "") : null, a.http_status ?? (a.is_live ? "live" : null)].filter((x) => x != null).join(" · ")}
                    </div>
                  </td>
                  <td data-label="Risk">
                    <div className="cell-stack">
                      <RiskChip score={a.risk} band={a.risk_band} reasons={a.risk_reasons} />
                      <span className="chips-wrap">
                        {SEVS.slice(0, 3).map((s) => (a.findings[s] ? <Badge key={s} tone={SEV_TONE[s]}>{a.findings[s]} {s}</Badge> : null))}
                      </span>
                    </div>
                  </td>
                  <td data-label="Technology">
                    <span className="chips-wrap">
                      {a.tech.slice(0, 3).map((t) => <EntityChip key={t} kind="tech" value={t} sev={a.evidence?.tech_severity?.[t]} vendor={a.evidence?.tech_vendor_match?.includes(t)} />)}
                      {a.tech.length > 3 && <span className="muted small">+{a.tech.length - 3}</span>}
                    </span>
                  </td>
                  <td data-label="Ports">
                    <span className="chips-wrap">
                      {a.ports.slice(0, 4).map((p) => (
                        <EntityChip key={p} kind="port" value={p} mono sev={a.evidence?.port_severity?.[String(p)] ?? (a.risky_ports.includes(p) ? "high" : undefined)} />
                      ))}
                      {a.ports.length > 4 && <span className="muted small">+{a.ports.length - 4}</span>}
                    </span>
                  </td>
                  <td data-label="TLS"><TlsChip expiry={a.tls_expiry} flags={a.tls_flags} /></td>
                  <td data-label="Asset status" className="small cat-cell">
                    <AssetStatus inCmdb={a.in_cmdb} status={a.triage} suggestion={a.suggestion} labels={decisions} />
                  </td>
                  <td data-label="Hosting">
                    <span className="chips-wrap"><HostingChips a={a} /></span>
                  </td>
                </tr>
                {open === a.host && (
                  <tr className="detail-row">
                    <td colSpan={8}>
                      <AssetDetail scanId={props.scanId} a={a} go={props.go} onEntity={props.onEntity} labels={decisions} />
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > limit && (
        <Button kind="ghost" onClick={() => setLimit(limit + 200)}>
          Show more ({rows.length - limit} left)
        </Button>
      )}
    </div>
  );
}

function AssetDetail(props: { scanId: string; a: Asset; go: (l: NavLink) => void; onEntity: OpenEntity; labels: Record<string, string> }) {
  const { a } = props;
  return (
    <div className="asset-detail">
      <div className="ad-evidence">
        {a.evidence ? <HostEvidencePanel d={a.evidence} onEntity={props.onEntity} /> : <div className="muted small">No evidence collected for this host.</div>}
      </div>
      <div className="ad-facts">
        {a.screenshot && fileUrl(props.scanId, a.screenshot) && (
          <a href={fileUrl(props.scanId, a.screenshot)} target="_blank" rel="noreferrer">
            <img className="shot" src={fileUrl(props.scanId, a.screenshot)} alt={`Screenshot of ${a.host}`} />
          </a>
        )}
        <dl className="kv small">
          <dt>Asset status</dt>
          <dd><AssetStatus inCmdb={a.in_cmdb} status={a.triage} suggestion={a.suggestion} labels={props.labels} /></dd>
          <dt>Risk</dt>
          <dd>
            <RiskChip score={a.risk} band={a.risk_band} reasons={a.risk_reasons} />
            {a.risk_reasons && a.risk_reasons.length > 0 && <div className="muted">why: {a.risk_reasons.join(", ")}</div>}
          </dd>
          <dt>TLS</dt>
          <dd className="xlinks">
            {a.tls_version ? <span>{a.tls_version}</span> : <span className="muted">not checked</span>} <TlsChip expiry={a.tls_expiry} flags={a.tls_flags} />
          </dd>
          {a.ports_confirmed && (
            <>
              <dt>Confirmed open</dt>
              <dd className="mono">{a.ports_confirmed.join(", ") || "nothing answered the port check"}</dd>
            </>
          )}
          <dt>Hosting</dt>
          <dd className="xlinks"><HostingChips a={a} />{!a.third_party && !a.cdn && !a.edge?.cloud && <span className="muted">no CDN, WAF or cloud provider matched</span>}</dd>
          {a.found_by?.length > 0 && (
            <>
              <dt>Discovered via</dt>
              <dd>{a.found_by.join(", ")}</dd>
            </>
          )}
        </dl>
      <div className="inline">
        <Button small onClick={() => props.go({ tab: "findings", filter: { q: a.host } })}>
          Findings for this host
        </Button>
        <Button small kind="ghost" onClick={() => props.go({ tab: "triage", filter: { q: a.host } })}>
          Set asset status
        </Button>
      </div>
      </div>
    </div>
  );
}

// ---- IP-centric view --------------------------------------------------------------------------

function IpsTab(props: { scanId: string; go: (l: NavLink) => void; initial?: Record<string, string | boolean> }) {
  const initialQ = typeof props.initial?.q === "string" ? props.initial.q : "";
  const [data, setData] = useState<IpsResponse | null>(null);
  const [q, setQ] = useState(initialQ);
  const [onlyOwn, setOnlyOwn] = useState(!initialQ);
  const [open, setOpen] = useState<string | null>(null);
  const [sort, setSort] = useState<Sort<"ip" | "hosts" | "netblock"> | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [tries, setTries] = useState(0);
  useEffect(() => {
    setErr(null);
    api<IpsResponse>(`/api/scans/${props.scanId}/ips`).then(setData).catch(setErr);
  }, [props.scanId, tries]);
  if (err) return <LoadError what="the IPs" error={err} onRetry={() => setTries((n) => n + 1)} />;
  if (!data) return <Empty>Loading…</Empty>;
  const ql = q.trim().toLowerCase();
  const rows = sortRows(
    data.ips.filter((r) => (!onlyOwn || !r.shared) && (!ql || r.ip.includes(ql) || r.hosts.some((h) => h.includes(ql)) || (r.owner ?? "").toLowerCase().includes(ql))),
    sort, { ip: (r) => ipKey(r.ip), hosts: (r) => r.host_count, netblock: (r) => r.netblock ?? "" },
  );
  return (
    <div className="stack">
      <p className="muted small">
        {data.summary.own} of your own IPs · {data.summary.shared} on shared platforms · {data.summary.multi_host} carry more than one host. Shared-platform IPs
        (AWS, Cloudflare…) are the provider's, not yours.
      </p>
      <div className="toolbar wrap">
        <input className="search" aria-label="Search IPs" placeholder="Search IP, host or owner…" value={q} onChange={(e) => setQ(e.target.value)} />
        <label className="check small">
          <input type="checkbox" checked={onlyOwn} onChange={(e) => setOnlyOwn(e.target.checked)} /> Hide shared-platform IPs
        </label>
        <span className="spacer" />
        <span className="muted small">
          {rows.length} IP{rows.length === 1 ? "" : "s"}
        </span>
      </div>
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th />
              <SortTh k="ip" sort={sort} onSort={setSort}>IP</SortTh>
              <SortTh k="hosts" sort={sort} onSort={setSort} first="desc">Hosts</SortTh>
              <SortTh k="netblock" sort={sort} onSort={setSort}>Netblock / ASN</SortTh>
              <th>Ports</th>
              <th>Technologies</th>
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, 300).map((r) => {
              const isOpen = open === r.ip;
              return (
                <Fragment key={r.ip}>
                  <tr className={r.agent_hosts.length ? "row-agent" : ""}>
                    <td>
                      <button className="chev" onClick={() => setOpen(isOpen ? null : r.ip)}>
                        {isOpen ? "▾" : "▸"}
                      </button>
                    </td>
                    <td className="mono">
                      {r.ip} {r.shared ? <Badge tone="muted">shared</Badge> : <Badge tone="info">yours</Badge>}
                      {r.agent_hosts.length > 0 && <Badge tone="warn">agent</Badge>}
                    </td>
                    <td>
                      {r.host_count === 1 ? <span className="mono small">{r.hosts[0]}</span> : <strong>{r.host_count} hosts</strong>}
                    </td>
                    <td className="small">
                      {r.netblock ? (
                        <>
                          <span className="mono">{r.netblock}</span>
                          {r.net_kind === "own" && <Badge tone="warn">org-owned?</Badge>}
                        </>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td className="small mono">{r.ports.join(", ") || "—"}</td>
                    <td className="small">{r.tech.slice(0, 4).join(", ")}{r.tech.length > 4 ? "…" : ""}</td>
                  </tr>
                  {isOpen && (
                    <tr className="detail-row">
                      <td />
                      <td colSpan={5}>
                        <dl className="kv small">
                          <dt>Hosts ({r.host_count})</dt>
                          <dd>
                            {r.hosts.map((h) => (
                              <button key={h} className="chip mono" onClick={() => props.go({ tab: "findings", filter: { q: h } })}>
                                {h}
                              </button>
                            ))}
                          </dd>
                          {r.ptr.length > 0 && (
                            <>
                              <dt>Reverse DNS (PTR)</dt>
                              <dd className="mono">{r.ptr.join(", ")}</dd>
                            </>
                          )}
                          <dt>Netblock</dt>
                          <dd>{r.owner || r.netblock || "not resolved (enable the ASN lookup on the BBOT stage)"}</dd>
                          <dt>Ports</dt>
                          <dd className="mono">
                            {r.ports.join(", ") || "none seen"}
                            {r.ports_confirmed.length > 0 && <span className="muted"> · confirmed open: {r.ports_confirmed.join(", ")}</span>}
                          </dd>
                          <dt>Responds</dt>
                          <dd>{r.live ? "answered HTTP/TLS during the scan" : "no web response observed"}</dd>
                          {r.tech.length > 0 && (
                            <>
                              <dt>Technologies</dt>
                              <dd>{r.tech.join(", ")}</dd>
                            </>
                          )}
                        </dl>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      {rows.length > 300 && <p className="muted small">Showing the first 300.</p>}
    </div>
  );
}

// ---- attack paths (theoretical, AI-agent focused) ---------------------------------------------

const CAT_LABEL: Record<string, string> = {
  "agent-abuse": "AI-agent abuse",
  breach: "Breach / initial access",
  exfiltration: "Exfiltration",
  lateral: "Lateral movement",
  phishing: "Phishing",
  ddos: "Denial of service",
  takeover: "Subdomain takeover",
  mitm: "Adversary-in-the-middle",
  recon: "Reconnaissance",
};
const LIK_TONE: Record<string, "bad" | "warn" | "muted"> = { observed: "bad", plausible: "warn", theoretical: "muted" };

function AttackPathsTab(props: { scanId: string; go: (l: NavLink) => void }) {
  const data = useScan<AttackPathsResponse>(props.scanId, "/attack-paths").data ?? null;
  const graph = useScan<GraphSummary>(props.scanId, "/graph").data ?? null;
  const [cat, setCat] = useState<string>("");
  const [open, setOpen] = useState<Set<string>>(new Set());
  if (!data) return <Empty>Loading…</Empty>;
  if (data.paths.length === 0) return <Empty>No attack paths derived — nothing in this scan chains into one yet.</Empty>;
  const paths = cat ? data.paths.filter((p) => p.category === cat) : data.paths;
  const s = data.summary;
  return (
    <div className="stack">
      <div className="banner banner-info small">
        <strong>Theoretical paths for prioritisation.</strong> Each chains exposure the scan already found — nothing was attempted against your
        systems. "Observed" means the enabling weakness was seen; "plausible" and "theoretical" are weaker signals. Verify before acting.
      </div>
      <div className="change-stats">
        <div className="change-stat up">
          <span className="change-n">{s.total}</span>
          <span className="small muted">paths</span>
        </div>
        <div className="change-stat up">
          <span className="change-n">{s.agent_related}</span>
          <span className="small muted">AI-agent related</span>
        </div>
      </div>
      <div className="toolbar wrap">
        <span className="chips">
          <button className={`chip ${cat === "" ? "on" : ""}`} onClick={() => setCat("")}>
            All <span className="chip-n">{data.paths.length}</span>
          </button>
          {Object.entries(s.by_category)
            .filter(([, n]) => n > 0)
            .map(([c, n]) => (
              <button key={c} className={`chip ${cat === c ? "on" : ""}`} onClick={() => setCat(c)}>
                {CAT_LABEL[c] ?? c} <span className="chip-n">{n}</span>
              </button>
            ))}
        </span>
      </div>
      {Object.keys(s.by_agent_tag).length > 0 && (
        <p className="muted small">
          Agent threat types seen:{" "}
          {Object.entries(s.by_agent_tag)
            .sort((a, b) => b[1] - a[1])
            .map(([t, n]) => `${t} (${n})`)
            .join(" · ")}
        </p>
      )}
      <div className="paths">
        {paths.map((p) => (
          <PathCard key={p.id} p={p} open={open.has(p.id)} toggle={() => {
            const n = new Set(open);
            n.has(p.id) ? n.delete(p.id) : n.add(p.id);
            setOpen(n);
          }} go={props.go} />
        ))}
      </div>
      {graph && (graph.summary.shared_certs.length > 0 || graph.summary.co_hosting.length > 0) && (
        <Card title="Blast radius (from the asset graph)">
          {graph.summary.shared_certs.slice(0, 5).map((c) => (
            <p key={c.cert} className="small">
              <Badge tone="warn">shared cert</Badge> <span className="mono">{c.cert}</span> is presented by {c.host_count} hosts — one key leak exposes them all.
            </p>
          ))}
          {graph.summary.co_hosting.slice(0, 5).map((c) => (
            <p key={c.ip} className="small">
              <Badge tone="info">co-hosted</Badge> <span className="mono">{c.ip}</span> carries {c.host_count} hosts
              {c.agent_hosts.length > 0 ? ` (incl. ${c.agent_hosts.length} agent)` : ""}.
            </p>
          ))}
        </Card>
      )}
    </div>
  );
}

function PathCard(props: { p: AttackPath; open: boolean; toggle: () => void; go: (l: NavLink) => void }) {
  const { p } = props;
  return (
    <div className={`fgroup path-${p.category} ${props.open ? "open" : ""}`}>
      <button className="fgroup-head" aria-expanded={props.open} onClick={props.toggle}>
        <Badge tone={SEV_TONE[p.severity]}>{p.severity}</Badge>
        <span className="fgroup-title">{p.title}</span>
        <span className="muted small nowrap">
          {CAT_LABEL[p.category] ?? p.category} · <Badge tone={LIK_TONE[p.likelihood]}>{p.likelihood}</Badge>
        </span>
        <span className="chev">{props.open ? "▾" : "▸"}</span>
      </button>
      {props.open && (
        <div className="fgroup-body">
          <div className="inline wrap small">
            {mitreChips(p.mitre_links, p.mitre)}
            {p.agent_tags.map((t) => tagChip(t, p.tag_refs))}
          </div>
          {p.framing && (p.framing.precondition || p.framing.impact) && (
            <div className="small" style={{ marginTop: 8 }}>
              {p.framing.precondition && (
                <p style={{ margin: "4px 0" }}>
                  <strong>Precondition:</strong> {p.framing.precondition}
                </p>
              )}
              {p.framing.impact && (
                <p style={{ margin: "4px 0" }}>
                  <strong>Impact:</strong> {p.framing.impact}
                </p>
              )}
              {p.framing.likelihood_reason && <p className="muted" style={{ margin: "4px 0" }}>{p.framing.likelihood_reason}</p>}
            </div>
          )}
          <ol className="steps">
            {p.steps.map((st, i) => (
              <li key={i}>
                <strong>{st.technique}</strong>
                {(st.mitre_links && st.mitre_links.length ? st.mitre_links : st.mitre.map((m) => ({ id: m, url: "" }))).length > 0 && (
                  <span className="inline wrap small" style={{ marginLeft: 6 }}>{mitreChips(st.mitre_links, st.mitre)}</span>
                )}
                <div className="small">{st.description}</div>
                {(st.evidence.host || st.evidence.hosts) && (
                  <div className="small">
                    {(st.evidence.hosts ?? (st.evidence.host ? [st.evidence.host] : [])).slice(0, 8).map((hhh) => (
                      <button key={hhh} className="chip mono" onClick={() => props.go({ tab: "findings", filter: { q: hhh } })}>
                        {hhh}
                      </button>
                    ))}
                  </div>
                )}
              </li>
            ))}
          </ol>
          {p.framing && p.framing.references.length > 0 && (
            <div className="inline wrap small" style={{ marginTop: 4 }}>
              {p.framing.references.map((r) => (
                <a key={r.url} className="chip" href={r.url} target="_blank" rel="noreferrer">
                  {r.label} ↗
                </a>
              ))}
            </div>
          )}
          <p className="small rec">
            <strong>Reduce it:</strong> {p.recommendation}
          </p>
        </div>
      )}
    </div>
  );
}

// ---- findings ---------------------------------------------------------------------------------

type Group = { key: string; title: string; severity: string; area: string; tool: string; items: Finding[] };

function FindingsTab(props: { scanId: string; initial: Record<string, string | boolean>; onOpen: (id: number) => void; onEntity: OpenEntity; go: (l: NavLink) => void }) {
  const [all, setAll] = useState<Finding[] | null>(null);
  const [issues, setIssues] = useState<Map<string, ScanIssue>>(new Map());
  const wide = useMediaQuery("(min-width: 1100px)");
  const [sel, setSel] = useState<number | null>(null); // selected finding for the split-pane (wide screens)
  const [hostSort, setHostSort] = useState<Sort<"host" | "risk"> | null>(null); // the order of hosts inside each issue (#109)
  const openDetail = (id: number) => (wide ? setSel(id) : props.onOpen(id));
  // inside the split-pane: a sibling finding stays in the pane; a host/path pops out in the overlay drawer
  const paneEntity = (kind: EntityKind, id: string | number) => (kind === "finding" ? setSel(Number(id)) : props.onEntity(kind, id));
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
  const toast = useToast();
  // the shared scan cache, so a change made elsewhere (a host resolved in the drawer, #139) refreshes this list too
  const shared = useScan<FindingsResponse>(props.scanId, "/findings");
  const err = shared.error;
  useEffect(() => {
    if (!shared.data) return;
    setAll(shared.data.findings);
    setIssues(new Map((shared.data.issues ?? []).map((i) => [i.key, i])));
  }, [shared.data]);
  const load = useCallback(async () => invalidateScan(props.scanId, ["/findings"]), [props.scanId]);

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
        (status === "all" || (status === "open" ? !isClosed(f) : f.status === status)) &&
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

  const flatIds = useMemo(() => groups.flatMap((g) => g.items.map((i) => i.id)), [groups]);
  useEffect(() => {
    if (!wide || sel == null) return;
    const onKey = (e: KeyboardEvent) => {
      const el = document.activeElement as HTMLElement | null;
      if (el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable)) return;
      const i = flatIds.indexOf(sel);
      if (e.key === "j" || e.key === "ArrowDown") { e.preventDefault(); const n = i < 0 ? 0 : i + 1; if (n < flatIds.length) setSel(flatIds[n]); }
      else if (e.key === "k" || e.key === "ArrowUp") { e.preventDefault(); const n = i < 0 ? 0 : i - 1; if (n >= 0) setSel(flatIds[n]); }
      else if (e.key === "Escape") setSel(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [wide, sel, flatIds]);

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
    }
  };

  return (
    <div className="stack">
      <EmailPostureCard scanId={props.scanId} go={props.go} />
      <div className="toolbar wrap">
        <input className="search" aria-label="Search findings" placeholder="Search title or host…" value={q} onChange={(e) => setQ(e.target.value)} />
        <span className="chips">
          {SEVS.map((s) => (
            <button
              key={s}
              className={`chip sev-${s} ${sev.has(s) ? "on" : ""}`}
              aria-pressed={sev.has(s)}
              onClick={() => {
                const n = new Set(sev);
                if (n.has(s)) n.delete(s);
                else n.add(s);
                setSev(n);
              }}
            >
              {s} <span className="chip-n">{all.filter((f) => f.severity === s && !isClosed(f)).length}</span>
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
        <select value={tool} onChange={(e) => setTool(e.target.value)} aria-label="Source">
          <option value="">All sources</option>
          {tools.map((t) => (
            <option key={t} value={t}>
              {toolLabel(t)}
            </option>
          ))}
        </select>
        <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
          <option value="open">Open (not false positive or resolved)</option>
          <option value="observation">Observation</option>
          <option value="verified">Verified</option>
          <option value="false_positive">False positive</option>
          <option value="resolved">Resolved</option>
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
      <p className="muted small">
        {groups.length} issue{groups.length === 1 ? "" : "s"} ({total} finding{total === 1 ? "" : "s"}). Set a status on a whole issue or on single hosts; false
        positives and resolved findings drop out of the RAG and the counts.
      </p>
      <div className={wide && sel != null ? "triage-split" : undefined}>
      <div className="fgroups">
        {groups.map((g) => {
          const isOpen = open.has(g.key);
          const ids = g.items.map((f) => f.id);
          const st = g.items.reduce<Record<string, number>>((m, f) => ({ ...m, [f.status]: (m[f.status] ?? 0) + 1 }), {});
          return (
            <div key={g.key} className={`fgroup ${isOpen ? "open" : ""}`}>
              <button
                className="fgroup-head"
                aria-expanded={isOpen}
                onClick={() => {
                  const n = new Set(open);
                  if (n.has(g.key)) n.delete(g.key);
                  else n.add(g.key);
                  setOpen(n);
                }}
              >
                <Badge tone={SEV_TONE[g.severity]}>{g.severity}</Badge>
                <span className="fgroup-title">{g.title}</span>
                <span className="muted small nowrap">
                  {g.items.length === 1 ? fmtHosts(hostsOf(g.items[0])) : `${g.items.length} hosts`} · {AREA_LABEL[g.area] ?? g.area} · {toolLabel(g.tool)}
                </span>
                <span className="small nowrap fstatus">
                  {Object.entries(st)
                    .map(([k, n]) => `${n} ${STATUS_LABEL[k].toLowerCase()}`)
                    .join(" · ")}
                </span>
                <span className="chev">{isOpen ? "▾" : "▸"}</span>
              </button>
              {isOpen && (
                <div className="fgroup-body">
                  <div className="inline wrap">
                    <span className="small muted">Mark all {g.items.length}:</span>
                    {(["verified", "observation", "resolved", "false_positive"] as const).map((s) => (
                      <Button key={s} small kind={s === "false_positive" ? "ghost" : "secondary"} onClick={() => patch(ids, { status: s })}>
                        {STATUS_LABEL[s]}
                      </Button>
                    ))}
                    <NoteBox initial={g.items.every((f) => f.note === g.items[0].note) ? g.items[0].note ?? "" : ""} placeholder="Note for all hosts in this issue" onSave={(n) => patch(ids, { note: n })} />
                  </div>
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
                        <tr key={f.id} className={sel === f.id ? "frow-sel" : undefined}>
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
                            <select value={f.status} onChange={(e) => patch([f.id], { status: e.target.value })} aria-label={`Status for ${f.host}`}>
                              {Object.entries(STATUS_LABEL).map(([k, v]) => (
                                <option key={k} value={k}>
                                  {v}
                                </option>
                              ))}
                            </select>
                            {f.status === "resolved" && f.resolved_by === "ticket" && <span className="small muted" title="Resolved when the host's linked ticket closed; reopening the ticket puts it back"> by ticket</span>}
                          </td>
                          <td data-label="Note">
                            <NoteBox initial={f.note ?? ""} placeholder="Add a note" onSave={(n) => patch([f.id], { note: n })} compact />
                          </td>
                        </tr>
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
      {wide && sel != null && (() => {
        const i = flatIds.indexOf(sel);
        return (
          <FindingPane
            scanId={props.scanId}
            id={sel}
            go={props.go}
            onEntity={paneEntity}
            onClose={() => setSel(null)}
            onPrev={() => { if (i > 0) setSel(flatIds[i - 1]); }}
            onNext={() => { if (i >= 0 && i < flatIds.length - 1) setSel(flatIds[i + 1]); }}
            hasPrev={i > 0}
            hasNext={i >= 0 && i < flatIds.length - 1}
            pos={i >= 0 ? `${i + 1} / ${flatIds.length}` : undefined}
          />
        );
      })()}
      </div>
    </div>
  );
}

function detailOf(title: string, group: string): string {
  if (title === group) return "";
  const rest = title.startsWith(group) ? title.slice(group.length).replace(/^[\s.:]+/, "") : title;
  return rest.replace(/^\((\d+) instances\)$/, "$1 instances");
}

function Evidence(props: { scanId: string; f: Finding }) {
  const { f } = props;
  if (f.source_tool === "zap" && capabilities().files) return <a href={fileUrl(props.scanId, "zap/zap-estate.html", true)}>ZAP report</a>;
  if (f.source_tool.startsWith("bbot")) return <span>{f.evidence_ref ?? "BBOT output"}</span>;
  return <span>{f.evidence_ref ?? ""}</span>;
}

function NoteBox(props: { initial: string; placeholder: string; onSave: (n: string) => void; compact?: boolean }) {
  const [v, setV] = useState(props.initial);
  useEffect(() => setV(props.initial), [props.initial]);
  return (
    <input
      className={`note ${props.compact ? "note-compact" : ""}`}
      aria-label={props.placeholder || "Note"}
      value={v}
      placeholder={props.placeholder}
      maxLength={2000}
      onChange={(e) => setV(e.target.value)}
      onBlur={() => v !== props.initial && props.onSave(v)}
      onKeyDown={(e) => e.key === "Enter" && (e.target as HTMLInputElement).blur()}
    />
  );
}

// ---- triage ---------------------------------------------------------------------------------

function parseTriageHints(content: string): { host: string; suggestion: string; reason: string }[] {
  if (!content) return [];
  let txt = content.trim();
  const a = txt.indexOf("["), b = txt.lastIndexOf("]");   // tolerate code fences / stray prose
  if (a >= 0 && b > a) txt = txt.slice(a, b + 1);
  try {
    const parsed = JSON.parse(txt);
    if (Array.isArray(parsed)) {
      return parsed
        .filter((x) => x && typeof x === "object" && x.host)
        .map((x) => ({ host: String(x.host), suggestion: String(x.suggestion ?? ""), reason: String(x.reason ?? "") }));
    }
  } catch { /* fall through */ }
  return [];
}

/** A chip's tone from the worst open finding that names it: the same tones as severity badges everywhere. */
const sevToneClass = (s?: string | null) => (s ? ` tone-${SEV_TONE[s] ?? "muted"}` : "");

/** A technology or port as a chip, toned by its worst open finding; a link to every host sharing it when onEntity is given. */
function EntityChip({ kind, value, sev, vendor, onEntity, mono }: { kind: "tech" | "port"; value: string | number; sev?: string; vendor?: boolean; onEntity?: OpenEntity; mono?: boolean }) {
  const cls = `chip chip-sm${mono ? " mono" : ""}${sevToneClass(sev)}`;
  const title = sev ? `Worst open finding about it: ${sev}${vendor ? " (vendor match)" : ""}` : undefined;
  return onEntity
    ? <button type="button" className={cls + " chip-link"} title={title ?? (kind === "tech" ? `See hosts running ${value}` : `See hosts with ${value} open`)} onClick={() => onEntity(kind, value)}>{value}</button>
    : <span className={cls} title={title}>{value}</span>;
}

/** The scan evidence about one host. Triage's Evidence and Inventory's asset detail both render this, from the
 *  same API payload, so the two can't disagree (#99). */
function HostEvidencePanel({ d, onEntity }: { d: HostEvidence; onEntity?: OpenEntity }) {
  const Row = ({ label, children }: { label: string; children: any }) => (
    <div className="td-row"><span className="td-k">{label}</span><span className="td-v">{children}</span></div>
  );
  const empty = d.ips.length === 0 && d.cname.length === 0 && !d.web_url && d.findings.length === 0 && d.tech.length === 0;
  const toned = Object.keys(d.tech_severity ?? {}).length + Object.keys(d.port_severity ?? {}).length > 0;
  return (
    <div className="triage-detail">
      {d.ips.length > 0 && <Row label="Resolves to"><span className="mono">{d.ips.join(", ")}</span></Row>}
      {d.cname.length > 0 && <Row label="CNAME">{d.cname.join(", ")}</Row>}
      {d.ptr.length > 0 && <Row label="Reverse DNS">{d.ptr.join(", ")}</Row>}
      {d.provider && <Row label="Hosting / edge">{d.provider}</Row>}
      {d.asn.length > 0 && <Row label="Netblock / ASN">{d.asn.join(" · ")}</Row>}
      {d.ports.length > 0 && (
        <Row label="Open ports">
          <span className="xlinks">{d.ports.map((p) => <EntityChip key={p} kind="port" value={p} sev={d.port_severity?.[String(p)]} onEntity={onEntity} mono />)}</span>
        </Row>
      )}
      {d.tech.length > 0 && (
        <Row label="Technology">
          <span className="xlinks">{d.tech.map((t) => <EntityChip key={t} kind="tech" value={t} sev={d.tech_severity?.[t]} vendor={d.tech_vendor_match?.includes(t)} onEntity={onEntity} />)}</span>
        </Row>
      )}
      {d.tls && (
        <Row label="TLS certificate">
          <span>
            {d.tls.subject && <>subject <b>{d.tls.subject}</b></>}
            {d.tls.issuer && <> · issued by {d.tls.issuer}</>}
            {d.tls.expires && <> · expires {d.tls.expires}</>}
            {d.tls.flags.length > 0 && <> · <span className="td-warn">{d.tls.flags.join(", ")}</span></>}
            {d.tls.san.length > 0 && <div className="muted small">SAN: {d.tls.san.join(", ")}</div>}
          </span>
        </Row>
      )}
      {d.web_url && <Row label="Web"><a href={d.web_url} target="_blank" rel="noreferrer">{d.web_url}</a></Row>}
      {d.findings.length > 0 && (
        <Row label="Findings">
          <ul className="td-findings">
            {d.findings.map((f, i) => (
              <li key={i}>
                <span className={`sevtag${sevToneClass(f.severity)}`}>{f.severity}</span>{" "}
                {onEntity && f.id != null
                  ? <button type="button" className="linklike td-ftitle" onClick={() => onEntity("finding", f.id!)} title="Open the finding">{f.title}</button>
                  : f.title}
              </li>
            ))}
          </ul>
        </Row>
      )}
      {toned && <div className="muted small td-key">Chip colour: the worst open finding about that technology (by its CVE's CPE, or by name) or port.</div>}
      {empty && <div className="muted small">No additional evidence was collected for this host.</div>}
    </div>
  );
}

function WfInput(props: { label: string; value: string; placeholder: string; onSave: (v: string) => void }) {
  const [v, setV] = useState(props.value);
  useEffect(() => setV(props.value), [props.value]);
  return (
    <label className="wf-field">
      <span className="wf-label">{props.label}</span>
      <input
        className="wf-input mono"
        value={v}
        placeholder={props.placeholder}
        maxLength={200}
        onChange={(e) => setV(e.target.value)}
        onBlur={() => v !== props.value && props.onSave(v)}
        onKeyDown={(e) => { if (e.key === "Enter") (e.target as HTMLInputElement).blur(); }}
      />
    </label>
  );
}

/** Needs a decision: not decided yet, and not already known from the CMDB. */
const isUndecided = (h: TriageHost) => !h.decision && !h.in_cmdb;
/** How often an open Triage tab re-asks the provider for each linked ticket's state. */
const TICKET_POLL_MS = 60_000;
/** Jira KEY-1 / ServiceNow INC0010001 from a ticket URL; GitHub shows owner/repo/issues/N; plain text as is. */
const ticketLabel = (t: string) => t.match(/(?:\/browse\/|sysparm_query=number=)([^/&]+)$/)?.[1]
  ?? t.replace("https://github.com/", "").replace("https://www.github.com/", "");
function TicketState({ state }: { state: string | null | undefined }) {
  if (state === "open") return <Badge tone="warn">open</Badge>;
  if (state === "closed") return <Badge tone="good">closed</Badge>;
  return state && state !== "none" ? <Badge tone="muted">{state}</Badge> : null;
}
/** A linked ticket on a host that isn't under investigation: read-only, with the last state seen (#94). */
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

function TriageWorkflow({ h, save, createTicket, scanId, onTicketChange }: { h: TriageHost; save: (hs: string[], body: { note?: string; owner?: string; team?: string; ticket?: string; criticality?: string }) => void; createTicket: (host: string) => Promise<void>; scanId: string; onTicketChange: () => void }) {
  const isUrl = !!h.ticket && h.ticket.startsWith("http");
  const toast = useToast();
  const [tstate, setTstate] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const loadStatus = useCallback(() => {
    if (!isUrl) { setTstate(null); return; }
    api<{ state: string; resolved?: number; reopened?: number }>(`/api/scans/${scanId}/triage/ticket-status?host=${encodeURIComponent(h.host)}`)
      .then((r) => {
        setTstate(r.state);
        const n = (k: number) => `${k} finding${k === 1 ? "" : "s"}`;
        if (r.resolved) toast(`Ticket closed: ${n(r.resolved)} on ${h.host} marked resolved`, "good");
        if (r.reopened) toast(`Ticket reopened: ${n(r.reopened)} on ${h.host} back to their earlier status`);
        // reload the list when findings moved, or when the state the ticket filter reads (h.ticket_state) is stale
        if (r.resolved || r.reopened || ((r.state === "open" || r.state === "closed") && r.state !== h.ticket_state)) onTicketChange();
      }).catch(() => setTstate(null));
  }, [isUrl, scanId, h.host, h.ticket_state, toast, onTicketChange]);
  // the live state; when the provider can't say (unreachable, no credentials, the demo), the last one seen
  const shown = tstate && tstate !== "unknown" ? tstate : h.ticket_state ?? tstate;
  useEffect(() => { loadStatus(); }, [loadStatus, h.ticket]);
  // re-polls only while this row is on screen and the tab is visible, to keep the badge fresh; resolving findings
  // when nobody is looking is the server-side poller's job (ticket_poller.py, #87)
  useEffect(() => {
    if (!isUrl) return;
    const poll = () => { if (!document.hidden) loadStatus(); };
    const id = window.setInterval(poll, TICKET_POLL_MS);
    document.addEventListener("visibilitychange", poll);
    return () => { window.clearInterval(id); document.removeEventListener("visibilitychange", poll); };
  }, [isUrl, loadStatus]);
  return (
    <div className="triage-wf">
      <label className="wf-field">
        <span className="wf-label">Criticality</span>
        <select className="wf-input" value={h.criticality ?? "standard"} onChange={(e) => save([h.host], { criticality: e.target.value })}>
          <option value="crown_jewel">Crown jewel</option>
          <option value="standard">Standard</option>
          <option value="low">Low</option>
        </select>
      </label>
      <WfInput label="Owner" value={h.owner ?? ""} placeholder="name / email" onSave={(v) => save([h.host], { owner: v })} />
      <WfInput label="Team" value={h.team ?? ""} placeholder="team" onSave={(v) => save([h.host], { team: v })} />
      {isUrl ? (
        <div className="wf-field">
          <span className="wf-label">Ticket</span>
          <span className="wf-ticket-val">
            <a className="linklike mono" href={h.ticket!} target="_blank" rel="noreferrer">{ticketLabel(h.ticket!)}</a>
            <TicketState state={shown} />
            <button type="button" className="linklike small" onClick={loadStatus} title="Refresh ticket status">↻</button>
            <button type="button" className="linklike small" onClick={() => save([h.host], { ticket: "" })} aria-label="Unlink ticket" title="Unlink this ticket (it stays open in the provider)">×</button>
          </span>
        </div>
      ) : (
        <WfInput label="Ticket" value={h.ticket ?? ""} placeholder="JIRA-123" onSave={(v) => save([h.host], { ticket: v })} />
      )}
      {/* one ticket per host (#116): create only while none is linked, and never twice from a double click */}
      {!h.ticket && (
        <button type="button" className="linklike small wf-ticket-btn" disabled={creating}
          onClick={async () => { setCreating(true); try { await createTicket(h.host); } finally { setCreating(false); } }}
          title="Open a ticket (GitHub, Jira or ServiceNow) summarising this host's findings">{creating ? "Creating…" : "+ Create ticket"}</button>
      )}
      <NoteBox initial={h.note ?? ""} placeholder="Message / context…" onSave={(n) => save([h.host], { note: n })} compact />
    </div>
  );
}
function TriageTab(props: { scanId: string; initial: Record<string, string | boolean> }) {
  const [hosts, setHosts] = useState<TriageHost[] | null>(null);
  const [decisions, setDecisions] = useState<Record<string, string>>({});
  const [show, setShow] = useUrlFilter("decision", typeof props.initial.decision === "string" ? props.initial.decision : "all");
  const [q, setQ] = useUrlFilter("q", typeof props.initial.q === "string" ? props.initial.q : "");
  const [liveOnly, setLiveOnly] = useState(false);
  const [hideCmdb, setHideCmdb] = useState(false);
  const [sort, setSort] = useState<Sort<"host" | "issues" | "status"> | null>(null); // null: most issues first (#109)
  const [ticketF, setTicketF] = useUrlFilter("ticket", typeof props.initial.ticket === "string" ? props.initial.ticket : "");   // "" any, or open / closed
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [bulk, setBulk] = useState("");
  const [pending, setPending] = useState<{ text: string; run: () => void } | null>(null);
  // one host needs no confirmation; several get "Set N hosts to …?" first
  const ask = (text: string, run: () => void) => (sel.size > 1 ? setPending({ text, run }) : run());
  const [open, setOpen] = useState<Set<string>>(new Set());
  const toast = useToast();
  const load = useCallback(
    () =>
      api<{ hosts: TriageHost[]; decisions: Record<string, string> }>(`/api/scans/${props.scanId}/triage`).then((r) => {
        setErr(null);
        setHosts(r.hosts);
        setDecisions(r.decisions);
      }).catch(setErr),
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
      .filter((h) => !liveOnly || h.is_live)
      .filter((h) => !hideCmdb || !h.in_cmdb)
      .filter((h) => !ticketF || h.ticket_state === ticketF)
      .filter((h) => !ql || h.host.includes(ql))
      .sort((a, b) => b.issues - a.issues || Number(b.is_live) - Number(a.is_live) || a.host.localeCompare(b.host));
  }, [hosts, show, q, liveOnly, hideCmdb, ticketF]);
  const sorted = sortRows(rows, sort, { host: (h) => h.host, issues: (h) => h.issues, status: (h) => h.decision ?? (h.in_cmdb ? "In CMDB" : "Needs review") });
  if (!hosts) return err ? <LoadError what="the hosts to triage" error={err} onRetry={load} /> : <Empty>Loading…</Empty>;

  const save = async (hs: string[], body: { decision?: string | null; note?: string; owner?: string; team?: string; ticket?: string; criticality?: string }) => {
    try {
      await api(`/api/scans/${props.scanId}/triage`, { method: "PUT", json: { hosts: hs, ...body } });
      invalidateScan(props.scanId); // scope decisions change assets and the overview
      setHosts((cur) => cur!.map((h) => (hs.includes(h.host) ? { ...h,
        ...("decision" in body ? { decision: body.decision ?? null } : {}),
        ...("note" in body ? { note: body.note || null } : {}),
        ...("owner" in body ? { owner: body.owner || null } : {}),
        ...("team" in body ? { team: body.team || null } : {}),
        ...("ticket" in body ? { ticket: body.ticket || null } : {}),
        ...("criticality" in body ? { criticality: body.criticality || null } : {}) } : h)));
      if ("decision" in body) toast(`${hs.length} host${hs.length === 1 ? "" : "s"}: ${body.decision ? decisions[body.decision] : "decision cleared"}`, "good");
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't save", "bad");
    }
  };
  const createTicket = async (host: string) => {
    try {
      const r = await api<{ ticket: string; ref: string; provider: string }>(`/api/scans/${props.scanId}/triage/ticket`, { method: "POST", json: { host } });
      toast(`Ticket created: ${r.ref}`, "good");
      setHosts((cur) => cur!.map((h) => (h.host === host ? { ...h, ticket: r.ticket } : h)));
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't create the ticket", "bad");
    }
  };
  const toCmdb = async (hs: string[]) => {
    try {
      const r = await api<{ added: number }>(`/api/scans/${props.scanId}/triage/cmdb`, { method: "POST", json: { hosts: hs } });
      toast(`${r.added} host${r.added === 1 ? "" : "s"} added to the CMDB`, "good");
      setSel(new Set());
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
      <div className="table-wrap">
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
              <SortTh k="host" sort={sort} onSort={setSort}>Host</SortTh>
              <th>Seen as</th>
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
                <td data-label="Host">
                  <span className="mono">{h.host}</span>{h.in_cmdb && <> <Badge tone="good">in CMDB</Badge></>}
                  <div className="muted small">{h.reasons.slice(0, 2).join(" · ")}</div>
                  {h.detail && (
                    <button className="linklike small triage-toggle" onClick={() => setOpen((cur) => { const n = new Set(cur); if (n.has(h.host)) n.delete(h.host); else n.add(h.host); return n; })}>
                      {open.has(h.host) ? "Hide evidence" : "Evidence ▸"}
                    </button>
                  )}
                </td>
                <td data-label="Seen as" className="small">
                  {h.is_live ? `live${h.http_status ? ` (${h.http_status})` : ""}` : h.group.replace(/_/g, " ")}
                  {h.third_party ? " · third-party hosted" : ""}
                  {h.cdn ? " · CDN" : ""}
                </td>
                <td data-label="Issues">{h.issues ? <Badge tone="warn">{h.issues}</Badge> : ""}</td>
                <td data-label="Asset status">
                  <select value={h.decision ?? ""} onChange={(e) => save([h.host], { decision: e.target.value || null })} aria-label={`Asset status for ${h.host}`}>
                    <option value="">{h.in_cmdb ? "In CMDB" : "Needs review"}</option>
                    {Object.entries(decisions).map(([k, v]) => (
                      <option key={k} value={k}>
                        {v}
                      </option>
                    ))}
                  </select>
                  {!h.decision && h.suggestion && (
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
                        {decisions[aiMap[h.host].suggestion] && (
                          <button className="linklike small sg-accept" onClick={() => save([h.host], { decision: aiMap[h.host].suggestion })}>Accept</button>
                        )}
                      </span>
                      {aiMap[h.host].reason && <span className="sg-why muted">{aiMap[h.host].reason}</span>}
                    </div>
                  )}
                </td>
                <td data-label="Note">
                  {h.decision === "investigating"
                    ? <TriageWorkflow h={h} save={save} createTicket={createTicket} scanId={props.scanId} onTicketChange={onTicketChange} />
                    : (
                      <div className="triage-wf">
                        {h.ticket && <TicketField ticket={h.ticket} state={h.ticket_state} />}
                        <NoteBox initial={h.note ?? ""} placeholder="Owner, ticket…" onSave={(n) => save([h.host], { note: n })} compact />
                      </div>
                    )}
                </td>
              </tr>
              {open.has(h.host) && h.detail && (
                <tr className="triage-detail-row">
                  <td />
                  <td colSpan={5}><HostEvidencePanel d={h.detail} /></td>
                </tr>
              )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > 400 && <p className="muted small">Showing the first 400 of {rows.length}; use the filters to narrow down.</p>}
    </div>
  );
}

// ---- files ----------------------------------------------------------------------------------

const PREVIEW_TEXT = /\.(txt|log|json|ya?ml|csv|tsv|md|xml|nmap|conf)$/i;
const PREVIEW_IMG = /\.(png|jpe?g|webp)$/i;

function FilesTab(props: { scanId: string; initial: Record<string, string | boolean> }) {
  const [path, setPath] = useState(typeof props.initial.path === "string" ? props.initial.path : "");
  const [entries, setEntries] = useState<FileEntry[] | null>(null);
  const [file, setFile] = useState<FileEntry | null>(null);
  const [text, setText] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    setEntries(null);
    api<{ entries: FileEntry[] }>(`/api/scans/${props.scanId}/files?path=${encodeURIComponent(path)}`)
      .then((r) => setEntries(r.entries))
      .catch((e) => setErr(e instanceof ApiError ? e.message : "Couldn't list"));
  }, [props.scanId, path]);
  useEffect(() => {
    setText(null);
    if (!file || !PREVIEW_TEXT.test(file.name)) return;
    if ((file.size ?? 0) > 2 * 1024 * 1024) return;
    apiBlob(`/api/scans/${props.scanId}/files/raw?path=${encodeURIComponent(file.path)}`)
      .then((r) => r.blob.text())
      .then((t) => {
        if (/\.json$/i.test(file.name)) {
          try {
            return setText(JSON.stringify(JSON.parse(t), null, 2));
          } catch {
            /* NDJSON or invalid: show as-is */
          }
        }
        setText(t);
      })
      .catch(() => setText("(couldn't load this file)"));
  }, [file, props.scanId]);
  const crumbs = path ? path.split("/") : [];
  const fmtSize = (n: number | null) => (n === null ? "" : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`);
  return (
    <div className="files">
      <div className="files-list">
        <div className="crumbs">
          <button className="linklike" onClick={() => setPath("")}>
            run folder
          </button>
          {crumbs.map((c, i) => (
            <Fragment key={i}>
              <span className="muted"> / </span>
              <button className="linklike" onClick={() => setPath(crumbs.slice(0, i + 1).join("/"))}>
                {c}
              </button>
            </Fragment>
          ))}
        </div>
        {err && <div className="field-error">{err}</div>}
        {!entries ? (
          <Empty>Loading…</Empty>
        ) : entries.length === 0 ? (
          <Empty>Empty folder.</Empty>
        ) : (
          <ul className="file-entries">
            {entries.map((e) => (
              <li key={e.path}>
                <button
                  className={`file-entry ${file?.path === e.path ? "on" : ""}`}
                  onClick={() => (e.dir ? (setPath(e.path), setFile(null)) : setFile(e))}
                >
                  <span aria-hidden="true">{e.dir ? "📁" : PREVIEW_IMG.test(e.name) ? "🖼" : "📄"}</span>
                  <span className="mono fe-name">{e.name}</span>
                  <span className="muted small">{e.dir ? `${e.children} item${e.children === 1 ? "" : "s"}` : fmtSize(e.size)}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="files-preview">
        {!file ? (
          <Empty>Choose a file to preview it. Everything here is read-only.</Empty>
        ) : (
          <>
            <div className="inline">
              <strong className="mono">{file.name}</strong>
              <span className="muted small">
                {fmtSize(file.size)} · {fmtDate(file.modified)}
              </span>
              <span className="spacer" />
              <a className="btn btn-secondary btn-sm" href={fileUrl(props.scanId, file.path, true)}>
                Download
              </a>
            </div>
            {PREVIEW_IMG.test(file.name) ? (
              <img className="shot" src={fileUrl(props.scanId, file.path)} alt={file.name} />
            ) : PREVIEW_TEXT.test(file.name) ? (
              (file.size ?? 0) > 2 * 1024 * 1024 ? (
                <p className="muted">Too large to preview here; download it instead.</p>
              ) : (
                <pre className="preview">{text ?? "Loading…"}</pre>
              )
            ) : (
              <p className="muted">
                No preview for this type. Download it to open locally{/\.html?$/i.test(file.name) ? " (reports are downloaded rather than shown here, for safety)" : ""}.
              </p>
            )}
          </>
        )}
      </div>
    </div>
  );
}

// ---- reports (M6: board-ready PDF export with a review step) -----------------------------------
const KIND_META: Record<string, { desc: string; audience: string; download?: boolean }> = {
  master: {
    desc: "The full report: executive summary, what changed, every finding with embedded evidence, authoritative references (NVD/KEV/EPSS, CWE, OWASP, NIST 800-53) and remediation, full kill-chain attack paths, and appendices (CVE register, asset inventory, agent surface, email & brand, framework coverage, evidence index).",
    audience: "Board → engineering (one document)",
  },
  "share-zip": {
    desc: "The full report, redacted (host names and IPs pseudonymised to asset-01 / ip-07), plus a README — zipped so it's safe to send to a vendor, insurer or the board. CVE ids, severities and all mappings are kept.",
    audience: "Vendors / insurers / board",
    download: true,
  },
};

function ReportsTab(props: { scanId: string }) {
  const [kind, setKind] = useState<string>("master");
  const [prev, setPrev] = useState<ReportPreview | null>(null);
  const [redact, setRedact] = useState(false);
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const forcedRedact = kind === "share-zip";
  useEffect(() => {
    setPrev(null);
    api<ReportPreview>(`/api/scans/${props.scanId}/report/preview?kind=${kind}`)
      .then((p) => {
        setPrev(p);
        setRedact(p.redacted_by_default);
      })
      .catch(() => setPrev(null));
  }, [props.scanId, kind]);

  async function generate() {
    const red = forcedRedact || redact;
    setBusy(true);
    try {
      const { blob, filename } = await apiBlob(`/api/scans/${props.scanId}/report?kind=${kind}${red ? "&redacted=1" : ""}`);
      const blobUrl = URL.createObjectURL(blob);
      if (KIND_META[kind]?.download) {
        const a = document.createElement("a");
        a.href = blobUrl;
        a.download = filename ?? `${kind}.zip`;
        document.body.appendChild(a);
        a.click();
        a.remove();
      } else {
        window.open(blobUrl, "_blank", "noopener");
      }
      setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);
    } catch (e) {
      const msg = e instanceof ApiError ? e.message : "Could not reach the server to build the report.";
      toast(msg.includes("typst") ? "PDF engine unavailable in this build — rebuild the image (make build) to enable reports." : msg, "bad");
    } finally {
      setBusy(false);
    }
  }

  const kinds = prev?.kinds ?? Object.keys(KIND_META).map((k) => ({ kind: k, title: "" }));
  return (
    <div className="stack">
      <div className="banner banner-info small">
        <strong>Review before you share.</strong> Pick a report, check the summary of what it will contain, then generate the PDF. Reports are built
        from the same data as this dashboard, so nothing here will disagree with the figures above.
      </div>
      <div className="report-grid">
        {kinds.map((k) => {
          const m = KIND_META[k.kind];
          if (!m) return null;
          return (
            <button key={k.kind} className={`report-card ${kind === k.kind ? "on" : ""}`} onClick={() => setKind(k.kind)} aria-pressed={kind === k.kind}>
              <span className="report-card-title">
                {k.title || k.kind}
                {m.download && <Badge tone="muted">zip</Badge>}
              </span>
              <span className="small muted">{m.desc}</span>
              <span className="report-card-aud small">For: {m.audience}</span>
            </button>
          );
        })}
      </div>

      <Card title="What this report will contain">
        {!prev ? (
          <Empty>Loading…</Empty>
        ) : (
          <div className="stack">
            <div className="toolbar wrap">
              <span className="small muted">
                {prev.root_domain} · {prev.rag.toUpperCase()}
                {prev.against && prev.against.finished_at ? ` · compared with the scan from ${fmtDate(prev.against.finished_at)}` : " · no previous scan to compare"}
              </span>
            </div>
            <ul className="report-contents">
              {prev.sections.map((s, i) => (
                <li key={i}>{s}</li>
              ))}
            </ul>
            <label className={`report-redact ${forcedRedact ? "muted" : ""}`}>
              <input type="checkbox" checked={forcedRedact || redact} disabled={forcedRedact || !capabilities().reports} onChange={(e) => setRedact(e.target.checked)} />{" "}
              Redact host names and IPs (pseudonyms like asset-01, ip-07){forcedRedact ? " — always on for the share pack" : ""}
            </label>
            {!capabilities().reports ? (
              <div className="toolbar">
                <span className="small muted">Report generation is disabled in the demo. This is a preview of what the full PDF / share pack contains — every host and IP in this snapshot is already pseudonymised (asset-01, ip-07).</span>
              </div>
            ) : (
              <div className="toolbar">
                <Button kind="primary" onClick={generate} disabled={busy}>
                  {busy ? "Generating…" : KIND_META[kind]?.download ? "Generate & download zip" : "Generate PDF"}
                </Button>
                <span className="small muted">Opens in a new tab. Saved under the scan's run folder (reports/).</span>
              </div>
            )}
          </div>
        )}
      </Card>
      {capabilities().reports && (
        <Card title="Machine-readable export">
          <p className="muted small" style={{ marginTop: 0 }}>A JSON snapshot of every asset and finding — with CVEs, exploitability and first-seen — for external tooling or your own scripts.</p>
          <a className="linklike" href={`/api/scans/${props.scanId}/export.json`} download>Download JSON ↓</a>
        </Card>
      )}
    </div>
  );
}

// ---- finding detail drawer (drill-down to references + raw evidence) -------------------------------

const REF_KIND_LABEL: Record<RefLink["kind"], string> = {
  cve: "CVE",
  kev: "KEV",
  epss: "EPSS",
  nist: "NIST",
  cwe: "CWE",
  owasp: "OWASP",
  attack: "ATT&CK",
  ref: "Ref",
};

// Render MITRE technique chips from the backend-supplied links (never build the URL here). Falls back
// to plain, unlinked chips only if an older payload lacks mitre_links.
function mitreChips(links: MitreLink[] | undefined, ids: string[]) {
  if (links && links.length) {
    return links.map((m) => (
      <a key={m.id} className="chip mitre" href={m.url} target="_blank" rel="noreferrer" title={`MITRE ATT&CK ${m.id}`}>
        {m.id}
      </a>
    ));
  }
  return ids.map((m) => (
    <span key={m} className="chip">
      {m}
    </span>
  ));
}

// shared finding-detail fetch, used by both the overlay drawer and the split-pane triage view
function useFindingDetail(scanId: string, id: number | null) {
  const [d, setD] = useState<FindingDetail | null>(null);
  const [err, setErr] = useState(false);
  useEffect(() => {
    if (id == null) {
      setD(null);
      setErr(false);
      return;
    }
    let live = true;
    setD(null);
    setErr(false);
    api<FindingDetail>(`/api/scans/${scanId}/findings/${id}`)
      .then((x) => live && setD(x))
      .catch(() => live && setErr(true));
    return () => {
      live = false;
    };
  }, [scanId, id]);
  return { d, err };
}

function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState(() => (typeof window !== "undefined" ? window.matchMedia(query).matches : false));
  useEffect(() => {
    const mq = window.matchMedia(query);
    const onChange = () => setMatches(mq.matches);
    onChange();
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, [query]);
  return matches;
}

function entityLabel(e: Entity): string {
  if (e.kind === "host") return e.id.length > 28 ? e.id.slice(0, 27) + "…" : e.id;
  if (e.kind === "path") return "attack path";
  if (e.kind === "more") return "more issues";
  if (e.kind === "tech") return e.id;
  if (e.kind === "port") return `port ${e.id}`;
  if (e.kind === "exposed") return "exposed services";
  if (e.kind === "step") { const i = e.id.lastIndexOf("::"); return "step " + (i >= 0 ? Number(e.id.slice(i + 2)) + 1 : ""); }
  return "finding";
}

// generic detail drawer: a stack of entities (finding / host / path) with a breadcrumb trail back to
// wherever the drill-in started. Every cross-link pushes onto the stack rather than leaving the page.
function EntityDrawer(props: {
  scanId: string;
  stack: Entity[];
  go: (l: NavLink) => void;
  onEntity: OpenEntity;
  onNav: (id: string) => void;
  onBack: () => void;
  onClose: () => void;
}) {
  const top = props.stack[props.stack.length - 1];
  const sibs = top.sibs;
  const sidx = sibs ? sibs.indexOf(top.id) : -1;
  const hasPrev = sidx > 0;
  const hasNext = sidx >= 0 && sidx < (sibs?.length ?? 0) - 1;
  const goPrev = () => { if (sibs && sidx > 0) props.onNav(sibs[sidx - 1]); };
  const goNext = () => { if (sibs && sidx >= 0 && sidx < sibs.length - 1) props.onNav(sibs[sidx + 1]); };
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { props.onClose(); return; }
      const t = e.target as HTMLElement | null;
      if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable)) return;
      if (!sibs || sibs.length < 2) return;
      if (e.key === "ArrowDown" || e.key === "j") { e.preventDefault(); if (sidx >= 0 && sidx < sibs.length - 1) props.onNav(sibs[sidx + 1]); }
      else if (e.key === "ArrowUp" || e.key === "k") { e.preventDefault(); if (sidx > 0) props.onNav(sibs[sidx - 1]); }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [props, sibs, sidx]);
  return (
    <>
      <div className="drawer-scrim" aria-hidden="true" onClick={props.onClose} />
      <aside className="drawer" role="dialog" aria-label="Detail">
        <div className="drawer-head">
          {props.stack.length > 1 && (
            <button className="linklike" onClick={props.onBack}>‹ Back</button>
          )}
          <span className="drawer-crumbs">
            {props.stack.map((e, i) => (
              <span key={i} className={i === props.stack.length - 1 ? "cur" : undefined}>
                {i > 0 ? " › " : ""}{entityLabel(e)}
              </span>
            ))}
          </span>
          {sibs && sibs.length > 1 && (
            <span className="drawer-nav-group">
              <button className="drawer-nav" onClick={goPrev} disabled={!hasPrev} aria-label="Previous (k / up arrow)" title="Previous · k / ↑">↑</button>
              <button className="drawer-nav" onClick={goNext} disabled={!hasNext} aria-label="Next (j / down arrow)" title="Next · j / ↓">↓</button>
              <span className="muted small drawer-pos">{sidx + 1} / {sibs.length}</span>
            </span>
          )}
          <button className="drawer-close" onClick={props.onClose} aria-label="Close">×</button>
        </div>
        <div className="drawer-body">
          {top.kind === "finding" && <FindingBody scanId={props.scanId} id={Number(top.id)} go={props.go} onEntity={props.onEntity} />}
          {top.kind === "path" && <PathDetailView scanId={props.scanId} id={top.id} go={props.go} onEntity={props.onEntity} />}
          {top.kind === "host" && <HostDetailView scanId={props.scanId} id={top.id} go={props.go} onEntity={props.onEntity} />}
          {top.kind === "more" && <MoreView scanId={props.scanId} minSev={Number(top.id)} onEntity={props.onEntity} />}
          {top.kind === "tech" && <TechView scanId={props.scanId} tech={top.id} go={props.go} onEntity={props.onEntity} />}
          {top.kind === "port" && <PortView scanId={props.scanId} port={Number(top.id)} onEntity={props.onEntity} />}
          {top.kind === "exposed" && <ExposedDrawer scanId={props.scanId} onEntity={props.onEntity} />}
          {top.kind === "step" && <StepDetailView scanId={props.scanId} id={top.id} go={props.go} onEntity={props.onEntity} />}
        </div>
      </aside>
    </>
  );
}

function FindingBody(props: { scanId: string; id: number; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const { d, err } = useFindingDetail(props.scanId, props.id);
  if (err) return <Empty>Couldn't load this finding.</Empty>;
  if (!d) return <Empty>Loading…</Empty>;
  return <FindingDetailView d={d} scanId={props.scanId} go={props.go} onEntity={props.onEntity} />;
}

function StepDetailView(props: { scanId: string; id: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const sep = props.id.lastIndexOf("::");
  const pathId = sep >= 0 ? props.id.slice(0, sep) : props.id;
  const idx = sep >= 0 ? Number(props.id.slice(sep + 2)) : 0;
  const paths = useScan(props.scanId, "/attack-paths", pickPaths, NONE).data ?? null;
  const assets = useScan(props.scanId, "/assets", pickAssets, NONE).data ?? null;
  const p = paths?.find((x) => x.id === pathId);
  const st = p?.steps[idx];
  const fid = st?.evidence.finding_id ?? null;
  const { d: fd } = useFindingDetail(props.scanId, fid);
  if (!paths || !assets) return <Empty>Loading…</Empty>;
  if (!p || !st) return <Empty>Step not found.</Empty>;
  const hosts = st.evidence.hosts ?? (st.evidence.host ? [st.evidence.host] : []);
  const others = p.nodes.filter((n) => !hosts.includes(n));
  const assetOf = (h: string) => assets.find((a) => a.host === h);
  return (
    <div>
      <div className="dtype">Kill-chain step {idx + 1} of {p.steps.length} · {p.title}</div>
      <div className="dtitle"><Badge tone={SEV_TONE[p.severity]}>{p.severity}</Badge> {st.technique}</div>
      <div className="dsec"><p style={{ marginTop: 4 }}>{st.description}</p></div>
      {(st.mitre_links?.length || st.mitre.length) ? (
        <div className="dsec"><h4>MITRE ATT&CK</h4><div className="inline wrap kc-chips">{mitreChips(st.mitre_links, st.mitre)}</div></div>
      ) : null}
      {hosts.length > 0 && (
        <div className="dsec">
          <h4>Hosts at this step ({hosts.length})</h4>
          {hosts.map((h) => { const a = assetOf(h); return (
            <div key={h} className="step-host">
              <button className="ev-loc mono linklike" onClick={() => props.onEntity("host", h)} title="Open host">{h}</button>
              <div className="kv step-kv">
                <div className="k">IPs</div><div className="mono small">{a && a.ips.length ? a.ips.join(", ") : "—"}</div>
                <div className="k">Open ports</div>
                <div className="inline wrap">{a && a.ports.length ? a.ports.map((pt) => (
                  <button key={pt} className={"chip mono" + (a.risky_ports.includes(pt) ? " sev-high" : "")} onClick={() => props.onEntity("port", pt)} title="Open port">{pt}</button>
                )) : <span className="muted small">none observed</span>}</div>
                <div className="k">Tech</div><div className="small">{a && a.tech.length ? a.tech.join(", ") : "—"}</div>
              </div>
            </div>
          ); })}
        </div>
      )}
      {fid != null && (
        <div className="dsec">
          <h4>Linked finding</h4>
          {!fd ? <p className="muted small">Loading finding…</p> : (
            <div>
              <button className="reflink linklike" style={{ textAlign: "left" }} onClick={() => props.onEntity("finding", fid)} title="Open the full finding">
                <span className="rk">{fd.severity}</span><span>{fd.group}</span>
              </button>
              {(fd.kev || fd.cves.length > 0) && (
                <div className="inline wrap" style={{ marginTop: 6 }}>
                  {fd.kev && <span className="chip sev-critical">CISA KEV</span>}
                  {fd.cves.map((c) => <span key={c} className="chip mono">{c}</span>)}
                </div>
              )}
              {fd.evidence && fd.evidence.observed && <pre className="ev-raw" style={{ marginTop: 6 }}>{fd.evidence.observed}</pre>}
              {fd.evidence && fd.evidence.host && <p className="muted small" style={{ marginTop: 4 }}>on {fd.evidence.host}</p>}
            </div>
          )}
        </div>
      )}
      {others.length > 0 && (
        <div className="dsec">
          <h4>Other assets in this path ({others.length})</h4>
          <div className="inline wrap">{others.map((h) => (
            <button key={h} className="chip mono" onClick={() => props.onEntity("host", h)} title="Open host">{h}</button>
          ))}</div>
        </div>
      )}
      <div className="dsec"><Button small kind="secondary" onClick={() => props.onEntity("path", pathId)}>‹ Back to the full kill chain</Button></div>
    </div>
  );
}

// agent-risk tag -> a chip linking to its canonical reference (backend-supplied); unknown tags stay plain labels
function tagChip(tag: string, refs?: { tag: string; label: string; url: string }[]) {
  const ref = refs && refs.find((r) => r.tag === tag);
  if (!ref) return <span key={tag} className="chip chip-agent">{tag}</span>;
  return <a key={tag} className="chip chip-agent chip-link" href={ref.url} target="_blank" rel="noreferrer" title={ref.label}>{tag} ↗</a>;
}

// likelihood chip -> opens the finding that supplied the observed evidence, when a step carries one
function likelihoodChip(p: AttackPath, onEntity: OpenEntity) {
  const fid = p.steps.map((s) => s.evidence && s.evidence.finding_id).find((x) => x != null);
  if (fid == null) return <span className="chip">{p.likelihood}</span>;
  return <button className="chip chip-link" onClick={() => onEntity("finding", fid as number)} title="Open the observed evidence">{p.likelihood} ›</button>;
}

function PathDetailView(props: { scanId: string; id: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const paths = useScan(props.scanId, "/attack-paths", pickPaths, NONE).data ?? null;
  if (!paths) return <Empty>Loading…</Empty>;
  const p = paths.find((x) => x.id === props.id);
  if (!p) return <Empty>Attack path not found.</Empty>;
  return (
    <div>
      <div className="dtype">Attack path · {CAT_LABEL[p.category] ?? p.category}</div>
      <div className="dtitle"><Badge tone={SEV_TONE[p.severity]}>{p.severity}</Badge> {p.title}</div>
      <div className="inline wrap small" style={{ marginTop: 6 }}>
        {likelihoodChip(p, props.onEntity)}
        {p.agent_tags.map((t) => tagChip(t, p.tag_refs))}
      </div>
      {p.framing && (p.framing.precondition || p.framing.impact) && (
        <div className="dsec">
          {p.framing.precondition && <p style={{ margin: "0 0 8px" }}><strong>Precondition.</strong> {p.framing.precondition}</p>}
          {p.framing.impact && <p style={{ margin: "0 0 8px" }}><strong>Impact.</strong> {p.framing.impact}</p>}
          {p.framing.likelihood_reason && <p className="muted small" style={{ margin: 0 }}>{p.framing.likelihood_reason}</p>}
        </div>
      )}
      <div className="dsec">
        <h4>Assets involved</h4>
        <div className="inline wrap">
          {p.nodes.map((h) => (
            <button key={h} className="chip mono" onClick={() => props.onEntity("host", h)} title="Open host">{h}</button>
          ))}
        </div>
      </div>
      <div className="dsec">
        <h4>Kill chain</h4>
        <div className={`kc sev-${SEV_TONE[p.severity]}`}>
          <div className="kc-stage kc-cap">
            <div className="kc-marker kc-fill">◢</div>
            <div className="kc-content"><div className="kc-stage-title">Exposure</div><div className="kc-sub muted">the internet-facing weakness</div></div>
          </div>
          {p.steps.map((st, i) => {
            const evHosts = st.evidence.hosts ?? (st.evidence.host ? [st.evidence.host] : []);
            return (
              <div className="kc-stage" key={i}>
                <div className="kc-marker">{i + 1}</div>
                <div className="kc-content kc-click" role="button" tabIndex={0}
                     onClick={() => props.onEntity("step", `${p.id}::${i}`)}
                     onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); props.onEntity("step", `${p.id}::${i}`); } }}
                     title="Drill into this step">
                  <div className="kc-stage-title">{st.technique}<span className="kc-drill"> ›</span></div>
                  <div className="kc-desc">{st.description}</div>
                  <div className="kc-chips" onClick={(e) => e.stopPropagation()}>
                    {mitreChips(st.mitre_links, st.mitre)}
                    {evHosts.map((h) => (
                      <button key={h} className="chip mono" onClick={() => props.onEntity("host", h)} title="Open host">{h}</button>
                    ))}
                    {st.evidence.finding_id != null && (
                      <button className="chip" onClick={() => props.onEntity("finding", st.evidence.finding_id as number)} title="Open the finding">View finding ›</button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
          <div className="kc-stage kc-cap">
            <div className="kc-marker kc-fill kc-target">◉</div>
            <div className="kc-content"><div className="kc-stage-title">Impact</div><div className="kc-sub muted">{p.severity === "critical" || p.severity === "high" ? "high-severity business impact" : "business impact"}</div></div>
          </div>
        </div>
      </div>
      {p.framing && p.framing.references.length > 0 && (
        <div className="dsec">
          <h4>References</h4>
          <div className="reflist">
            {p.framing.references.map((r) => (
              <span key={r.url} className="reflink"><span className="rk">Ref</span><a href={r.url} target="_blank" rel="noreferrer">{r.label}</a></span>
            ))}
          </div>
        </div>
      )}
      <div className="dsec"><div className="reduce"><strong>Reduce it.</strong> {p.recommendation}</div></div>
    </div>
  );
}

function DnsTab(props: { scanId: string }) {
  const [data, setData] = useState<DnsResponse | null>(null);
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const [sort, setSort] = useState<Sort<"host" | "type" | "value"> | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [tries, setTries] = useState(0);
  useEffect(() => {
    setErr(null);
    api<DnsResponse>(`/api/scans/${props.scanId}/dns`).then(setData).catch(setErr);   // a failure is not "no records"
  }, [props.scanId, tries]);
  if (err) return <LoadError what="the DNS records" error={err} onRetry={() => setTries((n) => n + 1)} />;
  if (!data) return <Empty>Loading…</Empty>;
  const ql = q.trim().toLowerCase();
  const rows = sortRows(
    data.records.filter((d) => (!type || d.rtype === type) && (!ql || d.host.toLowerCase().includes(ql) || d.value.toLowerCase().includes(ql))),
    sort, { host: (d) => d.host, type: (d) => d.rtype, value: (d) => d.value },
  );
  const types = Object.keys(data.types).sort();
  return (
    <Card title={`DNS records (${data.total})`}>
      <p className="muted small" style={{ marginTop: 0, marginBottom: 10 }}>Every resolved record across the scan — A/AAAA, CNAME chains, NS/MX delegations, TXT (SPF, DKIM, verification) and CAA.</p>
      <div className="inline wrap" style={{ gap: 8, marginBottom: 10 }}>
        <input className="search" aria-label="Filter DNS records" placeholder="Filter host or value…" value={q} onChange={(e) => setQ(e.target.value)} />
        <button className={"chip" + (type === "" ? " chip-on" : "")} onClick={() => setType("")}>All</button>
        {types.map((t) => (
          <button key={t} className={"chip mono" + (type === t ? " chip-on" : "")} onClick={() => setType(type === t ? "" : t)}>{t} · {data.types[t]}</button>
        ))}
      </div>
      {rows.length === 0 ? (
        <Empty>No matching DNS records.</Empty>
      ) : (
        <table className="table compact stack-sm">
          <thead><tr><SortTh k="host" sort={sort} onSort={setSort}>Host</SortTh><SortTh k="type" sort={sort} onSort={setSort}>Type</SortTh><SortTh k="value" sort={sort} onSort={setSort}>Value</SortTh></tr></thead>
          <tbody>
            {rows.slice(0, 1000).map((d, i) => (
              <tr key={i}>
                <td className="mono small">{d.host}</td>
                <td><span className="chip mono">{d.rtype}</span></td>
                <td className="mono small" style={{ wordBreak: "break-all" }}>{d.value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {rows.length > 1000 && <p className="muted small">Showing the first 1000 of {rows.length} matching records — narrow with the filter.</p>}
    </Card>
  );
}

function HostDetailView(props: { scanId: string; id: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const assets = useScan(props.scanId, "/assets", pickAssets, NONE).data ?? null;
  const findings = useScan(props.scanId, "/findings", pickFindings, NONE).data ?? null;
  const [eps, setEps] = useState<EndpointsResponse | null>(null);
  useEffect(() => {
    let live = true;
    api<EndpointsResponse>(`/api/scans/${props.scanId}/endpoints?host=${encodeURIComponent(props.id)}`).then((x) => live && setEps(x)).catch(() => live && setEps(null));
    return () => { live = false; };
  }, [props.scanId, props.id]);
  if (!assets || !findings) return <Empty>Loading…</Empty>;
  const a = assets.find((x) => x.host === props.id);
  const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(props.id) || (props.id.includes(":") && /^[0-9a-f:]+$/i.test(props.id));
  const onIp = !a && isIp ? assets.filter((x) => (x.ips ?? []).includes(props.id)) : [];
  const ipHosts = onIp.map((x) => x.host);
  const hf = findings
    .filter((f) => f.host && !isClosed(f) && (f.host === props.id || ipHosts.includes(f.host)))
    .sort((x, y) => SEVS.indexOf(x.severity) - SEVS.indexOf(y.severity));
  return (
    <div>
      <div className="dtype">{isIp ? "IP address" : "Host"}</div>
      <div className="dtitle"><span className="mono">{props.id}</span></div>
      {a && a.tags.length > 0 && <div className="inline wrap small" style={{ marginTop: 6 }}>{a.tags.map((t) => <span key={t} className="chip">{t}</span>)}</div>}
      {a ? (
        <div className="dsec">
          <h4>Summary</h4>
          <div className="kv">
            <div className="k">IP</div><div className="mono">{a.ips.join(", ") || "—"}</div>
            <div className="k">HTTP status</div><div className="mono">{a.http_status ?? "—"}</div>
            <div className="k">Live</div><div>{a.is_live ? "yes" : "no"}</div>
            <div className="k">Technologies</div>
            <div className="xlinks">{a.tech.length ? a.tech.map((t) => <button key={t} className="chip chip-link" onClick={() => props.onEntity("tech", t)} title={`See hosts running ${t}`}>{t}</button>) : "—"}</div>
            <div className="k">Open ports</div>
            <div className="xlinks">{a.ports.length ? a.ports.map((pt) => <button key={pt} className={"chip mono chip-link" + (a.risky_ports.includes(pt) ? " sev-high" : "")} onClick={() => props.onEntity("port", pt)} title={a.risky_ports.includes(pt) ? "Risky service — open" : "Open port"}>{pt}</button>) : "—"}</div>
            <div className="k">security.txt</div><div>{a.security_txt ? <span className="ep-mark ep-ok" title={a.security_txt}>✓ {a.security_txt.startsWith("mailto:") ? a.security_txt.slice(7) : a.security_txt.startsWith("http") ? "advertised" : a.security_txt}</span> : <span className="ep-mark ep-off">✗ none</span>}</div>
            {a.first_seen && (<><div className="k">First seen</div><div>{fmtDate(a.first_seen)} ({agePhrase(a.first_seen)})</div></>)}
            {a.risk_band && (<><div className="k">Risk</div><div><span className={`chip risk-${a.risk_band}`} title={a.risk_reasons && a.risk_reasons.length ? `Why: ${a.risk_reasons.join(", ")}` : undefined}>{a.risk} · {a.risk_band}</span></div></>)}
            {a.criticality && (<><div className="k">Criticality</div><div>{CRIT_LABEL[a.criticality] ?? a.criticality}</div></>)}
            <div className="k">TLS</div><div>{a.tls_version ?? "—"}{a.tls_expiry ? ` · expires ${a.tls_expiry}` : ""}{a.tls_flags.length ? ` · ${a.tls_flags.join(", ")}` : ""}</div>
          </div>
        </div>
      ) : onIp.length > 0 ? (
        <div className="dsec">
          <h4>Resolves for {onIp.length} host{onIp.length === 1 ? "" : "s"}</h4>
          <p className="muted small" style={{ marginTop: 0 }}>This IP isn't an asset itself — it's the address these in-scope hosts resolve to. Findings below are aggregated across them.</p>
          <div className="reflist">
            {onIp.map((x) => (
              <button key={x.host} className="reflink linklike" style={{ textAlign: "left" }} onClick={() => props.onEntity("host", x.host, onIp.map((y) => y.host))} title="Open host">
                <span className="mono small">{x.host}</span>
                {x.is_live && <span className="muted small"> · live</span>}
              </button>
            ))}
          </div>
        </div>
      ) : (
        <p className="muted small">{isIp
          ? "No in-scope asset resolves to this IP — it was seen only in a finding's evidence (e.g. an exposed service on infrastructure outside the discovered asset set)."
          : "This host isn't in the asset table (it may be a DNS-only or out-of-scope name referenced by a finding)."}</p>
      )}
      <div className="dsec">
        <h4>Findings on this host ({hf.length})</h4>
        {hf.length === 0 ? (
          <p className="muted small">No open findings on this host.</p>
        ) : (
          <div className="reflist">
            {hf.slice(0, 50).map((f) => (
              <button key={f.id} className="reflink linklike" style={{ textAlign: "left" }} onClick={() => props.onEntity("finding", f.id)} title="Open finding">
                <span className="rk">{f.severity}</span>
                <span>{f.group}</span>
              </button>
            ))}
          </div>
        )}
      </div>
      {eps && (eps.counts.interesting + eps.counts.urls + (eps.counts.robots ?? 0) > 0) && (
        <div className="dsec">
          <h4>Endpoints ({eps.counts.interesting + eps.counts.urls + (eps.counts.robots ?? 0)})</h4>
          {eps.interesting.length > 0 && (
            <>
              <div className="muted small ev-insts-h">Interesting ({eps.counts.interesting})</div>
              <div className="reflist">
                {eps.interesting.map((u, i) => (
                  <a key={i} className="reflink linklike mono small" style={{ wordBreak: "break-all" }} href={u} target="_blank" rel="noreferrer" title="Open endpoint">{u}</a>
                ))}
              </div>
            </>
          )}
          {eps.robots && eps.robots.length > 0 && (
            <>
              <div className="muted small ev-insts-h" style={{ marginTop: 8 }}>From robots.txt ({eps.counts.robots})</div>
              <div className="reflist">
                {eps.robots.slice(0, 50).map((u, i) => (
                  <a key={i} className="reflink linklike mono small" style={{ wordBreak: "break-all" }} href={u} target="_blank" rel="noreferrer" title="Path named in robots.txt">{u}</a>
                ))}
              </div>
              {eps.counts.robots && eps.counts.robots > 50 ? <p className="muted small">+{eps.counts.robots - 50} more from robots.txt.</p> : null}
            </>
          )}
          {eps.urls.length > 0 && (
            <>
              <div className="muted small ev-insts-h" style={{ marginTop: 8 }}>Discovered URLs ({eps.counts.urls})</div>
              <div className="reflist">
                {eps.urls.slice(0, 50).map((u, i) => (
                  <a key={i} className="reflink linklike mono small" style={{ wordBreak: "break-all" }} href={u} target="_blank" rel="noreferrer" title="Open endpoint">{u}</a>
                ))}
              </div>
              {eps.counts.urls > 50 && <p className="muted small">+{eps.counts.urls - 50} more — crawled from historical and passive sources.</p>}
            </>
          )}
        </div>
      )}
      <div className="dsec">
        <Button small kind="secondary" onClick={() => props.go({ tab: "assets", filter: { q: props.id } })}>Open in Assets ›</Button>
      </div>
    </div>
  );
}

// persistent right-hand detail pane for the split-pane triage layout (wide screens)
function FindingPane(props: { scanId: string; id: number; go: (l: NavLink) => void; onEntity: OpenEntity; onClose: () => void; onPrev?: () => void; onNext?: () => void; hasPrev?: boolean; hasNext?: boolean; pos?: string }) {
  const { d, err } = useFindingDetail(props.scanId, props.id);
  return (
    <aside className="triage-pane card">
      <div className="triage-pane-head">
        <span className="dtype">Detail{props.pos ? ` · ${props.pos}` : ""}</span>
        <span className="pane-nav">
          <button className="drawer-nav" onClick={props.onPrev} disabled={!props.hasPrev} aria-label="Previous finding (k)" title="Previous · k">↑</button>
          <button className="drawer-nav" onClick={props.onNext} disabled={!props.hasNext} aria-label="Next finding (j)" title="Next · j">↓</button>
          <button className="drawer-close" onClick={props.onClose} aria-label="Close detail">
            ×
          </button>
        </span>
      </div>
      <div className="triage-pane-body">
        {err ? <Empty>Couldn't load this finding.</Empty> : !d ? <Empty>Loading…</Empty> : <FindingDetailView d={d} scanId={props.scanId} go={props.go} onEntity={props.onEntity} />}
      </div>
    </aside>
  );
}

// the issues collapsed off the treemap, as a worst-first list (filtered to exactly the tail), each
// drilling into its finding — the "+N more" tile opens this, with a breadcrumb back to the overview
function MoreView(props: { scanId: string; minSev: number; onEntity: OpenEntity }) {
  const issues = useScan(props.scanId, "/findings", pickIssues, NONE).data ?? null;
  if (!issues) return <Empty>Loading…</Empty>;
  const { tail } = rankIssues(tilesOf(issues), props.minSev, SMAP_CAP);
  const fidOrder = tail.map((x) => x.fid);
  return (
    <div>
      <div className="dtype">Surface map</div>
      <div className="dtitle">{tail.length} more issue type{tail.length === 1 ? "" : "s"}</div>
      <p className="muted small" style={{ marginTop: 4 }}>Lower-ranked issues collapsed off the treemap, worst first. Click any to open it.</p>
      <div className="dsec">
        <div className="reflist">
          {tail.map((i) => (
            <button key={i.fid} className="reflink linklike" style={{ textAlign: "left" }} onClick={() => props.onEntity("finding", i.fid, fidOrder)} title="Open finding">
              <span className="rk">{i.severity}</span>
              <span>{i.title} <span className="muted small">· {i.count} host{i.count === 1 ? "" : "s"}</span></span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

// the detail that distinguishes one instance of a grouped finding — the lookalike domain in
// "Registered lookalike …: riro.com", else the affected host, else the finding title
function memberLabel(m: { title: string; host: string | null }, group: string): string {
  const t = m.title || "";
  if (t.includes(": ")) {
    const tail = t.slice(t.lastIndexOf(": ") + 2).trim();
    // only a single token (a domain/identifier, e.g. "riro.com") distinguishes the instance — a
    // descriptive clause like "the domain can be spoofed" does not, so fall back to the host there
    if (tail && tail !== t && !/\s/.test(tail)) return tail;
  }
  if (m.host) return m.host;
  return t !== group ? t : group;
}

// a visual, port-grouped view of the exposed surface: every open port across the estate, risky ones
// first, each drilling into the hosts that expose it
function ExposedList(props: { assets: Asset[]; onEntity: OpenEntity }) {
  const { rows, sevMap } = useMemo(() => {
    const sm: Record<string, string> = {};
    for (const a of props.assets) sm[a.host] = hostSeverity(a);
    return { rows: portGroups(props.assets), sevMap: sm };
  }, [props.assets]);
  if (rows.length === 0) return <Empty>No open ports were observed.</Empty>;
  const max = rows[0].count || 1;
  const portOrder = rows.map((x) => x.port);
  return (
    <div className="exposed-list">
      {rows.map((r) => {
        const vuln = r.hosts.filter((h) => sevMap[h] === "critical" || sevMap[h] === "high").length;
        return (
          <button key={r.port} className={`exposed-row${r.risky ? " risky" : ""}${vuln ? " has-vuln" : ""}`} onClick={() => props.onEntity("port", r.port, portOrder)} title={`${r.count} host${r.count === 1 ? "" : "s"} expose port ${r.port}${vuln ? ` · ${vuln} with high/critical findings` : ""}`}>
            <span className="exposed-port mono">{r.port}</span>
            <span className="exposed-svc">
              {r.service || (r.web ? "web" : "—")}
              {r.risky && <span className="exposed-flag">risky</span>}
              {vuln > 0 && <span className="exposed-vuln">⚠ {vuln}</span>}
            </span>
            <span className="exposed-track"><span className={`exposed-fill${r.risky || vuln ? " risky" : r.web ? " web" : ""}`} style={{ width: `${Math.round((r.count / max) * 100)}%` }} /></span>
            <span className="exposed-n small muted">{r.count}</span>
            <span className="exposed-chev">›</span>
          </button>
        );
      })}
    </div>
  );
}

function ExposedServices(props: { assets: Asset[] | null; onEntity: OpenEntity }) {
  if (props.assets === null) return <Card title="Exposed services"><Empty>Loading…</Empty></Card>;
  const rows = portGroups(props.assets);
  if (rows.length === 0) return null;
  const risky = rows.filter((r) => r.risky);
  const nonWeb = rows.filter((r) => !r.web);
  return (
    <Card title="Exposed services" actions={<span className="muted small">{risky.length} risky · {nonWeb.length} non-web ports</span>}>
      <p className="muted small" style={{ marginTop: 0 }}>Open ports observed across your assets — risky services first. Click a port to see which hosts expose it.</p>
      <ExposedList assets={props.assets} onEntity={props.onEntity} />
    </Card>
  );
}

function ExposedDrawer(props: { scanId: string; onEntity: OpenEntity }) {
  const assets = useScan(props.scanId, "/assets", pickAssets, NONE).data ?? null;
  if (!assets) return <Empty>Loading…</Empty>;
  return (
    <div>
      <div className="dtype">Attack surface</div>
      <div className="dtitle">Exposed services</div>
      <p className="muted small" style={{ marginTop: 4 }}>Every open port across your assets, risky services first. Click a port for the hosts behind it.</p>
      <div className="dsec"><ExposedList assets={assets} onEntity={props.onEntity} /></div>
    </div>
  );
}

function PortView(props: { scanId: string; port: number; onEntity: OpenEntity }) {
  const assets = useScan(props.scanId, "/assets", pickAssets, NONE).data ?? null;
  if (!assets) return <Empty>Loading…</Empty>;
  const hosts = assets
    .filter((a) => a.ports.includes(props.port))
    .map((a) => ({ a, sev: hostSeverity(a) }))
    .sort((x, y) => (SEVS.indexOf(x.sev) + 1 || 99) - (SEVS.indexOf(y.sev) + 1 || 99));
  const risky = RISKY_PORTS.has(props.port);
  const atRisk = hosts.filter((h) => h.sev === "critical" || h.sev === "high").length;
  return (
    <div>
      <div className="dtype">Exposed port</div>
      <div className="dtitle"><span className="mono">{props.port}</span> {PORT_SVC[props.port] || ""}{risky && <span className="exposed-flag" style={{ marginLeft: 8 }}>risky</span>}</div>
      <p className="muted small" style={{ marginTop: 4 }}>
        {hosts.length} host{hosts.length === 1 ? "" : "s"} expose this port{atRisk ? `, ${atRisk} with high/critical findings` : ""}.
        {risky ? " Internet-exposed management/data services are prime targets — put them behind a VPN/ZTNA or IP allowlist." : ""}
      </p>
      <div className="dsec">
        <h4>Hosts ({hosts.length}) — most at risk first</h4>
        <div className="reflist">
          {hosts.slice(0, 80).map(({ a, sev }) => (
            <button key={a.host} className="reflink linklike" style={{ textAlign: "left" }} onClick={() => props.onEntity("host", a.host, hosts.slice(0, 80).map((y) => y.a.host))} title="Open host">
              {sev ? <span className={`sg-dot sg-${sev === "critical" || sev === "high" ? "high" : sev === "medium" ? "medium" : "low"}`} aria-hidden="true" /> : <span className="sg-dot" style={{ background: "var(--border2, var(--border))" }} />}
              <span className="mono small">{a.host}</span>
              {a.cdn ? <span className="muted small"> · CDN</span> : a.edge?.cloud ? <span className="muted small"> · {a.edge.cloud}</span> : null}
            </button>
          ))}
          {hosts.length > 80 && <span className="muted small">…and {hosts.length - 80} more</span>}
        </div>
      </div>
    </div>
  );
}

// drill into one technology: the hosts running it (with the version string seen), and the open issues
// on those hosts — so you can see what's affected and how it relates to findings/CVEs
function EolRow(props: { v: string; e: EolInfo }) {
  const { e } = props;
  let tone = "muted", label = "";
  if (e.status === "current") { tone = "good"; label = `Up to date — latest is ${e.latest_version ?? "the same"}`; }
  else if (e.status === "outdated_patch") { tone = "warn"; label = `Patch behind — latest in this line is ${e.cycle_latest ?? e.latest_version}`; }
  else if (e.status === "outdated") { tone = "warn"; label = `${e.cycles_behind} release line${e.cycles_behind === 1 ? "" : "s"} behind — latest is ${e.latest_version}`; }
  else if (e.status === "eol") { tone = "bad"; label = `End of life${e.eol_date ? ` since ${e.eol_date}` : ""}${e.eol_days_ago ? ` (${Math.round(e.eol_days_ago / 30)} months ago)` : ""} — upgrade to ${e.latest_version}`; }
  else if (e.status === "untracked") { tone = "muted"; label = "Not tracked by endoflife.date"; }
  else if (e.status === "unavailable") { tone = "muted"; label = "Couldn't reach endoflife.date"; }
  else { tone = "muted"; label = "Version not matched to a known release line"; }
  return (
    <div className="eol-row">
      <span className="chip mono">{props.v}</span>
      <span className={`eol-dot eol-${tone}`} aria-hidden="true" />
      <span className="small">{label}</span>
    </div>
  );
}

function TechView(props: { scanId: string; tech: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const assets = useScan(props.scanId, "/assets", pickAssets, NONE).data ?? null;
  const findings = useScan(props.scanId, "/findings", pickFindings, NONE).data ?? null;
  const [eol, setEol] = useState<Record<string, EolInfo>>({});
  useEffect(() => {
    if (!assets) return;
    const tlx = props.tech.toLowerCase();
    const vers = new Set<string>();
    for (const a of assets) {
      for (const d of a.tech_detail ?? []) if ((d.name.toLowerCase() === tlx || d.name.toLowerCase().startsWith(tlx)) && d.version) vers.add(d.version);
      for (const t of a.tech) if (t.split(" ")[0].toLowerCase() === tlx || t.toLowerCase().startsWith(tlx)) { const pv = parseVer(t); if (pv) vers.add(pv); }
    }
    if (vers.size === 0) return;
    let live = true;
    Promise.all([...vers].map((v) =>
      api<EolInfo>(`/api/tech/eol?name=${encodeURIComponent(props.tech)}&version=${encodeURIComponent(v)}`).then((e) => [v, e] as const).catch(() => null)))
      .then((rs) => { if (!live) return; const m: Record<string, EolInfo> = {}; for (const x of rs) if (x) m[x[0]] = x[1]; setEol(m); });
    return () => { live = false; };
  }, [props.scanId, props.tech, assets]);
  if (!assets || !findings) return <Empty>Loading…</Empty>;
  const tl = props.tech.toLowerCase();
  const match = (ts: string) => ts.split(" ")[0].toLowerCase() === tl || ts.toLowerCase().startsWith(tl);
  // host -> the version detected (or null), plus the host's worst finding severity
  const hits: { host: string; version: string | null; sev: string }[] = [];
  for (const a of assets) {
    const strs = a.tech.filter(match);
    const det = (a.tech_detail ?? []).filter((d) => d.name.toLowerCase() === tl || d.name.toLowerCase().startsWith(tl));
    if (!strs.length && !det.length) continue;
    const ver = (det.map((d) => d.version).find(Boolean) as string | undefined) ?? strs.map(parseVer).find(Boolean) ?? null;
    hits.push({ host: a.host, version: ver, sev: hostSeverity(a) });
  }
  hits.sort((x, y) => (SEVS.indexOf(x.sev) + 1 || 99) - (SEVS.indexOf(y.sev) + 1 || 99));
  const hostSet = new Set(hits.map((x) => x.host));
  const versions = [...new Set(hits.map((h) => h.version).filter(Boolean))].sort() as string[];
  const unversioned = hits.filter((h) => !h.version).length;
  const verUrl: Record<string, string> = {};
  for (const a of assets) for (const d of a.tech_detail ?? []) {
    if ((d.name.toLowerCase() === tl || d.name.toLowerCase().startsWith(tl)) && d.version && d.cve_url) verUrl[d.version] = d.cve_url;
  }
  // vulnerabilities (CVE/KEV) on the hosts running this tech — the real "is it out of date / exploitable" signal
  const onHosts = findings.filter((f) => hostsOf(f).some((h) => hostSet.has(h)) && !isClosed(f));
  const cves = onHosts.filter((f) => cveOf(f)).sort((a, b) => Number(!!b.kev) - Number(!!a.kev) || SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity));
  const seen = new Set<string>();
  const other = onHosts.filter((f) => !cveOf(f)).sort((a, b) => SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity)).filter((f) => (seen.has(f.group) ? false : (seen.add(f.group), true)));
  return (
    <div>
      <div className="dtype">Technology</div>
      <div className="dtitle">{props.tech}</div>
      <p className="muted small" style={{ marginTop: 4 }}>
        Seen on {hits.length} host{hits.length === 1 ? "" : "s"} · {versions.length ? `${versions.length} version${versions.length === 1 ? "" : "s"} detected` : "no version detected"}
        {cves.length ? ` · ${cves.length} CVE finding${cves.length === 1 ? "" : "s"}` : ""}.
      </p>
      <div className="dsec">
        <h4>Versions detected</h4>
        {versions.length > 0 ? (
          <div className="inline wrap">{versions.slice(0, 30).map((v) => verUrl[v] ? (<a key={v} className="chip mono linklike" href={verUrl[v]} target="_blank" rel="noreferrer" title={`Search NVD for ${props.tech} ${v}`}>{v} · CVEs ↗</a>) : (<span key={v} className="chip mono">{v}</span>))}</div>
        ) : (
          <p className="muted small">No version string was exposed by passive fingerprinting{unversioned ? ` on ${unversioned} host${unversioned === 1 ? "" : "s"}` : ""}. An authenticated or active check would be needed to confirm the exact build.</p>
        )}
        {versions.length > 0 && unversioned > 0 && <p className="muted small" style={{ marginTop: 6 }}>{unversioned} host{unversioned === 1 ? "" : "s"} exposed no version string.</p>}
      </div>
      {Object.keys(eol).length > 0 && (
        <div className="dsec">
          <h4>Version currency</h4>
          {versions.map((v) => { const e = eol[v]; if (!e) return null; return <EolRow key={v} v={v} e={e} />; })}
          <p className="muted small" style={{ marginTop: 6 }}>Currency and end-of-life data from endoflife.date (cached).</p>
        </div>
      )}
      <div className="dsec">
        <h4>Known vulnerabilities ({cves.length})</h4>
        {cves.length === 0 ? (
          <p className="muted small">No CVEs were matched to this technology in this scan.</p>
        ) : (
          <div className="reflist">
            {cves.slice(0, 30).map((f) => (
              <button key={f.id} className="reflink linklike" style={{ textAlign: "left" }} onClick={() => props.onEntity("finding", f.id, cves.slice(0, 30).map((y) => y.id))} title="Open finding">
                <span className="rk">{f.severity}</span>
                <span>
                  <span className="mono">{cveOf(f)}</span>
                  {f.kev && <span className="exposed-flag" style={{ marginLeft: 6 }}>KEV</span>}
                  <span className="muted small"> · {fmtHosts(hostsOf(f))}</span>
                </span>
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="dsec">
        <h4>Hosts running it ({hits.length})</h4>
        <div className="reflist">
          {hits.slice(0, 60).map((x) => (
            <button key={x.host} className="reflink linklike" style={{ textAlign: "left" }} onClick={() => props.onEntity("host", x.host, hits.slice(0, 60).map((y) => y.host))} title="Open host">
              {x.sev ? <span className={`sg-dot sg-${x.sev === "critical" || x.sev === "high" ? "high" : x.sev === "medium" ? "medium" : "low"}`} aria-hidden="true" /> : <span className="sg-dot" style={{ background: "var(--border2, var(--border))" }} />}
              <span className="mono small">{x.host}</span>
              <span className="muted small">{x.version ? ` · v${x.version}` : " · version n/a"}</span>
            </button>
          ))}
          {hits.length > 60 && <span className="muted small">…and {hits.length - 60} more</span>}
        </div>
      </div>
      {other.length > 0 && (
        <div className="dsec">
          <h4>Other issues on these hosts ({other.length})</h4>
          <div className="reflist">
            {other.slice(0, 20).map((f) => (
              <button key={f.id} className="reflink linklike" style={{ textAlign: "left" }} onClick={() => props.onEntity("finding", f.id, other.slice(0, 20).map((y) => y.id))} title="Open finding">
                <span className="rk">{f.severity}</span>
                <span>{f.group} <span className="muted small">· {f.host}</span></span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function EvidenceView(props: { scanId: string; ev: FindingEvidence; onEntity: OpenEntity }) {
  const { ev } = props;
  const loc = (l?: string) => {
    if (!l) return null;
    if (/^https?:\/\//i.test(l)) return (<a className="ev-loc mono" href={l} target="_blank" rel="noreferrer" title="Open location">{l} ↗</a>);
    const host = l.split(":")[0];
    return (<button className="ev-loc mono linklike" onClick={() => props.onEntity("host", host)} title="Open host">{l}</button>);
  };
  return (
    <div className="ev">
      {(ev.location || ev.host) && (<div className="ev-where">{ev.location && loc(ev.location)}{ev.locator && <span className="muted small"> · {ev.locator}</span>}{ev.host && (<><span className="muted small"> · on </span><button className="ev-loc mono linklike" onClick={() => props.onEntity("host", ev.host as string)} title="Open resolved host">{ev.host}</button></>)}</div>)}
      {ev.observed && <pre className="ev-raw">{ev.observed}</pre>}
      {ev.detail && <p className="muted small ev-detail">{ev.detail}</p>}
      {ev.fields && ev.fields.length > 0 && (
        <table className="ev-fields"><tbody>
          {ev.fields.map((f, i) => (<tr key={i}><td className="ev-fl">{f.label}</td><td className="ev-fv mono">{f.value}</td></tr>))}
        </tbody></table>
      )}
      {ev.instances && ev.instances.length > 1 && (
        <div className="ev-insts">
          <div className="muted small ev-insts-h">{ev.instances.length} instances</div>
          {ev.instances.slice(0, 12).map((it, i) => (
            <div className="ev-inst" key={i}>
              <div className="ev-inst-loc">{loc(it.location)}{it.locator && <span className="muted small"> · {it.locator}</span>}</div>
              {it.observed && <div className="ev-inst-obs mono">{it.observed}</div>}
            </div>
          ))}
          {ev.instances.length > 12 && <div className="muted small">+{ev.instances.length - 12} more</div>}
        </div>
      )}
      {ev.fix && <div className="ev-fix"><strong>Fix.</strong> {ev.fix}</div>}
    </div>
  );
}

type KillChainRef = { id: string; title: string; category: string; severity: string; likelihood: string };

function FindingKillChains(props: { scanId: string; id: number; onEntity: OpenEntity }) {
  const [paths, setPaths] = useState<KillChainRef[] | null>(null);
  useEffect(() => {
    let live = true;
    api<{ paths: KillChainRef[] }>(`/api/scans/${props.scanId}/findings/${props.id}/paths`)
      .then((r) => { if (live) setPaths(r.paths ?? []); })
      .catch(() => { if (live) setPaths([]); });
    return () => { live = false; };
  }, [props.scanId, props.id]);
  if (!paths || paths.length === 0) return null;
  return (
    <div className="dsec">
      <h4>Part of {paths.length === 1 ? "a kill chain" : `${paths.length} kill chains`}</h4>
      <div className="stack" style={{ gap: 6 }}>
        {paths.map((p) => (
          <button key={p.id} className="killchain-link" onClick={() => props.onEntity("path", p.id)} title="Open this attack path">
            <span className={`chip sev-${p.severity}`}>{p.severity}</span>
            <span className="kc-title">{p.title}</span>
            <span className="muted small">{p.category} · {p.likelihood} ›</span>
          </button>
        ))}
      </div>
    </div>
  );
}

function AiFindingExplainer(props: { scanId: string; id: number }) {
  const [content, setContent] = useState<string | null | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  useEffect(() => {
    let live = true;
    api<{ content: string | null }>(`/api/scans/${props.scanId}/findings/${props.id}/ai`)
      .then((r) => { if (live) setContent(r.content ?? null); })
      .catch(() => { if (live) setContent(null); });
    return () => { live = false; };
  }, [props.scanId, props.id]);
  const gen = async () => {
    setBusy(true);
    try {
      const r = await api<{ content: string }>(`/api/scans/${props.scanId}/findings/${props.id}/ai`, { method: "POST", json: {} });
      setContent(r.content);
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't generate", "bad");
    } finally { setBusy(false); }
  };
  if (content === undefined) return null;                 // still loading
  if (!capabilities().generate && !content) return null;  // nothing stored and nothing can be generated here
  return (
    <div className="dsec ai-finding">
      <div className="toolbar" style={{ justifyContent: "space-between" }}>
        <h4 className="inline" style={{ margin: 0 }}><AiMark advisory /> AI risk explainer</h4>
        {capabilities().generate && (
          <Button small kind="ghost" onClick={gen} disabled={busy}>
            {busy ? "Thinking…" : content ? "Regenerate" : "Explain with AI"}
          </Button>
        )}
      </div>
      {content
        ? <Md text={content} />
        : <p className="muted small">Get a plain-English what / why / impact and a priority verdict for this finding, drafted by your local model.</p>}
    </div>
  );
}

/** The hosts a finding covers. With several, each is resolved on its own (#139): by its ticket, or here by hand. */
function AffectedHosts(props: { d: FindingDetail; scanId: string; onEntity: OpenEntity }) {
  const { d } = props;
  const [done, setDone] = useState<string[]>(d.hosts_resolved ?? []);
  const [busy, setBusy] = useState("");
  const toast = useToast();
  const several = d.hosts.length > 1;
  const toggle = async (h: string) => {
    const resolved = !done.includes(h);
    setBusy(h);
    try {
      let status = "";
      for (const fid of d.host_findings?.[h] ?? [d.id]) {
        const r = await api<{ status: string }>(`/api/scans/${props.scanId}/findings/${fid}/hosts`, { method: "PATCH", json: { host: h, resolved } });
        status = r.status;
      }
      setDone(resolved ? [...done, h] : done.filter((x) => x !== h));
      invalidateScan(props.scanId); // the list's "n of m hosts resolved", host risk and counts all move
      if (resolved && status === "resolved") toast("Every host is resolved: the finding is resolved", "good");
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't update the host", "bad");
    } finally {
      setBusy("");
    }
  };
  return (
    <div className="dsec">
      <h4>
        Affected {several ? `hosts (${d.hosts.length})` : "host"}
        {several && done.length > 0 && <span className="muted small"> · {done.length} of {d.hosts.length} resolved</span>}
      </h4>
      {several ? (
        <ul className="host-states">
          {d.hosts.slice(0, 24).map((h) => (
            <li key={h} className="inline">
              <button className={`chip mono${done.includes(h) ? " resolved" : ""}`} onClick={() => props.onEntity("host", h)} title="Open host">
                {h}
              </button>
              <span className="muted small">{done.includes(h) ? "resolved" : "open"}</span>
              <span className="spacer" />
              <Button small kind="ghost" disabled={!!busy} onClick={() => toggle(h)}>
                {done.includes(h) ? "Reopen" : "Mark resolved"}
              </Button>
            </li>
          ))}
          {d.hosts.length > 24 && <li className="muted small">…and {d.hosts.length - 24} more</li>}
        </ul>
      ) : (
        <div className="inline wrap">
          <button className="chip mono" onClick={() => props.onEntity("host", d.hosts[0])} title="Open host">
            {d.hosts[0]}
          </button>
        </div>
      )}
    </div>
  );
}

function FindingDetailView(props: { d: FindingDetail; scanId: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const { d } = props;
  const filesLink: NavLink = { tab: "files", filter: d.raw.files_path ? { path: d.raw.files_path } : {} };
  return (
    <div>
      <div className="dtype">
        Finding · {AREA_LABEL[d.area] ?? d.area} · {toolLabel(d.tool)}
      </div>
      <div className="dtitle">
        <Badge tone={SEV_TONE[d.severity]}>{d.severity}</Badge> {d.group}
      </div>
      <div className="inline wrap small" style={{ marginTop: 6 }}>
        {d.version_confidence && <ConfBadge c={d.version_confidence} />}
        {d.kev && <span className="chip sev-critical">CISA KEV</span>}
        {d.cves.map((c) => (
          <span key={c} className="chip mono">
            {c}
          </span>
        ))}
        {d.first_seen && <span className="chip" title="When this finding was first seen for the target">First seen {fmtDate(d.first_seen)} ({agePhrase(d.first_seen)})</span>}
        {overdueText(d) && <span className="chip sev-critical" title="Open longer than the remediation SLA set in Settings">{overdueText(d)}</span>}
      </div>
      {d.risk_band && (
        <div className="inline wrap small" style={{ marginTop: 6 }}>
          <span className={`chip risk-${d.risk_band}`}>Risk {d.risk} · {d.risk_band}</span>
          {d.risk_reasons.length > 0 && <span className="muted small">{d.risk_reasons.join(" · ")}</span>}
        </div>
      )}

      <AiFindingExplainer scanId={props.scanId} id={d.id} />

      <FindingKillChains scanId={props.scanId} id={d.id} onEntity={props.onEntity} />

      {d.hosts.length > 0 && <AffectedHosts d={d} scanId={props.scanId} onEntity={props.onEntity} />}

      {d.guidance.why && (
        <div className="dsec">
          <h4>Why it matters</h4>
          <p style={{ margin: 0 }}>{d.guidance.why}</p>
        </div>
      )}
      {d.guidance.what && (
        <div className="dsec">
          <h4>What this is</h4>
          <p style={{ margin: 0 }} className="muted">
            {d.guidance.what}
          </p>
        </div>
      )}

      <div className="dsec">
        <h4>Evidence</h4>
        {d.evidence && (d.evidence.observed || d.evidence.location || (d.evidence.fields && d.evidence.fields.length) || (d.evidence.instances && d.evidence.instances.length)) ? (
          <EvidenceView scanId={props.scanId} ev={d.evidence} onEntity={props.onEntity} />
        ) : d.raw.evidence ? <pre className="ev-raw">{d.raw.evidence}</pre> : <p className="muted small">No structured evidence string recorded for this finding.</p>}
        <div className="inline wrap">
          {d.raw.file && capabilities().files && (
            <a className="chip" href={fileUrl(props.scanId, d.raw.file)} target="_blank" rel="noreferrer" title="Open the exact artifact this finding came from">
              View raw artifact: {d.raw.file.split("/").pop()} ↗
            </a>
          )}
          {capabilities().files && <Button small kind="secondary" onClick={() => props.go(filesLink)}>
            {d.raw.file || d.raw.files_path ? `Browse ${d.raw.files_path || "run folder"} in Files ›` : "Browse the run folder ›"}
          </Button>}
        </div>
      </div>

      {d.members.length > 1 && (
        <div className="dsec">
          <h4>Instances ({d.members.length})</h4>
          <div className="reflist">
            {d.members.slice(0, 60).map((m) => {
              const label = memberLabel(m, d.group);
              const secondary = m.host && m.host !== label ? m.host : m.evidence_ref && m.evidence_ref !== label ? m.evidence_ref : "";
              return (
                <button key={m.id} className="reflink linklike" style={{ textAlign: "left" }} onClick={() => props.onEntity("finding", m.id, d.members.slice(0, 60).map((y) => y.id))} title="Open this instance">
                  <span className="rk">{m.severity}</span>
                  <span><span className="mono small">{label}</span>{secondary ? <span className="muted small"> · {secondary}</span> : null}</span>
                </button>
              );
            })}
            {d.members.length > 60 && <span className="muted small">…and {d.members.length - 60} more</span>}
          </div>
        </div>
      )}

      {d.references.length > 0 && (
        <div className="dsec">
          <h4>References</h4>
          <div className="reflist">
            {d.references.map((r) => (
              <span key={r.url} className="reflink">
                <span className="rk">{REF_KIND_LABEL[r.kind]}</span>
                <a href={r.url} target="_blank" rel="noreferrer">
                  {r.label}
                </a>
              </span>
            ))}
          </div>
        </div>
      )}

      {d.guidance.fix && (
        <div className="dsec">
          <div className="reduce">
            <strong>Remediation.</strong> {d.guidance.fix}
          </div>
        </div>
      )}
    </div>
  );
}

// ---- surface map (treemap of issues + attack graph) -------------------------------------------

const SEV_SMAP: Record<string, [string, string]> = {
  critical: ["--bad", "--bad-bg"], high: ["--bad", "--bad-bg"], medium: ["--warn", "--warn-bg"],
  low: ["--info", "--info-bg"], info: ["--muted", "--panel-2"],
};
// Severity is the DOMINANT size dimension so a critical/high issue is always a big tile and the worst
// things read first; host count only breaks ties within a severity band (gentle log scaling).
const SMAP_CAP = 14;
// min-severity chips: label + the SEVS index at/above which (index <=) issues are shown ("and up")
const SMAP_THRESHOLDS: [string, number][] = [["High & up", 1], ["Medium & up", 2], ["Low & up", 3], ["All", 4]];
type Rect = { x: number; y: number; w: number; h: number };
type Cell<T> = T & Rect;

// squarified treemap over a W×H box; items carry a numeric `value`
function squarify<T extends { value: number }>(items: T[], W: number, H: number): Cell<T>[] {
  const nodes = items.map((d) => ({ ...d, area: 0 }));
  const total = nodes.reduce((s, n) => s + n.value, 0) || 1;
  const scale = (W * H) / total;
  nodes.forEach((n) => (n.area = n.value * scale));
  nodes.sort((a, b) => b.area - a.area);
  const out: Cell<T>[] = [];
  let rect: Rect = { x: 0, y: 0, w: W, h: H };
  const worst = (row: typeof nodes, side: number) => {
    const sum = row.reduce((s, n) => s + n.area, 0);
    const mx = Math.max(...row.map((n) => n.area));
    const mn = Math.min(...row.map((n) => n.area));
    return Math.max((side * side * mx) / (sum * sum), (sum * sum) / (side * side * mn));
  };
  let i = 0;
  while (i < nodes.length) {
    const row = [nodes[i]];
    const side = Math.min(rect.w, rect.h);
    while (i + row.length < nodes.length) {
      const next = nodes[i + row.length];
      if (worst(row, side) >= worst([...row, next], side)) row.push(next);
      else break;
    }
    const sum = row.reduce((s, n) => s + n.area, 0);
    if (rect.w >= rect.h) {
      const rw = sum / rect.h;
      let yy = rect.y;
      row.forEach((n) => { out.push({ ...(n as T), x: rect.x, y: yy, w: rw, h: n.area / rw }); yy += n.area / rw; });
      rect = { x: rect.x + rw, y: rect.y, w: rect.w - rw, h: rect.h };
    } else {
      const rh = sum / rect.w;
      let xx = rect.x;
      row.forEach((n) => { out.push({ ...(n as T), x: xx, y: rect.y, w: n.area / rh, h: rh }); xx += n.area / rh; });
      rect = { x: rect.x, y: rect.y + rh, w: rect.w, h: rect.h - rh };
    }
    i += row.length;
  }
  return out;
}

/** A treemap tile / worklist row for one issue. The issue itself (grouping, worst severity, host count) comes from the server. */


function SurfaceMap(props: { scanId: string; issues: ScanIssue[] | null; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const [mode, setMode] = useState<"tree" | "graph">("graph");
  const [minSev, setMinSev] = useState(2); // show severities with SEVS index <= minSev (default: medium+)
  const serverIssues = props.issues;
  const paths = useScan(props.scanId, "/attack-paths", pickPaths, NONE).data ?? null;

  const issues = useMemo<Tile[]>(() => (serverIssues ? tilesOf(serverIssues) : []), [serverIssues]);
  const { head, tail } = useMemo(() => rankIssues(issues, minSev, SMAP_CAP), [issues, minSev]);

  // the tiles to draw: the ranked head plus a single "+N more" tile for the collapsed tail
  const shown = useMemo<Tile[]>(() => {
    if (head.length === 0) return [];
    if (tail.length === 0) return head;
    const worst = tail.map((t) => t.severity).sort((a, b) => SEVS.indexOf(a) - SEVS.indexOf(b))[0];
    return [...head, {
      title: `+${tail.length} more issue type${tail.length === 1 ? "" : "s"}`, severity: worst, area: "", fid: -1, more: true,
      count: tail.reduce((s, t) => s + t.count, 0), value: tail.reduce((s, t) => s + t.value, 0),
    }];
  }, [head, tail]);

  const loading = serverIssues === null || paths === null;
  if (loading) return <Card title="Surface map"><Empty>Loading…</Empty></Card>;
  if (issues.length === 0) return null;

  return (
    <Card
      className="ov-surface"
      title="Surface map"
      actions={
        <div className="smap-tabs">
          <button className={mode === "tree" ? "on" : ""} onClick={() => setMode("tree")}>Treemap</button>
          <button className={mode === "graph" ? "on" : ""} onClick={() => setMode("graph")}>Attack graph</button>
        </div>
      }
    >
      {mode === "tree" && (
        <div className="smap-sevfilter">
          <span className="muted small">Show:</span>
          {SMAP_THRESHOLDS.map(([label, idx]) => (
            <button key={idx} className={minSev === idx ? "on" : ""} onClick={() => setMinSev(idx)}>{label}</button>
          ))}
          <span className="muted small" style={{ marginLeft: "auto" }}>{shown.length === 0 ? "nothing at this level" : `${issues.filter((i) => SEVS.indexOf(i.severity) <= minSev).length} issue types`}</span>
        </div>
      )}
      {mode === "tree"
        ? (shown.length === 0
            ? <Empty>No issues at this severity. Lower the threshold to see more.</Empty>
            : <Treemap issues={shown} onEntity={props.onEntity} onMore={() => props.onEntity("more", minSev)} />)
        : <AttackGraph paths={paths!} onEntity={props.onEntity} />}
      <div className="smap-legend">
        {(["critical", "high", "medium", "low", "info"] as const).map((s) => (
          <span key={s}><i style={{ background: `var(${SEV_SMAP[s][0]})` }} />{s[0].toUpperCase() + s.slice(1)}</span>
        ))}
        <span className="muted" style={{ marginLeft: "auto" }}>{mode === "tree" ? "Sized by severity × hosts · click a tile to drill in" : "Hosts ↔ the attack paths they enable · click a node"}</span>
      </div>
    </Card>
  );
}

function Treemap(props: { issues: Tile[]; onEntity: OpenEntity; onMore: () => void }) {
  const W = 1000, H = 340;
  const cells = useMemo(() => squarify(props.issues, W, H), [props.issues]);
  return (
    <div className="smap-tree" style={{ height: H }}>
      {cells.map((c) => {
        const [fg, bg] = c.more ? (["--muted", "--panel-2"] as [string, string]) : (SEV_SMAP[c.severity] ?? SEV_SMAP.info);
        const big = c.h > 54 && c.w > 90, mid = c.h > 30 && c.w > 54;
        return (
          <button
            key={c.title}
            className={`smap-cell${c.more ? " smap-more" : ""}`}
            title={c.more ? `${c.title} — open Findings` : `${c.title} — ${c.count} host${c.count === 1 ? "" : "s"} · ${c.severity}`}
            onClick={() => (c.more ? props.onMore() : props.onEntity("finding", c.fid, cells.filter((x) => !x.more).map((x) => x.fid)))}
            style={{
              left: `calc(${(c.x / W) * 100}% + 2px)`, top: `calc(${(c.y / H) * 100}% + 2px)`,
              width: `calc(${(c.w / W) * 100}% - 4px)`, height: `calc(${(c.h / H) * 100}% - 4px)`,
              background: `color-mix(in srgb, var(${bg}) 60%, var(--panel))`, borderLeft: c.more ? "3px dashed var(--border2, var(--border))" : `3px solid var(${fg})`,
            }}
          >
            <span className="smap-cn">{c.title}</span>
            {c.more ? (
              <span className="smap-cnote muted">{c.count} host-hits · open Findings ›</span>
            ) : big ? (
              <><span className="smap-cc" style={{ color: `var(${fg})` }}>{c.count}</span><span className="smap-cnote" style={{ color: `var(${fg})` }}>{c.count === 1 ? "host" : "hosts"} · {c.severity}</span></>
            ) : mid ? (
              <span className="smap-cnote" style={{ color: `var(${fg})` }}>{c.count} · {c.severity}</span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

const ATTACK_GRAPH_PATHS = 12;

function AttackGraph(props: { paths: AttackPath[]; onEntity: OpenEntity }) {
  const [hover, setHover] = useState<string | null>(null);
  // the worst paths, ranked by the server; the same cut-off wherever the data comes from
  const paths = props.paths.slice(0, ATTACK_GRAPH_PATHS);
  if (paths.length === 0) return <Empty>No attack paths were modelled for this scan.</Empty>;
  const hostSet: string[] = [];
  for (const p of paths) for (const h of p.nodes) if (!hostSet.includes(h) && hostSet.length < 14) hostSet.push(h);
  const H = Math.max(paths.length, hostSet.length) * 46 + 40;
  const hx = 250, px = 710, hw = 210, pw = 220;
  const hostY = (i: number) => 30 + (i + 0.5) * ((H - 60) / hostSet.length);
  const pathY = (i: number) => 30 + (i + 0.5) * ((H - 60) / paths.length);
  const sevVar = (s: string) => `var(${(SEV_SMAP[s] ?? SEV_SMAP.info)[0]})`;
  return (
    <div className="smap-graph">
      <svg viewBox={`0 0 960 ${H}`} role="img" aria-label="attack graph">
        <text x={hx} y={18} textAnchor="middle" className="smap-cap">Exposed hosts</text>
        <text x={px} y={18} textAnchor="middle" className="smap-cap">Attack paths</text>
        {paths.map((p, pi) =>
          hostSet.map((h, hi) =>
            p.nodes.includes(h) ? (
              <path key={`${pi}-${hi}`} className="smap-edge" d={`M${hx + hw / 2},${hostY(hi)} C${(hx + px) / 2},${hostY(hi)} ${(hx + px) / 2},${pathY(pi)} ${px - pw / 2},${pathY(pi)}`} stroke={sevVar(p.severity)} />
            ) : null
          )
        )}
        {hostSet.map((h, hi) => (
          <g key={h} className="smap-node" onClick={() => props.onEntity("host", h, hostSet)}>
            <rect x={hx - hw / 2} y={hostY(hi) - 15} width={hw} height={30} rx={7} className="smap-host" />
            <text x={hx} y={hostY(hi) + 4} textAnchor="middle" className="smap-htext">{h.length > 26 ? h.slice(0, 25) + "…" : h}</text>
          </g>
        ))}
        {paths.map((p, pi) => {
          const on = hover === p.id;
          const bw = on ? Math.min(Math.max(pw, p.title.length * 6.4 + 28), 420) : pw;
          const label = on ? p.title : (p.title.length > 28 ? p.title.slice(0, 27) + "…" : p.title);
          return (
            <g key={p.id} className={`smap-node${on ? " on" : ""}`} onClick={() => props.onEntity("path", p.id, paths.map((x) => x.id))} onMouseEnter={() => setHover(p.id)} onMouseLeave={() => setHover((v) => (v === p.id ? null : v))}>
              <rect x={px - bw / 2} y={pathY(pi) - 15} width={bw} height={30} rx={7} className="smap-path" style={{ stroke: sevVar(p.severity) }} />
              <text x={px} y={pathY(pi) + 4} textAnchor="middle" className="smap-ptext" style={{ fill: sevVar(p.severity) }}>{label}</text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

// ---- AI assistant surfaces (M7) -------------------------------------------------
function renderMd(src: string, hosts?: string[]): string {
  const esc = (t: string) => t.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  const hostRe = hosts && hosts.length
    ? new RegExp("\\b(" + hosts.slice().filter(Boolean).sort((a, b) => b.length - a.length)
        .map((h) => h.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")\\b", "g")
    : null;
  const inline = (t: string) => {
    let h = esc(t)
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
      .replace(/(^|[^*])\*([^*]+)\*/g, "$1<em>$2</em>")
      .replace(/\b(CVE-\d{4}-\d{4,7})\b/g, '<a href="https://nvd.nist.gov/vuln/detail/$1" target="_blank" rel="noreferrer" class="md-link">$1</a>');
    if (hostRe) h = h.replace(hostRe, (m) => `<a href="#" data-host="${m}" class="md-link md-host">${m}</a>`);
    return h;
  };
  const lines = src.replace(/\r\n/g, "\n").split("\n");
  const out: string[] = [];
  let para: string[] = [];
  const flush = () => { if (para.length) { out.push(`<p>${inline(para.join(" "))}</p>`); para = []; } };
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (/^```/.test(line)) {
      flush(); const buf: string[] = []; i++;
      while (i < lines.length && !/^```/.test(lines[i])) { buf.push(esc(lines[i])); i++; }
      i++; out.push(`<pre class="md-code">${buf.join("\n")}</pre>`); continue;
    }
    const h = line.match(/^(#{1,4})\s+(.*)$/);
    if (h) { flush(); const n = Math.min(h[1].length + 2, 6); out.push(`<h${n} class="md-h">${inline(h[2])}</h${n}>`); i++; continue; }
    if (/^\s*([-*])\s+/.test(line)) {
      flush(); const items: string[] = [];
      while (i < lines.length && /^\s*([-*])\s+/.test(lines[i])) {
        const indent = (lines[i].match(/^(\s*)/)?.[1].length ?? 0);
        items.push(`<li class="${indent >= 2 ? "md-sub" : ""}">${inline(lines[i].replace(/^\s*([-*])\s+/, ""))}</li>`); i++;
      }
      out.push(`<ul class="md-ul">${items.join("")}</ul>`); continue;
    }
    if (/^\s*\d+\.\s+/.test(line)) {
      flush(); const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) { items.push(`<li>${inline(lines[i].replace(/^\s*\d+\.\s+/, ""))}</li>`); i++; }
      out.push(`<ol class="md-ol">${items.join("")}</ol>`); continue;
    }
    if (/^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(line)) { flush(); out.push('<hr class="md-hr"/>'); i++; continue; }
    if (/^\s*$/.test(line)) { flush(); i++; continue; }
    para.push(line); i++;
  }
  flush();
  return out.join("");
}

function Md({ text, hosts, onHost }: { text: string; hosts?: string[]; onHost?: (h: string) => void }) {
  // renderMd escapes every text run (esc) before adding its own tags, and the only attributes it writes are
  // regex-matched CVE ids and hosts from the scan's own list; the CSP blocks inline script besides
  return ( // nosemgrep: asm-no-dangerously-set-inner-html
    <div
      className="ai-output md"
      onClick={(e) => {
        const el = (e.target as HTMLElement).closest?.("[data-host]") as HTMLElement | null;
        if (el && onHost) { e.preventDefault(); onHost(el.getAttribute("data-host")!); }
      }}
      onKeyDown={(e) => {
        if (e.key !== "Enter") return;
        const el = (e.target as HTMLElement).closest?.("[data-host]") as HTMLElement | null;
        if (el && onHost) { e.preventDefault(); onHost(el.getAttribute("data-host")!); }
      }}
      dangerouslySetInnerHTML={{ __html: renderMd(text, hosts) }}
    />
  );
}

function AiExportCard(props: { scanId: string }) {
  const [fmt, setFmt] = useState<"md" | "json">("md");
  const [detail, setDetail] = useState<"full" | "core">("full");
  const [redact, setRedact] = useState(false);
  const [preamble, setPreamble] = useState(true);
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<string | null>(null);
  const toast = useToast();
  const url = () => `/api/scans/${props.scanId}/ai-export?format=${fmt}&detail=${detail}&redact=${redact ? 1 : 0}&preamble=${preamble ? 1 : 0}`;
  const load = () => api<{ content: string; bytes: number }>(url());
  const copy = async () => {
    setBusy(true);
    try {
      const r = await load();
      await navigator.clipboard.writeText(r.content);
      setPreview(r.content);
      toast(`Copied to clipboard (${Math.max(1, Math.round(r.bytes / 1024))} KB)`, "good");
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't copy — select and copy the preview instead", "bad");
      try { setPreview((await load()).content); } catch { /* ignore */ }
    } finally { setBusy(false); }
  };
  const doPreview = async () => {
    setBusy(true);
    try { setPreview((await load()).content); }
    catch (e) { toast(e instanceof ApiError ? e.message : "Couldn't load", "bad"); }
    finally { setBusy(false); }
  };
  return (
    <Card title={<span className="inline"><AiMark /> Copy for AI</span>}>
      <p className="muted small">
        A structured export of this scan for another AI platform to correlate and enrich. <strong>Full</strong> hands over
        the observed signals — assets, DNS, TLS, technologies, open ports, every finding with its id and evidence, and
        pre-computed infrastructure correlations — so the model can form its own assumptions. <strong>Core</strong> is the
        verdict-and-summary digest only. It is copied to your clipboard; nothing is sent anywhere.
      </p>
      <div className="toolbar wrap" style={{ gap: 10 }}>
        <span className="seg">
          <button className={fmt === "md" ? "on" : ""} onClick={() => setFmt("md")}>Markdown</button>
          <button className={fmt === "json" ? "on" : ""} onClick={() => setFmt("json")}>JSON</button>
        </span>
        <span className="seg">
          <button className={detail === "full" ? "on" : ""} onClick={() => setDetail("full")}>Full data</button>
          <button className={detail === "core" ? "on" : ""} onClick={() => setDetail("core")}>Core</button>
        </span>
        <label className="check small"><input type="checkbox" checked={redact} onChange={(e) => setRedact(e.target.checked)} /> Redact hosts / IPs</label>
        <label className="check small"><input type="checkbox" checked={preamble} onChange={(e) => setPreamble(e.target.checked)} /> Include prompt preamble</label>
        <span className="spacer" />
        <Button small kind="ghost" onClick={doPreview} disabled={busy}>Preview</Button>
        <Button small kind="primary" onClick={copy} disabled={busy}>{busy ? "…" : "Copy"}</Button>
      </div>
      {preview !== null && <textarea className="ai-export-preview mono" readOnly value={preview} rows={14} aria-label="Export preview" />}
    </Card>
  );
}

function AiScanTab(props: { scanId: string; go: (l: NavLink) => void }) {
  return (
    <div className="stack">
      <AiReportCard scanId={props.scanId} go={props.go} />
      <AiExportCard scanId={props.scanId} />
      <Card title={<span className="inline"><AiMark /> Triage hints</span>}>
        <p className="muted small">Per-host AI suggestions for untriaged assets live on the Triage tab, right next to each host.</p>
        <Button small kind="ghost" onClick={() => props.go({ tab: "triage", filter: {} })}>Open Triage →</Button>
      </Card>
    </div>
  );
}

function AiOverviewTeaser(props: { scanId: string; go: (l: NavLink) => void }) {
  const [out, setOut] = useState<AiOutput[] | null>(null);
  useEffect(() => {
    api<{ outputs: AiOutput[] }>(`/api/scans/${props.scanId}/ai`).then((r) => setOut(r.outputs)).catch(() => setOut([]));
  }, [props.scanId]);
  if (out === null) return null;
  const nar = out.find((o) => o.feature === "board_narrative");
  const teaser = nar ? nar.content.replace(/\s+/g, " ").trim().slice(0, 260) : "";
  return (
    <div className="ai-teaser">
      <div className="ai-teaser-head"><AiMark advisory /> <strong>AI summary</strong></div>
      {nar ? (
        <>
          <p className="muted small ai-teaser-body">{teaser}{nar.content.length > 260 ? "…" : ""}</p>
          <Button small kind="ghost" onClick={() => props.go({ tab: "ai", filter: {} })}>Read full summary →</Button>
        </>
      ) : (
        <>
          <p className="muted small">Draft a board summary and technical appendix from this scan with your local model — nothing leaves your machine.</p>
          <Button small kind="ghost" onClick={() => props.go({ tab: "ai", filter: {} })}>Generate AI summary →</Button>
        </>
      )}
    </div>
  );
}

function AiReportCard(props: { scanId: string; go?: (l: NavLink) => void }) {
  const [outputs, setOutputs] = useState<AiOutput[] | null>(null);
  const [busy, setBusy] = useState<string>("");
  const assetList = useScan(props.scanId, "/assets", pickAssets, NONE).data;
  const hosts = useMemo(() => (assetList ?? []).map((a) => a.host), [assetList]);
  const toast = useToast();
  const load = useCallback(() => {
    api<{ outputs: AiOutput[] }>(`/api/scans/${props.scanId}/ai`).then((r) => setOutputs(r.outputs)).catch(() => setOutputs([]));
  }, [props.scanId]);
  useEffect(() => { load(); }, [load]);
  const byFeature = (f: string) => outputs?.find((o) => o.feature === f);
  const gen = async (f: string) => {
    setBusy(f);
    try {
      await api(`/api/scans/${props.scanId}/ai/${f}`, { method: "POST", json: {} });
      toast("Generated", "good");
      load();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Generation failed", "bad");
    } finally {
      setBusy("");
    }
  };
  const approve = async (f: string, v: boolean) => {
    try {
      await api(`/api/scans/${props.scanId}/ai/${f}/approve`, { method: "PUT", json: { approved: v } });
      load();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Could not update approval", "bad");
    }
  };
  if (!outputs) return null;
  return (
    <Card title={<span className="inline"><AiMark advisory /> AI-assisted summary <span className="muted small">(local model)</span></span>}>
      <p className="muted small">
        Draft a board summary or a technical appendix from this scan's data using your local model
        (set one up in Settings → AI models). The model only reads the data — nothing is sent to a cloud service.
        Approve the board narrative to include it in the master report; the appendix stays here.
      </p>
      {(["board_narrative", "appendix"] as const).map((f) => {
        const o = byFeature(f);
        const label = f === "board_narrative" ? "Board narrative" : "Technical appendix";
        return (
          <div key={f} className="stack ai-feature">
            <div className="toolbar" style={{ justifyContent: "space-between" }}>
              <strong>{label}</strong>
              <span className="inline">
                <Button small kind="ghost" onClick={() => gen(f)} disabled={busy === f}>
                  {busy === f ? "Generating…" : o ? "Regenerate" : "Generate"}
                </Button>
                {o && f === "board_narrative" && (
                  <Button small kind={o.approved ? "primary" : "ghost"} onClick={() => approve(f, !o.approved)}>
                    {o.approved ? "Approved for report ✓" : "Approve for report"}
                  </Button>
                )}
              </span>
            </div>
            {o && <Md text={o.content} hosts={hosts} onHost={(h) => props.go?.({ tab: "findings", filter: { q: h } })} />}
          </div>
        );
      })}
    </Card>
  );
}

function AiTriageHints(props: {
  hint: AiOutput | null | undefined;
  busy: boolean;
  decisions: Record<string, string>;
  onGenerate: () => void;
  onAccept: (host: string, decision: string) => void;
}) {
  const { hint, busy, decisions } = props;
  const rows = hint ? parseTriageHints(hint.content) : [];
  return (
    <Card
      title={<span className="inline"><AiMark advisory /> AI triage hints <span className="muted small">(local model)</span></span>}
      actions={<Button small kind="ghost" onClick={props.onGenerate} disabled={busy}>{busy ? "Generating…" : hint ? "Regenerate" : "Suggest with AI"}</Button>}
    >
      <p className="muted small">
        Your local model's best guess for each unknown host — advisory only, you decide. Accept applies it to that host; the same hint also appears beside the host below.
      </p>
      {hint === undefined ? null : !hint ? (
        <Empty>No AI hints yet — click “Suggest with AI”. Set up a model in Settings → AI models.</Empty>
      ) : rows.length === 0 ? (
        <Md text={hint.content} />
      ) : (
        <table className="data ai-hints">
          <thead><tr><th>Host</th><th>Suggestion</th><th>Why</th><th aria-label="actions"></th></tr></thead>
          <tbody>
            {rows.map((r, i) => {
              const known = !!decisions[r.suggestion];
              return (
                <tr key={i}>
                  <td className="mono">{r.host}</td>
                  <td><span className="sg-dot sg-ai" aria-hidden="true" /> {decisions[r.suggestion] ?? r.suggestion}</td>
                  <td className="muted small">{r.reason}</td>
                  <td>{known && <button className="linklike small" onClick={() => props.onAccept(r.host, r.suggestion)}>Accept</button>}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </Card>
  );
}
