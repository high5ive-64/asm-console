// Helpers, chips and types used by more than one Results tab or panel. Tabs never import each other;
// what two of them need lives here.
import { useCallback, useEffect, useState } from "react";
import { api, capabilities, scanFileUrl, AttackPathsResponse, Asset, Changes, EmailPostureResponse, Finding, FindingsResponse, HostEvidence, NavLink, TriageHost } from "../../api";
import { notCheckedText } from "../../briefing";
import { useScan } from "../../scanData";
import { SEVS, hostsOf } from "../../transforms";
import { Button, Card, Chip, LoadError, Tone } from "../../components/ui";
// the open view of a scan (tab, filters, Overview section) lives in ../../viewState so the sidebar can use it too
import { pushView } from "../../viewState";
export { OV_SECTIONS, SectionsCtx, backToList, everyFinding, leaveList, listPlace, pushView, readView, setResultsOpen, tabLabel, useResultsOpen, useViewParams, viewUrl } from "../../viewState";
export type { OvSec, View } from "../../viewState";

export const SEV_TONE: Record<string, Tone> = { critical: "bad", high: "bad", medium: "warn", low: "info", info: "muted" };

// one severity order, owned by transforms.ts (#113)
export { SEVS };

export const AREA_LABEL: Record<string, string> = {
  exposure: "Exposure",
  web: "Web",
  tls: "TLS",
  email: "Email",
  brand: "Brand",
  people: "People",
  vulns: "Vulnerabilities",
  surface: "Unknown assets",
  intel: "Threat intel",
  dns: "DNS",
};

export const STATUS_LABEL: Record<string, string> = { observation: "Observation", verified: "Verified", false_positive: "False positive", resolved: "Resolved" };

/** False positives and resolved findings: still listed, but out of counts, charts and the open filter. */
export const isClosed = (f: Finding) => f.status === "false_positive" || f.status === "resolved";

// shared scan resources (scanData.ts): one cached request each, read by every tab and drawer
export const NONE: never[] = [];

export const pickTriage = (r: { hosts: TriageHost[] }) => r.hosts;
export const pickAssets = (r: { assets: Asset[] }) => r.assets;

export const pickFindings = (r: FindingsResponse) => r.findings;

export const pickIssues = (r: FindingsResponse) => r.issues ?? NONE;

export const pickPaths = (r: AttackPathsResponse) => r.paths;

export const pickSeries = (r: { series: SeriesPoint[] }) => r.series;

// run-folder file URLs come from the data source (null where it can't serve files, e.g. a snapshot)
export const fileUrl = (scanId: string, path: string, download = false) => scanFileUrl(scanId, path, download) ?? undefined;

export type EntityKind = "finding" | "host" | "path" | "more" | "tech" | "port" | "exposed" | "step" | "rating" | "brief" | "class" | "tactic" | "technique" | "vconf";

export interface Entity { kind: EntityKind; id: string; sibs?: string[] }

export type OpenEntity = (kind: EntityKind, id: string | number, sibs?: (string | number)[]) => void;

// internet-exposed port → service name, and which ports are high-risk to expose
export const PORT_SVC: Record<number, string> = {
  21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC",
  139: "NetBIOS", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP", 636: "LDAPS",
  993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle", 2049: "NFS", 3306: "MySQL", 3389: "RDP",
  5432: "Postgres", 5900: "VNC", 5984: "CouchDB", 6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt",
  9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
};

export const RISKY_PORTS = new Set([21, 22, 23, 25, 110, 111, 135, 139, 143, 389, 445, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 5984, 6379, 9200, 11211, 27017]);

type PortRow = { port: number; service: string; count: number; risky: boolean; web: boolean; hosts: string[] };

export function portGroups(assets: Asset[]): PortRow[] {
  const byPort = new Map<number, Set<string>>();
  for (const a of assets) for (const p of a.ports) (byPort.get(p) ?? byPort.set(p, new Set()).get(p)!).add(a.host);
  return [...byPort.entries()]
    .map(([port, hosts]) => ({ port, service: PORT_SVC[port] ?? "", count: hosts.size, risky: RISKY_PORTS.has(port), web: port === 80 || port === 443, hosts: [...hosts] }))
    .sort((a, b) => Number(b.risky) - Number(a.risky) || b.count - a.count);
}

// parse a trailing dotted version out of a tech string ("jQuery Migrate 3.0.1" -> "3.0.1"); null when
// the passive fingerprint carried no version
export function parseVer(ts: string): string | null {
  const m = ts.match(/\s(v?\d+(?:\.\d+)+[a-z0-9.-]*)\s*$/i);
  return m ? m[1].replace(/^v/i, "") : null;
}

// worst finding severity present on a host (from its severity counts), "" if clean
export function hostSeverity(a: Asset): string {
  for (const s of SEVS) if (((a.findings as Record<string, number>)[s] ?? 0) > 0) return s;
  return "";
}

/** Display names for the server's finding tags (the filter a dashboard link applies). */
export const TAG_LABEL: Record<string, string> = {
  takeover: "Possible takeover", risky_service: "Risky services", kev: "On CISA KEV", likely_exploited: "Likely exploited",
  leak: "Leaks", attacker_list: "On a published attacker list", admin_page: "Admin pages reachable from the internet", js_key: "Keys in public web code", cert_expired: "Expired certificates", cert_expiring: "Expiring certificates", cert_expiry: "Certificates expired or expiring",
  always_critical: "Always scored critical", domain_expired: "Expired domain registrations", domain_expiring: "Domain registrations expiring",
  spf_broken: "SPF over the lookup limit", dmarc_weak: "No DMARC reject", live_lookalike: "Live lookalikes",
  lookalike_mx: "Lookalikes worth watching", zap_high: "ZAP high-risk", zap_medium: "ZAP medium", netblock_own: "Org-owned netblocks",
  regression: "Regressions",
};

export const REGRESSION_TIP = "Resolved in an earlier scan and found again";

/** The CVE a single-CVE finding is about (KEV / EPSS hits); null for findings listing several or none. */

/** A tab's own filter, kept in the URL (replaceState: typing doesn't add history entries) so a reload keeps it. */
export function useUrlFilter(key: string, init: string): [string, (v: string) => void] {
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

export const VCONF_SUB: Record<string, string> = { confirmed: "version in affected range — act now", probable: "version fingerprinted — verify the build", unconfirmed: "no version — fingerprint first" };

export const VCONF_LABEL: Record<string, string> = { confirmed: "Confirmed", probable: "Probable", unconfirmed: "Unconfirmed" };

const VCONF_TONE: Record<string, Tone> = { confirmed: "bad", probable: "warn", unconfirmed: "muted" };

/** How sure the app is. cve: red for confirmed, since a confirmed version match is what to act on; a confirmed fact of another kind may be minor. */
export function ConfBadge({ c, why, cve = true }: { c: string | null; why?: string; cve?: boolean }) {
  const tone: Tone = !c ? "muted" : cve ? VCONF_TONE[c] ?? "muted" : c === "unconfirmed" ? "muted" : "info";
  return <Chip tone={tone} strong={!cve && c === "confirmed"} className="nowrap" title={why}>{c ? VCONF_LABEL[c] ?? c : "Not rated"}</Chip>;
}

/** The facts a finding carries as fields: on CISA KEV, its EPSS score, and how sure the version match is. */
export const CRIT_LABEL: Record<string, string> = { crown_jewel: "Crown jewel", standard: "Standard", low: "Low" };

/** A risk band's tone: critical is the only strong one. */
export const RISK_TONE: Record<string, Tone> = { critical: "bad", high: "bad", medium: "warn", low: "muted" };

/** A risk score as a label, `prefix` before it ("risk 75 · critical"); the reasons are its tooltip. */
export function RiskChip({ score, band, reasons, prefix = "risk " }: { score?: number; band?: string; reasons?: string[]; prefix?: string }) {
  if (score == null || !band) return null;
  return <Chip tone={RISK_TONE[band] ?? "muted"} strong={band === "critical"} className="nowrap" title={reasons && reasons.length ? `Why: ${reasons.join(", ")}` : undefined}>{prefix}{score} · {band}</Chip>;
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

export function agePhrase(iso: string | null | undefined): string {
  const a = ageLabel(iso);
  return !a ? "\u2014" : a === "today" ? "today" : `${a} ago`;
}

/** "2 of 3 hosts resolved" on an open finding that covers several hosts (#139); the rest are named on hover. */
export function HostProgress(props: { f: Finding }) {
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

export function FactChips(props: { f: Finding }) {
  const { f } = props;
  if (!f.kev && f.epss == null && f.cvss == null && !f.confidence?.level && !f.exploit && !f.regression) return null;
  return (
    <span className="inline wrap" style={{ gap: 4, marginTop: 2 }}>
      {!!f.regression && <span className="exposed-flag" title={REGRESSION_TIP}>Regression</span>}
      {f.exploit === "act_now" && <span className="exposed-flag" title="On KEV or high EPSS and high severity — prioritise">Act now</span>}
      {f.exploit === "verify" && <span className="chip sev-medium" title="Exploited or likely, but lower severity — verify">Verify</span>}
      {f.kev && <span className="exposed-flag">CISA KEV</span>}
      {f.cvss != null && <span className="chip" title="NVD CVSS base score">CVSS {f.cvss.toFixed(1)}</span>}
      {f.epss != null && <span className="chip" title="FIRST EPSS: probability of exploitation in the next 30 days">EPSS {Math.round(f.epss * 100)}%</span>}
      {f.confidence?.level && <ConfBadge c={f.confidence.level} why={f.confidence.why} cve={f.area === "vulns"} />}
    </span>
  );
}

/** An optional card's data: null while loading, plus the load error and a retry (#107). */
export function useCardData<T>(url: string): { data: T | null; err: unknown; retry: () => void } {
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
export function CardLoadError(props: { title: string; what: string; err: unknown; retry: () => void }) {
  return (
    <Card title={props.title}>
      <LoadError compact what={props.what} error={props.err} onRetry={props.retry} />
    </Card>
  );
}

/** How many earlier findings this scan could not check, with a link to the list on Changes; nothing when there are none (#517). */
export function NotCheckedNote({ scanId, go }: { scanId: string; go: (l: NavLink) => void }) {
  const { data, error, reload } = useScan<Changes>(scanId, "/changes");
  if (error) return <LoadError compact what="what this scan didn't check" error={error} onRetry={reload} />;
  const n = data?.findings?.not_checked?.length ?? 0;
  if (!n) return null;
  return (
    <div className="covgap">
      {notCheckedText(n)}{" "}
      <button type="button" className="linklike" onClick={() => go({ tab: "changes", filter: { show: "not_checked" } })}>See which, and why</button>
    </div>
  );
}

export function EmailPostureCard({ scanId, go }: { scanId: string; go: (l: NavLink) => void }) {
  const { data, err, retry } = useCardData<EmailPostureResponse>(`/api/scans/${scanId}/email-posture`);
  if (err) return <CardLoadError title="Email security posture" what="the email posture" err={err} retry={retry} />;
  if (!data) return null;
  if (data.count === 0) {
    return (
      <Card title="Email security posture">
        <p className="muted small mt-0">No email-authentication data was collected in this scan.</p>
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
      <p className="muted small mt-0">Per-domain spoofing defences — ✓ configured, ✗ missing; the DMARC columns show the policy.</p>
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

export type SeriesPoint = { id: string; finished_at: string | null; high_critical: number; medium: number; low: number; hosts_in_scope: number; rag: string; severity?: Record<string, number> };

/** A long list rendered `step` rows at a time, with "Show more (N left)" instead of a silent cut-off (#108). */
export function Capped<T>({ items, step, children }: { items: T[]; step: number; children: (shown: T[]) => React.ReactNode }) {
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

export const CAT_LABEL: Record<string, string> = {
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

export function Evidence(props: { scanId: string; f: Finding }) {
  const { f } = props;
  if (f.source_tool === "zap" && capabilities().files) return <a href={fileUrl(props.scanId, "zap/zap-estate.html", true)}>ZAP report</a>;
  if (f.source_tool.startsWith("bbot")) return <span>{f.evidence_ref ?? "BBOT output"}</span>;
  return <span>{f.evidence_ref ?? ""}</span>;
}

/** An onSave that answers false wasn't saved: the box goes back to the note that still stands. */
export function NoteBox(props: { initial: string; placeholder: string; onSave: (n: string) => unknown; compact?: boolean }) {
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
      onBlur={async () => { if (v !== props.initial && (await props.onSave(v)) === false) setV(props.initial); }}
      onKeyDown={(e) => e.key === "Enter" && (e.target as HTMLInputElement).blur()}
    />
  );
}

// ---- triage ---------------------------------------------------------------------------------

export function parseTriageHints(content: string): { host: string; suggestion: string; reason: string }[] {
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
export function EntityChip({ kind, value, sev, vendor, risky, onEntity, mono }: { kind: "tech" | "port"; value: string | number; sev?: string; vendor?: boolean; risky?: boolean; onEntity?: OpenEntity; mono?: boolean }) {
  const cls = `chip chip-sm${mono ? " mono" : ""}${sevToneClass(sev ?? (risky ? "high" : undefined))}`;
  const title = sev ? `Worst open finding about it: ${sev}${vendor ? " (vendor match)" : ""}` : risky ? "A risky service to have open" : undefined;
  return onEntity
    ? <button type="button" className={cls + " chip-link"} title={title ?? (kind === "tech" ? `See hosts running ${value}` : `See hosts with ${value} open`)} onClick={() => onEntity(kind, value)}>{value}</button>
    : <span className={cls} title={title}>{value}</span>;
}

/** An asset's status, shown the same way in Inventory as it is set in Host decisions: in the CMDB, a triage
 *  status, or needing review (with the evidence-based suggestion, if there is one). */
export function AssetStatus({ inCmdb, status, suggestion, labels }: {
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
export function TlsChip({ expiry, flags }: { expiry: string | null | undefined; flags: string[] }) {
  if (!expiry && !flags.length) return null;
  const days = expiry ? Math.floor((new Date(expiry).getTime() - Date.now()) / 86400000) : NaN;
  const expired = flags.includes("expired") || days < 0;
  const other = flags.filter((f) => f !== "expired").map((f) => f.replace("_", "-"));
  const label = expired ? "expired" : other.length ? other[0] : isNaN(days) ? "certificate" : `${days} d left`;
  const tone = expired ? "bad" : other.length || days < 30 ? "warn" : "muted";
  return <span className={`chip chip-sm tone-${tone}`} title={[expiry && `Certificate expires ${expiry}`, ...flags].filter(Boolean).join(" · ")}>{label}</span>;
}

/** Where a host is served from: third-party hosting, CDN / WAF, or the cloud provider. */
export function HostingChips({ a }: { a: Asset }) {
  const edge = a.cdn ? (a.edge?.waf ? `WAF ${a.edge.waf}` : a.edge?.cdn ? `CDN ${a.edge.cdn}` : "CDN") : a.edge?.cloud ?? null;
  return (
    <>
      {a.third_party && <span className="chip chip-sm tone-muted" title="Hosted by a third party">3rd party</span>}
      {edge && <span className="chip chip-sm tone-muted">{edge}</span>}
    </>
  );
}

/** A table row's click opens what its .row-open button opens, leaving the row's own links and controls (and text being
 *  selected) alone. The button is what the keyboard and screen readers use, and where focus returns. */
export function clickRow(e: React.MouseEvent<HTMLTableRowElement>) {
  if ((e.target as Element).closest("a, button, input, select, label") || window.getSelection()?.toString()) return;
  const b = e.currentTarget.querySelector<HTMLButtonElement>(".row-open");
  b?.focus();
  b?.click();
}

/** The scan evidence about one host. Host decisions' Evidence and the host drawer both render this, from the
 *  same API payload, so the two can't disagree (#99). */
export function HostEvidencePanel({ d, risky, onEntity }: { d: HostEvidence; risky?: number[]; onEntity?: OpenEntity }) {
  const Row = ({ label, children }: { label: string; children: React.ReactNode }) => (
    <div className="td-row"><span className="td-k">{label}</span><span className="td-v">{children}</span></div>
  );
  const empty = d.ips.length === 0 && d.cname.length === 0 && !d.web_url && d.findings.length === 0 && d.tech.length === 0;
  const toned = Object.keys(d.tech_severity ?? {}).length + Object.keys(d.port_severity ?? {}).length > 0;
  return (
    <div className="triage-detail">
      {d.ips.length > 0 && <Row label="Resolves to"><span className="xlinks">{d.ips.map((ip) => <button key={ip} type="button" className="linklike mono" title="Show this address" onClick={() => pushView({ tab: "ips", filter: { q: ip } })}>{ip}</button>)}</span></Row>}
      {d.cname.length > 0 && <Row label="CNAME">{d.cname.join(", ")}</Row>}
      {d.ptr.length > 0 && <Row label="Reverse DNS">{d.ptr.join(", ")}</Row>}
      {d.provider && <Row label="Hosting / edge">{d.provider}</Row>}
      {d.asn.length > 0 && <Row label="Netblock / ASN">{d.asn.join(" · ")}</Row>}
      {d.ports.length > 0 && (
        <Row label="Open ports">
          <span className="xlinks">{d.ports.map((p) => <EntityChip key={p} kind="port" value={p} sev={d.port_severity?.[String(p)]} risky={risky?.includes(Number(p))} onEntity={onEntity} mono />)}</span>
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
                <Chip size="sm" tone={SEV_TONE[f.severity] ?? "muted"} className="sev-col">{f.severity}</Chip>{" "}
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

// Severity is the DOMINANT size dimension so a critical/high issue is always a big tile and the worst
// things read first; host count only breaks ties within a severity band (gentle log scaling).
export const SMAP_CAP = 14;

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

export function Md({ text, hosts, onHost }: { text: string; hosts?: string[]; onHost?: (h: string) => void }) {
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
