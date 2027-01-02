// The Overview tab: posture, worklist, surface map and the summary cards.
import { Fragment, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { AreaTrend, StackedBars, Radar, Heatmap, Gauge, Ring, SegBar, Sparkline } from "../../components/Charts";
import { navigate } from "../../router";
import { api, ApiError, AttackPathsResponse, Asset, Changes, EmailsResponse, EmailCheckResult, FindingsResponse, NewHost, SignInPage, Tenant, ThirdParty, Finding, Issue as ScanIssue, MitreCoverage, NavLink, Overview, ResultsTab, AgentsResponse, Schedule } from "../../api";
import { gap, RATING_WORD, verdict } from "../../briefing";
import { landOn } from "../../landing";
import { useScan } from "../../scanData";
import { AssetClass, CLASS_LABEL, inClass, rankIssues, tilesOf, worstFirst, findingsNetChange, hostsChange, earlierRating, TileChange } from "../../transforms";
import { Chip, Button, Card, ConfirmButton, Empty, fmtDate, LoadError, useToast, useTwoClick } from "../../components/ui";
import { ValidUntilEdit } from "../../components/ValidUntilEdit";
import { BROKE_OFF, NO_RESULT, stageInfo, useStages } from "../../stages";
import { SCHEDULE_END_DATE_RULE, scheduleBlockText } from "../../scheduleText";
import { AiOverviewTeaser } from "./AiCards";
import { Briefing, WorkRow, WorkRows } from "./Briefing";
import { ExposedServices } from "./EntityDrawer";
import { FindingRows, openFindings } from "./OverviewDrawers";
import { SurfaceMap } from "./SurfaceMap";
import { usePrefs } from "../../designs";
import { everyFinding, AREA_LABEL, CardLoadError, ConfBadge, EmailPostureCard, NONE, NotCheckedNote, OV_SECTIONS, OpenEntity, OvSec, SEVS, SectionsCtx, SeriesPoint, VCONF_LABEL, VCONF_SUB, isClosed, pickAssets, pickFindings, pickSeries, pushView, readView, useCardData, useUrlFilter } from "./shared";

// colour an at-a-glance tile when its number is worth noticing — red for exposure/exploitation, amber
// for hygiene gaps, blue for the agent surface; plain when zero or neutral
const TILE_BAD = new Set(["takeover_risks", "risky_services", "high_findings", "kev_cves"]);

const TILE_WARN = new Set(["unknown_hosts", "medium_findings", "expiring_certs", "dmarc_missing", "lookalikes_with_mail", "likely_exploited", "open_ports"]);

const TILE_INFO = new Set(["agent_surface"]);

// the severity ring's segments, worst first, with the token each is drawn in (#179)
const SEV_RING: [string, string, string][] = [["critical", "var(--bad)", "critical"], ["high", "var(--high)", "high"], ["medium", "var(--warn)", "medium"], ["low", "var(--info)", "low"], ["info", "var(--neutral)", "info"]];

function tileTone(key: string, value: number): "" | "bad" | "warn" | "info" {
  if (value <= 0) return "";
  if (TILE_BAD.has(key)) return "bad";
  if (TILE_WARN.has(key)) return "warn";
  if (TILE_INFO.has(key)) return "info";
  return "";
}


function VulnMatrix(props: { m: Overview["vuln_matrix"]; findings: Finding[] | null; onEntity: OpenEntity; go: (l: NavLink) => void }) {
  const vm = props.m, open = openFindings(props.findings);
  const cves = open.filter((f) => f.cves?.length).sort(worstFirst), vulns = open.filter((f) => f.area === "vulns").length;
  if (!vm) return null;
  const sevs = ["critical", "high", "medium", "low", "info"].filter((s) => vm.order.some((c) => (vm.matrix[c]?.[s] ?? 0) > 0));
  if (sevs.length === 0) return null;
  return (
    <Card title="CVE confidence">
      <p className="muted small mt-0">Version-based CVEs by how sure we are the host is actually affected — so the act-now cases don't drown in the maybes.</p>
      <table className="table compact vmx">
        <thead><tr><th>Confidence</th>{sevs.map((s) => <th key={s} className="vmx-sev">{s}</th>)}</tr></thead>
        <tbody>
          {vm.order.map((c) => {
            const rowTotal = sevs.reduce((n, s) => n + (vm.matrix[c]?.[s] ?? 0), 0);
            if (rowTotal === 0) return null;
            return (
              <tr key={c}>
                <td><button className="linklike vmx-row" onClick={() => props.onEntity("vconf", c)} title={`All ${VCONF_LABEL[c]} CVEs`}><ConfBadge c={c} /></button><div className="muted small">{VCONF_SUB[c]}</div></td>
                {sevs.map((s) => {
                  const n = vm.matrix[c]?.[s] ?? 0;
                  const act = c === "confirmed" && (s === "critical" || s === "high") && n > 0;
                  return (
                    <td key={s} className={"vmx-cell" + (act ? " vmx-act" : "")}>
                      {n > 0
                        ? <button className="linklike vmx-btn" onClick={() => props.onEntity("vconf", `${c}|${s}`)} title={`${VCONF_LABEL[c]} · ${s}: show the CVEs and hosts`}>{n}</button>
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
        <p className="small mt-8"><strong className="vconf-bad-text">{vm.act_now} confirmed vulnerable</strong> — patch or mitigate now. The rest need the running version verified before acting.</p>
      )}
      {cves.length > 0 && (
        <div className="card-part">
          <h3>Open findings that name a CVE ({cves.length})</h3>
          <p className="muted small mt-0">The table counts every finding with a confidence; this list only those that name a CVE, so the numbers can differ.</p>
          <FindingRows fs={cves} onEntity={props.onEntity} />
        </div>
      )}
      {vulns > 0 && <button type="button" className="linklike small mt-8" onClick={() => props.go({ tab: "findings", filter: { area: "vulns" } })}>{vulns === 1 ? "The vulnerability" : `All ${vulns} vulnerabilities`} in Findings →</button>}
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
        <p className="muted small mt-0">No AI-agent, MCP, model or digital-twin hosts on the external surface in this scan.</p>
      </Card>
    );
  }
  const tlsTone = (t: string): "good" | "warn" | "bad" | "muted" => (t === "none" ? "bad" : t === "weak" ? "warn" : t === "ok" ? "good" : "muted");
  return (
    <Card title={`Agent / NHI surface (${data.count})`} actions={<Button small kind="ghost" onClick={() => go({ tab: "assets", filter: { tag: "agent" } })}>View assets</Button>}>
      <p className="muted small mt-0">Non-human identities on the external surface — hosts whose names mark them as AI-agent, MCP, model or digital-twin infrastructure. Each is an identity to inventory and an endpoint to check for authentication, rate limits and tool scope.</p>
      <div className="table-wrap">
        <table className="table agent-table">
          <thead><tr><th>Host</th><th>Type</th><th>Reachable</th><th>TLS</th><th>Exposure</th></tr></thead>
          <tbody>
            {data.agents.map((a) => {
              const fcount = Object.values(a.findings).reduce((x, y) => x + y, 0);
              return (
                <tr key={a.host} className={fcount > 0 || a.tls === "none" ? "row-agent" : ""}>
                  <td><button type="button" className="chip mono chip-btn" onClick={() => onEntity("host", a.host)}>{a.host}</button></td>
                  <td>{a.kinds.map((k) => <Chip key={k} tone="warn">{k}</Chip>)}</td>
                  <td className="small">{a.is_live ? (a.http_status ? `yes (${a.http_status})` : "yes") : "no"}</td>
                  <td><Chip tone={tlsTone(a.tls)}>{a.tls}</Chip></td>
                  <td className="small">
                    {a.risky_ports.length > 0 && <span className="mono">{a.risky_ports.join(", ")} </span>}
                    {fcount > 0 ? <Chip tone="bad">{fcount} finding{fcount === 1 ? "" : "s"}</Chip> : (a.risky_ports.length === 0 && <span className="muted">clear</span>)}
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

export function ScheduleControl({ scanId, root }: { scanId: string; root: string }) {
  const [sched, setSched] = useState<Schedule | null>(null);
  const [open, setOpen] = useState(false);
  const runTwo = useTwoClick();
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
      <Button kind={sched ? "primary" : "secondary"} small onClick={() => { runTwo.disarm(); setOpen((o) => !o); }}>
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
              <button className={`sched-item${runTwo.armed ? " sched-danger" : ""}`} onClick={() => runTwo.press(runNow)}>
                {runTwo.armed ? "Click again: start a scan now, the schedule's scope plus your New hosts choices, no active stages" : "Run now"}
              </button>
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

const NEW_HOST_ROWS = 50;

/** Hosts this target's re-scans found, for a person to decide on (#297). Shown only when there are some. */
function NewHostsCard({ scanId }: { scanId: string }) {
  const { data, err, retry } = useCardData<{ hosts: NewHost[] }>(`/api/scans/${scanId}/new-hosts`);
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  if (err) return <CardLoadError title="New hosts" what="the new hosts" err={err} retry={retry} />;
  if (!data?.hosts.length) return null;
  const decide = async (host: string, decision: "included" | "excluded") => {
    setBusy(true);
    try {
      await api(`/api/scans/${scanId}/new-hosts`, { method: "POST", json: { host, decision } });
      toast(decision === "included" ? `${host} joins the next scheduled scan or re-run` : `${host} is left out from the next scheduled scan or re-run`, "good");
      retry();
    } catch (e) { toast(e instanceof ApiError ? e.message : "Couldn't save the decision", "bad"); }
    setBusy(false);
  };
  const waiting = data.hosts.filter((h) => !h.decision), decided = data.hosts.filter((h) => h.decision);
  const rows = (hosts: NewHost[]) => (
    <>
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Host</th><th>Found by</th><th>First seen</th><th>Decision</th></tr></thead>
          <tbody>
            {hosts.slice(0, NEW_HOST_ROWS).map((h) => (
              <tr key={h.host}>
                <td className="mono">{h.host}</td>
                <td className="small">{h.reasons.join(", ")}{h.grp === "third_party" && " (on someone else's servers, so only looked up in DNS)"}</td>
                <td className="small">{fmtDate(h.first_seen)}</td>
                <td>
                  <div className="inline">
                    {h.decision !== "included" && <Button small disabled={busy} onClick={() => decide(h.host, "included")}>Add to scans</Button>}
                    {h.decision !== "excluded" && <Button small disabled={busy} onClick={() => decide(h.host, "excluded")}>Leave out</Button>}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {hosts.length > NEW_HOST_ROWS && <p className="muted small">And {hosts.length - NEW_HOST_ROWS} more.</p>}
    </>
  );
  return (
    <Card title={`New hosts to decide on (${waiting.length})`}>
      <p className="muted small mt-0">
        Found under your approved domains since the scope was confirmed. Add a host only if it&apos;s yours and your authorisation covers it. Leaving one out also leaves out every name under it. Your choices apply from the next scheduled scan or re-run, and its run log says if a host couldn&apos;t be added. A scan already set up keeps its own scope, even if you resume it.
      </p>
      {waiting.length > 0 && rows(waiting)}
      {decided.length > 0 && <details className="gap-top"><summary>Already decided ({decided.length})</summary>{rows(decided)}</details>}
    </Card>
  );
}

const SIGN_IN_KIND = { remote: "VPN or remote access", form: "Password form", prompt: "Browser prompt", provider: "Identity provider" };
const SIGN_IN_ROWS = 50;

/** Hosts whose front page asks for a sign-in (#381). Shown only when there are some: a sign-in deeper in a site isn't seen. */
function SignInCard({ scanId, onEntity }: { scanId: string; onEntity: OpenEntity }) {
  const { data, err, retry } = useCardData<{ pages: SignInPage[] }>(`/api/scans/${scanId}/sign-in-pages`);
  if (err) return <CardLoadError title="Sign-in pages" what="the sign-in pages" err={err} retry={retry} />;
  if (!data?.pages.length) return null;
  const more = data.pages.length - SIGN_IN_ROWS;
  return (
    <Card title={`Sign-in pages (${data.pages.length})`}>
      <p className="muted small mt-0">
        Hosts whose front page asks people to sign in. Attackers try stolen passwords here first, so check that each one still needs to be public, has an owner and requires multi-factor sign-in. A scan can't tell whether it does, and lists only the hosts whose front page it fetched.
      </p>
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Host</th><th>Type</th><th>Product or provider</th><th>Second step</th></tr></thead>
          <tbody>
            {data.pages.slice(0, SIGN_IN_ROWS).map((p) => (
              <tr key={p.host}>
                <td><button type="button" className="chip mono chip-btn" onClick={() => onEntity("host", p.host)}>{p.host}</button></td>
                <td>{SIGN_IN_KIND[p.kind]}</td>
                <td>{p.name ?? "—"}</td>
                <td className="small">{p.second_step ? "Mentions a code or passkey" : "Can't tell"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {more > 0 && <p className="muted small">And {more} more.</p>}
    </Card>
  );
}

const THIRD_PARTY_USE: Record<ThirdParty["uses"][number]["kind"], string> = {
  script: "Runs code on your pages", form: "Receives form entries", dns: "Answers your DNS", mail_in: "Receives your email", mail_out: "Can send email as you",
  hosting: "Hosts your names", frame: "Embedded in your pages", redirect: "Visitors are sent there", style: "Styles or links on your pages",
};
const THIRD_PARTY_ROWS = 50;

/** The outside suppliers your sites and domains rely on (#392). Shown only when the scan saw some. */
function ThirdPartyCard({ scanId, onEntity }: { scanId: string; onEntity: OpenEntity }) {
  const { data, err, retry } = useCardData<{ parties: ThirdParty[] }>(`/api/scans/${scanId}/third-parties`);
  if (err) return <CardLoadError title="Third parties" what="the third parties" err={err} retry={retry} />;
  if (!data?.parties.length) return null;
  const more = data.parties.length - THIRD_PARTY_ROWS;
  return (
    <Card title={`Third parties (${data.parties.length})`}>
      <p className="muted small mt-0">
        Outside suppliers your sites and domains rely on, those that could do the most harm if they were taken over first. Check that you know each one and still use it. Only public DNS and the front pages the scan fetched are read, so suppliers used deeper in a site or by your staff aren't listed.
      </p>
      <div className="table-wrap">
        <table className="table">
          <thead><tr><th>Supplier</th><th>Used for</th><th>Hosts</th></tr></thead>
          <tbody>
            {data.parties.slice(0, THIRD_PARTY_ROWS).map((p) => (
              <tr key={p.domain}>
                <td className="mono">{p.domain}</td>
                <td className="small">{p.uses.map((u) => THIRD_PARTY_USE[u.kind]).join(", ")}</td>
                <td>
                  {p.hosts.map((h) => <button type="button" key={h} className="chip mono chip-btn" onClick={() => onEntity("host", h)}>{h}</button>)}
                  {p.hosts_total > p.hosts.length && <span className="muted small"> and {p.hosts_total - p.hosts.length} more</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {more > 0 && <p className="muted small">And {more} more.</p>}
    </Card>
  );
}

/** The Microsoft tenants the scan found (#323). Shown only when there is one: no answer doesn't mean no tenant. */
function TenantCard(props: { scanId: string }) {
  const { data, err, retry } = useCardData<{ tenants: Tenant[] }>(`/api/scans/${props.scanId}/tenants`);
  if (err) return <CardLoadError title="Microsoft tenant" what="the Microsoft tenant" err={err} retry={retry} />;
  if (!data?.tenants.length) return null;
  return (
    <Card title={data.tenants.length === 1 ? "Microsoft tenant" : `Microsoft tenants (${data.tenants.length})`}>
      <p className="muted small mt-0">
        The Entra ID (Azure AD) directory behind your domains, from public lookups. A partner or parent company may own it, so check before adding its domains to the scope.
      </p>
      {data.tenants.map((t) => (
        <dl key={t.id ?? t.names[0]} className="kv small gap-top">
          <dt>Tenant</dt><dd>{[t.brand, t.names.join(", ")].filter(Boolean).join(" · ") || "—"}</dd>
          {t.id && <><dt>Tenant ID</dt><dd className="mono">{t.id}</dd></>}
          {t.sign_in && <><dt>Sign-in</dt><dd>{t.sign_in === "Managed" ? "Managed by Microsoft" : "Federated"}{t.idp_host && <> · <span className="mono">{t.idp_host}</span></>}</dd></>}
          {(t.region || t.cloud) && <><dt>Region</dt><dd>{[t.region, t.cloud].filter(Boolean).join(" · ")}</dd></>}
          {t.signals.length > 0 && <><dt>Also seen</dt><dd>{t.signals.join(", ")}</dd></>}
          <dt>Domains</dt><dd>{t.domains} besides its onmicrosoft.com names, {t.not_in_scope_total} not in this scan's scope</dd>
          {t.not_in_scope.length > 0 && <><dt>Not in scope</dt><dd className="mono">{t.not_in_scope.join(", ")}{t.not_in_scope_total > t.not_in_scope.length ? `, and ${t.not_in_scope_total - t.not_in_scope.length} more` : ""}</dd></>}
        </dl>
      ))}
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
        <p className="muted small mt-0">No email addresses were extracted from pages, DNS or certificates in this scan.</p>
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
      <p className="muted small mt-0">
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
                ? <Chip tone="bad" title={r.breaches.join(", ")}>{r.breaches.length} breach{r.breaches.length === 1 ? "" : "es"}: {r.breaches.slice(0, 3).join(", ")}{r.breaches.length > 3 ? "…" : ""}</Chip>
                : r.ok ? <Chip>not found</Chip> : <span className="muted small">check failed</span>)}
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

function trendOf(series: SeriesPoint[]) {
  const points = series.map((s) => ({ label: s.finished_at ? fmtDate(s.finished_at) : "—", value: s.high_critical + s.medium + s.low }));
  const latest = points[points.length - 1]?.value ?? 0, diff = latest - (points[0]?.value ?? 0);
  return { points, latest, diff, text: diff === 0 ? "no change" : `${Math.abs(diff).toLocaleString()} ${diff > 0 ? "more" : "fewer"} than ${points[0].label}` };
}

function TrendCard({ series }: { series: SeriesPoint[] | null }) {
  if (!series) return null;
  const { points, latest, diff, text } = trendOf(series);
  return (
    <Card title="Findings — trend" className="gpanel-card">
      {points.length < 2 ? (
        <Empty>Only one scan so far — run another to chart the trend.</Empty>
      ) : (
        <div className="trendwrap">
          <div className="trend-head">
            <span className="trend-now">{latest.toLocaleString()}</span>
            <span className={`trend-delta ${diff > 0 ? "worse" : diff < 0 ? "better" : ""}`}>
              {diff !== 0 && <span aria-hidden="true">{diff > 0 ? "▲" : "▼"} </span>}{text}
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

type Src = { short: string; name: string; ok: boolean; why?: string | null; active?: boolean; detail?: string };

/** The coverage card's sources, as the server derived them from the stage registry (it always sends them). */
function sourcesOf(o: Overview): { passive: Src[]; active: Src[] } {
  const all = (o.sources ?? []) as Src[];
  return { passive: all.filter((x) => !x.active), active: all.filter((x) => x.active) };
}

/** What the scan collected and what it couldn't, in one card. `note`: also count the findings it didn't check, where the briefing isn't on the page to say so. */
function CoverageCard({ o, assets, scanId, go, note }: { o: Overview; assets: Asset[] | null; scanId: string; go: (l: NavLink) => void; note: boolean }) {
  const stages = useStages()?.stages;   // each stage's own description says what it would have looked for
  const { passive, active } = sourcesOf(o);
  const ok = passive.filter((x) => x.ok).length;
  const pct = passive.length ? Math.round((ok / passive.length) * 100) : 0;
  const failed = o.failed_stages ?? [], missed = o.not_collected ?? [], off = o.didnt_run ?? [];
  const live = (assets ?? []).filter((a) => a.is_live);
  const list = (srcs: Src[]) => (
    <ul className="cov">
      {srcs.map((x) => (
        <li key={x.short} className="src" title={x.detail ?? x.name}>
          <span className={`chip-ico${x.ok ? "" : " off"}`}>{x.short}</span>
          <span>{x.name}{x.why || x.active ? <span className="muted small"> — {x.why ?? "active, opt-in"}</span> : null}
            {!x.ok && x.detail && <span className="muted small src-detail">{x.detail}</span>}</span>
        </li>
      ))}
    </ul>
  );
  return (
    <Card title={<span id="ov-coverage" tabIndex={-1}>What the scan saw, and what it couldn't</span>}>
      <div className="covhead">
        <Ring segs={[{ key: "ok", value: ok, color: "var(--good)", label: "collected" }, { key: "miss", value: passive.length - ok, color: "var(--neutral)", label: "missing" }]} label={`${ok} of ${passive.length} passive sources collected`} centre={`${pct}%`} />
        <p className="muted small m-0">{ok} of {passive.length} passive sources collected · confidence {pct > 85 ? "high" : "medium"}</p>
      </div>
      <div className="chainlbl">Passive discovery</div>
      {list(passive)}
      <div className="chainlbl">Active (opt-in)</div>
      {active.length ? list(active) : <span className="chip-ico off">—</span>}
      {live.length > 0 && <p className="small">security.txt: {live.filter((a) => a.security_txt).length} of {live.length} live hosts</p>}
      {o.added_stages && <p className="small">Turned on because the app gained them after this scan's stages were chosen: {o.added_stages.join(", ")}</p>}
      {(failed.length > 0 || missed.length > 0 || off.length > 0) && <div className="card-part"><h3>What could be missed</h3></div>}
      {failed.length > 0 && (
        <div className="small">
          <p><strong className="vconf-bad-text">{failed.length} stage{failed.length === 1 ? "" : "s"} failed</strong> — re-run to complete coverage. {BROKE_OFF}</p>
          <ul className="cov-gaps" aria-label="Stages that failed">{failed.map((k) => <Gap key={k} title={stageInfo(k)?.title ?? k.replace(/_/g, " ")} looks={stageInfo(k)?.description} />)}</ul>
        </div>
      )}
      {missed.length > 0 && (
        <div className="small">
          <p><strong>Not collected in this run.</strong> {NO_RESULT}</p>
          <ul className="cov-gaps" aria-label="Not collected">{missed.map((x) => <li key={x}>{x}</li>)}</ul>
        </div>
      )}
      {off.length > 0 && (
        <div className="small">
          <p><strong>{off.length} check{off.length === 1 ? "" : "s"} didn't run,</strong> so what {off.length === 1 ? "it looks" : "they look"} for is unknown. Select one for what it does.</p>
          <ul className="cov-gaps" aria-label="Checks that didn't run">{off.map((x) => <Gap key={x.title} title={x.title} why={x.why} looks={stages?.find((d) => d.title === x.title)?.description} />)}</ul>
        </div>
      )}
      {note && <NotCheckedNote scanId={scanId} go={go} />}
    </Card>
  );
}

function Gap({ title, why, looks }: { title: string; why?: string; looks?: string }) {
  const name = <>{title}{why && <span className="muted"> — {why}</span>}</>;
  return <li>{looks ? <details><summary>{name}</summary><p className="muted">{looks}</p></details> : name}</li>;
}

/** The findings of each scan: bars by severity, with the same totals as one line behind a fold. */
function Trends({ series }: { series: SeriesPoint[] | null }) {
  if (!series || series.length < 2) return <TrendCard series={series} />;
  const { latest, text } = trendOf(series);
  return (
    <>
      <VulnTrendsCard series={series} />
      <details className="secondary-detail">
        <summary>The same numbers as one line <span className="small">{latest.toLocaleString()} finding{latest === 1 ? "" : "s"} rated low or higher, {text}</span></summary>
        <div className="secondary-body"><TrendCard series={series} /></div>
      </details>
    </>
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
      <StackedBars bars={bars} label={`Findings per scan, by severity. ${bars.map((b) => `${b.label}: ${b.total} (${[...b.segments].reverse().map((x) => `${x.value} ${x.key}`).join(", ")})`).join("; ")}`} />
      <div className="chart-legend small muted">
        <span><i className="lg seg-crit" />critical</span>
        <span><i className="lg seg-high" />high</span>
        <span><i className="lg seg-med" />medium</span>
        <span><i className="lg seg-low" />low</span>
      </div>
    </Card>
  );
}


function RadarCard({ scanId, onEntity }: { scanId: string; onEntity: OpenEntity }) {
  const { data: cov, err, retry } = useCardData<MitreCoverage>(`/api/scans/${scanId}/mitre`);
  if (err) return <CardLoadError title="ATT&CK coverage" what="the ATT&CK coverage" err={err} retry={retry} />;
  if (!cov || cov.tactics.length === 0) return null;
  const axes = cov.tactics.map((t) => ({ label: t.name, value: t.count, hint: `${t.techniques.length} technique${t.techniques.length === 1 ? "" : "s"}` }));
  return (
    <Card title="ATT&CK coverage">
      {axes.length >= 3 && <Radar axes={axes} onPick={(i) => onEntity("tactic", cov.tactics[i].id)} />}
      <ul className="mitre-tactics">
        {cov.tactics.map((t) => (
          <li key={t.id} className="mitre-tactic">
            <button className="mitre-tactic-head mitre-tactic-btn" onClick={() => onEntity("tactic", t.id)} title={`Show the findings under ${t.name}`}>
              <span className="mitre-ta">{t.name}</span>
              <span className="mitre-ta-n">{t.count}</span>
            </button>
            <div className="mitre-techs">
              {t.techniques.map((tech) => (
                <button key={tech.id} className="chip mitre chip-btn" onClick={() => onEntity("technique", tech.id)} title={`${tech.name} — show the ${tech.count} finding${tech.count === 1 ? "" : "s"}`}>{tech.id} · {tech.count}</button>
              ))}
            </div>
          </li>
        ))}
      </ul>
      {cov.unmapped > 0 && <p className="muted small mt-8">{cov.unmapped} finding{cov.unmapped === 1 ? "" : "s"} not mapped to a technique.</p>}
    </Card>
  );
}

function ExposureClassCard({ assets, findings, onEntity }: { assets: Asset[] | null; findings: Finding[] | null; onEntity: OpenEntity }) {
  const rows = useMemo(() => {
    const A = assets ?? [];
    const tot = Math.max(1, (findings ?? []).filter((f) => !isClosed(f)).length);
    const bucket = (c: AssetClass) => {
      const arr = A.filter((a) => inClass(a, c));
      const iss = arr.reduce((n, a) => n + Object.values(a.findings || {}).reduce((m, x) => m + (x || 0), 0), 0);
      return { c, lbl: CLASS_LABEL[c], n: arr.length, iss, pct: Math.min(100, Math.round((iss / tot) * 100)) };
    };
    return [bucket("own"), bucket("third"), bucket("cdn")];
  }, [assets, findings]);
  if (!assets) return null;
  return (
    <Card title="Exposure by asset class">
      {rows.map((r) => (
        <button key={r.c} className="exrow exrow-btn" onClick={() => onEntity("class", r.c)} title={`Show the ${r.n} ${r.lbl.toLowerCase()}`}>
          <div className="exlbl">{r.lbl}<span className="exn">{r.n} host{r.n === 1 ? "" : "s"} · {r.iss} issues</span></div>
          <div className="expct">{r.pct}%</div>
          <div className="exbar"><span style={{ width: `${Math.max(4, r.pct)}%` }} /></div>
        </button>
      ))}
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
  const rowsKeys = [...AREAS, ...Object.keys(data).filter((a) => !AREAS.includes(a))].filter((a) => data[a] && SEV.some((sv) => (data[a][sv] || 0) > 0));
  if (rowsKeys.length === 0) return null;
  const toneFor = (ci: number) => ["var(--bad)", "var(--high)", "var(--warn)", "var(--good)"][ci];
  return (
    <Card title="Findings by area × severity">
      <p className="muted small mt-0">Select a number to open those findings.</p>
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
  const changes = useScan<Changes>(scanId, "/changes").data;
  // the briefing's words, so the two can't disagree: a green rating never stands for more than was checked
  const ragLabel = RATING_WORD[o.rag] ?? o.rag;
  const gaps = o.rag === "green" && gap(o, changes);
  const ragReason: Record<string, string> = { red: "needs action", amber: "needs attention", green: "no rating rule fired" };
  const net = findingsNetChange(series, scanId);
  const was = earlierRating(o.rag, o.previous);
  const hosts = hostsChange(o.cards);
  const bc = paths?.summary.by_category ?? {};
  type KRow = [string, number];
  const sevSegs = SEV_RING.map(([key, color, label]) => ({ key, color, label, value: sev[key] ?? 0 }));
  const live = v.live_web_hosts ?? 0;
  const inScope = v.hosts_in_scope ?? 0;
  const pathSegs = [["breach", "var(--bad)", "breach"], ["phishing", "var(--warn)", "phishing"], ["ddos", "var(--info)", "denial of service"]].map(([key, color, label]) => ({ key, color, label, value: bc[key] ?? 0 }));
  const totals = (series ?? []).map((sp) => sp.high_critical + sp.medium + sp.low);
  const cards: { ico: string; title: string; big: string | React.JSX.Element; trend: string; mark?: TileChange | null; rows: KRow[]; viz?: React.JSX.Element; tab?: ResultsTab; rating?: boolean }[] = [
    { ico: "◎", rating: true, title: "Security posture", big: <span className={`rag-text-${verdict(o, changes).tone}`}>{ragLabel}</span>,
      trend: [o.rag.toUpperCase(), gaps && "not everything was checked", was ?? (!gaps && ragReason[o.rag])].filter(Boolean).join(" · "),
      rows: [["High / critical", (sev.critical ?? 0) + (sev.high ?? 0)], ["KEV CVEs", v.kev_cves ?? 0], ["Risky services", v.risky_services ?? 0]],
      viz: <Gauge band={o.rag} label={`Security posture gauge: ${ragLabel}`} /> },
    { ico: "⚑", title: "Findings", big: total.toLocaleString(), mark: net, trend: net.text,
      rows: [["Critical", sev.critical ?? 0], ["High", sev.high ?? 0], ["Medium", sev.medium ?? 0]], tab: "findings",
      viz: <Ring segs={sevSegs} label={`Findings by severity: ${sevSegs.filter((x) => x.value > 0).map((x) => `${x.value} ${x.label}`).join(", ") || "none"}`} centre={String(total)} /> },
    { ico: "▣", title: "Assets in scope", big: (v.hosts_in_scope ?? 0).toLocaleString(), mark: hosts, trend: `${hosts ? `${hosts.text} · ` : ""}${live.toLocaleString()} live web`,
      rows: [["Untriaged", v.unknown_hosts ?? 0], ["Own public IPs", v.own_public_ips ?? 0], ["Open ports", v.open_ports ?? 0]], tab: "assets",
      viz: <Ring segs={[{ key: "live", value: live, color: "var(--accent)", label: "live web" }]} label={`${live} of ${inScope} hosts in scope are live web`} centre={inScope > 0 ? `${Math.round((live / inScope) * 100)}%` : "0%"} /> },
    { ico: "⛓", title: "Attack paths", big: (paths?.summary.total ?? 0).toLocaleString(), trend: `${paths?.summary.agent_related ?? 0} agent-related`,
      rows: [["Breach / initial", bc["breach"] ?? 0], ["Phishing", bc["phishing"] ?? 0], ["Denial of service", bc["ddos"] ?? 0]], tab: "paths",
      viz: <SegBar segs={pathSegs} label={`Attack paths by category: ${pathSegs.filter((x) => x.value > 0).map((x) => `${x.value} ${x.label}`).join(", ") || "none"}`} /> },
  ];
  return (
    <div className="kpigrid">
      {cards.map((c) => (
        <button key={c.title} className={`kpibig${c.tab || c.rating ? "" : " kpibig-static"}`} onClick={() => c.rating ? go({ tab: "risk", filter: {} }) : c.tab && go({ tab: c.tab, filter: {} })}
          title={c.rating ? "Why is it rated this way?" : undefined}>
          <div className="kh"><span className="kico">{c.ico}</span><span className="kt">{c.title}</span></div>
          <div className="kmain">
            <div>
              <div className="kv">{c.big}</div>
              <div className={`ktr ${c.mark?.tone ?? "muted"}`}>{c.mark?.arrow && <span aria-hidden="true">{c.mark.arrow} </span>}{c.trend}</div>
            </div>
            {c.viz && <div className="kviz">{c.viz}</div>}
          </div>
          {c.tab === "findings" && <Sparkline values={totals} label={`Findings across the last ${totals.length} scans`} />}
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

export function OverviewTab(props: { scanId: string; go: (l: NavLink) => void; onEntity: OpenEntity; sec?: OvSec }) {
  const sectioned = useContext(SectionsCtx);
  const chapters = usePrefs().layout === "chapters";
  const overview = useScan<Overview>(props.scanId, "/overview");
  const o = overview.data ?? null;
  const findings = useScan(props.scanId, "/findings", pickFindings, NONE).data ?? null;
  const { data: issueData, error: loadError, reload: reloadIssues } = useScan(props.scanId, "/findings", issueList, NONE);
  const issues = issueData ?? null;
  const issuesError = loadError ?? (issueData === null ? NO_ISSUE_LIST : undefined);
  const work = useMemo(() => (o && issues && !issuesError ? workRows(o, issues, props.go, props.onEntity) : null), [o, issues, issuesError, props.go, props.onEntity]);
  const [glanceOpen, setGlanceOpen] = useUrlFilter("glance", readView().filter.glance === "open" ? "open" : "");   // in the URL, so Back from a count finds them open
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
  if (!o) return overview.error ? <LoadError what="the overview" error={overview.error} onRetry={overview.reload} /> : <OverviewSkeleton />;
  const winSeries = scanWindow === "all" || !series ? series : series.slice(-Number(scanWindow));
  const banner = o.partial && (
    <div className="incomplete-banner">
      <strong>Incomplete scan.</strong>{" "}
      {(o.failed_stages?.length ?? 0) > 0
        ? `${o.failed_stages!.length} stage${o.failed_stages!.length === 1 ? "" : "s"} failed (${o.failed_stages!.map((s) => s.replace(/_/g, " ")).join(", ")}).`
        : "Some stages didn't complete."}{" "}
      Findings and the rating below may understate risk — re-run the failed stage(s).
    </div>
  );
  const filterbar = (
    <div className="filterbar">
      <select className="fb-sel" value={scanWindow} onChange={(e) => setScanWindow(e.target.value)} aria-label="Scan window">
        <option value="4">Last 4 scans</option>
        <option value="8">Last 8 scans</option>
        <option value="all">All scans</option>
      </select>
      <span className="fb-spacer" />
      <Button small kind="secondary" onClick={() => props.go({ tab: "reports", filter: {} })}>Share</Button>
      <ConfirmButton small kind="primary" onConfirm={rerun} armedLabel="Click again: start a new scan now, same scope plus your New hosts choices, no active stages">▶ Re-run scan</ConfirmButton>
    </div>
  );
  const glance = (
    <details className="secondary-detail ov-glance" open={glanceOpen === "open"} onToggle={(e) => setGlanceOpen(e.currentTarget.open ? "open" : "")}>
      <summary>At a glance: {o.cards.length} counts <span className="small">each one is also on its own page</span></summary>
      <div className="secondary-body"><div className="metrics-compact kpi-row">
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
      </div></div>
    </details>
  );
  const toCoverage = () => {   // the coverage card is in Hygiene where the sidebar splits the Overview, else further down this page
    if (sectioned && !chapters) pushView({ tab: "overview", filter: {}, sec: "hygiene" });
    landOn("ov-coverage", { focus: true });
  };
  const rest = work?.slice(BRIEF_ROWS) ?? [];
  const briefing = (
    <Briefing scanId={props.scanId} o={o} rows={work && work.slice(0, BRIEF_ROWS)} all={!!work && !rest.length} error={issuesError} retry={reloadIssues} go={props.go} toCoverage={toCoverage} />
  );
  const nextInLine = rest.length > 0 && <Worklist rows={rest} go={props.go} />;
  const techBlock = (
    <details className="secondary-detail">
      <summary>Technologies</summary>
      <div className="secondary-body">
        {o.tech && o.tech.length > 0 && (
          <Card title="Technologies">
            <p className="muted small mt-0">Click a technology to see the hosts and versions running it, and any issues linked to it.</p>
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
              <button className="linklike small mt-8" onClick={() => setAllTech((v) => !v)}>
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
  );
  const ai = <AiOverviewTeaser scanId={props.scanId} go={props.go} />;
  const body: Record<OvSec, ReactNode> = {
    posture: (
      <>
        {briefing}
        <KpiCards o={o} series={series} scanId={props.scanId} go={props.go} />
        {nextInLine}
        {glance}
        {sectioned && ai}
      </>
    ),
    exposure: (
      <>
        <SurfaceMap scanId={props.scanId} issues={issues} go={props.go} onEntity={props.onEntity} />
        <div className="ov-trends">
          <ExposedServices assets={assets} onEntity={props.onEntity} />
          <ExposureClassCard assets={assets} findings={findings} onEntity={props.onEntity} />
        </div>
        <HeatmapCard findings={findings} go={props.go} />
        <AgentSurfaceCard scanId={props.scanId} onEntity={props.onEntity} go={props.go} />
      </>
    ),
    threats: (
      <div className="ov-trends">
        {o.vuln_matrix && <VulnMatrix m={o.vuln_matrix} findings={findings} onEntity={props.onEntity} go={props.go} />}
        <RadarCard scanId={props.scanId} onEntity={props.onEntity} />
      </div>
    ),
    change: (
      <>
        {o.previous && <WhatChanged scanId={props.scanId} go={props.go} />}
        <Trends series={winSeries} />
      </>
    ),
    hygiene: (
      <>
        <NewHostsCard key={props.scanId} scanId={props.scanId} />
        <CoverageCard o={o} assets={assets} scanId={props.scanId} go={props.go} note={sectioned && !chapters} />
        <EmailPostureCard scanId={props.scanId} go={props.go} />
        <SignInCard scanId={props.scanId} onEntity={props.onEntity} />
        <ThirdPartyCard scanId={props.scanId} onEntity={props.onEntity} />
        <TenantCard scanId={props.scanId} />
        <DiscoveredEmails scanId={props.scanId} />
        {techBlock}
      </>
    ),
  };
  // #181: Rail and Sidebar show one section at a time, Chapters all five under headings; Original is the same order without them
  return (
    <div className="stack">
      {banner}
      {filterbar}
      {!sectioned
        ? <>{OV_SECTIONS.map((x) => <Fragment key={x.id}>{body[x.id]}</Fragment>)}{ai}</>
        : chapters
        ? OV_SECTIONS.map((x, i) => (
            <section key={x.id} id={`sec-${x.id}`} className="chapter stack" aria-labelledby={`sec-${x.id}-h`}>
              <h2 id={`sec-${x.id}-h`} className="chapter-h"><span>{String(i + 1).padStart(2, "0")}</span>{x.label}</h2>
              {body[x.id]}
            </section>
          ))
        : body[props.sec ?? "posture"]}
    </div>
  );
}

const BRIEF_ROWS = 3, LIST_ROWS = 14;   // the briefing's, and the briefing's and the list's together

/** null when the answer has no issue list: that is not the same as none. */
const issueList = (r: FindingsResponse) => r.issues ?? null;
const NO_ISSUE_LIST = new Error("the answer has no list of issues");

// a single worst-first list that unifies finding groups with non-finding actions (unknown hosts to triage, the agent surface to
// review). The briefing shows its first rows and the worklist the next. Each row drills into the detail pane or the workflow.
function workRows(o: Overview, issues: ScanIssue[], go: (l: NavLink) => void, onEntity: OpenEntity): WorkRow[] {
  const v = o.values || {};
  const actions: (WorkRow & { fid?: number })[] = [];
  if (v.unknown_hosts) actions.push({ severity: "medium", title: `${v.unknown_hosts.toLocaleString()} host${v.unknown_hosts === 1 ? "" : "s"} not in the CMDB — triage ${v.unknown_hosts === 1 ? "it" : "them"}`, meta: "unknown assets", onClick: () => go({ tab: "triage", filter: { stage: "identify", hide_cmdb: true } }) });
  if (v.agent_surface) actions.push({ severity: "medium", title: `${v.agent_surface} AI-agent / MCP host${v.agent_surface === 1 ? "" : "s"} exposed — review auth & rate limits`, meta: "agent surface", onClick: () => go({ tab: "assets", filter: { tag: "agent" } }) });
  const items = [...actions, ...rankIssues(tilesOf(issues), 2, 9999).head.map((i) => ({
    severity: i.severity, title: i.title, meta: `${i.count} host${i.count === 1 ? "" : "s"} · ${AREA_LABEL[i.area] ?? i.area}`,
    fid: i.fid, work: i.work, onClick: () => onEntity("finding", i.fid, fidOrder),
  }))].sort((a, b) => SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity));
  const fidOrder = items.slice(0, LIST_ROWS).flatMap((it) => it.fid ?? []);   // previous / next in the pane
  return items;
}

/** The worklist from where the briefing's rows end. */
function Worklist({ rows, go }: { rows: WorkRow[]; go: (l: NavLink) => void }) {
  const shown = LIST_ROWS - BRIEF_ROWS, extra = rows.length - shown;
  return (
    <Card className="ov-worklist" title="Next in line" actions={<Button small kind="ghost" onClick={() => go({ tab: "findings", filter: everyFinding() })}>All findings</Button>}>
      <WorkRows rows={rows.slice(0, shown)} />
      {extra > 0 && (
        <button className="linklike small wl-more" onClick={() => go({ tab: "findings", filter: everyFinding() })}>+{extra} more — view all in Findings →</button>
      )}
    </Card>
  );
}

// ---- changes since another scan ------------------------------------------------------------------

function WhatChanged(props: { scanId: string; go: (l: NavLink) => void }) {
  const { data: c, error: err, reload: retry } = useScan<Changes>(props.scanId, "/changes");
  if (err) return <CardLoadError title="What changed" what="the changes" err={err} retry={retry} />;
  if (!c?.against || !c.headline) return null;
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
        <ChangeStat n={c.hosts?.added.length} label="new hosts" bad />
        <ChangeStat n={c.ports?.opened.length} label="ports opened" bad />
        <ChangeStat n={c.findings?.new.length} label="new findings" bad />
        <ChangeStat n={c.findings?.new.filter((f) => f.regression).length} label="of them came back" bad />
        <ChangeStat n={c.findings?.resolved.length} label="resolved" />
        <ChangeStat n={c.findings?.not_checked?.length} label="not checked" neutral />
      </div>
    </Card>
  );
}

/** `n` is undefined when the answer leaves it out, which is not the same as none. */
function ChangeStat(props: { n: number | undefined; label: string; bad?: boolean; neutral?: boolean }) {
  return (
    <div className={`change-stat ${props.n && !props.neutral ? (props.bad ? "up" : "down") : ""}`}>
      <span className="change-n">{props.n ?? "?"}</span>
      <span className="small muted">{props.label}</span>
    </div>
  );
}
