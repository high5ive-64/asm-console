// The Risk dashboard (#218, redesigned): the verdict and the numbers behind it first, then the likeliest attack path, the trend,
// observed against theoretical findings and the services the internet can reach, then the folded explainers, what the page can't tell
// you, and the folded detail cards. Everything is worked out here from data the other tabs already load; every number opens the place it comes from.
import { useMemo, useState } from "react";
import type { ReactNode } from "react";
import { AttackPathsResponse, Changes, FindingsResponse, NavLink, Overview, TriageHost } from "../../api";
import { Ring, SegBar } from "../../components/Charts";
import { Card, Chip, Empty, LoadError } from "../../components/ui";
import { DEFAULT_RISK_WEIGHTS } from "../../riskWeights";
import { useScan } from "../../scanData";
import { ageing, crownRisk, fmtHosts, likeliestPaths, openBySeverity, openRegressions, overdueHosts, riskBreakdown, topScored } from "../../transforms";
import { SevChip } from "./AttackPathCards";
import { mitreChips } from "./EntityDrawer";
import { RatingView } from "./OverviewDrawers";
import { FeaturedPath, Hero, ObservedCard, Reveal, ServicesCard, TrendCard, day } from "./RiskTop";
import { everyFinding, AREA_LABEL, CAT_LABEL, NONE, OpenEntity, RiskChip, SEV_TONE, agePhrase, pickAssets } from "./shared";

const BAND_COLOR: Record<string, string> = { critical: "var(--bad)", high: "var(--warn)", medium: "var(--info)", low: "var(--muted)", unscored: "var(--panel-3)" };
const BANDS = ["critical", "high", "medium", "low", "unscored"];

export function RiskDashboard(props: { scanId: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const { scanId, go, onEntity } = props;
  const o = useScan<Overview>(scanId, "/overview").data ?? null;
  const { data: cmp, error: changesError, reload: reloadChanges } = useScan<Changes>(scanId, "/changes");
  const changes = cmp ?? null, lost = !cmp && !!changesError;
  const fd = useScan<FindingsResponse>(scanId, "/findings").data;
  const pd = useScan<AttackPathsResponse>(scanId, "/attack-paths").data;
  const td = useScan<{ hosts: TriageHost[] }>(scanId, "/triage").data;
  const assets = useScan(scanId, "/assets", pickAssets, NONE).data ?? null;
  const findings = fd?.findings;
  const hosts = td?.hosts;
  // the explainers start folded; the numbers above open them
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const reveal: Reveal = (id) => {
    setOpen((s) => ({ ...s, [id]: true }));
    requestAnimationFrame(() => document.getElementById(`rd-${id}`)?.scrollIntoView({ behavior: "smooth", block: "start" }));
  };
  const age = useMemo(() => (findings ? ageing(findings) : null), [findings]);
  const likely = useMemo(() => (pd ? likeliestPaths(pd.paths, 1) : []), [pd]);
  if (!o || !findings || !age) return <div data-testid="risk-dashboard"><Empty>Loading…</Empty></div>;
  const openCount = openBySeverity(findings);
  const newF = changes?.against ? changes.findings?.new ?? [] : null;
  return (
    <div className="stack rd-top" data-testid="risk-dashboard">
      <Hero o={o} open={openCount} changes={changes} changesError={changesError} overdue={age.overdue.length} overdueTicketed={age.overdue.filter((f) => f.on_ticket).length} oldest={age.oldest} pathCount={pd?.summary.total ?? 0} go={go} reveal={reveal} />
      {pd ? <FeaturedPath paths={likely} total={pd.summary.total} scanId={scanId} onEntity={onEntity} /> : <Card title="Attack path"><Empty>Loading…</Empty></Card>}
      <div className="rd-grid">
        <TrendCard scanId={props.scanId} history={o.history ?? []} />
        <ObservedCard findings={findings} go={go} />
      </div>
      {assets ? <ServicesCard assets={assets} onEntity={onEntity} go={go} /> : <Card title="What the internet can see"><Empty>Loading…</Empty></Card>}

      <h2 className="rt-sec">Why it says this</h2>
      <Card className="rt-explain">
        <Explain id="why" title="Why this verdict" sub={`${(o.reasons ?? []).length} rule${(o.reasons ?? []).length === 1 ? "" : "s"} fired`} open={open} setOpen={setOpen}><RatingView scanId={scanId} go={go} /></Explain>
        <Explain id="new" title="New threats" sub={newF ? `${newF.length} since the last scan` : lost ? "couldn't be loaded" : changes ? "no earlier scan" : "loading…"} open={open} setOpen={setOpen}>
          {lost ? <LoadError compact what="the comparison with the last scan" error={changesError} onRetry={reloadChanges} /> : !changes ? <Empty>Loading…</Empty> : !newF ? <p className="small muted">There is no earlier scan of this target to compare with.</p> : newF.length === 0 ? <p className="small muted">Nothing new since the last scan.</p> : (
            <ul className="rd-list">
              {newF.slice(0, 10).map((f, i) => (
                <li key={i}><button type="button" className="reflink linklike ta-left" onClick={() => go({ tab: "changes", filter: {} })}><SevChip severity={f.severity} /><span>{f.title}{f.host ? <span className="muted small mono"> · {f.host}</span> : null}</span></button></li>
              ))}
              {newF.length > 10 && <li className="small muted">…and {newF.length - 10} more in Changes</li>}
            </ul>
          )}
          <button type="button" className="linklike small" onClick={() => go({ tab: "changes", filter: {} })}>Everything that changed →</button>
        </Explain>
        <Explain id="sla" title="Breaching SLA" sub={`${age.overdue.length} finding${age.overdue.length === 1 ? "" : "s"}`} open={open} setOpen={setOpen}>
          {age.overdue.length === 0 ? <p className="small muted">No open finding is past its SLA.</p> : (
            <ul className="rd-list">
              {age.overdue.slice(0, 10).map((f) => (
                <li key={f.id}><button type="button" className="reflink linklike ta-left" onClick={() => onEntity("finding", f.id)}><SevChip severity={f.severity} /><Chip tone="bad">{f.age_days} d / SLA {f.sla_days} d</Chip><span>{f.title}</span></button></li>
              ))}
            </ul>
          )}
        </Explain>
        <Explain id="score" title="How a finding's risk score is worked out" sub="0 to 100, every part shown" open={open} setOpen={setOpen}><ScoreHow /></Explain>
      </Card>

      <CantTell finishedAt={o.finished_at} />

      <details id="rd-more" className="secondary-detail">
        <summary>More detail <small className="muted">score make-up, attack paths, crown jewels, ageing, regressions</small></summary>
        <div className="secondary-body">
          <div className="rd-grid">
            <Card title="Where the score comes from"><Score findings={findings} go={go} onEntity={onEntity} /></Card>
            <Card title="Is there a clear attack path?" actions={<button className="linklike small" onClick={() => go({ tab: "paths", filter: {} })}>All attack paths →</button>}>
              {pd ? <Paths data={pd} onEntity={onEntity} /> : <Empty>Loading…</Empty>}
            </Card>
            <Card title="Crown jewels and sensitive data">
              {hosts ? <Crowns hosts={hosts} leaks={findings.filter((f) => (f.tags ?? []).includes("leak") && f.status !== "resolved" && f.status !== "false_positive").length} go={go} onEntity={onEntity} /> : <Empty>Loading…</Empty>}
            </Card>
            <Card title="Ageing and SLA">{hosts ? <Aged findings={findings} hosts={hosts} go={go} onEntity={onEntity} /> : <Empty>Loading…</Empty>}</Card>
            <Card title="Regressions"><Regress findings={findings} go={go} onEntity={onEntity} /></Card>
          </div>
        </div>
      </details>
    </div>
  );
}

/** What the server doesn't send (#240) or a scan can't see, said once. */
function CantTell(p: { finishedAt: string | null }) {
  const gaps = [
    ["How much was checked.", "There is no figure for the share of your systems assessed, or for when each host was last scanned."],
    ["Passive or active.", "The scan as a whole isn't marked as one or the other."],
    ["How long fixes take.", "Not collected yet."],
    ["Which steps of an attack path were seen.", "A path is marked observed or inferred as a whole, not step by step."],
    ["Older history.", "The trend goes back four scans at most."],
    ["Whether anyone has tried.", "The scan sees weak points from outside. It can't see attacks."],
    ["Personal data.", "The scan doesn't look for it, so there is no verdict."],
    ...(p.finishedAt ? [[`Anything after ${day(p.finishedAt)}.`, `The scan finished ${agePhrase(p.finishedAt)}.`]] : []),
  ];
  return (
    <Card title="What this page can't tell you">
      <ul className="rd-gaps small">{gaps.map(([what, why]) => <li key={what}><b>{what}</b> {why}</li>)}</ul>
    </Card>
  );
}

function Explain(p: { id: string; title: string; sub: string; open: Record<string, boolean>; setOpen: (f: (s: Record<string, boolean>) => Record<string, boolean>) => void; children: ReactNode }) {
  return (
    <details id={`rd-${p.id}`} className="rt-det" open={!!p.open[p.id]} onToggle={(e) => { const v = e.currentTarget.open; p.setOpen((s) => (!!s[p.id] === v ? s : { ...s, [p.id]: v })); }}>
      <summary><span>{p.title}</span><small className="muted">{p.sub}</small></summary>
      <div className="rt-det-body">{p.children}</div>
    </details>
  );
}

/** The finding score in words, from the documented default weights (Settings can change them). */
function ScoreHow() {
  const w = DEFAULT_RISK_WEIGHTS;
  return (
    <div className="stack small">
      <p className="mt-0">Every finding gets a <b>0 to 100 risk score</b>. It is <b>separate from the verdict</b>, which is rule-based. With the default weights:</p>
      <ol>
        <li><b>Severity</b>: critical {w.severity.critical}, high {w.severity.high}, medium {w.severity.medium}, low {w.severity.low}.</li>
        <li><b>Exploitability</b>: act now +{w.exploit.act_now}, verify +{w.exploit.verify}.</li>
        <li><b>Exposure</b>: takeover-prone +{w.exposure.takeover}, risky port +{w.exposure.risky_port}, agent/MCP +{w.exposure.agent}, internet-facing +{w.exposure.live}, no TLS +{w.exposure.no_tls} (at most {w.exposure.cap}).</li>
        <li><b>Age</b>: +{w.age.points} once open for {w.age.days} days.</li>
        <li><b>Asset criticality</b> multiplies the total: crown jewel ×{w.criticality.crown_jewel}, low value ×{w.criticality.low}.</li>
      </ol>
      <p>The result is capped at 100. Bands: <b>critical</b> 70 and up, <b>high</b> 45, <b>medium</b> 25, <b>low</b> below. An asset scores at least as high as its worst finding. Open any finding to see its own reasons. The weights are editable in Settings.</p>
      <p><b>Floors</b> come last, so no weight or asset tag can rank these lower. <b>Critical</b> (70): a CISA KEV CVE whose version was fingerprinted on the host, a confirmed subdomain takeover, a <code>.env</code>, <code>.git</code> or <code>.svn</code> file or a credential file served publicly, a leaked secret in a public repository that its issuer confirmed is live, or a data service that answered without a login. <b>High</b> (45): a KEV CVE known only from a service banner, a takeover that is not confirmed, or a database or Docker port open to the internet (authentication is not checked).</p>
    </div>
  );
}

function Score(p: { findings: FindingsResponse["findings"]; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const { open, byBand, byArea } = riskBreakdown(p.findings);
  const top = topScored(p.findings, 5);
  const segs = BANDS.map((b) => ({ key: b, label: b, color: BAND_COLOR[b], value: byBand[b] ?? 0 }));
  const label = `Open findings by risk band: ${segs.filter((s) => s.value).map((s) => `${s.value} ${s.label}`).join(", ") || "none"}`;
  if (!open) return <p className="small muted">No open findings.</p>;
  return (
    <div className="stack">
      <div className="rd-ring">
        <Ring segs={segs} label={label} centre={String(open)} />
        <div className="rd-legend">
          {segs.filter((s) => s.value).map((s) => <button key={s.key} className="chip" onClick={() => p.go({ tab: "findings", filter: everyFinding() })} title="Open the Findings tab">{s.value} {s.label}</button>)}
        </div>
      </div>
      <SegBar label={`Open findings by area: ${Object.entries(byArea).map(([a, n]) => `${n} ${AREA_LABEL[a] ?? a}`).join(", ")}`}
        segs={Object.entries(byArea).sort((a, b) => b[1] - a[1]).map(([a, n], i) => ({ key: a, label: a, value: n, color: `color-mix(in srgb, var(--accent) ${100 - i * 14}%, var(--panel-3))` }))} />
      <div className="rd-legend">
        {Object.entries(byArea).sort((a, b) => b[1] - a[1]).map(([a, n]) => <button key={a} className="chip" onClick={() => p.go({ tab: "findings", filter: { area: a } })}>{AREA_LABEL[a] ?? a} <span className="chip-n">{n}</span></button>)}
      </div>
      <div className="dsec">
        <h4>Highest scores</h4>
        <ol className="rd-list">
          {top.map((f) => (
            <li key={f.id}>
              <button className="reflink linklike ta-left" onClick={() => p.onEntity("finding", f.id)}>
                <RiskChip score={f.risk} band={f.risk_band} prefix="" />
                <span>{f.title}{f.host ? <span className="muted small mono"> · {fmtHosts(f.hosts ?? [f.host])}</span> : null}</span>
              </button>
              {f.risk_reasons?.length ? <div className="small muted rd-why">{f.risk_reasons.join(" · ")}</div> : null}
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}

function Paths(p: { data: AttackPathsResponse; onEntity: OpenEntity }) {
  if (p.data.paths.length === 0) return <p><b>No attack path found.</b> <span className="small muted">Nothing in this scan chains into one yet. That is not a guarantee: only what the scan saw is considered.</span></p>;
  return (
    <div className="stack">
      <p className="small"><b>{p.data.summary.total}</b> attack path{p.data.summary.total === 1 ? "" : "s"}, {p.data.summary.agent_related} agent-related. Most likely first:</p>
      <ol className="rd-list">
        {likeliestPaths(p.data.paths, 4).map((a) => (
          <li key={a.id}>
            <button className="reflink linklike ta-left" onClick={() => p.onEntity("path", a.id)}>
              <Chip tone={SEV_TONE[a.severity] ?? "muted"}>{a.severity}</Chip>
              <span>{a.title}</span>
            </button>
            <div className="small muted rd-why">
              {a.likelihood} · {CAT_LABEL[a.category] ?? a.category} · enters at <span className="mono">{a.nodes[0]}</span>
              {a.nodes.length > 1 ? <> · reaches <span className="mono">{fmtHosts(a.nodes.slice(1))}</span></> : null}
            </div>
            <div className="rd-chips">{mitreChips(a.mitre_links, a.mitre)}</div>
          </li>
        ))}
      </ol>
    </div>
  );
}

function Crowns(p: { hosts: TriageHost[]; leaks: number; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const crowns = p.hosts.filter((h) => h.criticality === "crown_jewel").length;
  const risk = crownRisk(p.hosts);
  return (
    <div className="stack">
      {crowns === 0
        ? <p className="small">No host is marked as a crown jewel yet. <button className="linklike" onClick={() => p.go({ tab: "triage", filter: {} })}>Set criticality in Work →</button></p>
        : risk.length === 0
          ? <p className="small"><b>{crowns}</b> crown jewel{crowns === 1 ? "" : "s"}, none with open issues, on an attack path or sharing a server with a risky host.</p>
          : (
            <ul className="rd-list">
              {risk.map((c) => (
                <li key={c.host}>
                  <button className="reflink linklike ta-left" onClick={() => p.onEntity("host", c.host)}><span className="mono">{c.host}</span></button>
                  <div className="small muted rd-why">
                    {c.issues ? `${c.issues} open issue${c.issues === 1 ? "" : "s"}` : "no open issues"}
                    {c.via.length ? ` · linked to ${fmtHosts(c.via)} (shared server or attack path)` : ""}
                  </div>
                </li>
              ))}
            </ul>
          )}
      <div className="dsec">
        <h4>Sensitive data</h4>
        <p className="small"><b>Not collected.</b> The scan does not classify personal or sensitive data, so no PII verdict is given. The nearest signal is shown instead:
          {" "}<button className="linklike" onClick={() => p.go({ tab: "findings", filter: { tag: "leak" } })}>{p.leaks} leak signal{p.leaks === 1 ? "" : "s"} (LeakIX / SpiderFoot, high or critical)</button>.</p>
      </div>
    </div>
  );
}

function Aged(p: { findings: FindingsResponse["findings"]; hosts: TriageHost[]; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const a = ageing(p.findings);
  const late = overdueHosts(p.hosts);
  return (
    <div className="stack">
      <div className="rd-stats">
        <Stat n={a.overdue.length} label="past SLA" bad />
        <Stat n={a.oldest ?? "—"} label="oldest, days" />
        <Stat n={a.over[30]} label="over 30 d" />
        <Stat n={a.over[60]} label="over 60 d" />
        <Stat n={a.over[90]} label="over 90 d" />
      </div>
      {a.overdue.length === 0 ? <p className="small muted">No open finding is past its SLA.</p> : (
        <ul className="rd-list">
          {a.overdue.slice(0, 4).map((f) => (
            <li key={f.id}><button className="reflink linklike ta-left" onClick={() => p.onEntity("finding", f.id)}><Chip tone="bad">{f.age_days} d / SLA {f.sla_days} d</Chip><span>{f.title}</span></button></li>
          ))}
        </ul>
      )}
      <div className="dsec">
        <h4>Hosts past their priority SLA</h4>
        {late.length === 0 ? <p className="small muted">None.</p> : (
          <>
            <ul className="rd-list">
              {late.slice(0, 4).map((h) => (
                <li key={h.host}><button className="reflink linklike ta-left" onClick={() => p.go({ tab: "triage", filter: { q: h.host } })}><Chip tone="bad">{h.work?.priority}</Chip><span className="mono">{h.host}</span><span className="small muted">overdue {-(h.work?.sla?.left_days ?? 0)} d</span></button></li>
              ))}
            </ul>
            <button className="linklike small" onClick={() => p.go({ tab: "triage", filter: {} })}>{late.length} overdue in Work → Host decisions →</button>
          </>
        )}
      </div>
    </div>
  );
}

const Stat = ({ n, label, bad }: { n: number | string; label: string; bad?: boolean }) => (
  <div className={`rd-stat${bad && n ? " rd-bad" : ""}`}><b>{n}</b><span className="small muted">{label}</span></div>
);

function Regress(p: { findings: FindingsResponse["findings"]; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const r = openRegressions(p.findings);
  if (!r.length) return <p className="small">No finding has come back after being resolved.</p>;
  return (
    <div className="stack">
      <ul className="rd-list">
        {r.slice(0, 4).map((f) => <li key={f.id}><button className="reflink linklike ta-left" onClick={() => p.onEntity("finding", f.id)}><Chip tone={SEV_TONE[f.severity] ?? "muted"}>{f.severity}</Chip><span>{f.title}</span></button></li>)}
      </ul>
      <button className="linklike small" onClick={() => p.go({ tab: "findings", filter: { tag: "regression" } })}>{r.length} in Findings →</button>
    </div>
  );
}
