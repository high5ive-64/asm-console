// The Risk dashboard (#218): why the risk is what it is. The verdict and its rules, where the score comes from, whether
// there is a clear attack path, crown jewels, how old the open findings are, and what came back. Everything is worked
// out here from data the other tabs already load; every number opens the place it comes from.
import { AttackPathsResponse, FindingsResponse, NavLink, TriageHost } from "../../api";
import { Ring, SegBar } from "../../components/Charts";
import { Card, Chip, Empty } from "../../components/ui";
import { useScan } from "../../scanData";
import { ageing, crownRisk, fmtHosts, likeliestPaths, openRegressions, overdueHosts, riskBreakdown, topScored } from "../../transforms";
import { mitreChips } from "./EntityDrawer";
import { RatingView } from "./OverviewDrawers";
import { AREA_LABEL, CAT_LABEL, OpenEntity, RiskChip, SEV_TONE } from "./shared";

const BAND_COLOR: Record<string, string> = { critical: "var(--bad)", high: "var(--warn)", medium: "var(--info)", low: "var(--muted)", unscored: "var(--panel-3)" };
const BANDS = ["critical", "high", "medium", "low", "unscored"];

export function RiskDashboard(props: { scanId: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const { scanId, go, onEntity } = props;
  const fd = useScan<FindingsResponse>(scanId, "/findings").data;
  const pd = useScan<AttackPathsResponse>(scanId, "/attack-paths").data;
  const td = useScan<{ hosts: TriageHost[] }>(scanId, "/triage").data;
  const findings = fd?.findings;
  const hosts = td?.hosts;
  return (
    <div className="rd-grid" data-testid="risk-dashboard">
      <Card title="Verdict and why" className="rd-wide"><RatingView scanId={scanId} go={go} /></Card>
      <Card title="Where the score comes from">{findings ? <Score findings={findings} go={go} onEntity={onEntity} /> : <Empty>Loading…</Empty>}</Card>
      <Card title="Is there a clear attack path?" actions={<button className="linklike small" onClick={() => go({ tab: "paths", filter: {} })}>All attack paths →</button>}>
        {pd ? <Paths data={pd} onEntity={onEntity} /> : <Empty>Loading…</Empty>}
      </Card>
      <Card title="Crown jewels and sensitive data">
        {hosts && findings ? <Crowns hosts={hosts} leaks={findings.filter((f) => (f.tags ?? []).includes("leak") && f.status !== "resolved" && f.status !== "false_positive").length} go={go} onEntity={onEntity} /> : <Empty>Loading…</Empty>}
      </Card>
      <Card title="Ageing and SLA">{findings && hosts ? <Aged findings={findings} hosts={hosts} go={go} onEntity={onEntity} /> : <Empty>Loading…</Empty>}</Card>
      <Card title="Regressions">{findings ? <Regress findings={findings} go={go} onEntity={onEntity} /> : <Empty>Loading…</Empty>}</Card>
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
          {segs.filter((s) => s.value).map((s) => <button key={s.key} className="chip" onClick={() => p.go({ tab: "findings", filter: {} })} title="Open the Findings tab">{s.value} {s.label}</button>)}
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
            <button className="linklike small" onClick={() => p.go({ tab: "triage", filter: {} })}>{late.length} overdue in Work → Triage →</button>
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
