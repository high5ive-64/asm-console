// The slide-outs the Overview cards open (#192): the assets of one class, one ATT&CK tactic or technique, and the CVEs of one
// confidence. They only filter data the Results page already has; the server stays the owner of every derived fact.
import { useMemo, useState } from "react";
import type { Finding, MitreCoverage, NavLink } from "../../api";
import { useScan } from "../../scanData";
import { AssetClass, CLASS_LABEL, cveOf, fmtHosts, hostsOf, inClass, withConfidence, withTechnique, worstFirst } from "../../transforms";
import { Empty } from "../../components/ui";
import { ConfBadge, NONE, OpenEntity, VCONF_LABEL, VCONF_SUB, hostSeverity, isClosed, pickAssets, pickFindings, useCardData } from "./shared";

// not .sg-dot: its "high" is green, because it was made for AI-suggestion confidence
const dotClass = (sev: string) => `sev-dot sev-${sev === "critical" || sev === "high" ? "bad" : sev === "medium" ? "warn" : "low"}`;

function FindingRows({ fs, onEntity, cap = 30 }: { fs: Finding[]; onEntity: OpenEntity; cap?: number }) {
  const shown = fs.slice(0, cap);
  const order = shown.map((f) => f.id);
  return (
    <div className="reflist">
      {shown.map((f) => (
        <button key={f.id} className="reflink linklike ta-left" onClick={() => onEntity("finding", f.id, order)} title="Open finding">
          <span className="rk">{f.severity}</span>
          <span>
            {cveOf(f) ? <span className="mono">{cveOf(f)}</span> : f.title}
            {f.kev && <span className="exposed-flag" style={{ marginLeft: 6 }}>KEV</span>}
            {f.epss != null && f.epss >= 0.1 && <span className="muted small"> · EPSS {f.epss.toFixed(2)}</span>}
            {f.cvss != null && <span className="muted small"> · CVSS {f.cvss}</span>}
            <span className="muted small"> · {fmtHosts(hostsOf(f))}</span>
          </span>
        </button>
      ))}
      {fs.length > cap && <span className="muted small">…and {fs.length - cap} more</span>}
    </div>
  );
}

function HostRows({ hosts, onEntity }: { hosts: string[]; onEntity: OpenEntity }) {
  const shown = hosts.slice(0, 60);
  return (
    <div className="reflist">
      {shown.map((h) => (
        <button key={h} className="reflink linklike ta-left" onClick={() => onEntity("host", h, shown)} title="Open host">
          <span className="mono small">{h}</span>
        </button>
      ))}
      {hosts.length > 60 && <span className="muted small">…and {hosts.length - 60} more</span>}
    </div>
  );
}

const openFindings = (all: Finding[] | null | undefined): Finding[] => (all ?? []).filter((f) => !isClosed(f));
const hostsIn = (fs: Finding[]): string[] => [...new Set(fs.flatMap(hostsOf))].sort();

export function ClassView(props: { scanId: string; cls: AssetClass; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const assets = useScan(props.scanId, "/assets", pickAssets, NONE).data ?? null;
  const [liveOnly, setLiveOnly] = useState(false);
  const rows = useMemo(() => (assets ?? [])
    .filter((a) => inClass(a, props.cls) && (!liveOnly || a.is_live))
    .map((a) => ({ a, sev: hostSeverity(a), issues: Object.values(a.findings || {}).reduce((n, x) => n + (x || 0), 0) }))
    .sort((x, y) => y.issues - x.issues || x.a.host.localeCompare(y.a.host)), [assets, props.cls, liveOnly]);
  if (!assets) return <Empty>Loading…</Empty>;
  const bad = rows.filter((r) => r.sev === "critical" || r.sev === "high").length;
  return (
    <div>
      <div className="dtype">Exposure by asset class</div>
      <div className="dtitle">{CLASS_LABEL[props.cls]} · {rows.length}</div>
      <p className="muted small mt-4">
        {props.cls === "own" ? "Hosts you own that aren't behind a CDN." : props.cls === "third" ? "Hosts run by someone else (a vendor or SaaS)." : "Hosts fronted by a CDN, so the origin may be hidden."}
        {" "}{bad ? `${bad} with high or critical findings.` : "None have high or critical findings."} Most issues first.
      </p>
      <div className="dsec">
        <label className="check small"><input type="checkbox" checked={liveOnly} onChange={(e) => setLiveOnly(e.target.checked)} /> Live only</label>
        {rows.length === 0 ? <Empty>No hosts in this class.</Empty> : (
          <div className="reflist mt-8">
            {rows.slice(0, 80).map(({ a, sev, issues }) => (
              <button key={a.host} className="reflink linklike ta-left" onClick={() => props.onEntity("host", a.host, rows.slice(0, 80).map((r) => r.a.host))} title="Open host">
                <span className={dotClass(sev)} aria-hidden="true" />
                <span className="mono small">{a.host}</span>
                <span className="muted small"> · {issues} issue{issues === 1 ? "" : "s"}{a.is_live ? "" : " · not live"}</span>
              </button>
            ))}
            {rows.length > 80 && <span className="muted small">…and {rows.length - 80} more</span>}
          </div>
        )}
      </div>
      <div className="dsec"><button className="linklike" onClick={() => props.go({ tab: "assets", filter: {} })}>Open all in Inventory →</button></div>
    </div>
  );
}

export function TacticView(props: { scanId: string; id: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const { data: cov } = useCardData<MitreCoverage>(`/api/scans/${props.scanId}/mitre`);
  const all = useScan(props.scanId, "/findings", pickFindings, NONE).data ?? null;
  const tactic = cov?.tactics.find((t) => t.id === props.id);
  if (!cov || !all) return <Empty>Loading…</Empty>;
  if (!tactic) return <Empty>This tactic isn't in the scan any more.</Empty>;
  const ids = new Set(tactic.techniques.map((t) => t.id));
  const fs = openFindings(all).filter((f) => (f.attack ?? []).some((t) => ids.has(t))).sort(worstFirst);
  const hosts = hostsIn(fs);
  return (
    <div>
      <div className="dtype">ATT&amp;CK tactic</div>
      <div className="dtitle">{tactic.name}</div>
      <p className="muted small mt-4">{tactic.count} mapping{tactic.count === 1 ? "" : "s"} across {tactic.techniques.length} technique{tactic.techniques.length === 1 ? "" : "s"} · {fs.length} finding{fs.length === 1 ? "" : "s"} · {hosts.length} host{hosts.length === 1 ? "" : "s"}.</p>
      <div className="dsec">
        <h4>Techniques</h4>
        <div className="mitre-techs">
          {tactic.techniques.map((t) => (
            <button key={t.id} className="chip mitre chip-btn" onClick={() => props.onEntity("technique", t.id)} title={`${t.name} — ${t.count} finding${t.count === 1 ? "" : "s"}`}>{t.id} · {t.count}</button>
          ))}
        </div>
      </div>
      <div className="dsec"><h4>Findings, worst first ({fs.length})</h4><FindingRows fs={fs} onEntity={props.onEntity} /></div>
      <div className="dsec"><h4>Hosts affected ({hosts.length})</h4><HostRows hosts={hosts} onEntity={props.onEntity} /></div>
      <div className="dsec"><a href={tactic.url} target="_blank" rel="noreferrer">MITRE page for {tactic.name}</a></div>
    </div>
  );
}

export function TechniqueView(props: { scanId: string; id: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const { data: cov } = useCardData<MitreCoverage>(`/api/scans/${props.scanId}/mitre`);
  const all = useScan(props.scanId, "/findings", pickFindings, NONE).data ?? null;
  if (!cov || !all) return <Empty>Loading…</Empty>;
  const tactic = cov.tactics.find((t) => t.techniques.some((x) => x.id === props.id));
  const tech = tactic?.techniques.find((x) => x.id === props.id);
  if (!tactic || !tech) return <Empty>This technique isn't in the scan any more.</Empty>;
  const fs = withTechnique(openFindings(all), props.id).sort(worstFirst);
  const hosts = hostsIn(fs);
  const groups = [...new Set(fs.map((f) => f.group))];
  return (
    <div>
      <div className="dtype">ATT&amp;CK technique · {tactic.name}</div>
      <div className="dtitle"><span className="mono">{tech.id}</span> {tech.name}</div>
      <p className="muted small mt-4">{fs.length} finding{fs.length === 1 ? "" : "s"} on {hosts.length} host{hosts.length === 1 ? "" : "s"} map to this technique.</p>
      {groups.length > 0 && <p className="small mt-4"><span className="muted">Mapped from: </span>{groups.slice(0, 6).join(" · ")}{groups.length > 6 ? ` · +${groups.length - 6}` : ""}</p>}
      <div className="dsec"><h4>Findings, worst first ({fs.length})</h4><FindingRows fs={fs} onEntity={props.onEntity} /></div>
      <div className="dsec"><h4>Hosts affected ({hosts.length})</h4><HostRows hosts={hosts} onEntity={props.onEntity} /></div>
      <div className="dsec">
        <button className="linklike" onClick={() => props.go({ tab: "findings", filter: { attack: props.id } })}>Open all {fs.length} in Findings →</button>
        {" · "}<a href={tech.url} target="_blank" rel="noreferrer">MITRE page</a>
      </div>
    </div>
  );
}

/** id is "confirmed" (the whole row) or "confirmed|high" (one cell of the matrix). */
export function VconfView(props: { scanId: string; id: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const all = useScan(props.scanId, "/findings", pickFindings, NONE).data ?? null;
  const [conf, sev] = props.id.split("|");
  if (!all) return <Empty>Loading…</Empty>;
  const fs = withConfidence(openFindings(all), conf, sev || undefined).sort(worstFirst);
  const hosts = hostsIn(fs);
  return (
    <div>
      <div className="dtype">CVE confidence</div>
      <div className="dtitle"><ConfBadge c={conf} /> {sev ? `${sev} ` : ""}CVEs · {fs.length}</div>
      <p className="muted small mt-4">{VCONF_LABEL[conf]}: {VCONF_SUB[conf]}. {hosts.length} host{hosts.length === 1 ? "" : "s"}.</p>
      <div className="dsec"><h4>CVEs, worst first ({fs.length})</h4>{fs.length ? <FindingRows fs={fs} onEntity={props.onEntity} /> : <Empty>None of these are open any more.</Empty>}</div>
      <div className="dsec"><h4>Hosts behind them ({hosts.length})</h4><HostRows hosts={hosts} onEntity={props.onEntity} /></div>
      <div className="dsec"><button className="linklike" onClick={() => props.go({ tab: "findings", filter: { area: "vulns", confidence: conf, ...(sev ? { severity: sev } : {}) } })}>Open all in Findings →</button></div>
    </div>
  );
}
