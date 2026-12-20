// The remediation brief (#194): the second stage of the Work tab. Once a host is identified (status, owner, criticality)
// this pre-fills what a person needs to prioritise and fix it: why it ranks where it does, the issues with their
// exploitability, the attack paths and kill chain through it, who else shares its servers, and the fix. The server owns every
// fact (GET /triage/brief); the four steps (HostTriage, shared with a finding's Triage tab) save a person's choices, and the
// optional AI suggestion is advisory.
import { Brief, NavLink } from "../../api";
import { Button, Chip, Empty, LoadError } from "../../components/ui";
import { fmtHosts, sevDotClass } from "../../transforms";
import { HostTriage } from "./HostTriage";
import { OpenEntity, useCardData } from "./shared";

const EXPLOIT_LABEL: Record<string, string> = { act_now: "act now", verify: "verify" };

function Sec(props: { title: string; children: React.ReactNode }) {
  return <div className="dsec"><h4>{props.title}</h4>{props.children}</div>;
}

export function BriefView(props: { scanId: string; host: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const { data: b, err, retry } = useCardData<Brief>(`/api/scans/${props.scanId}/triage/brief?host=${encodeURIComponent(props.host)}`);
  if (err) return <LoadError what="the brief" error={err} onRetry={retry} compact />;
  if (!b) return <Empty>Building the brief…</Empty>;
  const kev = b.issues.filter((i) => i.kev).length;
  const actNow = b.issues.filter((i) => i.exploit === "act_now").length;
  const epss = Math.max(0, ...b.issues.map((i) => i.epss ?? 0));
  const why = [...new Set([...b.risk.reasons, ...(b.issues[0]?.risk_reasons ?? [])])];   // the host's own exposure, then what drives its worst issue
  const w = b.work;
  return (
    <div className="brief">
      <div className="dtype">Remediation brief</div>
      <div className="dtitle mono">{b.host}</div>
      {w ? (
        <HostTriage b={b} scanId={props.scanId} retry={retry} />
      ) : (
        <Sec title="Why it ranks here">
          <div className="chips">{why.length ? why.map((r) => <Chip key={r}>{r}</Chip>) : <span className="muted small">Nothing raises it above baseline.</span>}</div>
        </Sec>
      )}
      <Sec title={`Issues · ${b.issues.length + b.more_issues}`}>
        {b.issues.length === 0 ? <Empty>No open issues on this host.</Empty> : (
          <>
            <p className="muted small mt-0">
              {kev ? `${kev} known-exploited (KEV). ` : ""}{actNow ? `${actNow} to act on now. ` : ""}{epss >= 0.1 ? `Highest exploit likelihood ${(epss * 100).toFixed(0)}% (EPSS). ` : ""}
              {!kev && !actNow && epss < 0.1 ? "None are known to be exploited. " : ""}Worst risk first.
            </p>
            <div className="reflist">
              {b.issues.map((i) => (
                <button key={i.fid} className="reflink linklike ta-left" onClick={() => props.onEntity("finding", i.fid, b.issues.map((x) => x.fid))} title="Open the finding">
                  <span className={sevDotClass(i.severity)} aria-hidden="true" />
                  <span>
                    {i.title}
                    {i.kev && <span className="exposed-flag" style={{ marginLeft: 6 }}>KEV</span>}
                    {i.exploit && <span className="muted small"> · {EXPLOIT_LABEL[i.exploit] ?? i.exploit}</span>}
                    <span className="muted small"> · risk {i.risk}{i.cvss != null ? ` · CVSS ${i.cvss}` : ""}{i.regression ? " · regression" : ""}
                      {i.other_hosts.length ? ` · also on ${fmtHosts(i.other_hosts)}` : ""}</span>
                  </span>
                </button>
              ))}
              {b.more_issues > 0 && <span className="muted small">…and {b.more_issues} more in Findings</span>}
            </div>
          </>
        )}
      </Sec>
      {b.paths.length > 0 && (
        <Sec title={`Attack paths · ${b.paths.length}`}>
          <ul className="brief-paths small">
            {b.paths.map((p) => (
              <li key={p.title}>
                <b>{p.title}</b> <span className="muted">· {p.likelihood} likelihood · {p.steps.length} steps</span>
                {p.recommendation && <div className="muted">{p.recommendation}</div>}
              </li>
            ))}
          </ul>
          <p className="muted small">Theoretical: modelled from what the scan saw, not exercised.</p>
        </Sec>
      )}
      {b.kill_chain.length > 0 && (
        <Sec title="Kill chain (ATT&CK)">
          {b.kill_chain.map((t) => (
            <div key={t.id} className="brief-tactic">
              <button className="linklike small" onClick={() => props.onEntity("tactic", t.id)}><b>{t.name}</b></button>
              <span className="chips">{t.techniques.map((x) => (
                <button key={x.id} type="button" className="chip mitre chip-btn mono" onClick={() => props.onEntity("technique", x.id)} title={x.name}>{x.id} · {x.count}</button>
              ))}</span>
            </div>
          ))}
        </Sec>
      )}
      {b.co_hosted.length > 0 && (
        <Sec title={`Shares servers with · ${b.co_hosted.length}`}>
          <p className="muted small mt-0">A compromise here could reach these hosts.</p>
          <div className="chips">{b.co_hosted.slice(0, 20).map((c) => (
            <button key={c.host} type="button" className="chip chip-btn mono" onClick={() => props.onEntity("host", c.host)}>{c.host}</button>
          ))}</div>
        </Sec>
      )}
      <div className="dsec brief-actions">
        <Button small onClick={() => props.onEntity("host", b.host)}>Open host</Button>
        <Button small onClick={() => props.go({ tab: "findings", filter: { q: b.host } })}>All findings for this host</Button>
      </div>
    </div>
  );
}
