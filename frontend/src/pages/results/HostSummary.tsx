// The facts about one host, shared by the side panel and the host page.
import { Asset } from "../../api";
import { fmtDate } from "../../components/ui";
import { AssetStatus, CRIT_LABEL, EntityChip, HostEvidencePanel, HostingChips, OpenEntity, RiskChip, TlsChip, agePhrase, fileUrl } from "./shared";

export function HostSummary(props: { scanId: string; a: Asset; decisions: Record<string, string>; onEntity: OpenEntity }) {
  const { a, decisions } = props;
  const shot = a.screenshot ? fileUrl(props.scanId, a.screenshot) : undefined;
  const listed = a.evidence ? a.ports.filter((p) => !a.evidence!.ports.map(Number).includes(p)) : [];   // the evidence has the confirmed ports only, once checked
  return (
        <div className="dsec">
          <h4>Summary</h4>
          <div className="kv">
            <div className="k">HTTP status</div><div className="mono">{a.http_status ?? "—"}</div>
            <div className="k">Live</div><div>{a.is_live ? "yes" : "no"}</div>
            <div className="k">Asset status</div><div><AssetStatus inCmdb={a.in_cmdb} status={a.triage} suggestion={a.suggestion} labels={decisions} /></div>
            <div className="k">security.txt</div><div>{a.security_txt ? <span className="ep-mark ep-ok" title={a.security_txt}>✓ {a.security_txt.startsWith("mailto:") ? a.security_txt.slice(7) : a.security_txt.startsWith("http") ? "advertised" : a.security_txt}</span> : <span className="ep-mark ep-off">✗ none</span>}</div>
            {a.first_seen && (<><div className="k">First seen</div><div>{fmtDate(a.first_seen)} ({agePhrase(a.first_seen)})</div></>)}
            {a.risk_band && (<><div className="k">Risk</div><div><RiskChip score={a.risk} band={a.risk_band} reasons={a.risk_reasons} prefix="" />{!!a.risk_reasons?.length && <div className="muted small">why: {a.risk_reasons.join(", ")}</div>}</div></>)}
            {a.criticality && (<><div className="k">Criticality</div><div>{CRIT_LABEL[a.criticality] ?? a.criticality}</div></>)}
            <div className="k">TLS</div><div className="xlinks">{a.tls_version ?? <span className="muted">not checked</span>} <TlsChip expiry={a.tls_expiry} flags={a.tls_flags} /></div>
            {a.ports_confirmed && (<><div className="k">Confirmed open</div><div className="mono">{a.ports_confirmed.join(", ") || "nothing answered the port check"}</div></>)}
            {listed.length > 0 && (<><div className="k">Listed, not confirmed</div><div className="xlinks">{listed.map((p) => <EntityChip key={p} kind="port" value={p} risky={a.risky_ports.includes(p)} onEntity={props.onEntity} mono />)}</div></>)}
            <div className="k">Hosting</div><div className="xlinks"><HostingChips a={a} />{!a.third_party && !a.cdn && !a.edge?.cloud && <span className="muted">no CDN, WAF or cloud provider matched</span>}</div>
            {a.found_by?.length > 0 && (<><div className="k">Discovered via</div><div>{a.found_by.join(", ")}</div></>)}
          </div>
          {/* its findings are listed below, with the low and info ones too */}
          {a.evidence ? <HostEvidencePanel d={{ ...a.evidence, findings: [] }} risky={a.risky_ports} onEntity={props.onEntity} /> : <p className="muted small">No evidence collected for this host.</p>}
          {shot && <a href={shot} target="_blank" rel="noreferrer"><img className="shot" src={shot} alt={`Screenshot of ${a.host}`} /></a>}
        </div>
  );
}
