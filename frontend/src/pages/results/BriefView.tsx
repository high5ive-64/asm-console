// The remediation brief (#194): the second stage of the Work tab. Once a host is identified (status, owner, criticality)
// this pre-fills what a person needs to prioritise and fix it: why it ranks where it does, the issues with their
// exploitability, the attack paths and kill chain through it, who else shares its servers, and the fix. Read-only: the
// server owns every fact (GET /triage/brief); the only thing written here is the optional AI suggestion, which is advisory.
import { useState } from "react";
import { createPortal } from "react-dom";
import { api, ApiError, Brief, BriefWork, capabilities, NavLink } from "../../api";
import { AiMark, Button, Chip, Empty, LoadError, OutcomeChip } from "../../components/ui";
import { fixPlan, fmtHosts, missingIdentity, priorityTone, sevDotClass, slaText } from "../../transforms";
import { invalidateScan } from "../../scanData";
import { TicketMarkdown, TicketPanel, ticketLabel } from "./TicketPanel";
import { CRIT_LABEL, OpenEntity, useCardData } from "./shared";

const DECISION_LABEL: Record<string, string> = {
  ours_unrecorded: "Ours, not in the CMDB", third_party_ours: "Ours, run by a vendor", should_not_exist: "Shouldn't exist (decommission)",
  not_ours: "Not ours (wrong match)", investigating: "Investigating",
};
const EXPLOIT_LABEL: Record<string, string> = { act_now: "act now", verify: "verify" };

function Sec(props: { title: string; children: React.ReactNode }) {
  return <div className="dsec"><h4>{props.title}</h4>{props.children}</div>;
}

/** One step of the order of work: done, the one to do now, or still ahead. */
function Step(props: { n: number; title: string; state: "done" | "now" | "todo"; right?: React.ReactNode; children?: React.ReactNode }) {
  return (
    <section className={`wk-step wk-${props.state}`} aria-label={`Step ${props.n}: ${props.title}`}>
      <div className="wk-step-head">
        <span className={`tag ${props.state === "done" ? "tag-good" : props.state === "now" ? "tag-info" : "tag-muted"}`}>{props.state === "done" ? `${props.n} done` : props.state === "now" ? `${props.n} now` : String(props.n)}</span>
        <b>{props.title}</b>
        {props.right && <span className="wk-right small">{props.right}</span>}
      </div>
      {props.children}
    </section>
  );
}

export function BriefView(props: { scanId: string; host: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const { data: b, err, retry } = useCardData<Brief>(`/api/scans/${props.scanId}/triage/brief?host=${encodeURIComponent(props.host)}`);
  const [ai, setAi] = useState<{ busy: boolean; text: string | null; err: string | null }>({ busy: false, text: null, err: null });
  const [copied, setCopied] = useState(false);
  const [saveErr, setSaveErr] = useState<string | null>(null);
  const [ticketOpen, setTicketOpen] = useState(false);
  if (err) return <LoadError what="the brief" error={err} onRetry={retry} compact />;
  if (!b) return <Empty>Building the brief…</Empty>;
  const missing = missingIdentity({ decision: b.triage.decision, in_cmdb: b.asset?.in_cmdb, owner: b.triage.owner, criticality: b.triage.criticality });
  const kev = b.issues.filter((i) => i.kev).length;
  const actNow = b.issues.filter((i) => i.exploit === "act_now").length;
  const epss = Math.max(0, ...b.issues.map((i) => i.epss ?? 0));
  const plan = fixPlan(b.issues);
  const why = [...new Set([...b.risk.reasons, ...(b.issues[0]?.risk_reasons ?? [])])];   // the host's own exposure, then what drives its worst issue
  const suggest = async () => {
    setAi({ busy: true, text: null, err: null });
    try {
      const r = await api<{ content: string }>(`/api/scans/${props.scanId}/triage/ticket-ai`, { method: "POST", json: { host: b.host } });
      setAi({ busy: false, text: r.content, err: null });
    } catch (e) { setAi({ busy: false, text: null, err: e instanceof ApiError ? e.message : "The model couldn't suggest steps" }); }
  };
  const w: BriefWork | undefined = b.work;
  const applyOwner = async (owner: string | null, team: string | null) => {
    setSaveErr(null);
    try {
      await api(`/api/scans/${props.scanId}/triage`, { method: "PUT", json: { hosts: [b.host], ...(owner ? { owner } : { team }) } });
      retry();
    } catch (e) { setSaveErr(e instanceof ApiError ? e.message : "Couldn't save the owner"); }
  };
  const actionLines = (w?.actions ?? []).map((a) => {
    const extra = plan.find((p) => p.fix === a.text)?.hosts;
    return { ...a, extra: extra ? `the same fix applies on ${extra} other host${extra === 1 ? "" : "s"}` : "" };
  });
  const message = w ? [
    `${b.host}: ${w.priority ?? "no"} priority${w.sla ? `, due ${w.sla.due}` : ""}`,
    `Why: ${w.why.join("; ")}`,
    `Risk ${b.risk.score}/100 (${b.risk.band})${kev ? `; ${kev} known-exploited` : ""}${w.crown_links.length ? `; connected to ${w.crown_links.join(", ")}` : ""}`,
    "", "What we need from you:", ...actionLines.map((a, i) => `${i + 1}. ${a.text}`),
  ].join("\n") : "";
  const copy = () => { navigator.clipboard?.writeText(message).then(() => { setCopied(true); setTimeout(() => setCopied(false), 2000); }, () => undefined); };
  const asset = b.asset;
  return (
    <div className="brief">
      <div className="dtype">Remediation brief</div>
      <div className="dtitle mono">{b.host}</div>
      <div className="brief-head">
        {w?.priority && <span className={`tag tag-${priorityTone(w.priority)} tag-strong brief-pri`} title={w.why.join(" · ")}>{w.priority}</span>}
        <span className={`brief-score band-${b.risk.band}`} title="Risk score, 0 to 100">{b.risk.score}<small>/100 · {b.risk.band}</small></span>
        {w?.sla && <span className="muted small">first seen {w.sla.age_days} d ago</span>}
        <OutcomeChip outcome={w?.outcome} />
        {w?.stage === "escalate" && <Chip tone="good">Ready to escalate</Chip>}
        {w?.stage === "waiting" && <Chip tone="warn">Waiting on the owner</Chip>}
        <span className="muted small brief-id">
          {[b.triage.criticality ? CRIT_LABEL[b.triage.criticality] : null, b.triage.owner, b.triage.team].filter(Boolean).join(" · ") || "Not identified yet"}
        </span>
      </div>
      {w ? (
        <div className="wk-steps">
          {w.stage === "closed" && <p className="muted small" role="note">Marked not ours, so it is out of the queue. Change its asset status in Work to reopen it.</p>}
          <Step n={1} title="Is it ours?" state={w.stage === "identify" ? "now" : "done"} right={b.triage.decision ? DECISION_LABEL[b.triage.decision] ?? b.triage.decision : asset?.in_cmdb ? "In your CMDB" : "Needs an asset status"}>
            {asset && <p className="muted small mt-0">{[asset.ips[0] ? `Resolves to ${asset.ips[0]}` : null, asset.is_live ? `live${asset.http_status ? ` (${asset.http_status})` : ""}` : "not live", asset.ports.length ? `${asset.ports.length} open port${asset.ports.length === 1 ? "" : "s"}` : null, asset.in_cmdb ? "in your CMDB" : "not in your CMDB"].filter(Boolean).join(" · ")}</p>}
          </Step>
          <Step n={2} title="Who owns it?" state={w.stage === "identify" ? "todo" : w.stage === "owner" ? "now" : "done"} right={[b.triage.owner, b.triage.team].filter(Boolean).join(" · ") || "No owner yet"}>
            {w.suggested_owners.length > 0 && !(b.triage.owner || b.triage.team) && (
              <div className="small">
                <span className="muted">Suggested from related hosts: </span>
                {w.suggested_owners.map((s) => (
                  <span key={`${s.owner}${s.team}`} className="wk-sug">
                    <b>{s.owner ?? s.team}</b> <span className="muted">({s.why})</span>{" "}
                    <button type="button" className="linklike" onClick={() => applyOwner(s.owner, s.team)}>Use</button>
                  </span>
                ))}
                {saveErr && <span className="muted" role="alert"> {saveErr}</span>}
              </div>
            )}
            {missing.includes("criticality") && <p className="muted small mt-0">Criticality isn't set, so it counts as standard. Set it in Work to rank this host properly.</p>}
          </Step>
          <Step n={3} title={w.stage === "waiting" ? "Waiting on the owner" : "Escalate to the owner"} state={w.stage === "escalate" ? "now" : w.stage === "waiting" ? "done" : "todo"}
            right={w.sla ? <span className={w.sla.overdue ? "sla-over" : ""}>Due {w.sla.due} · {slaText(w.sla)}</span> : null}>
            <div className="wk-kv">
              <div><span className="lab">Risk</span><b>{b.risk.score} · {b.risk.band}</b></div>
              <div><span className="lab">Exploitability</span><b>{kev ? "Known exploited" : actNow ? "Act now" : "None known"}</b>{epss >= 0.1 && <span className="muted small"> EPSS {(epss * 100).toFixed(0)}%</span>}</div>
              <div><span className="lab">Criticality</span><b>{b.triage.criticality ? CRIT_LABEL[b.triage.criticality] ?? b.triage.criticality : "Standard"}</b>{w.crown_links.length > 0 && <span className="muted small"> next to {w.crown_links[0]}{w.crown_links.length > 1 ? ` +${w.crown_links.length - 1}` : ""}</span>}</div>
              <div><span className="lab">Exposure</span><b>{asset?.is_live ? "Internet-facing" : "Not live"}</b></div>
            </div>
            <div className="chips wk-why">{[...new Set([...w.why, ...why])].map((r) => <Chip key={r}>{r}</Chip>)}</div>
            {b.kill_chain.length > 0 && <p className="small"><span className="lab">Kill chain</span> {b.kill_chain.map((t) => t.name).join(" → ")}{w.crown_links.length > 0 ? `, reaching ${w.crown_links.join(", ")} (crown jewel)` : ""}</p>}
            <div className="wk-actions">
              <span className="lab">Actions expected from the owner</span>
              <ul className="small wk-check">
                {actionLines.map((a) => (
                  <li key={a.text}>{a.text}{a.closes.length > 0 && <div className="muted">Closes: {a.closes.slice(0, 3).join(", ")}{a.closes.length > 3 ? ` and ${a.closes.length - 3} more` : ""}{a.extra ? ` · ${a.extra}` : ""}</div>}</li>
                ))}
              </ul>
            </div>
            <div className="brief-ai">
              <Button small onClick={copy}>{copied ? "Copied" : "Copy as message"}</Button>{" "}
              <Button small kind={b.ticket?.url ? "secondary" : "primary"} onClick={() => setTicketOpen(true)}>{b.ticket?.url ? `Manage ticket ${ticketLabel(b.ticket.url)}` : "+ Create ticket"}</Button>{" "}
              {b.ticket?.url && b.ticket.state && <Chip tone={b.ticket.state === "closed" ? "good" : "warn"}>{b.ticket.state}</Chip>}{" "}
              <span title={capabilities().generate ? "Ask your local model for concrete steps (advisory)" : "Not available in the demo"}>
                <Button small disabled={!capabilities().generate || ai.busy} onClick={suggest}>{ai.busy ? "Thinking…" : "Suggest steps with AI"}</Button>
              </span>
              {ai.err && <span className="muted small" role="alert"> {ai.err}</span>}
            </div>
            {ai.text && <div className="brief-ai-out"><AiMark advisory /><TicketMarkdown md={ai.text} /></div>}
          </Step>
        </div>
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
      {ticketOpen && createPortal(   // to the body: the brief's drawer slides in, and a transformed parent would trap a fixed panel
        <TicketPanel scanId={props.scanId} host={b.host} ticket={b.ticket?.url ?? null} ticketLabel={b.ticket?.url ? ticketLabel(b.ticket.url) : ""}
          ticketState={b.ticket?.state} onCreated={() => { invalidateScan(props.scanId); retry(); }}
          onChanged={() => { invalidateScan(props.scanId); retry(); }} onClose={() => setTicketOpen(false)} />, document.body)}
    </div>
  );
}
