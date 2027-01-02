// One host on one page (Inventory > Hosts): whose it is and when it is due, its findings, what it is, what it links to and its history.
import { useState } from "react";
import { Brief, Changes, NavLink } from "../../api";
import { notCheckedText } from "../../briefing";
import { Button, Card, Chip, Empty, LoadError, fmtDate } from "../../components/ui";
import { useScan } from "../../scanData";
import { findingLabels, findingsOn, priorityTone, slaText, ticketLabel } from "../../transforms";
import { Glance, sevSegs } from "../../components/Glance";
import { AssetContext } from "./AssetContext";
import { HostSummary } from "./HostSummary";
import { HostWindow } from "./HostWindow";
import { NONE, OpenEntity, SEVS, SEV_TONE, agePhrase, pickAssets, pickFindings, pickTriage } from "./shared";

export function HostPage(props: { scanId: string; host: string; go: (l: NavLink) => void; onEntity: OpenEntity; onOpen: (id: number, sibs?: number[]) => void }) {
  const { scanId, host, go } = props;
  const assets = useScan(scanId, "/assets", pickAssets);
  const decisions = useScan<{ decisions?: Record<string, string> }>(scanId, "/assets").data?.decisions ?? {};
  const findings = useScan(scanId, "/findings", pickFindings);
  const t = useScan(scanId, "/triage", pickTriage, NONE).data?.find((h) => h.host === host);
  const brief = useScan<Brief>(scanId, `/triage/brief?host=${encodeURIComponent(host)}`);
  const unchecked = useScan<Changes>(scanId, "/changes").data?.findings?.not_checked?.filter((f) => f.host === host).length ?? 0;
  const [deciding, setDeciding] = useState(false);
  const [sev, setSev] = useState("");
  const back = <button type="button" className="linklike" onClick={() => go({ tab: "assets", filter: {} })}>‹ Back to Hosts</button>;
  const failed = [assets, findings].find((r) => r.error);
  if (failed) return <LoadError what="this host" error={failed.error} onRetry={failed.reload} />;
  if (!assets.data || !findings.data) return <Empty>Loading…</Empty>;
  const a = assets.data.find((x) => x.host === host);
  if (!a && !t) return <div className="stack">{back}<Empty>This scan has no host by that name.</Empty></div>;
  const { open, resolved } = findingsOn(findings.data, [host]);
  open.sort((x, y) => SEVS.indexOf(x.severity) - SEVS.indexOf(y.severity));
  const shown = open.some((f) => f.severity === sev) ? open.filter((f) => f.severity === sev) : open;      // the last one of that severity can close while it is picked
  const labels = findingLabels([...open, ...resolved.map((r) => r.f)]);
  const row = (f: (typeof open)[number], sibs: number[], note?: string) => (
    <div key={f.id}>
      <button type="button" className="reflink linklike ta-left" onClick={() => props.onOpen(f.id, sibs)}>
        <Chip tone={SEV_TONE[f.severity]}>{f.severity}</Chip> <span>{labels.get(f.id)}</span>{note && <span className="muted small"> {note}</span>}
      </button>
    </div>
  );
  const work = t?.work;
  return (
    <div className="stack host-page">
      <div>{back}</div>
      <Card>
        <h2 className="mono break-all">{host}</h2>
        <div className="inline wrap">
          {work?.priority && <span className={`tag tag-${priorityTone(work.priority)} tag-strong`}>{work.priority}</span>}
          {work?.priority && <span className={work.sla?.overdue ? "sla-over" : "muted"}>{slaText(work.sla)}</span>}
          <span>{t?.owner || t?.team ? [t.owner, t.team].filter(Boolean).join(" · ") : <span className="muted">No owner yet</span>}</span>
          {t?.ticket && (t.ticket.startsWith("http") ? <a href={t.ticket} target="_blank" rel="noreferrer">Ticket {ticketLabel(t.ticket)}{t.ticket_state ? ` (${t.ticket_state})` : ""}</a> : <span>Ticket {t.ticket}</span>)}
          {t && <Button small kind="primary" onClick={() => setDeciding(true)}>Decide…</Button>}
        </div>
        {!!work?.why.length && <p className="muted small">Why it ranks here: {work.why.join(" · ")}</p>}
      </Card>
      <Card title={`Open findings (${open.length})`}>
        <Glance name="Open findings by severity" segs={sevSegs((s) => open.filter((f) => f.severity === s).length)} on={(s) => s === sev && shown !== open} onPick={(s) => setSev(s === sev ? "" : s)}>
          <b>{open.filter((f) => f.severity === "critical" || f.severity === "high").length} of {open.length}</b> {open.length === 1 ? "is" : "are"} critical or high.
        </Glance>
        {shown.length ? <div className="reflist">{shown.map((f) => row(f, shown.map((x) => x.id)))}</div> : <p className="muted">No open findings on this host.</p>}
        {!!unchecked && (
          <div className="covgap">
            {notCheckedText(unchecked)}{" "}
            <button type="button" className="linklike" onClick={() => go({ tab: "changes", filter: { show: "not_checked" } })}>See which, and why</button>
          </div>
        )}
        {!!resolved.length && (
          <details>
            <summary>Resolved on this host ({resolved.length})</summary>
            <div className="reflist">{resolved.map(({ f, by }) => row(f, resolved.map((r) => r.f.id), by))}</div>
          </details>
        )}
      </Card>
      {a && <Card title="What it is"><HostSummary scanId={scanId} a={a} decisions={decisions} onEntity={props.onEntity} /></Card>}
      {brief.data && <Card><AssetContext linksOnly host={host} ctx={brief.data.context} onEntity={props.onEntity} onChanged={brief.reload} /></Card>}
      {brief.error ? <LoadError compact what="what this host links to" error={brief.error} onRetry={brief.reload} /> : null}
      <Card title="History">
        <ul>
          {a?.first_seen && <li>First seen {fmtDate(a.first_seen)} ({agePhrase(a.first_seen)})</li>}
          {t?.decision && <li><button type="button" className="linklike ta-left" onClick={() => setDeciding(true)}>Marked “{decisions[t.decision] ?? t.decision}”{t.decided_at ? ` on ${fmtDate(t.decided_at)}` : ""}{t.note ? `: ${t.note}` : ""}</button></li>}
          {t?.ticket_at && <li>{t.ticket?.startsWith("http") ? <a href={t.ticket} target="_blank" rel="noreferrer">Ticket linked {fmtDate(t.ticket_at)}</a> : <button type="button" className="linklike ta-left" onClick={() => setDeciding(true)}>Ticket linked {fmtDate(t.ticket_at)}</button>}</li>}
        </ul>
        {!a?.first_seen && !t?.decision && !t?.ticket_at && <p className="muted">Nothing recorded yet.</p>}
      </Card>
      {deciding && <HostWindow scanId={scanId} host={host} onClose={() => setDeciding(false)} />}
    </div>
  );
}
