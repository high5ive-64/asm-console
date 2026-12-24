// A finding's place in the work pipeline (#214): the chips every list row shares, and the lifecycle rail with the per-host
// table in the finding drawer. The server owns the facts (stage, owner, ticket); this only draws them.
import { useState } from "react";
import { createPortal } from "react-dom";
import { api, FindingDetail, WorkRow, WorkSummary } from "../../api";
import { Button, OutcomeChip } from "../../components/ui";
import { invalidateScan } from "../../scanData";
import { priorityTone, railSteps, slaText, WORK_STAGES } from "../../transforms";
import { OpenEntity } from "./shared";
import { TicketPanel, TicketState, ticketLabel } from "./TicketPanel";

/** One small pill per stage that has hosts, then the owner and the ticket. Plain text, so it can sit inside a button row,
 * unless onStage is given: then each stage pill is a button (never pass it inside another button). */
export function WorkChips({ work, onStage }: { work?: WorkSummary | null; onStage?: () => void }) {
  if (!work || !work.hosts) return null;
  const pills = WORK_STAGES.filter((s) => work.stages[s.id]);
  return (
    <span className="work-chips">
      {pills.map((s) => {
        const title = `${work.stages[s.id]} host${work.stages[s.id] === 1 ? "" : "s"}: ${s.label}`;
        const text = `${work.stages[s.id]} ${s.short}`;
        return onStage
          ? <button type="button" key={s.id} className={`step-pill step-${s.id}`} title={title} onClick={onStage}>{text}<span className="sr-only">, open triage</span></button>
          : <span key={s.id} className={`step-pill step-${s.id}`} title={title}>{text}</span>;
      })}
      {work.owners.length > 0 && <span className="muted small work-owner" title={work.owners.join(", ")}>{work.owners[0]}{work.owners.length > 1 ? ` +${work.owners.length - 1}` : ""}</span>}
      {work.tickets.map((t) => (
        <span key={t.ticket} className="small work-ticket"><span className="mono">{ticketLabel(t.ticket)}</span> <TicketState state={t.state} /></span>
      ))}
    </span>
  );
}

const ACTION: Partial<Record<WorkRow["stage"], string>> = { identify: "Identify", owner: "Find owner", escalate: "Escalate", waiting: "Open ticket" };

/** The lifecycle rail across the top of the finding drawer. */
export function LifecycleRail({ rows }: { rows: WorkRow[] }) {
  return (
    <>
      <ol className="work-rail" aria-label="Lifecycle of this finding">
        {railSteps(rows).map((s) => (
          <li key={s.id} className={`rail-${s.state}${s.info ? " rail-info" : ""}${s.bad ? " rail-bad" : ""}`} aria-current={s.state === "now" ? "step" : undefined}>
            <span className="rail-dot" aria-hidden="true">{s.state === "done" ? "✓" : ""}</span>
            <span>{s.label}<span className="sr-only"> ({s.state === "now" ? "current" : s.state === "done" ? "done" : "not yet"})</span></span>
          </li>
        ))}
      </ol>
      <p className="muted small work-note">The rail shows the furthest-behind open host; each host's own position is in the table below.</p>
    </>
  );
}

/** The finding drawer's work section: the rail, then one row per host with the one next action for its stage. */
export function FindingWork({ d, scanId, onEntity }: { d: FindingDetail; scanId: string; onEntity: OpenEntity }) {
  const [work, setWork] = useState(d.work);
  const [ticketHost, setTicketHost] = useState<string | null>(null);
  if (!work || !work.rows.length) return null;
  const reload = () => {
    invalidateScan(scanId);
    api<FindingDetail>(`/api/scans/${scanId}/findings/${d.id}`).then((x) => setWork(x.work)).catch(() => undefined);
  };
  const th = work.rows.find((r) => r.host === ticketHost);
  const linked = th?.ticket && th.ticket.startsWith("http") ? th.ticket : null;
  return (
    <div className="dsec work-sec">
      <h4>Work</h4>
      <LifecycleRail rows={work.rows} />
      <table className="table compact stack-sm work-table">
        <thead><tr><th>Host</th><th>Stage</th><th>Owner</th><th>Ticket</th><th>SLA</th><th><span className="sr-only">Next action</span></th></tr></thead>
        <tbody>
          {work.rows.map((r) => {
            const step = WORK_STAGES.find((s) => s.id === r.stage);
            return (
              <tr key={r.host}>
                <td data-label="Host"><button className="chip mono" onClick={() => onEntity("host", r.host)} title="Open host">{r.host}</button></td>
                <td data-label="Stage">{step && <span className={`step-pill step-${step.id}`}>{step.short}</span>} <OutcomeChip outcome={r.outcome} /></td>
                <td data-label="Owner" className="small">{r.owner || r.team || <span className="muted">none yet</span>}</td>
                <td data-label="Ticket" className="small">{r.ticket ? <><span className="mono">{ticketLabel(r.ticket)}</span> <TicketState state={r.ticket_state} /></> : <span className="muted">none</span>}</td>
                <td data-label="SLA" className={`small${r.sla?.overdue ? " work-overdue" : ""}`}>{r.priority && <span className={`tag tag-${priorityTone(r.priority)}`}>{r.priority}</span>} {slaText(r.sla)}</td>
                <td data-label="Next">
                  {ACTION[r.stage] && (
                    <Button small onClick={() => (r.stage === "waiting" ? setTicketHost(r.host) : onEntity("brief", r.host))}>{ACTION[r.stage]}<span className="sr-only"> for {r.host}</span></Button>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {ticketHost && createPortal(   // to the body, like the brief: the drawer slides in, and a transformed parent would trap a fixed panel
        <TicketPanel scanId={scanId} host={ticketHost} ticket={linked} ticketLabel={linked ? ticketLabel(linked) : ""} ticketState={th?.ticket_state}
          onCreated={reload} onChanged={reload} onClose={() => setTicketHost(null)} />, document.body)}
    </div>
  );
}
