// The "By fix" lens on Work (#217): the queue grouped by the one change that closes its findings, so a fix is one row
// however many hosts and owners it touches. Same per-host actions as the By host table: open the brief, open the ticket.
import { useState } from "react";
import type { TriageHost, WorkFix } from "../../api";
import { Chip } from "../../components/ui";
import { fixCounts, groupByOwner, missingIdentity, priorityTone, WORK_STAGES } from "../../transforms";
import { SlaBar } from "./SlaBar";
import { ticketLabel } from "./TicketPanel";

export type Lens = "host" | "fix";
const LENS_KEY = "asm-work-lens";

/** The chosen lens, remembered in this browser. */
/** `start` opens that view this once, for a link whose list needs it; the remembered choice stays. */
export function useLens(start?: Lens): [Lens, (l: Lens) => void] {
  const [lens, set] = useState<Lens>(() => { if (start) return start; try { return localStorage.getItem(LENS_KEY) === "fix" ? "fix" : "host"; } catch { return "host"; } });
  return [lens, (l) => { set(l); try { localStorage.setItem(LENS_KEY, l); } catch { /* private mode: the choice just isn't kept */ } }];
}

/** "By host | By fix", next to the strip label. */
export function LensSwitch({ lens, onLens }: { lens: Lens; onLens: (l: Lens) => void }) {
  return (
    <span className="seg lens-seg" role="group" aria-label="Group work by">
      {(["host", "fix"] as const).map((l) => (
        <button key={l} type="button" className={lens === l ? "on" : ""} aria-pressed={lens === l} onClick={() => onLens(l)}>By {l}</button>
      ))}
    </span>
  );
}

const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;

function FixRow({ fix, hosts, onBrief, onTicket }: { fix: WorkFix; hosts: Map<string, TriageHost>; onBrief: (h: string) => void; onTicket: (h: string) => void }) {
  const [open, setOpen] = useState(false);
  const c = fixCounts(fix.hosts);
  const parts = [c.overdue && `${c.overdue} overdue`, c.escalate && `${c.escalate} need escalating`, c.waiting && `${c.waiting} waiting on a ticket`].filter(Boolean);
  const clock = fix.hosts.filter((h) => h.sla).sort((a, b) => a.sla!.left_days - b.sla!.left_days)[0];
  return (
    <li className="fix-row" data-testid="fix-row">
      <div className="fix-head">
        <span className={`tag tag-${priorityTone(fix.priority)} tag-strong`}>{fix.priority}</span>
        <div className="fix-main">
          <button type="button" className="linklike fix-title" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? "▾" : "▸"} {fix.fix}</button>
          <div className="muted small fix-closes">closes {plural(fix.counts.findings, "finding")} · {plural(fix.counts.hosts, "host")} · {plural(fix.counts.owners, "owner")}</div>
          <div className="small fix-counts">{parts.length ? parts.join(" · ") : <span className="muted">nothing overdue</span>}</div>
        </div>
        <div className="fix-sla"><SlaBar w={clock ? { stage: clock.stage, priority: fix.priority, sla: clock.sla } : { stage: "escalate", priority: fix.priority, sla: null }} /></div>
      </div>
      {open && (
        <div className="fix-body">
          {groupByOwner(fix.hosts).map((g) => (
            <section key={g.owner ?? ""} className="fix-owner" aria-label={g.owner ?? "No owner"}>
              <h4 className="fix-owner-name">{g.owner ?? "No owner"} <span className="muted small">{plural(g.hosts.length, "host")}</span></h4>
              <ul className="fix-hosts">
                {g.hosts.map((h) => {
                  const t = hosts.get(h.host);
                  const step = WORK_STAGES.find((s) => s.id === h.stage);
                  const label = !t || missingIdentity(t).length ? "Brief anyway" : h.stage === "escalate" ? "Escalate ›" : "Brief ›";
                  const name = g.owner === null ? "Find owner ›" : label;
                  return (
                    <li key={h.host} className="fix-host">
                      <span className="mono">{h.host}</span>
                      {step && <span className={`step-pill step-${step.id}`}>{step.label}</span>}
                      <span className="muted small">{plural(h.findings, "finding")}</span>
                      {h.ticket
                        ? <><button type="button" className="linklike small mono" onClick={() => onTicket(h.host)} title="Open this host's ticket">{h.ticket.startsWith("http") ? ticketLabel(h.ticket) : h.ticket}</button>
                            {h.ticket_state && <Chip tone={h.ticket_state === "closed" ? "good" : "warn"}>{h.ticket_state}</Chip>}</>
                        : h.stage === "escalate" && <button type="button" className="linklike small" onClick={() => onTicket(h.host)} title="Review this host's ticket, then create it">+ Create ticket</button>}
                      <button type="button" className="btn btn-secondary btn-sm" aria-label={`${name.replace(" ›", "")} ${h.host}`} onClick={() => onBrief(h.host)}
                        title={g.owner === null ? "Open the brief: it suggests owners from hosts that share this server or domain" : "Open the remediation brief for this host"}>{name}</button>
                    </li>
                  );
                })}
              </ul>
            </section>
          ))}
        </div>
      )}
    </li>
  );
}

export function FixLens(props: { fixes: WorkFix[]; hosts: TriageHost[]; onBrief: (host: string) => void; onTicket: (host: string) => void }) {
  const byHost = new Map(props.hosts.map((h) => [h.host, h]));
  if (!props.fixes.length) return <p className="muted">No fixes match these filters: every host shown is closed, has no open findings, or is filtered out.</p>;
  return <ul className="fix-list" aria-label="Fixes, most urgent first">{props.fixes.map((f) => <FixRow key={f.key} fix={f} hosts={byHost} onBrief={props.onBrief} onTicket={props.onTicket} />)}</ul>;
}
