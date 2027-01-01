// The per-host work controls (criticality, owner, team, ticket, note): shared by the Host decisions tab and the finding page.
import { useCallback, useEffect, useState } from "react";
import { api, TriageHost } from "../../api";
import { useToast } from "../../components/ui";
import { NoteBox } from "./shared";
import { TicketState, ticketLabel } from "./TicketPanel";

export function WfInput(props: { label: string; value: string; placeholder: string; onSave: (v: string) => void }) {
  const [v, setV] = useState(props.value);
  useEffect(() => setV(props.value), [props.value]);
  return (
    <label className="wf-field">
      <span className="wf-label">{props.label}</span>
      <input
        className="wf-input mono"
        value={v}
        placeholder={props.placeholder}
        maxLength={200}
        onChange={(e) => setV(e.target.value)}
        onBlur={() => v !== props.value && props.onSave(v)}
        onKeyDown={(e) => { if (e.key === "Enter") (e.target as HTMLInputElement).blur(); }}
      />
    </label>
  );
}

/** How often an open Host decisions tab re-asks the provider for each linked ticket's state. */
const TICKET_POLL_MS = 60_000;


/** A linked ticket on a host that isn't under investigation: read-only, with the last state seen (#94). */
export function TriageWorkflow({ h, save, openTicket, scanId, onTicketChange }: { h: TriageHost; save: (hs: string[], body: { note?: string; owner?: string; team?: string; ticket?: string; criticality?: string }) => void; openTicket: (host: string) => void; scanId: string; onTicketChange: () => void }) {
  const isUrl = !!h.ticket && h.ticket.startsWith("http");
  const toast = useToast();
  const [tstate, setTstate] = useState<string | null>(null);
  const loadStatus = useCallback(() => {
    if (!isUrl) { setTstate(null); return; }
    api<{ state: string; resolved?: number; reopened?: number }>(`/api/scans/${scanId}/triage/ticket-status?host=${encodeURIComponent(h.host)}`)
      .then((r) => {
        setTstate(r.state);
        const n = (k: number) => `${k} finding${k === 1 ? "" : "s"}`;
        if (r.resolved) toast(`Ticket closed: ${n(r.resolved)} on ${h.host} marked resolved`, "good");
        if (r.reopened) toast(`Ticket reopened: ${n(r.reopened)} on ${h.host} back to their earlier status`);
        // reload the list when findings moved, or when the state the ticket filter reads (h.ticket_state) is stale
        if (r.resolved || r.reopened || ((r.state === "open" || r.state === "closed") && r.state !== h.ticket_state)) onTicketChange();
      }).catch(() => setTstate(null));
  }, [isUrl, scanId, h.host, h.ticket_state, toast, onTicketChange]);
  // the live state; when the provider can't say (unreachable, no credentials, the demo), the last one seen
  const shown = tstate && tstate !== "unknown" ? tstate : h.ticket_state ?? tstate;
  useEffect(() => { loadStatus(); }, [loadStatus, h.ticket]);
  // re-polls only while this row is on screen and the tab is visible, to keep the badge fresh; resolving findings
  // when nobody is looking is the server-side poller's job (ticket_poller.py, #87)
  useEffect(() => {
    if (!isUrl) return;
    const poll = () => { if (!document.hidden) loadStatus(); };
    const id = window.setInterval(poll, TICKET_POLL_MS);
    document.addEventListener("visibilitychange", poll);
    return () => { window.clearInterval(id); document.removeEventListener("visibilitychange", poll); };
  }, [isUrl, loadStatus]);
  return (
    <div className="triage-wf">
      <label className="wf-field">
        <span className="wf-label">Criticality</span>
        <select className="wf-input" value={h.criticality ?? "standard"} onChange={(e) => save([h.host], { criticality: e.target.value })}>
          <option value="crown_jewel">Crown jewel</option>
          <option value="standard">Standard</option>
          <option value="low">Low</option>
        </select>
      </label>
      <WfInput label="Owner" value={h.owner ?? ""} placeholder="name / email" onSave={(v) => save([h.host], { owner: v })} />
      <WfInput label="Team" value={h.team ?? ""} placeholder="team" onSave={(v) => save([h.host], { team: v })} />
      {isUrl ? (
        <div className="wf-field">
          <span className="wf-label">Ticket</span>
          <span className="wf-ticket-val">
            <a className="linklike mono" href={h.ticket!} target="_blank" rel="noreferrer">{ticketLabel(h.ticket!)}</a>
            <TicketState state={shown} />
            <button type="button" className="linklike small" onClick={loadStatus} title="Refresh ticket status">↻</button>
            <button type="button" className="linklike small" onClick={() => save([h.host], { ticket: "" })} aria-label="Unlink ticket" title="Unlink this ticket (it stays open in the provider)">×</button>
          </span>
        </div>
      ) : (
        <WfInput label="Ticket" value={h.ticket ?? ""} placeholder="JIRA-123" onSave={(v) => save([h.host], { ticket: v })} />
      )}
      {/* its own line, so the ticket line keeps its width and the table's columns don't move */}
      {isUrl && (
        <div className="wf-field">
          <span className="wf-label" aria-hidden="true" />
          <button type="button" className="linklike small" onClick={() => openTicket(h.host)} title="Comment on this ticket, or close, reopen or move it">Manage ticket</button>
        </div>
      )}
      {/* one ticket per host (#116): create only while none is linked; the panel guards against a double send */}
      {!h.ticket && (
        <button type="button" className="linklike small wf-ticket-btn" onClick={() => openTicket(h.host)}
          title="Review this host's ticket (description, triage, remediation), then create it in GitHub, Jira or ServiceNow">+ Create ticket</button>
      )}
      <NoteBox initial={h.note ?? ""} placeholder="Message / context…" onSave={(n) => save([h.host], { note: n })} compact />
    </div>
  );
}

