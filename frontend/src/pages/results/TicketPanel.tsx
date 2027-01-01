// The ticket panel (#169), opened from a Host decisions row. Before a ticket exists: preview the draft (Description,
// Triage, Remediation), edit any section, ask the local model for steps, add notes and links, then Create sends
// exactly what is shown. Once linked: post notes and links as comments (the description is never rewritten)
// and close, reopen or set it in progress, which resolves or restores the host's findings like the tool would.
import { Fragment, useCallback, useEffect, useEffectEvent, useId, useRef, useState } from "react";
import type { ReactNode } from "react";
import { api, ApiError, TicketDraft, TicketLink, TicketSections, TicketStatus } from "../../api";
import { AiMark, Button, Chip, LoadError, useToast } from "../../components/ui";
import { blocks, spans } from "../../ticketMarkdown";

const PROVIDER: Record<string, string> = { github: "GitHub", jira: "Jira", servicenow: "ServiceNow" };
const SECTIONS: [keyof TicketSections, string][] = [["description", "Description"], ["triage", "Triage"], ["remediation", "Remediation"]];
const AI_HEADING = "### Suggested by AI";
const isUrl = (s: string) => /^https?:\/\/\S+$/.test(s.trim());
const errText = (e: unknown, fallback: string) => (e instanceof ApiError ? e.message : fallback);

function Inline({ text }: { text: string }) {
  return (
    <>
      {spans(text).map((s, i) =>
        s.kind === "bold" ? <strong key={i}>{s.text}</strong>
          : s.kind === "code" ? <code key={i}>{s.text}</code>
            : s.kind === "link" ? <a key={i} href={s.url} target="_blank" rel="noreferrer">{s.text}</a>
              : <Fragment key={i}>{s.text}</Fragment>)}
    </>
  );
}

/** A section as the ticketing tool will show it. */
export function TicketMarkdown({ md }: { md: string }) {
  const bs = blocks(md);
  if (!bs.length) return <p className="muted small">Empty: this section won't be sent.</p>;
  return (
    <div className="tk-md">
      {bs.map((b, i) => {
        if (b.type === "heading") return b.level <= 2 ? <h3 key={i}><Inline text={b.text} /></h3> : <h4 key={i}><Inline text={b.text} /></h4>;
        if (b.type === "para") return <p key={i}>{b.lines.map((l, j) => <Fragment key={j}>{j > 0 && <br />}<Inline text={l} /></Fragment>)}</p>;
        const items = b.items.map((it, j) => <li key={j}><Inline text={it} /></li>);
        return b.type === "bullets" ? <ul key={i}>{items}</ul> : <ol key={i}>{items}</ol>;
      })}
    </div>
  );
}

function Section(props: { label: string; value: string; original: string; max: number; onChange: (v: string) => void; extra?: ReactNode }) {
  const [editing, setEditing] = useState(false);
  const edited = props.value !== props.original;
  return (
    <section className="tk-section" aria-label={props.label}>
      <div className="tk-section-head">
        <span className="tk-section-name">{props.label}</span>
        {edited && <Chip tone="info" size="sm">edited</Chip>}
        {props.value.includes(AI_HEADING) && <AiMark advisory />}
        <span className="tk-section-actions">
          {props.extra}
          {edited && <button type="button" className="linklike small" onClick={() => props.onChange(props.original)}>Reset</button>}
          <button type="button" className="linklike small" aria-pressed={editing} onClick={() => setEditing(!editing)}>
            {editing ? "Preview" : "Edit"}
          </button>
        </span>
      </div>
      {editing
        ? <textarea className="tk-edit mono" aria-label={`${props.label} (Markdown)`} value={props.value} maxLength={props.max}
            onChange={(e) => props.onChange(e.target.value)} />
        : <TicketMarkdown md={props.value} />}
    </section>
  );
}

/** The operator's own note and links: sent with Create, or posted later as a comment. */
function NotesAndLinks(props: { note: string; setNote: (v: string) => void; links: TicketLink[]; setLinks: (l: TicketLink[]) => void;
  limits: { note: number; links: number }; noteLabel: string }) {
  const id = useId();
  const set = (i: number, patch: Partial<TicketLink>) => props.setLinks(props.links.map((l, j) => (j === i ? { ...l, ...patch } : l)));
  return (
    <div className="tk-notes">
      <label className="tk-label" htmlFor={`${id}-note`}>{props.noteLabel}</label>
      <textarea id={`${id}-note`} className="tk-note" value={props.note} maxLength={props.limits.note}
        placeholder="Context for whoever picks this up. @mentions work here." onChange={(e) => props.setNote(e.target.value)} />
      <div className="tk-links" role="group" aria-label="Links">
        {props.links.map((l, i) => {
          const bad = !!l.url && !isUrl(l.url);
          return (
            <div key={i} className="tk-link-row">
              <input className="wf-input" aria-label={`Link ${i + 1} label`} placeholder="Label (optional)" maxLength={200}
                value={l.label} onChange={(e) => set(i, { label: e.target.value })} />
              <input className="wf-input mono" aria-label={`Link ${i + 1} address`} placeholder="https://…" maxLength={2000}
                aria-invalid={bad} value={l.url} onChange={(e) => set(i, { url: e.target.value })} />
              <button type="button" className="linklike small" aria-label={`Remove link ${i + 1}`}
                onClick={() => props.setLinks(props.links.filter((_, j) => j !== i))}>×</button>
              {bad && <span className="tk-link-err small" role="alert">Use an http:// or https:// address</span>}
            </div>
          );
        })}
        {props.links.length < props.limits.links && (
          <button type="button" className="linklike small" onClick={() => props.setLinks([...props.links, { label: "", url: "" }])}>+ Add link</button>
        )}
      </div>
    </div>
  );
}

const cleanLinks = (links: TicketLink[]) => links.filter((l) => l.url.trim()).map((l) => ({ label: l.label.trim(), url: l.url.trim() }));
const linksOk = (links: TicketLink[]) => links.every((l) => !l.url.trim() || isUrl(l.url));

function NewTicket(props: { scanId: string; host: string; onCreated: (ticket: string) => void; setDirty: (d: boolean) => void }) {
  const toast = useToast();
  const [draft, setDraft] = useState<TicketDraft | null>(null);
  const [loadErr, setLoadErr] = useState<unknown>(null);
  const [title, setTitle] = useState("");
  const [sections, setSections] = useState<TicketSections | null>(null);
  const [note, setNote] = useState("");
  const [links, setLinks] = useState<TicketLink[]>([]);
  const [busy, setBusy] = useState<"" | "ai" | "create">("");
  const sending = useRef(false);
  const load = useCallback(() => {
    setLoadErr(null);
    api<TicketDraft>(`/api/scans/${props.scanId}/triage/ticket-draft?host=${encodeURIComponent(props.host)}`)
      .then((d) => { setDraft(d); setTitle(d.title); setSections(d.sections); })
      .catch(setLoadErr);
  }, [props.scanId, props.host]);
  useEffect(load, [load]);
  const dirty = !!draft && !!sections && (title !== draft.title || note.trim() !== "" || cleanLinks(links).length > 0
    || SECTIONS.some(([k]) => sections[k] !== draft.sections[k]));
  const { setDirty } = props;
  useEffect(() => setDirty(dirty), [dirty, setDirty]);

  if (loadErr) return <div className="drawer-body"><LoadError what="the ticket draft" error={loadErr} onRetry={load} /></div>;
  if (!draft || !sections) return <div className="drawer-body"><p className="muted">Building the ticket from this host's findings…</p></div>;

  const suggest = async () => {
    setBusy("ai");
    try {
      const r = await api<{ content: string }>(`/api/scans/${props.scanId}/triage/ticket-ai`, { method: "POST", json: { host: props.host } });
      setSections((s) => s && { ...s, remediation: `${s.remediation.trimEnd()}\n\n${r.content}` });
      toast("AI steps added to Remediation: review them before you create the ticket", "info");
    } catch (e) { toast(errText(e, "The model couldn't suggest steps"), "bad"); }
    finally { setBusy(""); }
  };
  const create = async () => {
    if (sending.current) return;          // one ticket per host (#116): a double click must not send twice
    sending.current = true;
    setBusy("create");
    try {
      const r = await api<{ ticket: string; ref: string }>(`/api/scans/${props.scanId}/triage/ticket`, {
        method: "POST", json: { host: props.host, title: title.trim(), sections, note, links: cleanLinks(links) } });
      toast(`Ticket created: ${r.ref}`, "good");
      props.setDirty(false);
      props.onCreated(r.ticket);
    } catch (e) { toast(errText(e, "Couldn't create the ticket"), "bad"); }
    finally { sending.current = false; setBusy(""); }
  };
  const provider = draft.provider ? PROVIDER[draft.provider] ?? draft.provider : null;
  const canCreate = !!provider && !!title.trim() && linksOk(links) && !busy;
  return (
    <>
      <div className="drawer-body tk-body">
        {!provider && (
          <p className="tk-warn small" role="note">No ticketing connection yet: add GitHub, Jira or ServiceNow in Settings → Sources &amp; keys → Ticketing to create this ticket. You can still review the draft.</p>
        )}
        <label className="tk-label" htmlFor="tk-title">Title</label>
        <input id="tk-title" className="wf-input tk-title" value={title} maxLength={draft.limits.title} onChange={(e) => setTitle(e.target.value)} />
        {SECTIONS.map(([k, label]) => (
          <Section key={k} label={label} value={sections[k]} original={draft.sections[k]} max={draft.limits.section}
            onChange={(v) => setSections({ ...sections, [k]: v })}
            extra={k === "remediation" && (
              <button type="button" className="linklike small" disabled={!!busy} onClick={suggest}
                title="Ask your local model for steps specific to this host (advisory: you review them before sending)">
                {busy === "ai" ? "Asking the model…" : "Suggest with AI"}
              </button>
            )} />
        ))}
        <NotesAndLinks note={note} setNote={setNote} links={links} setLinks={setLinks} limits={draft.limits} noteLabel="Notes (added to the ticket)" />
      </div>
      <div className="tk-foot">
        <span className="muted small">Sends exactly what's shown{provider ? ` to ${provider}` : ""}.</span>
        <Button kind="primary" disabled={!canCreate} onClick={create}>
          {busy === "create" ? "Creating…" : provider ? `Create ticket in ${provider}` : "Create ticket"}
        </Button>
      </div>
    </>
  );
}

const STATE_ACTION: Record<TicketStatus, string> = { closed: "Close ticket", open: "Reopen", in_progress: "Mark in progress" };

function LinkedTicket(props: { scanId: string; host: string; ticket: string; label: string; state: string | null | undefined;
  onChanged: () => void; onPolled?: () => void; setDirty: (d: boolean) => void }) {
  const toast = useToast();
  // the server acts when the state differs from the last one it saw: a host can be marked fixed without a whole finding being counted
  const polled = useEffectEvent((r: { state: string; resolved?: number; reopened?: number }) => {
    if (r.resolved || r.reopened || ((r.state === "open" || r.state === "closed") && r.state !== props.state)) props.onPolled?.();
  });
  const [state, setState] = useState<string | null | undefined>(props.state);
  const [statuses, setStatuses] = useState<TicketStatus[] | null>(null);
  const [note, setNote] = useState("");
  const [links, setLinks] = useState<TicketLink[]>([]);
  const [changeNote, setChangeNote] = useState("");
  const [busy, setBusy] = useState("");
  useEffect(() => {
    api<{ state: string; statuses?: TicketStatus[]; resolved?: number; reopened?: number }>(`/api/scans/${props.scanId}/triage/ticket-status?host=${encodeURIComponent(props.host)}`)
      .then((r) => { if (r.state === "open" || r.state === "closed") setState(r.state); setStatuses(r.statuses ?? []); polled(r); })
      .catch(() => setStatuses([]));
  }, [props.scanId, props.host]);
  const { setDirty } = props;
  useEffect(() => setDirty(note.trim() !== "" || changeNote.trim() !== "" || cleanLinks(links).length > 0), [note, changeNote, links, setDirty]);

  const comment = async () => {
    setBusy("comment");
    try {
      await api(`/api/scans/${props.scanId}/triage/ticket-comment`, { method: "POST", json: { host: props.host, note, links: cleanLinks(links) } });
      toast(`Comment added to ${props.label}`, "good");
      setNote(""); setLinks([]);
    } catch (e) { toast(errText(e, "Couldn't add the comment"), "bad"); }
    finally { setBusy(""); }
  };
  const move = async (status: TicketStatus) => {
    setBusy(status);
    try {
      const r = await api<{ state: string; resolved?: number; reopened?: number }>(`/api/scans/${props.scanId}/triage/ticket-state`, {
        method: "POST", json: { host: props.host, status, note: changeNote } });
      setState(r.state);
      setChangeNote("");
      const n = (k: number) => `${k} finding${k === 1 ? "" : "s"}`;
      toast(r.resolved ? `${props.label} closed: ${n(r.resolved)} on ${props.host} marked resolved`
        : r.reopened ? `${props.label} reopened: ${n(r.reopened)} back to their earlier status`
          : `${props.label} is now ${status.replace("_", " ")}`, "good");
      props.onChanged();
    } catch (e) { toast(errText(e, "Couldn't change the ticket's status"), "bad"); }
    finally { setBusy(""); }
  };
  const actions = (statuses ?? []).filter((s) => (s === "closed" ? state !== "closed" : s === "open" ? state === "closed" : state !== "closed"));
  const hasComment = note.trim() !== "" || cleanLinks(links).length > 0;
  return (
    <div className="drawer-body tk-body">
      <p className="tk-linked">
        <a className="linklike mono" href={props.ticket} target="_blank" rel="noreferrer">{props.label}</a>
        {state === "open" && <Chip tone="warn">open</Chip>}
        {state === "closed" && <Chip tone="good">closed</Chip>}
      </p>
      <section className="tk-section" aria-label="Status">
        <div className="tk-section-head"><span className="tk-section-name">Status</span></div>
        {statuses === null ? <p className="muted small">Checking what this ticket supports…</p>
          : statuses.length === 0 ? <p className="muted small">Status can't be changed from here: the ticketing connection for this ticket isn't set up.</p>
            : (
              <>
                <label className="tk-label" htmlFor="tk-change-note">Note with the change (optional)</label>
                <textarea id="tk-change-note" className="tk-note tk-note-sm" value={changeNote} maxLength={5000} onChange={(e) => setChangeNote(e.target.value)} />
                <div className="tk-actions">
                  {actions.map((s) => (
                    <Button key={s} kind={s === "closed" ? "primary" : "secondary"} small disabled={!!busy} onClick={() => move(s)}>
                      {busy === s ? "Updating…" : STATE_ACTION[s]}
                    </Button>
                  ))}
                </div>
                <p className="muted small">Closing resolves this host's open findings here, as closing it in the tool does; reopening puts them back.</p>
              </>
            )}
      </section>
      <section className="tk-section" aria-label="Add a comment">
        <div className="tk-section-head"><span className="tk-section-name">Add a comment</span></div>
        <p className="muted small">Posted as a new comment{props.ticket.includes("sysparm_query=number=") ? " (a work note)" : ""}. The ticket's description isn't rewritten, so edits made in the tool are kept.</p>
        <NotesAndLinks note={note} setNote={setNote} links={links} setLinks={setLinks} limits={{ note: 5000, links: 20 }} noteLabel="Comment" />
        <div className="tk-actions">
          <Button small disabled={!hasComment || !linksOk(links) || !!busy} onClick={comment}>{busy === "comment" ? "Posting…" : "Post comment"}</Button>
        </div>
      </section>
    </div>
  );
}

/** The last state seen for a linked ticket, as a chip. */
export function TicketState({ state }: { state: string | null | undefined }) {
  if (state === "open") return <Chip tone="warn">open</Chip>;
  if (state === "closed") return <Chip tone="good">closed</Chip>;
  return state && state !== "none" ? <Chip tone="muted">{state}</Chip> : null;
}

export { ticketLabel } from "../../transforms";

/** `onPolled`: opening a linked ticket asked the tool for its state, and that changed something here. */
export function TicketPanel(props: { scanId: string; host: string; ticket: string | null; ticketLabel: string; ticketState?: string | null;
  onCreated: (ticket: string) => void; onChanged: () => void; onPolled?: () => void; onClose: () => void }) {
  const [dirty, setDirty] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const closeRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const { onClose } = props;
  const tryClose = useCallback(() => { if (dirty) setConfirm(true); else onClose(); }, [dirty, onClose]);
  useEffect(() => { closeRef.current?.focus(); }, []);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") tryClose(); };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [tryClose]);
  return (
    <>
      <div className="drawer-scrim" aria-hidden="true" onClick={tryClose} />
      <aside className="drawer drawer-wide" role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <div className="drawer-head">
          <h2 id={titleId} className="tk-head">{props.ticket ? "Ticket" : "New ticket"} · <span className="mono">{props.host}</span></h2>
          <button ref={closeRef} type="button" className="drawer-close" aria-label="Close" onClick={tryClose}>×</button>
        </div>
        {confirm && (
          <div className="tk-confirm" role="alertdialog" aria-label="Discard changes?">
            <span>Discard what you've written?</span>
            <Button small kind="danger" onClick={onClose}>Discard</Button>
            <Button small onClick={() => setConfirm(false)}>Keep editing</Button>
          </div>
        )}
        {props.ticket
          ? <LinkedTicket scanId={props.scanId} host={props.host} ticket={props.ticket} label={props.ticketLabel} state={props.ticketState}
              onChanged={props.onChanged} onPolled={props.onPolled} setDirty={setDirty} />
          : <NewTicket scanId={props.scanId} host={props.host} onCreated={props.onCreated} setDirty={setDirty} />}
      </aside>
    </>
  );
}
