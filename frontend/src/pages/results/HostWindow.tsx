// One window per host ("Try the new Work screens"): whose it is, how critical it is, who owns it, and what each answer will do. Nothing is
// saved until Save. Host decisions opens it from a row and the queue from a host's name. The facts and suggestions are the brief's
// (GET /triage/brief), the options HostTriage's and the ticket controls HostWorkflow's.
import { FormEvent, ReactNode, useCallback, useEffect, useId, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { AiOutput, api, ApiError, Brief } from "../../api";
import { AiMark, Button, Empty, LoadError, useToast } from "../../components/ui";
import { coveredBy, criticalityEffect, decisionEffect } from "../../hostDecision";
import { fetchScan, invalidateScan, useScan } from "../../scanData";
import { CRIT_HELP, CRITS, DECISION_LABEL, Option } from "./HostTriage";
import { HostTicket } from "./HostWorkflow";
import { TicketPanel, ticketLabel } from "./TicketPanel";
import { CRIT_LABEL, parseTriageHints, pickFindings } from "./shared";

type Key = "decision" | "criticality" | "owner" | "team" | "note" | "ticket";
type Answers = Record<Key, string | null>;
const NAME: Record<Key, string> = { decision: "answer to “Is it ours?”", criticality: "criticality", owner: "owner", team: "team", note: "note", ticket: "ticket" };

const answersOf = (b: Brief): Answers => ({ decision: b.triage.decision, criticality: b.triage.criticality, owner: b.triage.owner, team: b.triage.team, note: b.triage.note, ticket: b.ticket?.url ?? null });
const shownAs = (k: Key, v: string | null) => (!v ? "empty" : `“${(k === "decision" ? DECISION_LABEL[v] : k === "criticality" ? CRIT_LABEL[v] : v) ?? v}”`);
const pick = (from: Answers, keys: Key[]): Partial<Answers> => Object.fromEntries(keys.map((k) => [k, from[k]]));
const errText = (e: unknown, fallback: string) => (e instanceof ApiError ? e.message : fallback);

/** A finding's hosts as buttons that open the window, three at first. A host `known` doesn't have is text: there is nothing to decide. */
export function HostNames({ hosts, known, onOpen }: { hosts: string[]; known: (host: string) => boolean; onOpen: (host: string) => void }) {
  const [all, setAll] = useState(false);
  const box = useRef<HTMLSpanElement>(null);
  useEffect(() => { if (all) box.current?.querySelectorAll<HTMLElement>("button")[3]?.focus(); }, [all]);   // the button pressed has gone
  return (
    <span ref={box} className="hw-names">
      {(all ? hosts : hosts.slice(0, 3)).map((h) => (known(h)
        ? <button key={h} type="button" className="linklike mono hw-name" aria-haspopup="dialog" title="Whose is it, how critical, who owns it" onClick={() => onOpen(h)}>{h}</button>
        : <span key={h} className="mono">{h}</span>))}
      {!all && hosts.length > 3 && <button type="button" className="linklike hw-name" onClick={() => setAll(true)}>+{hosts.length - 3} more</button>}
    </span>
  );
}

function Group(props: { legend: string; children: ReactNode }) {
  return <fieldset className="plain hw-group"><legend>{props.legend}</legend>{props.children}</fieldset>;
}

export function HostWindow(props: { scanId: string; host: string; onClose: () => void; onSaved?: () => void }) {
  const { scanId, host, onClose, onSaved } = props;
  const briefPath = `/triage/brief?host=${encodeURIComponent(host)}`;
  const { data: b, error, reload } = useScan<Brief>(scanId, briefPath);
  const findings = useScan(scanId, "/findings", pickFindings);
  const ai = useScan<{ outputs: AiOutput[] }>(scanId, "/ai");      // advisory: without it there is just no hint
  const toast = useToast();
  const uid = useId();
  const [edit, setEdit] = useState<Partial<Answers>>({});          // only what the person touched; the rest follows the server
  const [done, setDone] = useState<{ before: Partial<Answers>; saved: Partial<Answers> } | null>(null);   // what Undo puts back
  const [said, setSaid] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const sending = useRef(false);
  const [leaving, setLeaving] = useState(false);
  const [ticket, setTicket] = useState(false);
  const box = useRef<HTMLElement>(null);
  const ticketBox = useRef<HTMLDivElement>(null);

  const now = b && answersOf(b);
  const value = (k: Key) => (k in edit ? edit[k] : now?.[k]) ?? "";
  const changed = now ? (Object.keys(edit) as Key[]).filter((k) => (edit[k]?.trim() || null) !== now[k]) : [];
  const dirty = changed.length > 0;
  const put = (patch: Partial<Answers>) => { setEdit((e) => ({ ...e, ...patch })); setErr(""); setSaid(""); };

  const tryClose = useCallback(() => { if (dirty || busy) setLeaving(true); else onClose(); }, [dirty, busy, onClose]);
  useEffect(() => {      // focus goes in, then back to what opened it; a row that left the list leaves the open tab to go to
    const from = document.activeElement as HTMLElement | null;
    box.current?.querySelector<HTMLElement>(".drawer-close")?.focus();
    return () => (from?.isConnected ? from : document.querySelector<HTMLElement>("[role=tab][aria-selected=true]"))?.focus();
  }, []);
  useEffect(() => {
    if (ticket) return;      // the ticket panel is on top, and has its own Escape
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") return tryClose();
      if (e.key !== "Tab" || !box.current) return;
      const stops = [...box.current.querySelectorAll<HTMLElement>("button, a[href], input, textarea")].filter((x) => !x.matches(":disabled") && x.getClientRects().length);
      const at = document.activeElement, end = e.shiftKey ? stops[0] : stops[stops.length - 1];
      if (at !== end && box.current.contains(at)) return;
      e.preventDefault();
      stops.at(e.shiftKey ? -1 : 0)?.focus();
    };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, [ticket, tryClose]);

  /** The host as the server has it now, not as this page last saw it. */
  const fresh = async () => answersOf(await api<Brief>(`/api/scans/${scanId}${briefPath}`));
  const write = (body: Partial<Answers>) => api<{ reopened?: number }>(`/api/scans/${scanId}/triage`, { method: "PUT", json: { hosts: [host], ...body } });
  const settle = async () => {
    invalidateScan(scanId);      // counts, priorities and the queue move on every tab
    onSaved?.();
    await fetchScan(scanId, briefPath).catch(() => undefined);      // so the form never shows the old answers in between
  };
  const reopened = (n?: number) => { if (n) toast(`Ticket link changed: ${n} finding${n === 1 ? "" : "s"} back to ${n === 1 ? "its" : "their"} earlier status`); };
  /** One at a time: a second press while one is on its way does nothing. */
  const once = async (run: () => Promise<void>, failed: string) => {
    if (sending.current) return;
    sending.current = true;
    setBusy(true);
    setErr("");
    setSaid("");
    try { await run(); } catch (e) { setErr(`${failed}: ${errText(e, "no answer from the app")}`); }
    finally { sending.current = false; setBusy(false); }
  };

  const save = (e: FormEvent) => {
    e.preventDefault();
    if (!now || !b) return;
    if (!dirty) return setSaid("Nothing has changed, so there is nothing to save.");
    if (edit.decision === "not_ours" && changed.includes("decision") && b.asset?.in_cmdb && !value("note").trim()) {
      setErr("It is in your CMDB. Say in the note why it isn't yours.");
      box.current?.querySelector<HTMLElement>("textarea")?.focus();
      return;
    }
    void once(async () => {
      const before = await fresh(), moved = changed.find((k) => before[k] !== now[k]);
      if (moved) {
        await settle();
        setErr(`Not saved: the ${NAME[moved]} is now ${shownAs(moved, before[moved])}, changed since you opened this. Save again to replace it.`);
        return;
      }
      const saved = Object.fromEntries(changed.map((k) => [k, edit[k]?.trim() || null])) as Partial<Answers>;
      reopened((await write(saved)).reopened);
      await settle();
      setDone(changed.some((k) => k !== "ticket") ? { before: pick(before, changed), saved } : null);
      setEdit({});
      setLeaving(false);
      setSaid(`Saved: ${changed.map((k) => NAME[k]).join(", ")}.`);
    }, "Not saved");
  };
  const endUndo = () => { setDone(null); box.current?.querySelector<HTMLElement>("[type=submit]")?.focus(); };      // its button goes
  const undo = () => void once(async () => {
    if (!done) return;
    const keys = (Object.keys(done.saved) as Key[]).filter((k) => k !== "ticket"), at = await fresh(), moved = keys.filter((k) => at[k] !== done.saved[k]);
    if (moved.length) {
      await settle();
      endUndo();
      setErr(`Not undone: the ${moved.map((k) => NAME[k]).join(" and the ")} ${moved.length === 1 ? "has" : "have"} changed since, so nothing was put back.`);
      return;
    }
    await write(pick(done.before as Answers, keys));
    await settle();
    endUndo();
    // a host that isn't ours has no clock, so the server starts one again from its oldest open finding (work.clock_since)
    setSaid(`Undone.${"ticket" in done.saved ? " The ticket reference stays." : ""}${done.saved.decision === "not_ours" ? " If it has open findings, its due date is worked out again from the oldest one." : ""}`);
  }, "Not undone");
  const unlink = () => void once(async () => {
    reopened((await write({ ticket: "" })).reopened);
    await settle();
    setSaid("Ticket unlinked. It stays open in its own tool.");
    ticketBox.current?.focus();
  }, "Not unlinked");
  const ticketChanged = useCallback(() => { invalidateScan(scanId); onSaved?.(); }, [scanId, onSaved]);

  const decision = value("decision"), crit = value("criticality"), sug = b?.suggestions;
  const facts = { host, inCmdb: !!b?.asset?.in_cmdb, why: b?.work?.why ?? [], stage: b?.work?.stage };
  const cover = findings.data ? coveredBy(findings.data, host) : null;
  const hintText = ai.data?.outputs.find((o) => o.feature === "triage_hints")?.content;
  const hint = b && !b.triage.decision && !facts.inCmdb && hintText ? parseTriageHints(hintText).find((h) => h.host === host) : undefined;
  const option = (k: "decision" | "criticality", v: string, label: string, more: { help?: string; suggested?: boolean; reasons?: string[] } = {}) =>
    <Option key={v} name={`${uid}-${k}`} label={label} on={value(k) === v} onPick={() => put({ [k]: v || null })} {...more} />;
  const field = (k: "owner" | "team" | "ticket", label: string, placeholder: string) => (
    <label className="hw-field"><span>{label}</span><input value={value(k)} maxLength={200} placeholder={placeholder} autoComplete="off" onChange={(e) => put({ [k]: e.target.value })} /></label>
  );
  const url = b?.ticket?.url?.startsWith("http") ? b.ticket.url : null;

  return createPortal(
    <>
      <div className="drawer-scrim hw-scrim" aria-hidden="true" onClick={tryClose} />
      <aside ref={box} className="drawer host-window" role="dialog" aria-modal="true" aria-labelledby={`${uid}-h`}>
        <div className="drawer-head">
          <h2 id={`${uid}-h`} className="hw-title">Host decision: <span className="mono">{host}</span></h2>
          <button type="button" className="drawer-close" aria-label="Close" onClick={tryClose}>×</button>
        </div>
        {leaving && (
          <div className="tk-confirm" role="alertdialog" aria-labelledby={`${uid}-l`}>
            <span id={`${uid}-l`}>{busy ? "Still saving. Close without waiting for the answer?" : "Discard what you haven't saved?"}</span>
            <Button small onClick={onClose}>{busy ? "Close" : "Discard"}</Button>
            <button type="button" className="btn btn-secondary btn-sm" autoFocus onClick={() => { setLeaving(false); box.current?.querySelector<HTMLElement>(".drawer-close")?.focus(); }}>{busy ? "Keep open" : "Keep editing"}</button>
          </div>
        )}
        {error ? <div className="drawer-body"><LoadError what="this host" error={error} onRetry={reload} /></div>
        : !b || !sug || (!findings.data && !findings.error) ? <div className="drawer-body"><Empty>Loading…</Empty></div> : (
          <form className="hw-form" noValidate onSubmit={save}>
            <div className="drawer-body">
              <dl className="hw-facts">
                <div><dt>What it is</dt><dd>{b.asset?.tech.join(", ") || "No product recognised"}</dd></div>
                <div><dt>Address</dt><dd className="mono">{b.asset?.ips.join(", ") || "none"}</dd></div>
                <div><dt>In your CMDB</dt><dd>{facts.inCmdb ? "Yes" : "No"}</dd></div>
                <div><dt>Open findings</dt><dd>{cover ? `${cover.open}${cover.top.length ? `, ${cover.top.length} top priority` : ""}` : "Not known"}</dd></div>
              </dl>
              <p className="muted small">No decision closes a finding. Your answers apply to the whole host, and each carries over when the next scan completes, if that scan found the host again.</p>

              <Group legend="1. Is it ours?">
                <div className="opts">
                  {sug.decision && option("decision", sug.decision.decision, DECISION_LABEL[sug.decision.decision] ?? sug.decision.decision, { suggested: true, help: `${sug.decision.confidence} confidence`, reasons: sug.decision.reasons })}
                  {Object.entries(DECISION_LABEL).filter(([k]) => k !== sug.decision?.decision).map(([k, v]) => option("decision", k, v))}
                  {option("decision", "", facts.inCmdb ? "No answer: in your CMDB" : "No answer yet")}
                </div>
                {hint && <p className="small m-0"><AiMark advisory /> {DECISION_LABEL[hint.suggestion] ?? hint.suggestion}{hint.reason && `: ${hint.reason}`}</p>}
                <p className="hw-effect" aria-live="polite">{decisionEffect(decision, facts, cover && cover.open)}</p>
                {decision === "not_ours" && !cover && <LoadError compact what="its findings, so this can't say what it covers" error={findings.error} onRetry={findings.reload} />}
                {decision === "not_ours" && !!cover?.top.length && (
                  <div className="tk-warn small" role="note">
                    <b>This covers {cover.top.length} open top-priority finding{cover.top.length === 1 ? "" : "s"}.</b> Check that the host really isn&rsquo;t yours.
                    <ul>{cover.top.slice(0, 5).map((t, i) => <li key={i}>{t}</li>)}{cover.top.length > 5 && <li>and {cover.top.length - 5} more</li>}</ul>
                  </div>
                )}
              </Group>

              <Group legend="2. How critical is it?">
                <div className="opts">
                  {CRITS.map((c) => option("criticality", c, CRIT_LABEL[c], { help: CRIT_HELP[c], ...(sug.criticality?.value === c ? { suggested: true, reasons: sug.criticality.reasons } : {}) }))}
                </div>
                <p className="hw-effect" aria-live="polite">{criticalityEffect(crit || null, now!.criticality, sug.risk_if)}</p>
              </Group>

              <Group legend="3. Who owns it?">
                {sug.owners.length > 0 && (
                  <div className="opts">
                    {sug.owners.map((s) => <Option key={`${s.owner}|${s.team}`} name={`${uid}-who`} label={[s.owner, s.team].filter(Boolean).join(" · ")} suggested reasons={[s.why]}
                      on={value("owner") === (s.owner ?? "") && value("team") === (s.team ?? "")} onPick={() => put({ owner: s.owner, team: s.team })} />)}
                  </div>
                )}
                <div className="hw-two">{field("owner", "Owner", "name / email")}{field("team", "Team", "team")}</div>
                <p className="hw-effect">
                  Saving tells nobody. The owner, team and note go in the ticket when you create one.
                  {facts.why.some((w) => w.startsWith("nobody owns it")) && " Its priority can drop by one, as having no owner had raised it."}
                </p>
              </Group>

              <label className="hw-field"><span>Note</span>
                <textarea rows={3} maxLength={2000} value={value("note")} placeholder="Why, who told you, what you checked" onChange={(e) => put({ note: e.target.value })} />
              </label>

              <div ref={ticketBox} tabIndex={-1} className="hw-ticket" role="group" aria-label="This host's ticket">
                <HostTicket h={{ host, ticket: b.ticket?.url, ticket_state: b.ticket?.state }} scanId={scanId} unlink={unlink} openTicket={() => setTicket(true)} onTicketChange={ticketChanged}
                  field={field("ticket", "Ticket", "JIRA-123")} />
                <p className="hw-effect">
                  {!b.ticket?.url && "Creating one shows it first, built from the answers saved so far. "}
                  {b.ticket?.url && "Unlinking or changing it puts findings it resolved back to their earlier status. "}
                  Undo can&rsquo;t unsend a ticket or bring back a ticket link.
                </p>
              </div>
            </div>
            <div className="tk-foot hw-foot">
              <div className="small hw-said">
                <span role="status">{said}</span>
                {err && <span className="field-error" role="alert">{err}</span>}
              </div>
              {done && <Button onClick={undo}>Undo</Button>}
              <Button type="submit" kind="primary">{busy ? "Saving…" : "Save"}</Button>
            </div>
          </form>
        )}
      </aside>
      {ticket && b && (
        <TicketPanel scanId={scanId} host={host} ticket={url} ticketLabel={url ? ticketLabel(url) : ""} ticketState={b.ticket?.state}
          onCreated={ticketChanged} onChanged={ticketChanged} onClose={() => { setTicket(false); ticketBox.current?.focus(); }} />
      )}
    </>, document.body);
}
