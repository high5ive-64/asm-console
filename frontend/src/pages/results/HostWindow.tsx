// One window per host ("Try the new Work screens"): whose it is, how critical it is, who owns it, and what each answer will do. Nothing is
// saved until Save. Host decisions opens it from a row and the queue from a host's name. The facts and suggestions are the brief's
// (GET /triage/brief), the options HostTriage's and the ticket controls HostWorkflow's.
import { FormEvent, ReactNode, useCallback, useEffect, useId, useRef, useState } from "react";
import { createPortal, flushSync } from "react-dom";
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
/** What the person typed, and what the server had when they started: a save compares with that, whatever this page has read since. */
type Edits = Partial<Record<Key, { to: string | null; from: string | null }>>;
const NAME: Record<Key, string> = { decision: "answer to “Is it ours?”", criticality: "criticality", owner: "owner", team: "team", note: "note", ticket: "ticket" };

const answersOf = (b: Brief): Answers => ({ decision: b.triage.decision, criticality: b.triage.criticality, owner: b.triage.owner, team: b.triage.team, note: b.triage.note, ticket: b.ticket?.url ?? null });
const shownAs = (k: Key, v: string | null) => (!v ? "empty" : `“${(k === "decision" ? DECISION_LABEL[v] : k === "criticality" ? CRIT_LABEL[v] : v) ?? v}”`);
const pick = (from: Answers, keys: Key[]): Partial<Answers> => Object.fromEntries(keys.map((k) => [k, from[k]]));
const trimmed = (v: string | null | undefined) => v?.trim() || null;
const isLink = (v: string | null | undefined) => !!v?.startsWith("http");
/** `b` with the answers the server has just accepted, for when it can't be read again. */
const withAnswers = (b: Brief, a: Partial<Answers>): Brief => {
  const { ticket, ...rest } = a;
  return { ...b, triage: { ...b.triage, ...rest } as Brief["triage"], ...("ticket" in a ? { ticket: { url: ticket ?? null, state: null } } : {}) };
};

/** A save whose answer was lost, and that couldn't be confirmed either way. */
class Unsure extends Error {}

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
  const { data, error, reload } = useScan<Brief>(scanId, briefPath);
  const [b, setB] = useState(data);      // the last one read: a failed refresh must not take the form, or an open ticket preview, away
  const [read, setRead] = useState(data);
  if (data && data !== read) { setRead(data); setB(data); }
  const findings = useScan(scanId, "/findings", pickFindings);
  const ai = useScan<{ outputs: AiOutput[] }>(scanId, "/ai");      // advisory: without it there is just no hint
  const toast = useToast();
  const uid = useId();
  const [edit, setEdit] = useState<Edits>({});          // only what the person touched; the rest follows the server
  const [done, setDone] = useState<{ before: Partial<Answers>; saved: Partial<Answers>; due: string | null } | null>(null);   // what Undo puts back
  const [said, setSaid] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const sending = useRef(false);
  const latest = useRef(edit);      // what is typed while a save is running
  useEffect(() => { latest.current = edit; }, [edit]);
  const [leaving, setLeaving] = useState(false);
  const [ticket, setTicket] = useState(false);
  const box = useRef<HTMLElement>(null);
  const ticketBox = useRef<HTMLDivElement>(null);

  const now = b && answersOf(b);
  const value = (k: Key) => (edit[k] ? edit[k].to : now?.[k]) ?? "";
  // a linked ticket hides the reference field, and what isn't on screen is never sent
  const changed = now ? (Object.keys(edit) as Key[]).filter((k) => trimmed(edit[k]!.to) !== now[k] && !(k === "ticket" && isLink(now.ticket))) : [];
  const dirty = changed.length > 0;
  const put = (patch: Partial<Answers>) => {
    setEdit((e) => ({ ...e, ...Object.fromEntries((Object.keys(patch) as Key[]).map((k) => [k, { to: patch[k] ?? null, from: e[k] ? e[k].from : now![k] }])) }));
    setErr("");
    setSaid("");
  };
  const drop = (keys: Key[]) => setEdit((e) => Object.fromEntries(Object.entries(e).filter(([k]) => !keys.includes(k as Key))));
  /** The server now has `at`: an edit that matches it is done, and one typed since starts from it. */
  const settled = (at: Partial<Answers>) => setEdit((e) => Object.fromEntries((Object.entries(e) as [Key, NonNullable<Edits[Key]>][])
    .filter(([k, v]) => !(k in at) || trimmed(v.to) !== at[k]).map(([k, v]) => [k, k in at ? { ...v, from: at[k]! } : v])));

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
  const fresh = () => api<Brief>(`/api/scans/${scanId}${briefPath}`);
  /** Save `body`. If the answer is lost, the host is read again to see whether it was saved; `was` is what it had before. */
  const write = async (body: Partial<Answers>, was: Answers): Promise<{ reopened?: number }> => {
    try {
      return await api<{ reopened?: number }>(`/api/scans/${scanId}/triage`, { method: "PUT", json: { hosts: [host], ...body } });
    } catch (e) {
      if (e instanceof ApiError) throw e;      // the app answered: it said no
      const keys = Object.keys(body) as Key[], at = await fresh().then(answersOf, () => null);
      if (at && keys.every((k) => at[k] === trimmed(body[k]))) return {};
      if (at && keys.every((k) => at[k] === was[k])) throw new Error("the app didn't answer, and the host still has its earlier answers. Try again.");
      throw new Unsure(at ? "the app didn't answer, and the host now has other answers. Close this and open it again to see them." : "the app didn't answer, and the host couldn't be read again. Check it before you go on.");
    }
  };
  /** Read everything again after a change. When the host can't be read, the form shows what was `saved`, and says it may be out of date. */
  const settle = async (saved: Partial<Answers> = {}) => {
    invalidateScan(scanId);      // counts, priorities and the queue move on every tab
    onSaved?.();
    try {      // awaited, so the form never shows the old answers in between
      const got = await fetchScan<Brief>(scanId, briefPath), at = answersOf(got);
      if ((Object.keys(saved) as Key[]).every((k) => at[k] === saved[k])) return got;
      invalidateScan(scanId, [briefPath]);      // that read was already under way before the save
      return await fetchScan<Brief>(scanId, briefPath);
    }
    catch { setB((x) => x && withAnswers(x, saved)); return null; }
  };
  const reopened = (n?: number) => { if (n) toast(`Ticket link changed: ${n} finding${n === 1 ? "" : "s"} back to ${n === 1 ? "its" : "their"} earlier status`); };
  /** One at a time: a second press while one is on its way does nothing. */
  const once = async (run: () => Promise<void>, failed: string) => {
    if (sending.current) return;
    sending.current = true;
    setBusy(true);
    setErr("");
    setSaid("");
    try { await run(); } catch (e) { setErr(e instanceof Unsure ? `It may not have been saved: ${e.message}` : `${failed}: ${e instanceof Error ? e.message : "no answer from the app"}`); }
    finally { sending.current = false; setBusy(false); }
  };

  const save = (e: FormEvent) => {
    e.preventDefault();
    if (!now || !b) return;
    if (!dirty) return setSaid("Nothing has changed, so there is nothing to save.");
    if (changed.includes("decision") && edit.decision?.to === "not_ours" && !value("note").trim()) {
      const why = b.asset?.in_cmdb ? "It is in your CMDB." : !cover ? "Its findings couldn't be loaded, so this may cover top-priority ones."
        : cover.top.length ? `It covers ${cover.top.length} open top-priority finding${cover.top.length === 1 ? "" : "s"}.` : "";
      if (why) {
        setErr(`${why} Say in the note why it isn't yours.`);
        box.current?.querySelector<HTMLElement>("textarea")?.focus();
        return;
      }
    }
    void once(async () => {
      // shortcut: a change made between this read and the save is still overwritten; closing that needs a version check on the server
      const host0 = await fresh(), before = answersOf(host0), to = (k: Key) => trimmed(edit[k]!.to);
      const moved = changed.filter((k) => before[k] !== edit[k]!.from && before[k] !== to(k));
      if (moved.length) {
        await settle();
        setEdit((e) => Object.fromEntries(Object.entries(e).map(([k, v]) => [k, moved.includes(k as Key) ? { ...v, from: before[k as Key] } : v])));      // seen now
        const linked = moved.includes("ticket") && isLink(before.ticket), rest = moved.length - (linked ? 1 : 0);
        if (linked) drop(["ticket"]);      // its field has gone, and with it what was typed there
        setErr(`Not saved: ${moved.map((k) => `the ${NAME[k]} is now ${shownAs(k, before[k])}`).join(" and ")}, changed since you opened this.${rest ? ` Save again to replace ${linked ? "the rest" : rest === 1 ? "it" : "them"}.` : ""}${linked ? " The ticket stays. Unlink it first to use another." : ""}`);
        return;
      }
      const keys = changed.filter((k) => before[k] !== to(k));      // one that is there already, such as after a lost answer, needs no save and no Undo
      const saved = Object.fromEntries(keys.map((k) => [k, to(k)])) as Partial<Answers>, all = Object.fromEntries(changed.map((k) => [k, to(k)])) as Partial<Answers>;
      if (keys.length) reopened((await write(saved, before)).reopened);
      await settle(all);
      setDone(keys.some((k) => k !== "ticket") ? { before: pick(before, keys), saved, due: host0.work?.sla?.due ?? null } : null);
      const late = Object.entries(latest.current).some(([k, v]) => trimmed(v.to) !== (k in all ? all[k as Key] : v.from));
      settled(all);
      setLeaving(false);
      setSaid(`Saved: ${changed.map((k) => NAME[k]).join(", ")}.${late ? " What you typed since isn't saved yet." : ""}`);
    }, "Not saved");
  };
  const endUndo = () => { setDone(null); box.current?.querySelector<HTMLElement>("[type=submit]")?.focus(); };      // its button goes
  const undo = () => void once(async () => {
    if (!done) return;
    const keys = (Object.keys(done.saved) as Key[]).filter((k) => k !== "ticket"), at = answersOf(await fresh()), moved = keys.filter((k) => at[k] !== done.saved[k]);
    if (moved.length) {
      await settle();
      endUndo();
      setErr(`Not undone: the ${moved.map((k) => NAME[k]).join(" and the ")} ${moved.length === 1 ? "has" : "have"} changed since, so nothing was put back.`);
      return;
    }
    const back = pick(done.before as Answers, keys);
    await write(back, at);
    const after = await settle(back);
    settled(back);
    endUndo();
    // the priority clock doesn't rewind (work.clock_since), so the due date can differ from the one before the save
    const due = after ? after.work?.sla?.due ?? null : done.due;
    setSaid(`Undone.${"ticket" in done.saved ? " The ticket reference stays." : ""}${due !== done.due ? ` ${due ? `Its due date is now ${due}` : "It has no due date now"}; before the save ${done.due ? `it was ${done.due}` : "it had none"}.` : ""}`);
  }, "Not undone");
  const unlink = () => void once(async () => {
    reopened((await write({ ticket: "" }, now!)).reopened);
    drop(["ticket"]);
    await settle({ ticket: null });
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
      <aside ref={box} inert={ticket} className="drawer host-window" role="dialog" aria-modal="true" aria-labelledby={`${uid}-h`}>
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
        {error && !b ? <div className="drawer-body"><LoadError what="this host" error={error} onRetry={reload} /></div>
        : !b || !sug || (!findings.data && !findings.error) ? <div className="drawer-body"><Empty>Loading…</Empty></div> : (
          <form className="hw-form" noValidate onSubmit={save}
            onKeyDown={(e) => { if (e.key === "Enter" && e.target instanceof HTMLInputElement) e.preventDefault(); }}>{/* Enter in a field must not save a decision by accident */}
            <div className="drawer-body">
              {!!error && <LoadError compact what="this host again, so some of this may be out of date" error={error} onRetry={reload} />}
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
                <div aria-live="polite">
                  <p className="hw-effect">{decisionEffect(decision, facts, cover && cover.open)}</p>
                {decision === "not_ours" && !!cover?.top.length && (
                  <div className="tk-warn small">
                    <b>This covers {cover.top.length} open top-priority finding{cover.top.length === 1 ? "" : "s"}.</b> Check that the host really isn&rsquo;t yours.
                    <ul>{cover.top.slice(0, 5).map((t, i) => <li key={i}>{t}</li>)}{cover.top.length > 5 && <li>and {cover.top.length - 5} more</li>}</ul>
                  </div>
                )}
                </div>
                {decision === "not_ours" && !cover && <LoadError compact what="its findings, so this can't say what it covers" error={findings.error} onRetry={findings.reload} />}
              </Group>

              <Group legend="2. How critical is it?">
                <div className="opts">
                  {CRITS.map((c) => option("criticality", c, CRIT_LABEL[c], { help: CRIT_HELP[c], ...(sug.criticality?.value === c ? { suggested: true, reasons: sug.criticality.reasons } : {}) }))}
                </div>
                <p className="hw-effect" aria-live="polite">{criticalityEffect(crit || null, now!.criticality, sug.risk_if, cover && cover.open)}</p>
              </Group>

              <Group legend="3. Who owns it?">
                {sug.owners.length > 0 && (
                  <div className="opts">
                    {sug.owners.map((s) => <Option key={`${s.owner}|${s.team}`} name={`${uid}-who`} label={[s.owner, s.team].filter(Boolean).join(" · ")} suggested reasons={[s.why]}
                      on={(!s.owner || value("owner") === s.owner) && (!s.team || value("team") === s.team)} onPick={() => put({ ...(s.owner ? { owner: s.owner } : {}), ...(s.team ? { team: s.team } : {}) })} />)}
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
          onCreated={(t) => { drop(["ticket"]); setB((x) => x && withAnswers(x, { ticket: t })); ticketChanged(); }} onChanged={ticketChanged}
          onClose={() => { flushSync(() => setTicket(false)); ticketBox.current?.focus(); }} />
      )}
    </>, document.body);
}
