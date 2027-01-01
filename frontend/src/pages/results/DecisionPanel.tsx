// The decision panel ("Try the new Work screens"): Real, False positive, Not ours and Send to owner for one finding or a group, each with what
// it will do before anything is saved, and Undo for the last one made here. What it covers, says and suggests is in decision.ts. It holds no
// state the page needs: the open choice and the last decision are the caller's, so a list, a reading pane or a key can drive it.
import { ReactNode, RefObject, useEffect, useEffectEvent, useId, useImperativeHandle, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { api, ApiError, Finding, FindingsResponse, TriageHost } from "../../api";
import { Button, Chip, LoadError, Tone, useToast } from "../../components/ui";
import { canRestore, changing, Choice, choicesFor, Decided, effectOf, expected, leaveOut, matchesAfter, nextStep, noUndo, restoreBatches, sameDecision } from "../../decision";
import { coveredBy } from "../../hostDecision";
import { fetchScan, invalidateScan, refreshScan, useScan } from "../../scanData";
import { hostsOf, openHostsOf } from "../../transforms";
import { DismissDraft, DismissForm, FindingsChange, FpReasonText, HeldBack, saveFindings, useFormFocus } from "./DismissForm";
import { pickFindings, pickTriage } from "./shared";
import { TicketPanel, ticketLabel } from "./TicketPanel";

const LABEL: Record<Choice, string> = { real: "Real…", fp: "False positive…", host: "Not ours…", send: "Send to owner…", reopen: "Reopen…" };
export const KEY: Partial<Record<Choice, string>> = { real: "r", fp: "f", host: "n", send: "e" };
const NOW: Record<Finding["status"], [string, Tone]> = { observation: ["To check", "warn"], verified: ["Real", "good"], false_positive: ["False positive", "muted"], resolved: ["Marked fixed", "muted"] };
const SAID: Record<string, string> = { verified: "Marked real", false_positive: "Marked false positive", observation: "Reopened" };
const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;
const naming = (fs: Finding[]) => (fs.length === 1 ? fs[0].title : plural(fs.length, "finding"));
const errText = (e: unknown) => (e instanceof ApiError ? e.message : "Couldn't save");
const byId = (fs: Finding[]) => new Map(fs.map((f) => [f.id, f]));
/** One save or undo at a time, whichever panel sent it: one on another finding would undo or overwrite what isn't finished. */
const sending = { current: false };
const STILL = "Still saving the last decision. Try again in a moment.";
export interface OpenTicket { host: string; url: string | null }
export type Draft = DismissDraft & { choice: Choice | null };
/** Saved or not, someone has written on these since, so nothing is claimed about the rest. */
class Since extends ApiError {
  constructor(fs: Finding[]) { super(409, `${fs.slice(0, 3).map((f) => f.title).join(", ")}${fs.length > 3 ? ` and ${fs.length - 3} more` : ""} changed since. Look again, then decide.`); }
}
/** No reply to a save, and nothing could be read after it. */
class Unsure extends ApiError {
  constructor() { super(0, "The server didn't answer, so it isn't known yet whether this was saved. Try again to find out."); }
}

/** One choice, opened: takes the focus and gives it back, and Escape closes it. With `save`, a button that does it. */
function Box(props: { label: string; quiet?: boolean; after: RefObject<HTMLElement | null>; onClose: () => void; children: ReactNode; action?: string; save?: () => Promise<void> }) {
  const box = useRef<HTMLDivElement>(null);
  const markSaved = useFormFocus(box, props.after, props.quiet);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const submit = async () => {
    if (busy || !props.save) return;
    setBusy(true);
    setErr("");
    try {
      await props.save();
      markSaved();
      props.onClose();
    } catch (e) {
      setErr(errText(e));
      setBusy(false);
    }
  };
  return (
    <div ref={box} tabIndex={-1} role="group" aria-label={props.label} className="dc-box small" onKeyDown={(e) => e.key === "Escape" && props.onClose()}>
      <b>{props.label}</b>
      {props.children}
      {err && <span className="field-error" role="alert">{err}</span>}
      <div className="inline wrap">
        {props.save && <Button small kind="primary" onClick={submit}>{busy ? "Saving…" : props.action}</Button>}
        <Button small kind="ghost" onClick={props.onClose}>Cancel</Button>
      </div>
    </div>
  );
}

/** Not ours, and Send to owner: both are about one host, so it is named, or chosen when there are several. */
function HostChoice(props: { label: string; quiet?: boolean; hosts: string[]; after: RefObject<HTMLElement | null>; onClose: () => void; children: (host: string) => ReactNode }) {
  const [picked, setPicked] = useState("");
  const uid = useId();
  const host = props.hosts.length === 1 ? props.hosts[0] : props.hosts.includes(picked) ? picked : "";
  return (
    <Box label={props.label} quiet={props.quiet} after={props.after} onClose={props.onClose}>
      {props.hosts.length === 0 && <p className="m-0">None of its hosts can be decided here: they aren't in this scan's scope, or are marked as not ours already.</p>}
      {props.hosts.length > 1 && (
        <div className="dc-pick">
          <label htmlFor={uid}>Which host?</label>
          <select id={uid} value={host} onChange={(e) => setPicked(e.target.value)}>
            <option value="">Choose one of {props.hosts.length}</option>
            {props.hosts.map((h) => <option key={h} value={h}>{h}</option>)}
          </select>
        </div>
      )}
      {host && props.children(host)}
    </Box>
  );
}

export function DecisionPanel(props: {
  scanId: string;
  /** What is being decided. Of several, top-priority ones are left out. */
  findings: Finding[];
  choice: Choice | null;
  onChoice: (c: Choice | null) => void;
  last: Decided | null;
  onLast: (d: Decided | null) => void;
  /** After anything was saved, once the scan's findings have been read again. */
  onChanged: () => void;
  onOpen: (id: number) => void;
  /** Opens one host's decision ("Is it ours?", its owner). Nothing is saved on the way. */
  onHost: (host: string) => void;
  /** Said with each choice: what it leaves out, for one. */
  note?: string;
  /** The findings are a list's selection: only what is true of all of them, and no top-priority one, even alone. */
  batch?: boolean;
  /** The single-letter keys are on: shows which one opens each choice. */
  keys?: boolean;
  /** A decision on these was saved. Not for an undo, a ticket, or one refused. */
  onSaved?: (ids: number[]) => void;
  /** Filled with what the Undo button does. */
  undoRef?: RefObject<(() => void) | null>;
  /** Opens a host's ticket panel, for a caller whose own outlives this one. Without it, it opens here. */
  onTicket?: (t: OpenTicket) => void;
  /** What was open and typed, kept by a caller that may draw this again: what is open then takes no focus. Without it, nothing is kept. */
  draft?: Draft;
  onDraft?: (d: Draft) => void;
}) {
  const { scanId, choice, onChoice, last, onLast, onChanged } = props;
  const toast = useToast();
  const all = useScan(scanId, "/findings", pickFindings);
  const triage = useScan<{ hosts: TriageHost[] }, TriageHost[]>(scanId, "/triage", pickTriage);
  const section = useRef<HTMLElement>(null);
  const [err, setErr] = useState("");
  const [saving, setSaving] = useState(false);
  const [refused, setRefused] = useState("");      // what the box says too, for when it closes on that answer
  const [undoing, setUndoing] = useState(false);
  const [ticket, setTicket] = useState<OpenTicket | null>(null);
  const { items, held } = leaveOut(props.findings, props.batch);
  const hosts = new Map((triage.data ?? []).map((h) => [h.host, h]));
  const now = new Date();
  const [kept, setKept] = useState(props.draft ? choice : null);      // open since before this was drawn
  if (kept && kept !== choice) setKept(null);
  const quiet = !!kept;
  // not while saving: if that fails, what was open has to be there to say so
  const show = (c: Choice | null) => { if (!saving && !undoing) { setErr(""); setRefused(""); onChoice(c); } };
  const close = () => show(null);
  const fresh = async () => byId((await api<FindingsResponse>(`/api/scans/${scanId}/findings`)).findings);

  /** Save, then read again whatever came back: a reply can be lost after the server saved. It counts as saved only when every one
   *  reads as `done`, and never after a refusal. Returns what was read, or null when it was saved and couldn't be. */
  const write = async (mine: Finding[], change: FindingsChange, done: (f: Finding, now: Finding | undefined) => boolean) => {
    let failed: unknown = null;
    try { await saveFindings(scanId, change); } catch (e) { failed = e; invalidateScan(scanId); }
    if (failed instanceof ApiError && failed.status >= 400 && failed.status < 500) throw failed;
    const read = await fetchScan<FindingsResponse>(scanId, "/findings").then((r) => byId(r.findings), () => null);
    if (!failed) return read;
    if (!read) throw new Unsure();
    const not = mine.filter((f) => !done(f, read.get(f.id)));
    if (!not.length) return read;
    throw not.length < mine.length ? new Since(not) : failed;
  };

  const finish = (mine: Finding[], change: FindingsChange, read: Map<number, Finding> | null) => {
    const to = change.status as Finding["status"], can = mine.filter((f) => canRestore(f)), lost = mine.length - can.length;
    onLast({
      text: `${SAID[to]}: ${naming(mine)}.${lost ? ` ${noUndo(lost, mine.length)}` : ""}`,
      items: can.map((before) => {
        const after = expected(before, to, change), seen = read?.get(before.id);
        return { before, after: matchesAfter(seen, after) ? { ...after, status_at: seen!.status_at } : after };
      }),
    });
    props.onSaved?.(mine.map((f) => f.id));
    onChanged();
  };
  /** The findings that don't show the decision nobody could confirm: none of them, when it was saved. */
  const missing = (u: NonNullable<Decided["unsure"]>, at: Map<number, Finding>) =>
    u.mine.filter((f) => !matchesAfter(at.get(f.id), expected(f, u.change.status as Finding["status"], u.change)));
  const mineToo = (fs: Finding[]) => fs.some((f) => items.some((i) => i.id === f.id));
  const settle = useEffectEvent(() => {
    if (!last?.unsure || sending.current || !all.data || all.error || all.refreshing) return;
    const { mine, change, was } = last.unsure, at = byId(all.data), not = missing(last.unsure, at);
    setRefused("");      // it is known now
    if (!not.length) {
      finish(mine, change, at);
      if (mineToo(mine)) onChoice(null);
      return;
    }
    onLast(was);
    setErr(not.length < mine.length ? new Since(not).message : `It wasn't saved: ${naming(mine)}. Decide again.`);
    onChanged();
  });
  useEffect(() => settle(), [all.data, all.error, all.refreshing, last]);

  // shortcut: the server saves whatever it is sent, so a change in the moment between this check and the save is not seen. Needs a
  // "only if it is still like this" on PATCH /findings to close (#568).
  const save = async (change: FindingsChange) => {
    if (sending.current) throw new ApiError(409, STILL);
    sending.current = true;
    setSaving(true);
    setErr("");
    setRefused("");
    try {
      const to = change.status as Finding["status"], mine = changing(items, to).filter((f) => change.ids.includes(f.id)), at = await fresh();
      const not = last?.unsure ? missing(last.unsure, at) : [];
      if (last?.unsure && mineToo(last.unsure.mine) && not.length < last.unsure.mine.length) {
        refreshScan(scanId);
        if (not.length) { onLast(last.unsure.was); onChanged(); throw new Since(not); }
        finish(last.unsure.mine, last.unsure.change, at);
        if (JSON.stringify(last.unsure.change) === JSON.stringify({ ...change, ids: mine.map((f) => f.id) })) return;
        throw new ApiError(409, "Your earlier try was saved after all. Look at it as it is now, then decide again.");
      }
      const moved = mine.filter((f) => !at.has(f.id) || !sameDecision(at.get(f.id)!, f));
      if (moved.length) {
        refreshScan(scanId);
        onChanged();
        throw new ApiError(409, `Not saved: ${moved.length === 1 ? "this finding" : plural(moved.length, "finding")} changed since you opened ${moved.length === 1 ? "it" : "them"}. Look at it as it is now, then decide again.`);
      }
      const risen = props.batch || props.findings.length > 1 ? mine.filter((f) => at.get(f.id)!.top_priority !== false) : [];
      if (risen.length) {
        refreshScan(scanId);      // then they are left out, with a way to open each
        const text = `Not saved: ${risen.slice(0, 5).map((f) => f.title).join(", ")}${risen.length > 5 ? ` and ${risen.length - 5} more` : ""} became top priority since, so ${risen.length === 1 ? "it is" : "they are"} left out. Check what is left, then save again.`;
        if (risen.length === mine.length) toast(text, "bad");      // nothing is left to say it beside
        throw new ApiError(409, text);
      }
      const sent = { ...change, ids: mine.map((f) => f.id) };
      const read = await write(mine, sent, (f, is) => matchesAfter(is, expected(f, to, change)));
      finish(mine, sent, read);
    } catch (e) {
      if (e instanceof Unsure) {
        const mine = changing(items, change.status as Finding["status"]).filter((f) => change.ids.includes(f.id));
        onLast({ text: `Not known yet whether this was saved: ${naming(mine)}.`, items: [], unsure: { mine, change: { ...change, ids: mine.map((f) => f.id) }, was: last?.unsure ? last.unsure.was : last } });
      }
      setRefused(errText(e));
      if (!section.current) toast(`${naming(items)}: ${errText(e)}`, "bad");      // the reader has moved on, and this panel went with it
      throw e;
    } finally {
      sending.current = false;
      setSaving(false);
    }
  };
  const mark = (status: "verified" | "observation") => save({ ids: items.map((f) => f.id), status });

  const undo = async () => {
    if (undoing) return;
    if (sending.current) return toast(STILL);
    if (!last?.items.length) return toast(last?.unsure ? last.text : "Nothing to undo here.");
    sending.current = true;
    setUndoing(true);
    setErr("");
    const tell = (text: string) => { setErr(text); if (!section.current) toast(text, "bad"); };      // the panel may have gone with its finding
    const was = (x: { before: Finding }, f: Finding | undefined) => !!f && f.id === x.before.id && sameDecision(f, x.before);
    let left = last.items, back = 0;
    try {
      const at = await fresh();
      // one that reads as it did before was put back by an undo whose reply was lost
      const ready = left.filter((x) => was(x, at.get(x.before.id)) || matchesAfter(at.get(x.before.id), x.after)), moved = left.length - ready.length;
      left = ready.filter((x) => !was(x, at.get(x.before.id)));
      back = ready.length - left.length;
      for (const b of restoreBatches(left.map((x) => x.before))) {
        await write(left.filter((x) => b.ids.includes(x.before.id)).map((x) => x.before), b, (before, is) => was({ before }, is));
        back += b.ids.length;
        left = left.filter((x) => !b.ids.includes(x.before.id));
      }
      if (moved || !ready.length) refreshScan(scanId);
      onChanged();
      const since = moved ? `${moved === 1 && !back ? "It has" : moved === 1 ? "1 has" : `${moved} have`} changed since, so ${moved === 1 ? "it was" : "they were"} left as ${moved === 1 ? "it is" : "they are"}.` : "";
      // kept as the last thing said, as a panel shown only for its Undo would go with it
      onLast({ text: back ? `Undone: ${naming(ready.map((x) => x.before))}. ${since}`.trim() : `Not undone. ${since}`, items: [], ...(back ? {} : { refused: true }) });
      if (!back && !section.current) toast(`Not undone. ${since}`, "bad");
      if (document.activeElement === document.body || section.current?.contains(document.activeElement)) section.current?.focus();      // its button is going
    } catch (e) {
      if (back) { onChanged(); onLast({ text: `Undone for ${back} of ${last.items.length}.`, items: left }); }
      tell(e instanceof Unsure ? "The server didn't answer, so it isn't known yet whether this was undone. Press Undo again to find out." : e instanceof Since ? e.message : `${back ? "The rest wasn't" : "Not"} undone: ${errText(e)}`);
    } finally {
      sending.current = false;
      setUndoing(false);
    }
  };

  useImperativeHandle(props.undoRef, () => () => void undo());

  const step = triage.data && items.length ? nextStep(items, hosts, now) : null;
  const near = [...new Set(items.filter((f) => f.status === "observation" || f.status === "verified").flatMap(openHostsOf))].filter((h) => hosts.has(h) && hosts.get(h)!.decision !== "not_ours");
  const first = items[0], [state, tone] = first ? NOW[first.status] : ["", "muted" as Tone];
  // a choice can stop applying while it is open, as someone else decided; not while it saves, so that it can say how that went
  const open = choice && (saving || choicesFor(items).includes(choice)) ? choice : null;
  const shut = !!choice && !open && !!first, typed = shut ? props.draft?.note.trim() : "";
  const mixed = items.some((f) => f.status !== first.status);
  const effect = (to: "verified" | "false_positive" | "observation") => [
    ...(props.note ? [props.note] : []), ...(items.length > 1 || props.batch ? [`This covers ${plural(changing(items, to).length, "finding")} on ${plural(new Set(changing(items, to).flatMap(hostsOf)).size, "host")}.`] : []), ...effectOf(to, items, hosts, now, all.data),
  ];
  const waiting = triage.error ? <LoadError compact what="its hosts" error={triage.error} onRetry={triage.reload} /> : !triage.data ? <p className="muted m-0">Loading its hosts…</p> : null;

  const notOurs = (host: string) => {
    if (all.error) return <LoadError compact what="what this covers" error={all.error} onRetry={all.reload} />;
    if (!all.data || all.refreshing) return <p className="muted m-0">Counting its open findings again…</p>;
    const { open: n, top } = coveredBy(all.data, host);
    return (
      <>
        <p className="m-0">This is about the whole host, not only this finding. <b className="mono">{host}</b> has {plural(n, "open finding")} now. The answer covers {n === 0 ? "any" : n === 1 ? "it, and any" : "them all, and any"} found on the host later.</p>
        {top.length > 0 && (
          <div className="tk-warn" role="note">
            <b>{plural(top.length, "top-priority finding")} among them.</b> Check that the host really isn't yours.
            <ul>{top.slice(0, 5).map((t, i) => <li key={i}>{t}</li>)}{top.length > 5 && <li>and {top.length - 5} more</li>}</ul>
          </div>
        )}
        <p className="m-0">No finding is closed: open ones still count in the totals and the rating, but the host leaves the work queue, with no priority or due date. A finding that is also on another host stays in the queue for that one. The answer carries to the next scan if that scan finds the host again.</p>
        <p className="m-0">Nothing is saved yet. To take it back later, pick another answer in the same place; the due date is then worked out again.</p>
        <div><Button small kind="primary" onClick={() => props.onHost(host)}>Decide on {host} ›</Button></div>
      </>
    );
  };
  const send = (host: string) => {
    const h = hosts.get(host)!, has = h.ticket ? ticketLabel(h.ticket) : "", typed = !!h.ticket && !h.ticket.startsWith("http");
    const who = h.owner || h.team, n = all.data && !all.refreshing ? coveredBy(all.data, host).open : null;
    if (typed) return <p className="m-0"><b className="mono">{host}</b> has ticket <span className="mono">{has}</span>, typed in by hand. Update it in your own ticketing tool.</p>;
    return (
      <>
        <p className="m-0">{has
          ? <><b className="mono">{host}</b> already has ticket <span className="mono">{has}</span>. This opens it and checks the ticket's status now. If it was closed since the last check, this host's open findings are marked fixed on this host; if it was reopened, they open again. Nothing is sent until you press a button there.</>
          : <>This opens a new ticket for <b className="mono">{host}</b> for you to check and edit. Nothing is sent until you press Create there. It covers {n === null ? "every open finding" : n === 1 ? "the 1 open finding" : `all ${n} open findings`} on this host, and no other host.</>}</p>
        <p className="m-0">{!has && "A ticket can't be unsent from here. "}{h.ticket_state !== "closed" && "When the ticket closes, its open findings are marked fixed on this host. "}It doesn't mark this finding as real.</p>
        {(!who || h.work?.stage === "identify") && (
          <p className="m-0">{who ? "Nobody has said whose this host is yet" : "Nobody is named as its owner yet"}, so a ticket alone doesn't move it to With owners.{" "}
            <button type="button" className="linklike" onClick={() => props.onHost(host)}>{who ? "Say whose it is" : "Name its owner"} ›</button></p>
        )}
        <div><Button small kind="primary" onClick={() => (props.onTicket ?? setTicket)({ host, url: h.ticket ?? null })}>{has ? `Open ticket ${has}` : `Check the ticket for ${host}`}</Button></div>
      </>
    );
  };

  return (
    <section ref={section} tabIndex={-1} className="dc" aria-label={props.batch ? "Decide on the selected findings" : "Your decision"}>
      <div className="dc-last small">
        <span role="status">{!last?.refused && last?.text}</span>
        {last?.refused && <span className="field-error" role="alert">{last.text}</span>}
        {!!last?.items.length && <Button small onClick={undo}>{undoing ? "Undoing…" : "Undo"}{props.keys && <> <kbd className="kbd" aria-hidden="true">u</kbd></>}</Button>}
        {err && <span className="field-error" role="alert">{err}</span>}
      </div>
      {held.length > 0 && <div className="small"><HeldBack held={held} onOpen={props.onOpen} titled={props.batch} /></div>}
      {first && (
        <p className="dc-now">
          <Chip tone={mixed ? "muted" : tone}>{mixed ? "Different decisions" : state}</Chip>{" "}
          {step?.choice && <b>Suggested next: {step.choice === "real" ? "Real" : "Send to owner"}. </b>}
          {step?.text}
          {items.length === 1 && first.status === "false_positive" && <> <b>Reason:</b> <FpReasonText scanId={scanId} reason={first.status_reason} />{first.note && <> · {first.note}</>}</>}
          {items.length === 1 && first.status !== "false_positive" && first.note && <> <b>Note:</b> {first.note}</>}
        </p>
      )}
      {shut && (refused || typed) && <p className="tk-warn small m-0" role="alert">{refused} {typed && <>That form closed, because {items.length === 1 ? "this finding is" : "these findings are"} now decided: {mixed ? "different decisions" : state.toLowerCase()}. You had typed: {typed}</>}</p>}
      <div className="dc-bar">
        {choicesFor(items).filter((c) => !props.batch || (c !== "host" && c !== "send")).map((c) => (
          <button key={c} type="button" className={`btn btn-sm btn-${step?.choice === c ? "primary" : c === "reopen" ? "ghost" : "secondary"}`} aria-expanded={open === c} aria-keyshortcuts={props.keys ? KEY[c] : undefined} onClick={() => show(open === c ? null : c)}>{LABEL[c]}{props.keys && KEY[c] && <> <kbd className="kbd" aria-hidden="true">{KEY[c]}</kbd></>}</button>
        ))}
      </div>
      {open === "real" && <Box label="Mark as real" quiet={quiet} action="Mark real" after={section} save={() => mark("verified")} onClose={close}><p className="m-0">{effect("verified").join(" ")}</p></Box>}
      {open === "reopen" && <Box label="Reopen" quiet={quiet} action="Reopen" after={section} save={() => mark("observation")} onClose={close}><p className="m-0">{effect("observation").join(" ")}</p></Box>}
      {open === "fp" && (
        <div className="dc-box">
          <DismissForm scanId={scanId} items={changing(items, "false_positive")} after={section} onOpen={props.onOpen} save={save} onClose={close} quiet={quiet} draft={props.draft} onDraft={(x) => props.onDraft?.({ choice, ...x })}>
            <p className="m-0">{effect("false_positive").join(" ")}</p>
          </DismissForm>
        </div>
      )}
      {open === "host" && (waiting ?? <HostChoice label="Not ours" quiet={quiet} hosts={near} after={section} onClose={close}>{notOurs}</HostChoice>)}
      {open === "send" && (waiting ?? <HostChoice label="Send to owner" quiet={quiet} hosts={near} after={section} onClose={close}>{send}</HostChoice>)}
      {ticket && createPortal(   // to the body, like the other places that open it
        <TicketPanel scanId={scanId} host={ticket.host} ticket={ticket.url} ticketLabel={ticket.url ? ticketLabel(ticket.url) : ""} ticketState={hosts.get(ticket.host)?.ticket_state}
          onCreated={(url) => { setTicket({ host: ticket.host, url }); invalidateScan(scanId); onChanged(); }} onChanged={() => { invalidateScan(scanId); onChanged(); }} onPolled={() => { invalidateScan(scanId); onChanged(); }}
          onClose={() => { setTicket(null); close(); section.current?.focus(); }} />, document.body)}
    </section>
  );
}
