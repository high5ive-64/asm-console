// The decision panel ("Try the new Work screens"): Real, False positive, Not ours and Send to owner for one finding or a group, each with what
// it will do before anything is saved, and Undo for the last one made here. What it covers, says and suggests is in decision.ts. It holds no
// state the page needs: the open choice and the last decision are the caller's, so a list, a reading pane or a key can drive it.
import { ReactNode, RefObject, useId, useImperativeHandle, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { api, ApiError, Finding, FindingsResponse, TriageHost } from "../../api";
import { Button, Chip, LoadError, Tone, useToast } from "../../components/ui";
import { canRestore, changing, Choice, choicesFor, coverOf, Decided, effectOf, expected, leaveOut, matchesAfter, nextStep, noUndo, restoreBatches, sameDecision } from "../../decision";
import { fetchScan, invalidateScan, refreshScan, useScan } from "../../scanData";
import { hostsOf, openHostsOf } from "../../transforms";
import { DismissForm, FindingsChange, FpReasonText, HeldBack, saveFindings, useFormFocus } from "./DismissForm";
import { pickFindings, pickTriage } from "./shared";
import { TicketPanel, ticketLabel } from "./TicketPanel";

const LABEL: Record<Choice, string> = { real: "Real…", fp: "False positive…", host: "Not ours…", send: "Send to owner…", reopen: "Reopen…" };
export const KEY: Partial<Record<Choice, string>> = { real: "r", fp: "f", host: "n", send: "e" };
const NOW: Record<Finding["status"], [string, Tone]> = { observation: ["To check", "warn"], verified: ["Real", "good"], false_positive: ["False positive", "muted"], resolved: ["Marked fixed", "muted"] };
const SAID: Record<string, string> = { verified: "Marked real", false_positive: "Marked false positive", observation: "Reopened" };
const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;
const naming = (fs: Finding[]) => (fs.length === 1 ? fs[0].title : plural(fs.length, "finding"));
const errText = (e: unknown) => (e instanceof ApiError ? e.message : "Couldn't save");

/** One choice, opened: takes the focus and gives it back, and Escape closes it. With `save`, a button that does it. */
function Box(props: { label: string; after: RefObject<HTMLElement | null>; onClose: () => void; children: ReactNode; action?: string; save?: () => Promise<void> }) {
  const box = useRef<HTMLDivElement>(null);
  const markSaved = useFormFocus(box, props.after);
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
function HostChoice(props: { label: string; hosts: string[]; after: RefObject<HTMLElement | null>; onClose: () => void; children: (host: string) => ReactNode }) {
  const [picked, setPicked] = useState("");
  const uid = useId();
  const host = props.hosts.length === 1 ? props.hosts[0] : props.hosts.includes(picked) ? picked : "";
  return (
    <Box label={props.label} after={props.after} onClose={props.onClose}>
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
}) {
  const { scanId, choice, onChoice, last, onLast, onChanged } = props;
  const toast = useToast();
  const all = useScan(scanId, "/findings", pickFindings);
  const triage = useScan<{ hosts: TriageHost[] }, TriageHost[]>(scanId, "/triage", pickTriage);
  const section = useRef<HTMLElement>(null);
  const sending = useRef(false);
  const [err, setErr] = useState("");
  const [undoing, setUndoing] = useState(false);
  const [ticket, setTicket] = useState<{ host: string; url: string | null } | null>(null);
  const { items, held } = leaveOut(props.findings, props.batch);
  const hosts = new Map((triage.data ?? []).map((h) => [h.host, h]));
  const now = new Date();
  // not while saving: if that fails, what was open has to be there to say so
  const show = (c: Choice | null) => { if (!sending.current) { setErr(""); onChoice(c); } };
  const close = () => show(null);
  const fresh = async () => new Map((await api<FindingsResponse>(`/api/scans/${scanId}/findings`)).findings.map((f) => [f.id, f]));

  // shortcut: the server saves whatever it is sent, so a change in the moment between this check and the save is not seen. Needs a
  // "only if it is still like this" on PATCH /findings to close.
  const save = async (change: FindingsChange) => {
    if (sending.current) throw new ApiError(409, "Still saving the last decision. Try again in a moment.");
    sending.current = true;
    setErr("");
    try {
      const to = change.status as Finding["status"], mine = changing(items, to).filter((f) => change.ids.includes(f.id)), at = await fresh();
      const moved = mine.filter((f) => !at.has(f.id) || !sameDecision(at.get(f.id)!, f));
      if (moved.length) {
        refreshScan(scanId);
        onChanged();
        throw new ApiError(409, `Not saved: ${moved.length === 1 ? "this finding" : plural(moved.length, "finding")} changed since you opened ${moved.length === 1 ? "it" : "them"}. Look at it as it is now, then decide again.`);
      }
      await saveFindings(scanId, { ...change, ids: mine.map((f) => f.id) });
      const read = new Map((await fetchScan<FindingsResponse>(scanId, "/findings").catch(() => null))?.findings.map((f) => [f.id, f]));
      const kept = mine.filter((f) => canRestore(f)), lost = mine.length - kept.length;
      onLast({
        text: `${SAID[to]}: ${naming(mine)}.${lost ? ` ${noUndo(lost, mine.length)}` : ""}`,
        items: kept.map((before) => {
          const after = expected(before, to, change), seen = read.get(before.id);
          return { before, after: matchesAfter(seen, after) ? { ...after, status_at: seen!.status_at } : after };
        }),
      });
      props.onSaved?.(mine.map((f) => f.id));
      onChanged();
    } catch (e) {
      if (!section.current) toast(`${naming(items)}: ${errText(e)}`, "bad");      // the reader has moved on, and this panel went with it
      throw e;
    } finally {
      sending.current = false;
    }
  };
  const mark = (status: "verified" | "observation") => save({ ids: items.map((f) => f.id), status });

  const undo = async () => {
    if (!last || sending.current) return;
    sending.current = true;
    setUndoing(true);
    setErr("");
    let left = last.items, back = 0;
    const settle = async () => {
      invalidateScan(scanId);
      await fetchScan(scanId, "/findings").catch(() => undefined);
      onChanged();
    };
    try {
      const at = await fresh();
      const ready = left.filter((x) => matchesAfter(at.get(x.before.id), x.after)), moved = left.length - ready.length;
      left = ready;
      for (const b of restoreBatches(ready.map((x) => x.before))) {
        await saveFindings(scanId, b);
        back += b.ids.length;
        left = left.filter((x) => !b.ids.includes(x.before.id));
      }
      await settle();
      const since = moved ? `${moved === 1 && !back ? "It has" : moved === 1 ? "1 has" : `${moved} have`} changed since, so ${moved === 1 ? "it was" : "they were"} left as ${moved === 1 ? "it is" : "they are"}.` : "";
      onLast(back ? { text: `Undone: ${naming(ready.map((x) => x.before))}. ${since}`.trim(), items: [] } : null);
      if (!back) setErr(`Not undone. ${since}`);
      section.current?.focus();      // its button is going
    } catch (e) {
      if (back) { await settle(); onLast({ text: `Undone for ${back} of ${last.items.length}.`, items: left }); }
      const why = `${back ? "The rest wasn't" : "Not"} undone: ${errText(e)}`;
      setErr(why);
      if (!section.current) toast(why, "bad");
    } finally {
      sending.current = false;
      setUndoing(false);
    }
  };

  useImperativeHandle(props.undoRef, () => () => void undo());

  const step = triage.data && items.length ? nextStep(items, hosts) : null;
  const near = [...new Set(items.filter((f) => f.status === "observation" || f.status === "verified").flatMap(openHostsOf))].filter((h) => hosts.has(h) && hosts.get(h)!.decision !== "not_ours");
  const first = items[0], [state, tone] = first ? NOW[first.status] : ["", "muted" as Tone];
  const mixed = items.some((f) => f.status !== first.status);
  const effect = (to: "verified" | "false_positive" | "observation") => [
    ...(props.note ? [props.note] : []), ...(items.length > 1 || props.batch ? [`This covers ${plural(changing(items, to).length, "finding")} on ${plural(new Set(changing(items, to).flatMap(hostsOf)).size, "host")}.`] : []), ...effectOf(to, items, hosts, now),
  ];
  const waiting = triage.error ? <LoadError compact what="its hosts" error={triage.error} onRetry={triage.reload} /> : !triage.data ? <p className="muted m-0">Loading its hosts…</p> : null;

  const notOurs = (host: string) => {
    if (all.error) return <LoadError compact what="what this covers" error={all.error} onRetry={all.reload} />;
    if (!all.data || all.refreshing) return <p className="muted m-0">Counting its open findings again…</p>;
    const { open: n, top } = coverOf(all.data, host);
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
    const who = h.owner || h.team, n = all.data && !all.refreshing ? coverOf(all.data, host).open : null;
    if (typed) return <p className="m-0"><b className="mono">{host}</b> has ticket <span className="mono">{has}</span>, typed in by hand. Update it in your own ticketing tool.</p>;
    return (
      <>
        <p className="m-0">{has
          ? <><b className="mono">{host}</b> already has ticket <span className="mono">{has}</span>. This opens it, and sends nothing until you press a button there.</>
          : <>This opens a new ticket for <b className="mono">{host}</b> for you to check and edit. Nothing is sent until you press Create there. It covers {n === null ? "every open finding" : n === 1 ? "the 1 open finding" : `all ${n} open findings`} on this host, and no other host.</>}</p>
        <p className="m-0">{!has && "A ticket can't be unsent from here. "}{h.ticket_state !== "closed" && "When the ticket closes, the host's open findings are marked fixed. "}It doesn't mark this finding as real.</p>
        {(!who || h.work?.stage === "identify") && (
          <p className="m-0">{who ? "Nobody has said whose this host is yet" : "Nobody is named as its owner yet"}, so a ticket alone doesn't move it to With owners.{" "}
            <button type="button" className="linklike" onClick={() => props.onHost(host)}>{who ? "Say whose it is" : "Name its owner"} ›</button></p>
        )}
        <div><Button small kind="primary" onClick={() => setTicket({ host, url: h.ticket ?? null })}>{has ? `Open ticket ${has}` : `Check the ticket for ${host}`}</Button></div>
      </>
    );
  };

  return (
    <section ref={section} tabIndex={-1} className="dc" aria-label={props.batch ? "Decide on the selected findings" : "Your decision"}>
      <div className="dc-last small">
        <span role="status">{last?.text}</span>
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
      <div className="dc-bar">
        {choicesFor(items).filter((c) => !props.batch || (c !== "host" && c !== "send")).map((c) => (
          <button key={c} type="button" className={`btn btn-sm btn-${step?.choice === c ? "primary" : c === "reopen" ? "ghost" : "secondary"}`} aria-expanded={choice === c} aria-keyshortcuts={props.keys ? KEY[c] : undefined} onClick={() => show(choice === c ? null : c)}>{LABEL[c]}{props.keys && KEY[c] && <> <kbd className="kbd" aria-hidden="true">{KEY[c]}</kbd></>}</button>
        ))}
      </div>
      {choice === "real" && <Box label="Mark as real" action="Mark real" after={section} save={() => mark("verified")} onClose={close}><p className="m-0">{effect("verified").join(" ")}</p></Box>}
      {choice === "reopen" && <Box label="Reopen" action="Reopen" after={section} save={() => mark("observation")} onClose={close}><p className="m-0">{effect("observation").join(" ")}</p></Box>}
      {choice === "fp" && (
        <div className="dc-box">
          <DismissForm scanId={scanId} items={changing(items, "false_positive")} after={section} onOpen={props.onOpen} save={save} onClose={close}>
            <p className="m-0">{effect("false_positive").join(" ")}</p>
          </DismissForm>
        </div>
      )}
      {choice === "host" && (waiting ?? <HostChoice label="Not ours" hosts={near} after={section} onClose={close}>{notOurs}</HostChoice>)}
      {choice === "send" && (waiting ?? <HostChoice label="Send to owner" hosts={near} after={section} onClose={close}>{send}</HostChoice>)}
      {ticket && createPortal(   // to the body, like the other places that open it
        <TicketPanel scanId={scanId} host={ticket.host} ticket={ticket.url} ticketLabel={ticket.url ? ticketLabel(ticket.url) : ""} ticketState={hosts.get(ticket.host)?.ticket_state}
          onCreated={(url) => { setTicket({ host: ticket.host, url }); invalidateScan(scanId); onChanged(); }} onChanged={() => { invalidateScan(scanId); onChanged(); }}
          onClose={() => { setTicket(null); close(); section.current?.focus(); }} />, document.body)}
    </section>
  );
}
