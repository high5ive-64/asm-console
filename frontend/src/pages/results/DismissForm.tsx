// Marking findings as a false positive (#516): the one form the Findings tab and the finding page both open, and the reason as it is
// shown afterwards. The server owns the list of reasons (`fp_reasons` on /findings) and what counts as top priority.
import { FormEvent, ReactNode, RefObject, useEffect, useId, useRef, useState } from "react";
import { api, ApiError, FindingsResponse, FpReason } from "../../api";
import { Button, LoadError, useToast } from "../../components/ui";
import { fetchScan, invalidateScan, useScan } from "../../scanData";
import { Option } from "./HostTriage";

const useFpReasons = (scanId: string) => useScan<FindingsResponse, FpReason[]>(scanId, "/findings", (r) => r.fp_reasons);

/** Why a false positive is one, in words. Those marked before reasons were asked for have none. */
export function FpReasonText(props: { scanId: string; reason: string | null | undefined }) {
  const { data } = useFpReasons(props.scanId);
  if (!props.reason) return <>No reason recorded</>;
  return <>{data?.find((r) => r.key === props.reason)?.label ?? props.reason}</>;
}

type Item = { id: number; title: string; host: string | null; top_priority?: boolean };
export interface DismissDraft { reason: string; note: string }
export interface FindingsChange { ids: number[]; status: string; reason?: string; note?: string }

/** Save a person's decision on these findings. Counts, issues and paths move on every tab, so all of them ask again. */
export async function saveFindings(scanId: string, change: FindingsChange): Promise<void> {
  await api(`/api/scans/${scanId}/findings`, { method: "PATCH", json: change });
  invalidateScan(scanId);
}

/** Focus goes to the form, then back to what opened it, or to `after` once saved (the opener may be gone by then). Call what it
 *  returns once saved. `quiet`: it was open already when the page was drawn again, so it takes no focus. */
export function useFormFocus(form: RefObject<HTMLElement | null>, after: RefObject<HTMLElement | null>, quiet?: boolean): () => void {
  const saved = useRef(false), calm = useRef(quiet);
  useEffect(() => {
    const opener = calm.current ? null : document.activeElement as HTMLElement | null, done = after.current;
    if (!calm.current) form.current?.focus();
    return () => {
      if (document.activeElement !== document.body) return;      // the person has already moved on
      (saved.current || !opener?.isConnected ? done : opener)?.focus({ preventScroll: true });
    };
  }, [form, after]);
  return () => { saved.current = true; };
}

/** The top-priority findings a group leaves out, with a way to open each. */
export function HeldBack({ held, onOpen, titled }: { held: Item[]; onOpen: (id: number) => void; titled?: boolean }) {
  return (
    <div>
      <p className="tk-warn">{held.length} top-priority finding{held.length === 1 ? "" : "s"} left out. Decide {held.length === 1 ? "it" : "them"} one at a time.</p>
      <ul className="dismiss-held">
        {held.slice(0, 20).map((i) => <li key={i.id}><button type="button" className="linklike small" onClick={() => onOpen(i.id)}>Open {titled ? i.title : i.host ?? i.title}{titled && i.host ? ` on ${i.host}` : ""} ›</button></li>)}
        {held.length > 20 && <li className="muted">and {held.length - 20} more</li>}
      </ul>
    </div>
  );
}

/** Asks why before marking `items`. Top-priority ones are left out of a group, with a way to open each. With `save`, the
 *  caller saves and says so; what it throws is shown here, and the form keeps what was typed. `draft` is what the
 *  form starts with and `onDraft` hears each change, for a caller that outlives it. */
export function DismissForm(props: { scanId: string; items: Item[]; after: RefObject<HTMLElement | null>; onOpen: (id: number) => void; onClose: (saved: boolean) => void; save?: (change: FindingsChange) => Promise<void>; draft?: DismissDraft; onDraft?: (d: DismissDraft) => void; quiet?: boolean; children?: ReactNode }) {
  const { scanId, items, after, onClose } = props;
  const reasons = useFpReasons(scanId);
  const toast = useToast();
  const uid = useId();
  const form = useRef<HTMLFormElement>(null);
  const markSaved = useFormFocus(form, after, props.quiet);
  const [reason, setReason] = useState(props.draft?.reason ?? "");
  const [note, setNote] = useState(props.draft?.note ?? "");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const held = items.length > 1 ? items.filter((i) => i.top_priority) : [];
  const batch = items.filter((i) => !held.includes(i));
  const top = batch.length === 1 && !!batch[0].top_priority;
  const mustNote = top || reason === "other";

  const refuse = (text: string, field: string) => {
    setErr(text);
    form.current?.querySelector<HTMLElement>(field)?.focus();
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    if (!reason) return refuse("Choose a reason.", "input[type=radio]");
    if (mustNote && !note.trim()) return refuse("Say what you checked.", "textarea");
    setBusy(true);
    setErr("");
    try {
      await (props.save ?? ((c) => saveFindings(scanId, c)))({ ids: batch.map((i) => i.id), status: "false_positive", reason, ...(note.trim() ? { note: note.trim() } : {}) });
    } catch (x) {
      setErr(x instanceof ApiError ? x.message : "Couldn't save");
      setBusy(false);
      return;
    }
    markSaved();
    if (!props.save) {
      toast(`${batch.length} finding${batch.length === 1 ? "" : "s"} marked false positive`, "good");
      await fetchScan(scanId, "/findings").catch(() => undefined);      // stay open until the list behind has caught up
    }
    onClose(true);
  };

  return (
    <form ref={form} tabIndex={-1} className="dismiss small" aria-labelledby={`${uid}-h`} noValidate onSubmit={submit}
      onKeyDown={(e) => {
        if (e.key === "Escape") onClose(false);
        if (props.save && e.key === "Enter" && e.target instanceof HTMLInputElement) e.preventDefault();      // in the panel a key picks the reason, so saving takes the button
      }}>
      <b id={`${uid}-h`}>Mark {batch.length > 1 ? `${batch.length} findings` : ""} as false positive</b>
      {props.children}
      {held.length > 0 && <HeldBack held={held} onOpen={props.onOpen} />}
      {batch.length > 0 && (reasons.error ? <LoadError what="the reasons" error={reasons.error} onRetry={reasons.reload} compact /> : (
        <>
          <fieldset className="plain" aria-describedby={err ? `${uid}-e` : undefined}>
            <legend>Why is it not real?</legend>
            <div className="opts">
              {reasons.data?.map((r) => <Option key={r.key} name={uid} label={r.label} help={r.help} on={reason === r.key} onPick={() => { setReason(r.key); props.onDraft?.({ reason: r.key, note }); setErr(""); }} />)}
            </div>
          </fieldset>
          <label htmlFor={`${uid}-n`}>What did you check? <span className="muted">{mustNote ? "(required)" : "(optional)"}</span></label>
          <textarea id={`${uid}-n`} rows={2} maxLength={2000} value={note} required={mustNote} aria-describedby={err ? `${uid}-e` : undefined}
            placeholder="What you looked at. Don't paste passwords or keys." onChange={(e) => { setNote(e.target.value); props.onDraft?.({ reason, note: e.target.value }); setErr(""); }} />
          <p className="muted m-0">{top && <><b>Top priority</b>, so it needs a note. </>}It leaves the counts and the rating, and stays a false positive in later scans. A note here replaces the one there now.</p>
        </>
      ))}
      {err && <span id={`${uid}-e`} className="field-error" role="alert">{err}</span>}
      <div className="inline">
        {batch.length > 0 && <Button small type="submit" kind="primary">{busy ? "Saving…" : "Mark false positive"}</Button>}
        <Button small kind="ghost" onClick={() => onClose(false)}>Cancel</Button>
      </div>
    </form>
  );
}
