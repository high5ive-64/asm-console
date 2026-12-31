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

/** Asks why before marking `items`. Top-priority ones are left out of a group, with a way to open each. Focus goes to the form, then back
 *  to what opened it, or to `after` once saved (the opener may be gone by then). */
export function DismissForm(props: { scanId: string; items: Item[]; after: RefObject<HTMLElement | null>; onOpen: (id: number) => void; onClose: (saved: boolean) => void; children?: ReactNode }) {
  const { scanId, items, after, onClose } = props;
  const reasons = useFpReasons(scanId);
  const toast = useToast();
  const uid = useId();
  const form = useRef<HTMLFormElement>(null);
  const saved = useRef(false);
  const [reason, setReason] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const held = items.length > 1 ? items.filter((i) => i.top_priority) : [];
  const batch = items.filter((i) => !held.includes(i));
  const top = batch.length === 1 && !!batch[0].top_priority;
  const mustNote = top || reason === "other";

  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null, done = after.current;
    form.current?.focus();
    return () => {
      if (document.activeElement !== document.body) return;      // the person has already moved on
      (saved.current || !opener?.isConnected ? done : opener)?.focus({ preventScroll: true });
    };
  }, [after]);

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
      await api(`/api/scans/${scanId}/findings`, { method: "PATCH", json: { ids: batch.map((i) => i.id), status: "false_positive", reason, ...(note.trim() ? { note: note.trim() } : {}) } });
    } catch (x) {
      setErr(x instanceof ApiError ? x.message : "Couldn't save");
      setBusy(false);
      return;
    }
    saved.current = true;
    toast(`${batch.length} finding${batch.length === 1 ? "" : "s"} marked false positive`, "good");
    invalidateScan(scanId);      // counts, issues and paths move on every tab
    await fetchScan(scanId, "/findings").catch(() => undefined);      // stay open until the list behind has caught up
    onClose(true);
  };

  return (
    <form ref={form} tabIndex={-1} className="dismiss small" aria-labelledby={`${uid}-h`} noValidate onSubmit={submit}
      onKeyDown={(e) => e.key === "Escape" && onClose(false)}>
      <b id={`${uid}-h`}>Mark {batch.length > 1 ? `${batch.length} findings` : ""} as false positive</b>
      {props.children}
      {held.length > 0 && (
        <div>
          <p className="tk-warn">{held.length} top-priority finding{held.length === 1 ? "" : "s"} left out. Decide {held.length === 1 ? "it" : "them"} one at a time.</p>
          <ul className="dismiss-held">
            {held.slice(0, 20).map((i) => <li key={i.id}><button type="button" className="linklike small" onClick={() => props.onOpen(i.id)}>Open {i.host ?? i.title} ›</button></li>)}
            {held.length > 20 && <li className="muted">and {held.length - 20} more</li>}
          </ul>
        </div>
      )}
      {batch.length > 0 && (reasons.error ? <LoadError what="the reasons" error={reasons.error} onRetry={reasons.reload} compact /> : (
        <>
          <fieldset className="plain" aria-describedby={err ? `${uid}-e` : undefined}>
            <legend>Why is it not real?</legend>
            <div className="opts">
              {reasons.data?.map((r) => <Option key={r.key} name={uid} label={r.label} help={r.help} on={reason === r.key} onPick={() => { setReason(r.key); setErr(""); }} />)}
            </div>
          </fieldset>
          <label htmlFor={`${uid}-n`}>What did you check? <span className="muted">{mustNote ? "(required)" : "(optional)"}</span></label>
          <textarea id={`${uid}-n`} rows={2} maxLength={2000} value={note} required={mustNote} aria-describedby={err ? `${uid}-e` : undefined}
            placeholder="What you looked at. Don't paste passwords or keys." onChange={(e) => { setNote(e.target.value); setErr(""); }} />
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
