import { useState } from "react";
import { api, ApiError } from "../api";
import { Button, useToast } from "./ui";

/** Today as YYYY-MM-DD in UTC: the backend checks valid_until against the UTC date, not the browser's. */
export const utcToday = (): string => new Date().toISOString().slice(0, 10);

/** Show and change one authorisation's end date (last covered day, inclusive) through PATCH /authorisation.
 *  `required`: a schedule uses it, so there is no "Clear end date" (the backend refuses it too). */
export function ValidUntilEdit(props: { scanId: string; value: string | null; min?: string | null; required?: boolean; onSaved: (v: string | null) => void }) {
  const { scanId, value } = props;
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const today = utcToday();
  const floor = props.min && props.min > today ? props.min : today;

  const save = async (next: string | null) => {
    const ok = next === null
      ? window.confirm("Clear the end date? Scheduled re-runs will never stop on their own.")
      : (!value || next > value) ? window.confirm(`This approval will cover runs until ${next}. Confirm it covers this date.`) : true;
    if (!ok) return;
    setBusy(true);
    try {
      const r = await api<{ valid_until: string | null }>(`/api/scans/${scanId}/authorisation`, { method: "PATCH", json: { valid_until: next } });
      setEditing(false);
      props.onSaved(r.valid_until);
    } catch (e) {
      toast(e instanceof ApiError ? [e.message, e.issues?.[0]?.message].filter(Boolean).join(": ") : "Couldn't change the end date", "bad");
    } finally {
      setBusy(false);
    }
  };

  return (
    <span className="valid-until">
      {value
        ? value < today ? <span className="warn-text">Expired on {value}</span> : <span>{value}</span>
        : <span className="warn-text">No end date</span>}
      {editing ? (
        // actions sit above the input: the native date popup opens below it and would cover them
        <span className="valid-until-edit">
          <span className="valid-until-actions">
            <Button small kind="primary" disabled={busy || !draft} onClick={() => save(draft)}>Save</Button>
            <Button small kind="ghost" disabled={busy} onClick={() => setEditing(false)}>Cancel</Button>
          </span>
          <input type="date" aria-label="New end date" value={draft} min={floor} onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); if (draft && !busy) save(draft); } }} />
        </span>
      ) : (
        <>
          <Button small kind="ghost" disabled={busy} onClick={() => { setDraft(value && value >= floor ? value : ""); setEditing(true); }}>Change</Button>
          {value && !props.required && <Button small kind="ghost" disabled={busy} onClick={() => save(null)}>Clear end date</Button>}
        </>
      )}
    </span>
  );
}
