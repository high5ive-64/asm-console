// The reading pane beside the new findings list, and the list of its keys. The pane shows one row: why it is in this view, the decision
// (`children`, which the list owns), and what the scan saw. WorkQueue.tsx says which row, and when it changes.
import { ReactNode, useEffect, useRef, useState } from "react";
import type { RefObject } from "react";
import { Brief, FindingDetail } from "../../api";
import { KeysSetting } from "../../components/AppearanceSettings";
import { Button, Chip, Empty, LoadError } from "../../components/ui";
import { urgencyGate } from "../../findingFacts";
import { fmtHosts } from "../../transforms";
import type { Placed } from "../../workQueue";
import { useFindingDetail } from "./EntityDrawer";
import { RealCheck } from "./FindingVerdict";
import { AREA_LABEL, RiskChip, SEV_TONE, useCardData } from "./shared";

const SETTLE = 200;   // ms on one row before asking for more about it

function Saw({ d, scanId }: { d: FindingDetail; scanId: string }) {
  const host = d.work?.rows[0]?.host ?? d.hosts[0] ?? "";
  const { data: b, err, retry } = useCardData<Brief>(`/api/scans/${scanId}/triage/brief?host=${encodeURIComponent(host)}`);
  const gate = urgencyGate({ status: d.status, confidence: d.version_confidence, kev: d.kev, epss: d.epss_score ?? null, exploit: d.exploit, likelihood: "",
    band: d.risk_band, asset: b?.asset ?? null, criticality: null, crown: [] });      // only its "real" and "reachable" are shown here
  return (
    <>
      <RealCheck d={d} host={host || null} asset={b?.asset ?? null} gate={gate} />
      {!!err && !!host && <LoadError compact what="this host's facts" error={err} onRetry={retry} />}
    </>
  );
}

function Detail({ scanId, id, again }: { scanId: string; id: number; again: () => void }) {
  const { d, err } = useFindingDetail(scanId, id);
  if (err) return <p className="load-error-inline small" role="alert">Couldn't load what the scan saw. <button type="button" className="linklike small" onClick={again}>Try again</button></p>;
  return d ? <Saw d={d} scanId={scanId} /> : <Empty>Loading what the scan saw…</Empty>;
}

/** Waits until the reader stops on this finding. Keyed by it, so an answer for another one has nowhere to land. */
function WhatTheScanSaw({ scanId, id }: { scanId: string; id: number }) {
  const [settled, setSettled] = useState(false), [tries, setTries] = useState(0);
  useEffect(() => { const t = setTimeout(() => setSettled(true), SETTLE); return () => clearTimeout(t); }, []);
  return settled ? <Detail key={tries} scanId={scanId} id={id} again={() => setTries(tries + 1)} /> : <Empty>Loading what the scan saw…</Empty>;
}

/** `gone`: the finding left the view while it was being read, so it isn't in the list any more. `hosts` are the ones its row names. */
export function ReadingPane(props: { scanId: string; p: Placed; view: string; hosts: string[]; gone: boolean; keys: boolean; onOpen: (id: number) => void; children: ReactNode }) {
  const { p, scanId } = props;
  const f = "id" in p.item ? p.item : null, old = "id" in p.item ? null : p.item;
  return (
    <section className="card q-pane" aria-label="Current finding">
      <h3>{p.item.title}</h3>
      <div className="inline wrap small">
        <Chip tone={SEV_TONE[p.item.severity]}>{p.item.severity}</Chip>
        {f && <RiskChip score={f.risk} band={f.risk_band} reasons={f.risk_reasons} />}
        {f?.kev && <Chip tone="bad">Known exploited</Chip>}
        {props.hosts.length > 0 && <span className="mono">{fmtHosts(props.hosts)}</span>}
      </div>
      {props.gone ? <p role="status">This is no longer in {props.view}. It stays here until you move on.</p>
        : <p><b>Why it is in {props.view}:</b> {p.reason}</p>}
      {old && <p className="small">From an earlier scan{old.last_seen && `, last seen ${old.last_seen.slice(0, 10)}`}. Area: {AREA_LABEL[old.area] ?? old.area}. This scan didn't look for it, so it is neither fixed nor confirmed, and there is nothing to decide.</p>}
      {props.children}
      {f && <div><Button small kind="secondary" onClick={() => props.onOpen(f.id)}>Open the full finding ›{props.keys && <> <kbd className="kbd" aria-hidden="true">Enter</kbd></>}</Button></div>}
      {f && <WhatTheScanSaw key={`${f.id}|${f.status}|${f.status_at}`} scanId={scanId} id={f.id} />}
    </section>
  );
}

const KEYS = [["j / k", "Next, previous finding"], ["Enter", "Open the full finding"], ["x", "Select, or take out of the selection"], ["r", "Real"], ["f", "False positive; then 1 to 6 pick the reason"],
  ["n", "Not ours"], ["e", "Send to owner"], ["u", "Undo the last decision, at once"], ["?", "This list"]];

/** What the keys do, and the setting that turns them off. Takes the focus, and gives it back to where it was. */
export function KeysList({ box, btn }: { box: RefObject<HTMLDivElement | null>; btn: RefObject<HTMLButtonElement | null> }) {
  const from = useRef<Element | null>(null);
  useEffect(() => {
    const button = btn.current;
    from.current = document.activeElement;
    box.current?.focus();
    return () => { if (document.activeElement === button || document.activeElement === document.body) (from.current as HTMLElement | null)?.focus({ preventScroll: true }); };
  }, [box, btn]);
  return (
    <div ref={box} tabIndex={-1} role="dialog" aria-label="Keys" className="more-panel q-keys small">
      <table className="table compact">
        <thead><tr><th>Key</th><th>Does</th></tr></thead>
        <tbody>{KEYS.map(([k, does]) => <tr key={k}><td className="nowrap"><kbd className="kbd">{k}</kbd></td><td>{does}</td></tr>)}</tbody>
      </table>
      <p className="m-0">r, f, n and e only show a choice: no key saves one or sends a ticket by itself. With findings selected, r and f are for the selection.</p>
      <KeysSetting />
    </div>
  );
}
