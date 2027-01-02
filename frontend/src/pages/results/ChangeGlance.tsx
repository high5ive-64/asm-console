// What changed, as a picture: hosts that went live or stopped, and one gained / lost line for each kind of thing a scan sees.
import { capabilities, Changes, NavLink } from "../../api";
import { Button, Card, fmtDate } from "../../components/ui";
import { navigate } from "../../router";
import { useScan } from "../../scanData";
import { ChangeRow, changeRows, headlineList } from "../../transforms";
import { Capped, CardLoadError, everyFinding, OpenEntity, pushView } from "./shared";

/** Opens a view of an earlier scan, or undefined where only this one can be read (the demo). */
export const earlier = (scanId: string | undefined, query: string) =>
  scanId && capabilities().files ? () => navigate(`/scans/${scanId}?${query}`) : undefined;

/** Opens all the findings of one of the target's scans, from the scan on screen. */
export const scanFindings = (id: string, onScreen: string) =>
  id === onScreen ? () => pushView({ tab: "findings", filter: everyFinding() }) : earlier(id, new URLSearchParams({ tab: "findings", ...everyFinding() }).toString());

/** Opens a host where there is a record of it: in this scan, or in the one compared with. */
export const hostOpener = (c: Changes, onEntity: OpenEntity) => {
  const gone = new Set(c.hosts?.removed);
  return (h: string) => (gone.has(h) ? earlier(c.against?.id, `tab=host&id=${encodeURIComponent(h)}`) : () => onEntity("host", h));
};

export interface ChipItem { text: string; open?: () => void }
export function ChipList({ items }: { items: ChipItem[] }) {
  return (
    <Capped items={items} step={200}>{(shown) => (
      <ul className="chips">
        {shown.map((x) => <li key={x.text}>{x.open ? <button type="button" className="chip mono" onClick={x.open}>{x.text}</button> : <span className="chip chip-still mono">{x.text}</span>}</li>)}
      </ul>
    )}</Capped>
  );
}

/** The summary lines; each opens the list it counts. */
export function Headline({ c, onPick }: { c: Changes; onPick: (list: string) => void }) {
  return (
    <ul className="headline">
      {c.headline?.map((h, i) => { const list = headlineList(h, c); return <li key={i}>{list ? <button type="button" className="linklike ta-left" onClick={() => onPick(list)}>{h}</button> : h}</li>; })}
    </ul>
  );
}

export function LiveHosts({ c, onEntity }: { c: Changes; onEntity: OpenEntity }) {
  const open = hostOpener(c, onEntity);
  const sides = ([["live-up", "Newly live", c.live?.added], ["live-down", "No longer live", c.live?.removed]] as const).filter(([, , hosts]) => hosts?.length);
  if (!sides.length) return null;
  return (
    <div className="grid-2">
      {sides.map(([id, title, hosts]) => (
        <Card key={id} title={<span id={`chg-${id}`} tabIndex={-1}>{title} ({hosts!.length})</span>}>
          <ChipList items={hosts!.map((h) => ({ text: h, open: open(h) }))} />
        </Card>
      ))}
    </div>
  );
}

function Side({ r, side, max, onPick }: { r: ChangeRow; side: "gained" | "lost"; max: number; onPick: (list: string) => void }) {
  const n = r[side], word = r.words[side === "gained" ? 0 : 1];
  const body = <><span className="chg-bar" style={{ width: n ? `${Math.max(3, (n / max) * 100)}%` : 0 }} /><span className="chg-n">{n ?? "?"}</span></>;
  const cls = `chg-side chg-${side}${r.tone ? ` chg-${r.tone}` : ""}`;
  return n
    ? <button type="button" className={cls} aria-label={`${r.label}: ${n} ${word}. Show the list`} title={`${n} ${word}`} onClick={() => onPick(side === "gained" ? r.up : r.down)}>{body}</button>
    : <span className={cls} role="img" aria-label={`${r.label}: ${n === null ? "not known if any were" : "none"} ${word}`}>{body}</span>;
}

/** Gone to the left, new to the right, on one scale. Ports and findings known not to have been looked for say "?" instead of 0; for the rest the server can't tell (#546). */
export function ChangeChart({ c, onPick }: { c: Changes; onPick: (list: string) => void }) {
  const rows = changeRows(c), max = Math.max(1, ...rows.flatMap((r) => [r.gained ?? 0, r.lost ?? 0]));
  return (
    <div className="chg-chart" role="group" aria-label="Gone and new since the scan compared with">
      <span className="chg-cap chg-lost muted small">Gone</span><span /><span className="chg-cap muted small">New</span>
      {rows.map((r) => (
        <div key={r.key} className="chg-row">
          <Side r={r} side="lost" max={max} onPick={onPick} />
          <span className="chg-label">{r.label}{r.note && <span className="muted small">{r.note}</span>}</span>
          <Side r={r} side="gained" max={max} onPick={onPick} />
        </div>
      ))}
      {rows.some((r) => r.gained === 0 || r.lost === 0) && <p className="chg-foot muted small">0 can also mean the check was skipped or didn't finish in one of the two scans.</p>}
    </div>
  );
}

/** The layouts with the whole Overview on one page: the picture and the headlines, with the lists a click away. */
export function WhatChanged(props: { scanId: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const { data: c, error: err, reload: retry } = useScan<Changes>(props.scanId, "/changes");
  if (err) return <CardLoadError title="What changed" what="the changes" err={err} retry={retry} />;
  if (!c?.against || !c.headline) return null;
  return (
    <>
      <Card title={`What changed since ${fmtDate(c.against.finished_at)}`} actions={<Button small kind="ghost" onClick={() => props.go({ tab: "changes", filter: {} })}>Details</Button>}>
        <ChangeChart c={c} onPick={(show) => props.go({ tab: "changes", filter: { show } })} />
        <Headline c={c} onPick={(show) => props.go({ tab: "changes", filter: { show } })} />
      </Card>
      <LiveHosts c={c} onEntity={props.onEntity} />
    </>
  );
}
