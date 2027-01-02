// Every type of exposure the app looks for, found or not: what was found opens, and an empty one says why it is empty (#594).
import { useState } from "react";
import type { ExposureRow, ExposureState, ThreatRow } from "../../api";
import { SegBar } from "../../components/Charts";
import { Button, Card } from "../../components/ui";
import { navigate } from "../../router";
import { useScan } from "../../scanData";
import { Capped, CardLoadError, ConfBadge, OpenEntity } from "./shared";

type Row = ExposureRow | ThreatRow;
type Open = { onEntity: OpenEntity; onRun?: () => void };

const STATE: Record<ExposureState, string> = {
  found: "Found", none: "Nothing found", no_record: "No record", partial: "Not fully checked", failed: "Didn't finish", pending: "Not run yet", not_set_up: "Not set up", off: "Turned off",
  nothing_to_check: "Nothing to check", not_in_scan: "Not in this scan",
};
const toneOf = (r: Row): string => (r.state === "found" ? (r.severity === "critical" || r.severity === "high" ? "bad" : r.severity ? "warn" : "info") : r.state === "none" ? "good" : r.state === "no_record" ? "unlisted" : "muted");
const TONES = [
  { key: "bad", label: "with a critical or high finding", color: "var(--bad)" },
  { key: "warn", label: "with a lesser finding", color: "var(--warn)" },
  { key: "info", label: "seen, with no finding", color: "var(--info)" },
  { key: "good", label: "nothing found", color: "var(--good)" },
  { key: "unlisted", label: "not in Shodan's records", color: "color-mix(in srgb, var(--good) 45%, var(--muted))" },
  { key: "muted", label: "can't tell", color: "var(--muted)" },
];

/** onRun opens the scan's Run step; undefined where there is none (the demos). */
export function ExposureBoard({ scanId, ...open }: { scanId: string } & Open) {
  const { data, error, reload } = useScan<{ exposures: ExposureRow[]; no_check: string[] }>(scanId, "/catalogue");
  if (error && !data) return <CardLoadError title="Every type of exposure" what="the types of exposure" err={error} retry={reload} />;
  if (!data) return null;
  return (
    <Card title={<span id="exposure-types" tabIndex={-1}>Every type of exposure</span>} className="exb">
      <TypeBoard rows={data.exposures} what="exposure" unit="host" {...open} />
      <p className="muted small">This app has no check for: {data.no_check.map((x) => x[0].toLowerCase() + x.slice(1)).join(", ")}.</p>
    </Card>
  );
}

/** A bar that sums the types up, then a tile for each; a tile opens what was found, or why nothing was. */
export function TypeBoard({ rows, what, unit, onEntity, onRun }: { rows: Row[]; what: string; unit: string } & Open) {
  const [open, setOpen] = useState<string | null>(null);
  const segs = TONES.map((t) => ({ ...t, value: rows.filter((r) => toneOf(r) === t.key).length }));
  const groups = [...new Set(rows.map((r) => r.group))];
  const order = (r: Row) => TONES.findIndex((t) => t.key === toneOf(r));
  return (
    <>
      <SegBar segs={segs} label={`${rows.length} types of ${what}: ${segs.filter((s) => s.value).map((s) => `${s.value} ${s.label}`).join(", ")}`} />
      <p className="exb-key small" aria-hidden="true">{segs.filter((s) => s.value).map((s) => <span key={s.key}><i style={{ background: s.color }} />{s.value} {s.label}</span>)}</p>
      {groups.map((g) => {
        const mine = rows.filter((r) => r.group === g).sort((a, b) => order(a) - order(b)), shown = mine.find((r) => r.key === open);
        return (
          <section key={g} className="exb-group" aria-label={g}>
            <h3>{g}</h3>
            <div className="exb-tiles">
              {mine.map((r) => (
                <button key={r.key} type="button" className={`exb-tile exb-${toneOf(r)}`} aria-expanded={r.key === open} onClick={() => setOpen(r.key === open ? null : r.key)}>
                  <strong>{r.label}</strong>
                  <span className="exb-state">{r.state === "found" ? `${r.count} ${unit}${r.count === 1 ? "" : "s"}` : STATE[r.state]}</span>
                  {r.reason && r.state !== "off" && r.reason !== STATE[r.state] && <span className="exb-why small">{r.reason}</span>}
                </button>
              ))}
            </div>
            {shown && <Detail key={shown.key} r={shown} onEntity={onEntity} onRun={onRun} />}
          </section>
        );
      })}
    </>
  );
}

/** What was found, worst first; each opens its finding, attack path or host. */
export function FoundList({ items: all, onEntity }: { items: Row["items"]; onEntity: OpenEntity }) {
  const ids = all.flatMap((i) => (i.finding === null ? [] : [i.finding]));
  return (
    <Capped<Row["items"][number]> items={all} step={10}>{(items) => (
      <ul>
        {items.map((i, n) => (
          <li key={n}>
            <button type="button" className="linklike" onClick={() => (i.finding !== null ? onEntity("finding", i.finding, ids) : "path" in i && i.path ? onEntity("path", i.path) : i.host && onEntity("host", i.host))}>
              {i.host && <span className="mono">{i.host}</span>} {i.text}{i.severity ? ` (${i.severity})` : ""}
            </button>
            {"hosts" in i && i.hosts > 1 && <span className="muted small"> on {i.hosts} hosts</span>}
            {"why" in i && <div className="exb-sure small"><ConfBadge c={i.confidence} cve={false} /> {i.why}</div>}
          </li>
        ))}
      </ul>
    )}</Capped>
  );
}

function Detail({ r, onEntity, onRun }: { r: Row } & Open) {
  return (
    <div className="exb-detail" role="region" aria-label={r.label}>
      {r.reason && <p className="small">{r.reason}{/[.]$/.test(r.reason) ? "" : "."}</p>}
      <FoundList items={r.items} onEntity={onEntity} />
      {!["found", "none", "no_record"].includes(r.state) && onRun && (
        <div className="row">
          {r.state === "not_set_up" && <Button small onClick={() => navigate("/settings")}>Open Settings</Button>}
          <Button small onClick={onRun}>Open the scan's run steps</Button>
        </div>
      )}
    </div>
  );
}
