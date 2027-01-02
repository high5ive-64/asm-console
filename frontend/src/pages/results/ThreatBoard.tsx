// Every type of threat the app looks for, and how sure it is of each one it found (#597).
import { useState } from "react";
import type { ThreatRow } from "../../api";
import { Card } from "../../components/ui";
import { useScan } from "../../scanData";
import { FoundList, TypeBoard } from "./ExposureBoard";
import { CardLoadError, ConfBadge, OpenEntity, SEVS, VCONF_LABEL } from "./shared";

const LEVELS = ["confirmed", "probable", "unconfirmed", null] as const;

/** onRun opens the scan's Run step; undefined where there is none (the demos). */
export function ThreatBoard({ scanId, onEntity, onRun }: { scanId: string; onEntity: OpenEntity; onRun?: () => void }) {
  const { data, error, reload } = useScan<{ threats: ThreatRow[] }>(scanId, "/catalogue");
  if (error && !data) return <CardLoadError title="Threats" what="the types of threat" err={error} retry={reload} />;
  if (!data) return null;
  return (
    <>
      <Grid rows={data.threats} onEntity={onEntity} />
      <Card title="Every type of threat" className="exb"><TypeBoard rows={data.threats} what="threat" unit="threat" onEntity={onEntity} onRun={onRun} /></Card>
    </>
  );
}

function Grid({ rows, onEntity }: { rows: ThreatRow[]; onEntity: OpenEntity }) {
  const [cell, setCell] = useState<string | null>(null);
  // a finding can be two types of threat; it is counted once. Attack paths are built from these findings, so they aren't counted again
  const found = [...new Map(rows.flatMap((r) => r.items).filter((i) => i.finding !== null).map((i) => [i.finding, i])).values()];
  const sevs = SEVS.filter((s) => found.some((i) => i.severity === s)), levels = LEVELS.filter((l) => found.some((i) => i.confidence === l));
  const at = (l: string | null, s: string) => found.filter((i) => i.confidence === l && i.severity === s), key = (l: string | null, s: string) => `${l ?? "none"}|${s}`;
  const shown = levels.flatMap((l) => sevs.map((s) => ({ l, s }))).find((x) => key(x.l, x.s) === cell);
  const name = (l: string | null, s: string) => `${l ? VCONF_LABEL[l] : "Not rated"}, ${s}`;
  return (
    <Card title="How sure, and how serious" className="exb">
      {found.length === 0 ? <p className="muted m-0">No open finding is a threat. The list below says what was checked.</p> : (
        <>
          <p className="muted small mt-0">{found.length} open finding{found.length === 1 ? "" : "s"} by how sure the app is that it is real. Top left needs you first. Attack paths aren&apos;t counted: they are built from these.</p>
          <table className="table compact vmx">
            <thead><tr><th scope="col">Confidence</th>{sevs.map((s) => <th key={s} scope="col" className="vmx-sev">{s}</th>)}</tr></thead>
            <tbody>
              {levels.map((l) => (
                <tr key={l}>
                  <td><ConfBadge c={l} cve={false} /></td>
                  {sevs.map((s) => {
                    const n = at(l, s).length;
                    return (
                      <td key={s} className="vmx-cell">
                        {n ? <button type="button" className={`thr-cell thr-${s}`} aria-expanded={cell === key(l, s)} aria-label={`${name(l, s)}: ${n}`} onClick={() => setCell(cell === key(l, s) ? null : key(l, s))}>{n}</button> : <span className="muted">·</span>}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
          {shown && <div className="exb-detail" role="region" aria-label={name(shown.l, shown.s)}><FoundList key={cell} items={at(shown.l, shown.s)} onEntity={onEntity} /></div>}
        </>
      )}
    </Card>
  );
}
