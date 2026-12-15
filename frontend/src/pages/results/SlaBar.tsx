// The SLA clock as text and a bar, shared by the By host table and the By fix rows.
import type { HostWork } from "../../api";
import { priorityTone, slaText } from "../../transforms";

/** Time left on the SLA as text and a bar: how much of the target is used, red once overdue (or P1), amber for P2. */
export function SlaBar({ w }: { w: Pick<HostWork, "stage" | "priority" | "sla"> | undefined }) {
  const sla = w?.sla;
  if (!w?.priority || !sla) return <span className="muted small">{w?.stage === "closed" ? "" : slaText(sla)}</span>;
  const used = Math.min(100, Math.round((sla.age_days / Math.max(1, sla.target_days)) * 100));
  const tone = sla.overdue ? "bad" : priorityTone(w.priority);
  return (
    <div className="sla-wrap">
      <div className={`small ${sla.overdue ? "sla-over" : "muted"}`}>{slaText(sla)}</div>
      <div className="sla-bar" role="img" aria-label={`${used}% of the ${sla.target_days}-day SLA used`}><span className={`sla-fill sla-${tone}`} style={{ width: `${used}%` }} /></div>
    </div>
  );
}
