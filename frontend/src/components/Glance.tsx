// The strip at the top of a tab: what is in it at a glance, as a sentence and a bar. Each part filters or opens what it counts.
import type { ReactNode } from "react";
import type { Seg } from "../chartGeometry";
import { SegBar } from "./Charts";

/** One accent colour in steps, for parts with no colour of their own. */
export const shade = (i: number) => `color-mix(in srgb, var(--accent) ${Math.max(100 - i * 14, 16)}%, var(--panel-3))`;
export const SEV_COLOR: Record<string, string> = { critical: "var(--bad)", high: "color-mix(in srgb, var(--bad) 65%, var(--warn))", medium: "var(--warn)", low: "var(--info)", info: "var(--muted)" };
export const sevSegs = (count: (s: string) => number): Seg[] => Object.keys(SEV_COLOR).map((s) => ({ key: s, label: s, color: SEV_COLOR[s], value: count(s) }));

/** `on`: the parts now filtered by; leave it out where a part opens something instead. `bare`: the chips under the strip are its legend. */
export function Glance({ name, children, segs, on, onPick, bare }: { name: string; children: ReactNode; segs: Seg[]; on?: (key: string) => boolean; onPick: (key: string) => void; bare?: boolean }) {
  const some = segs.filter((s) => s.value > 0 || on?.(s.key));
  if (!some.length) return null;
  return (
    <section className="glance" aria-label={name}>
      <p className="glance-say">{children}</p>
      <SegBar segs={some} label={`${name}: ${some.map((s) => `${s.note ?? s.value} ${s.label}`).join(", ")}`} on={on} onPick={onPick} />
      {!bare && (
        <div className="chips">
          {some.map((s) => (
            <button key={s.key} type="button" className={`chip ${on?.(s.key) ? "on" : ""}`} aria-pressed={on ? on(s.key) : undefined} onClick={() => onPick(s.key)}>
              <Dot color={s.color} />{s.label} <span className="chip-n">{s.note ?? s.value}</span>
            </button>
          ))}
        </div>
      )}
    </section>
  );
}

export const Dot = ({ color }: { color: string }) => <i className="glance-dot" aria-hidden="true" style={{ background: color }} />;
