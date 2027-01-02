import { useId, useState } from "react";
import type { CSSProperties } from "react";
import { BANDS, Band, Seg, arcPath, bandRange, needleAngle, polar, ringDashes, sparkPoints } from "../chartGeometry";

/** Reusable, dependency-free SVG charts for the overview dashboard.
 *  Uniform-scaled viewBox (preserveAspectRatio defaults to "meet") so dots stay circular
 *  and strokes stay crisp via vectorEffect. Colours come from CSS tokens. */

export type TrendPoint = { label: string; value: number };

export function AreaTrend({
  points,
  height = 130,
  stroke = "var(--g1)",
  fillFrom = "var(--g1)",
  fillTo = "var(--g2)",
}: {
  points: TrendPoint[];
  height?: number;
  stroke?: string;
  fillFrom?: string;
  fillTo?: string;
}) {
  const gid = useId().replace(/:/g, "");
  const W = 600;
  const H = height;
  const PAD = 6;
  const n = points.length;
  if (n === 0) return null;
  const vals = points.map((p) => p.value);
  const max = Math.max(1, ...vals);
  const min = Math.min(0, ...vals);
  const span = max - min || 1;
  const px = (i: number) => (n === 1 ? W / 2 : (i / (n - 1)) * W);
  const py = (val: number) => H - PAD - ((val - min) / span) * (H - PAD * 2);
  const line = points.map((p, i) => `${i ? "L" : "M"}${px(i).toFixed(1)},${py(p.value).toFixed(1)}`).join(" ");
  const area = `${line} L${px(n - 1).toFixed(1)},${H} L${px(0).toFixed(1)},${H} Z`;
  const last = points[n - 1];
  return (
    <svg className="area-trend" viewBox={`0 0 ${W} ${H}`} style={{ width: "100%", height: "auto", display: "block" }} role="img" aria-label="trend">
      <defs>
        <linearGradient id={`at-${gid}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={fillFrom} stopOpacity="0.38" />
          <stop offset="100%" stopColor={fillTo} stopOpacity="0.02" />
        </linearGradient>
      </defs>
      <path d={area} fill={`url(#at-${gid})`} />
      <path d={line} fill="none" stroke={stroke} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
      <circle cx={px(n - 1)} cy={py(last.value)} r="3.5" fill={stroke} stroke="var(--panel)" strokeWidth="1.5" />
    </svg>
  );
}

export type StackBar = { label: string; total: number; segments: { key: string; value: number; className: string }[] };

/** Vertical stacked bars (CSS, crisp at any width). Segments are drawn bottom-up in array order. The label names every bar for screen readers. */
export function StackedBars({ bars, label, height = 150, onPick }: { bars: StackBar[]; label: string; height?: number; onPick?: (i: number) => void }) {
  if (!bars.length) return null;
  const hi = Math.max(1, ...bars.map((b) => b.total));
  return (
    <div className="stackbars" role={onPick ? "group" : "img"} aria-label={label} style={{ "--plot-h": `${height}px` } as CSSProperties}>
      {bars.map((b, i) => (
        <div key={i} className={`stackbar-col${onPick ? " stackbar-pick" : ""}`} onClick={onPick && (() => onPick(i))}>
          <div className="stackbar-plot">
            <div className="stackbar-stack" style={{ height: `${(b.total / hi) * 100}%` }} title={`${b.total} findings`}>
              {b.segments.filter((seg) => seg.value > 0).map((seg) => (
                <span key={seg.key} className={`stackbar-seg ${seg.className}`} style={{ flexGrow: seg.value }} title={`${seg.value} ${seg.key}`} />
              ))}
            </div>
          </div>
          {onPick ? <button type="button" className="stackbar-x linklike" aria-label={`${b.label}: ${b.total} findings. Open that scan`} onClick={(e) => { e.stopPropagation(); onPick(i); }}>{b.label}</button> : <span className="stackbar-x">{b.label}</span>}
        </div>
      ))}
    </div>
  );
}

/** Radar / spider chart over N categorical axes (>=3). Values normalised to the max axis value. */
export function Radar({ axes, size = 260, onPick }: { axes: { label: string; value: number; hint?: string }[]; size?: number; onPick?: (i: number) => void }) {
  const [tip, setTip] = useState<number | null>(null);   // the corner being pointed at or focused
  const n = axes.length;
  if (n < 3) return null;
  const cx = size / 2;
  const cy = size / 2;
  const R = size / 2 - 34;
  const hi = Math.max(1, ...axes.map((a) => a.value));
  const pt = (i: number, r: number): [number, number] => {
    const ang = -Math.PI / 2 + (i * 2 * Math.PI) / n;
    return [cx + Math.cos(ang) * r, cy + Math.sin(ang) * r];
  };
  const poly = axes.map((a, i) => pt(i, (a.value / hi) * R).map((v) => v.toFixed(1)).join(",")).join(" ");
  const rings = [0.25, 0.5, 0.75, 1].map((f) => axes.map((_, i) => pt(i, R * f).map((v) => v.toFixed(1)).join(",")).join(" "));
  // Side labels like "Resource Development" ran past the edge and were clipped: long ones break onto two lines at
  // the middle space, and the drawing gets a little room each side.
  const pad = 56;
  const lines = (label: string): string[] => {
    if (label.length <= 12 || !label.includes(" ")) return [label];
    const mid = label.length / 2;
    const cut = [...label].reduce((best, c, i) => (c === " " && Math.abs(i - mid) < Math.abs(best - mid) ? i : best), -1);
    return [label.slice(0, cut), label.slice(cut + 1)];
  };
  // a role="img" svg hides its children from assistive tech, so with clickable corners it is a group
  return (
    <svg className="radar" viewBox={`${-pad} 0 ${size + 2 * pad} ${size}`} style={{ width: "100%", height: "auto", maxWidth: size + 2 * pad, display: "block", margin: "0 auto" }} role={onPick ? "group" : "img"} aria-label="radar chart">
      {rings.map((pts, i) => <polygon key={i} points={pts} className="radar-ring" />)}
      {axes.map((_, i) => { const [x, y] = pt(i, R); return <line key={i} x1={cx} y1={cy} x2={x} y2={y} className="radar-spoke" />; })}
      <polygon points={poly} className="radar-area" />
      {axes.map((a, i) => { const [x, y] = pt(i, (a.value / hi) * R); return <circle key={i} cx={x} cy={y} r={tip === i ? 4.2 : 2.6} className="radar-dot" />; })}
      {axes.map((a, i) => {
        const [x, y] = pt(i, (a.value / hi) * R);
        const act = onPick ? () => onPick(i) : undefined;
        return (
          <circle key={`hit${i}`} cx={x} cy={y} r="11" className="radar-hit" tabIndex={0} role={onPick ? "button" : "img"} aria-label={`${a.label}: ${a.value}${a.hint ? `, ${a.hint}` : ""}`}
            onMouseEnter={() => setTip(i)} onMouseLeave={() => setTip((t) => (t === i ? null : t))} onFocus={() => setTip(i)} onBlur={() => setTip((t) => (t === i ? null : t))}
            onClick={act} onKeyDown={(e) => { if (act && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); act(); } }} />
        );
      })}
      {tip !== null && (() => {
        const a = axes[tip];
        const [x, y] = pt(tip, (a.value / hi) * R);
        const lines = [`${a.label}: ${a.value}`, ...(a.hint ? [a.hint] : [])];
        const w = Math.max(...lines.map((l) => l.length)) * 6.4 + 16;
        const left = Math.min(Math.max(x - w / 2, -pad + 2), size + pad - w - 2);
        const top = y > cy ? y - 14 - lines.length * 15 - 8 : y + 14;
        return (
          <g className="radar-tip" pointerEvents="none">
            <rect x={left} y={top} width={w} height={lines.length * 15 + 10} rx="8" />
            {lines.map((l, j) => <text key={j} x={left + 8} y={top + 16 + j * 15} className={j === 0 ? "radar-tip-t" : "radar-tip-s"}>{l}</text>)}
          </g>
        );
      })()}
      {axes.map((a, i) => {
        const [x, y] = pt(i, R + 14);
        const anchor = x < cx - 2 ? "end" : x > cx + 2 ? "start" : "middle";
        const ls = anchor === "middle" ? [a.label] : lines(a.label);   // top and bottom labels have the width they need
        return (
          <text key={i} x={x} y={y} textAnchor={anchor} dominantBaseline="middle" className="radar-label">
            {ls.map((l, j) => <tspan key={j} x={x} dy={j === 0 ? `${-(ls.length - 1) * 0.6}em` : "1.2em"}>{l}</tspan>)}
          </text>
        );
      })}
    </svg>
  );
}

/** Heatmap grid matching the dashboard mock: a label column + one cell per severity.
 *  `value(r,c)` is the cell count; `tone(c)` the per-column CSS colour; opacity scales 18–100%. */
export function Heatmap({
  rows,
  cols,
  value,
  tone,
  max,
  onCell,
  fmtTitle,
}: {
  rows: string[];
  cols: string[];
  value: (r: number, c: number) => number;
  tone?: (c: number) => string;
  max?: number;
  onCell?: (r: number, c: number) => void;
  fmtTitle?: (r: number, c: number, v: number) => string;
}) {
  if (!rows.length || !cols.length) return null;
  let hi = max ?? 1;
  if (max == null) {
    for (let r = 0; r < rows.length; r++) for (let c = 0; c < cols.length; c++) hi = Math.max(hi, value(r, c));
  }
  const gtc = `116px repeat(${cols.length}, 1fr)`;
  return (
    <div className="heat">
      <div className="hrow hhead" style={{ gridTemplateColumns: gtc }}>
        <span aria-hidden="true" />
        {cols.map((c) => <span key={c} className="hc">{c}</span>)}
      </div>
      {rows.map((rl, ri) => (
        <div key={rl} className="hrow" style={{ gridTemplateColumns: gtc }}>
          <span className="harea" title={rl}>{rl}</span>
          {cols.map((cl, ci) => {
            const v = value(ri, ci);
            const t = tone ? tone(ci) : "var(--accent)";
            const al = v ? Math.round(18 + 82 * (v / hi)) : 0;
            const bg = v ? `color-mix(in srgb, ${t} ${al}%, transparent)` : "var(--panel-2)";
            const title = fmtTitle ? fmtTitle(ri, ci, v) : `${v}`;
            return v && onCell ? (
              <button key={cl} className="hcell hcell-btn" style={{ background: bg }} onClick={() => onCell(ri, ci)} title={title}>{v}</button>
            ) : (
              <span key={cl} className="hcell" style={{ background: bg }} title={title}>{v || ""}</span>
            );
          })}
        </div>
      ))}
    </div>
  );
}

// ---- gauge, ring, segmented bar and sparkline (#179): plain SVG/HTML, coloured by the design tokens ----

const ZONE_COLOR: Record<Band, string> = { red: "var(--bad)", amber: "var(--warn)", green: "var(--good)" };

/** Semicircle gauge: red, amber and green zones with the needle in the scan's band. */
export function Gauge({ band, label }: { band: Band; label: string }) {
  const cx = 60, cy = 58, r = 46;
  const tip = polar(cx, cy, r - 10, needleAngle(band));
  return (
    <svg className="gauge" viewBox="0 0 120 68" role="img" aria-label={label}>
      {BANDS.map((b) => {
        const [from, to] = bandRange(b);
        return <path key={b} d={arcPath(cx, cy, r, from + 2, to - 2)} fill="none" stroke={ZONE_COLOR[b]} strokeWidth="9" strokeLinecap="round" opacity={b === band ? 1 : 0.28} />;
      })}
      <line x1={cx} y1={cy} x2={tip.x} y2={tip.y} stroke="var(--text)" strokeWidth="2.5" strokeLinecap="round" />
      <circle cx={cx} cy={cy} r="4.5" fill="var(--text)" />
    </svg>
  );
}

/** Donut ring of segments (or one filled share). The label names every segment for screen readers. */
export function Ring({ segs, centre, label }: { segs: Seg[]; centre?: string; label: string }) {
  const r = 34, c = 2 * Math.PI * r;
  const dashes = ringDashes(segs.map((s) => s.value), c, 2.5);
  return (
    <div className="ring" role="img" aria-label={label}>
      <svg viewBox="0 0 84 84" aria-hidden="true">
        <circle cx="42" cy="42" r={r} fill="none" stroke="var(--panel-3)" strokeWidth="9" />
        {segs.map((s, i) => dashes[i].dash > 0 && (
          <circle key={s.key} cx="42" cy="42" r={r} fill="none" stroke={s.color} strokeWidth="9" strokeDasharray={`${dashes[i].dash.toFixed(2)} ${c.toFixed(2)}`} strokeDashoffset={(-dashes[i].offset).toFixed(2)} transform="rotate(-90 42 42)" />
        ))}
      </svg>
      {centre !== undefined && <span className="ring-c" aria-hidden="true">{centre}</span>}
    </div>
  );
}

/** Horizontal bar split into proportional segments. With onPick a click on one picks it: a mouse shortcut for the buttons
 *  that name the same parts beside it, so it stays out of the tab order. `on`: the picked ones; the rest fade. */
export function SegBar({ segs, label, on, onPick }: { segs: Seg[]; label: string; on?: (key: string) => boolean; onPick?: (key: string) => void }) {
  const picked = !!on && segs.some((s) => on(s.key));
  const total = segs.reduce((n, s) => n + (s.value > 0 ? s.value : 0), 0);
  return (
    <div className="segbar" role={onPick ? undefined : "img"} aria-label={onPick ? undefined : label}>
      <div className="segbar-track" aria-hidden="true">
        {total > 0 && segs.filter((s) => s.value > 0).map((s) => {
          const look = { className: `segbar-seg${picked && !on?.(s.key) ? " segbar-off" : ""}`, style: { flexGrow: s.value, background: s.color }, title: onPick && `${s.label}: ${s.note ?? s.value}` };
          return onPick ? <button key={s.key} type="button" tabIndex={-1} onClick={() => onPick(s.key)} {...look} /> : <span key={s.key} {...look} />;
        })}
      </div>
    </div>
  );
}

/** Tiny line of a series; needs two points to draw anything. */
export function Sparkline({ values, label }: { values: number[]; label: string }) {
  if (values.length < 2) return null;
  const pts = sparkPoints(values, 100, 24);
  const last = pts[pts.length - 1];
  return (
    <svg className="spark" viewBox="0 0 100 24" preserveAspectRatio="none" role="img" aria-label={label}>
      <polyline points={pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ")} fill="none" stroke="var(--accent)" strokeWidth="1.8" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
      <circle cx={last.x} cy={last.y} r="2" fill="var(--accent)" />
    </svg>
  );
}
