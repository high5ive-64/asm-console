// The Overview surface map: a treemap, an attack graph, and every attack path as a chain.
import { useEffect, useMemo, useState } from "react";
import { AttackPath, Issue as ScanIssue, NavLink } from "../../api";
import { landOn } from "../../landing";
import { useScan } from "../../scanData";
import { Tile, rankIssues, tilesOf } from "../../transforms";
import { Card, Empty } from "../../components/ui";
import { AttackPathCards } from "./AttackPathCards";
import { NONE, OpenEntity, SEVS, SMAP_CAP, pickPaths, readView } from "./shared";

const SEV_SMAP: Record<string, [string, string]> = {
  critical: ["--bad", "--bad-bg"], high: ["--bad", "--bad-bg"], medium: ["--warn", "--warn-bg"],
  low: ["--info", "--info-bg"], info: ["--muted", "--panel-2"],
};

// min-severity chips: label + the SEVS index at/above which (index <=) issues are shown ("and up")
const SMAP_THRESHOLDS: [string, number][] = [["High & up", 1], ["Medium & up", 2], ["Low & up", 3], ["All", 4]];

type Rect = { x: number; y: number; w: number; h: number };

type Cell<T> = T & Rect;

// squarified treemap over a W×H box; items carry a numeric `value`
function squarify<T extends { value: number }>(items: T[], W: number, H: number): Cell<T>[] {
  const nodes = items.map((d) => ({ ...d, area: 0 }));
  const total = nodes.reduce((s, n) => s + n.value, 0) || 1;
  const scale = (W * H) / total;
  nodes.forEach((n) => (n.area = n.value * scale));
  nodes.sort((a, b) => b.area - a.area);
  const out: Cell<T>[] = [];
  let rect: Rect = { x: 0, y: 0, w: W, h: H };
  const worst = (row: typeof nodes, side: number) => {
    const sum = row.reduce((s, n) => s + n.area, 0);
    const mx = Math.max(...row.map((n) => n.area));
    const mn = Math.min(...row.map((n) => n.area));
    return Math.max((side * side * mx) / (sum * sum), (sum * sum) / (side * side * mn));
  };
  let i = 0;
  while (i < nodes.length) {
    const row = [nodes[i]];
    const side = Math.min(rect.w, rect.h);
    while (i + row.length < nodes.length) {
      const next = nodes[i + row.length];
      if (worst(row, side) >= worst([...row, next], side)) row.push(next);
      else break;
    }
    const sum = row.reduce((s, n) => s + n.area, 0);
    if (rect.w >= rect.h) {
      const rw = sum / rect.h;
      let yy = rect.y;
      row.forEach((n) => { out.push({ ...(n as T), x: rect.x, y: yy, w: rw, h: n.area / rw }); yy += n.area / rw; });
      rect = { x: rect.x + rw, y: rect.y, w: rect.w - rw, h: rect.h };
    } else {
      const rh = sum / rect.w;
      let xx = rect.x;
      row.forEach((n) => { out.push({ ...(n as T), x: xx, y: rect.y, w: n.area / rh, h: rh }); xx += n.area / rh; });
      rect = { x: rect.x, y: rect.y + rh, w: rect.w, h: rect.h - rh };
    }
    i += row.length;
  }
  return out;
}

/** A treemap tile / worklist row for one issue. The issue itself (grouping, worst severity, host count) comes from the server. */

export function SurfaceMap(props: { scanId: string; issues: ScanIssue[] | null; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  // the dashboard links straight to the paths view (?map=paths)
  const [mode, setMode] = useState<"tree" | "graph" | "paths">(() => (readView().filter.map === "paths" ? "paths" : "graph"));
  const [minSev, setMinSev] = useState(2); // show severities with SEVS index <= minSev (default: medium+)
  const serverIssues = props.issues;
  const paths = useScan(props.scanId, "/attack-paths", pickPaths, NONE).data ?? null;

  const issues = useMemo<Tile[]>(() => (serverIssues ? tilesOf(serverIssues) : []), [serverIssues]);
  const { head, tail } = useMemo(() => rankIssues(issues, minSev, SMAP_CAP), [issues, minSev]);

  // the tiles to draw: the ranked head plus a single "+N more" tile for the collapsed tail
  const shown = useMemo<Tile[]>(() => {
    if (head.length === 0) return [];
    if (tail.length === 0) return head;
    const worst = tail.map((t) => t.severity).sort((a, b) => SEVS.indexOf(a) - SEVS.indexOf(b))[0];
    return [...head, {
      title: `+${tail.length} more issue type${tail.length === 1 ? "" : "s"}`, severity: worst, area: "", fid: -1, more: true,
      count: tail.reduce((s, t) => s + t.count, 0), value: tail.reduce((s, t) => s + t.value, 0),
    }];
  }, [head, tail]);

  const loading = serverIssues === null || paths === null;
  useEffect(() => {   // a link to the map's paths lands on it: other cards come first. Once: when its data arrives the reader may have moved on
    if (readView().filter.map === "paths") landOn("ov-map", { focus: true });
  }, []);
  const title = <span id="ov-map" tabIndex={-1}>Surface map</span>;   // the loading card has it too, to land on
  if (loading) return <Card title={title}><Empty>Loading…</Empty></Card>;
  if (issues.length === 0 && paths.length === 0) return (
    <Card className="ov-surface" title={title}><Empty>No open findings or attack paths to map. Checks that were off or didn't finish are listed under Hygiene.</Empty></Card>
  );

  return (
    <Card
      className="ov-surface"
      title={title}
      actions={
        <div className="smap-tabs">
          <button className={mode === "tree" ? "on" : ""} onClick={() => setMode("tree")}>Treemap</button>
          <button className={mode === "graph" ? "on" : ""} onClick={() => setMode("graph")}>Attack graph</button>
          <button className={mode === "paths" ? "on" : ""} onClick={() => setMode("paths")}>Attack paths detailed</button>
        </div>
      }
    >
      {mode === "graph" && paths.length > 0 && (
        <p className="small mt-0">Left: your hosts. Right: what an attacker could do with them. <button type="button" className="linklike small" onClick={() => props.go({ tab: "paths", filter: {} })}>How to break each path</button></p>
      )}
      {mode === "tree" && (
        <div className="smap-sevfilter">
          <span className="muted small">Show:</span>
          {SMAP_THRESHOLDS.map(([label, idx]) => (
            <button key={idx} className={minSev === idx ? "on" : ""} onClick={() => setMinSev(idx)}>{label}</button>
          ))}
          <span className="muted small" style={{ marginLeft: "auto" }}>{shown.length === 0 ? "nothing at this level" : `${issues.filter((i) => SEVS.indexOf(i.severity) <= minSev).length} issue types`}</span>
        </div>
      )}
      {mode === "tree"
        ? (shown.length === 0
            ? <Empty>{issues.length === 0 ? "No open findings to draw." : "No issues at this severity. Lower the threshold to see more."}</Empty>
            : <Treemap issues={shown} onEntity={props.onEntity} onMore={() => props.onEntity("more", minSev)} />)
        : mode === "paths"
          ? <AttackPathCards paths={paths!} scanId={props.scanId} onEntity={props.onEntity} />
          : <AttackGraph paths={paths!} onEntity={props.onEntity} />}
      <div className="smap-legend">
        {(["critical", "high", "medium", "low", "info"] as const).map((s) => (
          <span key={s}><i style={{ background: `var(${SEV_SMAP[s][0]})` }} />{s[0].toUpperCase() + s.slice(1)}</span>
        ))}
        <span className="muted" style={{ marginLeft: "auto" }}>{mode === "tree" ? "Sized by severity × hosts · click a tile to drill in" : mode === "paths" ? "Each chain runs from the internet to the impact · click a step" : "Hosts ↔ the attack paths they enable · click a node"}</span>
      </div>
    </Card>
  );
}

function Treemap(props: { issues: Tile[]; onEntity: OpenEntity; onMore: () => void }) {
  const W = 1000, H = 340;
  const cells = useMemo(() => squarify(props.issues, W, H), [props.issues]);
  return (
    <div className="smap-tree" style={{ height: H }}>
      {cells.map((c) => {
        const [fg, bg] = c.more ? (["--muted", "--panel-2"] as [string, string]) : (SEV_SMAP[c.severity] ?? SEV_SMAP.info);
        const big = c.h > 54 && c.w > 90, mid = c.h > 30 && c.w > 54;
        return (
          <button
            key={c.title}
            className={`smap-cell${c.more ? " smap-more" : ""}`}
            title={c.more ? `${c.title} — open Findings` : `${c.title} — ${c.count} host${c.count === 1 ? "" : "s"} · ${c.severity}`}
            onClick={() => (c.more ? props.onMore() : props.onEntity("finding", c.fid, cells.filter((x) => !x.more).map((x) => x.fid)))}
            style={{
              left: `calc(${(c.x / W) * 100}% + 2px)`, top: `calc(${(c.y / H) * 100}% + 2px)`,
              width: `calc(${(c.w / W) * 100}% - 4px)`, height: `calc(${(c.h / H) * 100}% - 4px)`,
              background: `color-mix(in srgb, var(${bg}) 60%, var(--panel))`, borderLeft: c.more ? "3px dashed var(--border2, var(--border))" : `3px solid var(${fg})`,
            }}
          >
            <span className="smap-cn">{c.title}</span>
            {c.more ? (
              <span className="smap-cnote muted">{c.count} host-hits · open Findings ›</span>
            ) : big ? (
              <><span className="smap-cc" style={{ color: `var(${fg})` }}>{c.count}</span><span className="smap-cnote" style={{ color: `var(${fg})` }}>{c.count === 1 ? "host" : "hosts"} · {c.severity}</span></>
            ) : mid ? (
              <span className="smap-cnote" style={{ color: `var(${fg})` }}>{c.count} · {c.severity}</span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

const ATTACK_GRAPH_PATHS = 12;

function AttackGraph(props: { paths: AttackPath[]; onEntity: OpenEntity }) {
  const [hover, setHover] = useState<string | null>(null);
  // the worst paths, ranked by the server; the same cut-off wherever the data comes from
  const paths = props.paths.slice(0, ATTACK_GRAPH_PATHS);
  if (paths.length === 0) return <Empty>No attack paths were modelled for this scan.</Empty>;
  const hostSet: string[] = [];
  for (const p of paths) for (const h of p.nodes) if (!hostSet.includes(h) && hostSet.length < 14) hostSet.push(h);
  const H = Math.max(paths.length, hostSet.length) * 46 + 40;
  const hx = 250, px = 710, hw = 210, pw = 220;
  const hostY = (i: number) => 30 + (i + 0.5) * ((H - 60) / hostSet.length);
  const pathY = (i: number) => 30 + (i + 0.5) * ((H - 60) / paths.length);
  const sevVar = (s: string) => `var(${(SEV_SMAP[s] ?? SEV_SMAP.info)[0]})`;
  return (
    <div className="smap-graph">
      <svg viewBox={`0 0 960 ${H}`} role="img" aria-label="attack graph">
        <text x={hx} y={18} textAnchor="middle" className="smap-cap">Exposed hosts</text>
        <text x={px} y={18} textAnchor="middle" className="smap-cap">Attack paths</text>
        {paths.map((p, pi) =>
          hostSet.map((h, hi) =>
            p.nodes.includes(h) ? (
              <path key={`${pi}-${hi}`} className="smap-edge" d={`M${hx + hw / 2},${hostY(hi)} C${(hx + px) / 2},${hostY(hi)} ${(hx + px) / 2},${pathY(pi)} ${px - pw / 2},${pathY(pi)}`} stroke={sevVar(p.severity)} />
            ) : null
          )
        )}
        {hostSet.map((h, hi) => (
          <g key={h} className="smap-node" onClick={() => props.onEntity("host", h, hostSet)}>
            <rect x={hx - hw / 2} y={hostY(hi) - 15} width={hw} height={30} rx={7} className="smap-host" />
            <text x={hx} y={hostY(hi) + 4} textAnchor="middle" className="smap-htext">{h.length > 26 ? h.slice(0, 25) + "…" : h}</text>
          </g>
        ))}
        {paths.map((p, pi) => {
          const on = hover === p.id;
          const bw = on ? Math.min(Math.max(pw, p.title.length * 6.4 + 28), 420) : pw;
          const label = on ? p.title : (p.title.length > 28 ? p.title.slice(0, 27) + "…" : p.title);
          return (
            <g key={p.id} className={`smap-node${on ? " on" : ""}`} onClick={() => props.onEntity("path", p.id, paths.map((x) => x.id))} onMouseEnter={() => setHover(p.id)} onMouseLeave={() => setHover((v) => (v === p.id ? null : v))}>
              <rect x={px - bw / 2} y={pathY(pi) - 15} width={bw} height={30} rx={7} className="smap-path" style={{ stroke: sevVar(p.severity) }} />
              <text x={px} y={pathY(pi) + 4} textAnchor="middle" className="smap-ptext" style={{ fill: sevVar(p.severity) }}>{label}</text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
