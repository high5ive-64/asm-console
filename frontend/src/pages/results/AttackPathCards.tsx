// Attack paths drawn as chains, entry point to impact. One chain is the dashboard's featured path; the list is the
// Surface map's "Attack paths" view. Severity and likelihood are always a glyph and a word as well as a colour.
import { useMemo, useState } from "react";
import { AttackPath, TriageHost } from "../../api";
import { useScan } from "../../scanData";
import { Chip } from "../../components/ui";
import { fmtHosts, likeliestPaths } from "../../transforms";
import { CAT_LABEL, NONE, OpenEntity, SEV_TONE, pickTriage } from "./shared";

export const SEV_GLYPH: Record<string, string> = { critical: "◆", high: "▲", medium: "■", low: "●", info: "○" };
const LIK_GLYPH: Record<string, string> = { observed: "◉", plausible: "◐", theoretical: "◌" };
const LIK_TONE: Record<string, "bad" | "warn" | "muted"> = { observed: "bad", plausible: "warn", theoretical: "muted" };
const word = (s: string) => s[0].toUpperCase() + s.slice(1);

export const SevChip = ({ severity }: { severity: string }) => <Chip tone={SEV_TONE[severity] ?? "muted"}><span aria-hidden="true">{SEV_GLYPH[severity] ?? "○"} </span>{word(severity)}</Chip>;
export const LikelihoodChip = ({ likelihood }: { likelihood: string }) => <Chip tone={LIK_TONE[likelihood] ?? "muted"}><span aria-hidden="true">{LIK_GLYPH[likelihood] ?? "◌"} </span>{word(likelihood)}</Chip>;

/** The hosts a step touches. */
const stepHosts = (st: AttackPath["steps"][number]): string[] => st.evidence.hosts ?? (st.evidence.host ? [st.evidence.host] : []);

/** One path as a chain: the internet, then each step. A solid line means the weakness was seen; a dashed one means it is inferred. */
export function PathChain(props: { p: AttackPath; crowns?: ReadonlySet<string>; onEntity: OpenEntity }) {
  const { p } = props;
  const th = p.likelihood !== "observed";
  return (
    <div className={`pc-chain${th ? " pc-th" : ""}`} role="group" aria-label={`Attack path: ${p.steps.length} step${p.steps.length === 1 ? "" : "s"} from the internet. ${p.likelihood}.`}>
      <div className="pc-node pc-start"><b>Internet</b><span className="muted small">Anyone</span></div>
      {p.steps.map((st, i) => {
        const hosts = stepHosts(st), crown = hosts.some((h) => props.crowns?.has(h));
        return (
          <div className="pc-hop" key={i}>
            <span className="pc-edge" aria-hidden="true" />
            <button type="button" className={`pc-node${crown ? " pc-crown" : ""}`} onClick={() => props.onEntity("path", p.id)} title="Open this path">
              <b>{crown ? "◈ " : ""}{st.technique}</b>
              {hosts.length > 0 && <span className="mono small muted">{fmtHosts(hosts)}</span>}
              {crown && <span className="tag tag-warn tag-sm">Crown jewel</span>}
            </button>
          </div>
        );
      })}
    </div>
  );
}

/** The crown-jewel hosts of this scan, for marking path steps. */
export function useCrowns(scanId: string): ReadonlySet<string> {
  const hosts = useScan<{ hosts: TriageHost[] }, TriageHost[]>(scanId, "/triage", pickTriage, NONE).data ?? NONE;
  return useMemo(() => new Set(hosts.filter((h) => h.criticality === "crown_jewel").map((h) => h.host)), [hosts]);
}

/** Every attack path as a card with its chain, most likely first, filterable by severity. */
export function AttackPathCards(props: { paths: AttackPath[]; scanId: string; onEntity: OpenEntity }) {
  const [sev, setSev] = useState("");
  const crowns = useCrowns(props.scanId);
  const sorted = useMemo(() => likeliestPaths(props.paths, props.paths.length), [props.paths]);
  const sevs = ["critical", "high", "medium", "low", "info"].filter((s) => sorted.some((p) => p.severity === s));
  const shown = sev ? sorted.filter((p) => p.severity === sev) : sorted;
  const reach = sorted.filter((p) => p.steps.some((st) => stepHosts(st).some((h) => crowns.has(h)))).length;
  const seen = sorted.filter((p) => p.likelihood === "observed").length;
  if (sorted.length === 0) return <p className="small muted">No attack paths were modelled for this scan. That is not a guarantee: only what the scan saw is considered.</p>;
  return (
    <div className="stack" data-testid="attack-path-cards">
      <div className="pc-sum">
        <div><b>{sorted.length}</b><span className="muted small">attack path{sorted.length === 1 ? "" : "s"}</span></div>
        <div><b>{reach}</b><span className="muted small">reach a crown jewel</span></div>
        <div><b>{seen}</b><span className="muted small">with the weakness observed</span></div>
      </div>
      <div className="chips" role="group" aria-label="Filter attack paths by severity">
        <button type="button" className={`chip${sev === "" ? " on" : ""}`} aria-pressed={sev === ""} onClick={() => setSev("")}>All <span className="chip-n">{sorted.length}</span></button>
        {sevs.map((s) => (
          <button type="button" key={s} className={`chip${sev === s ? " on" : ""}`} aria-pressed={sev === s} onClick={() => setSev(s)}>
            <span aria-hidden="true">{SEV_GLYPH[s]} </span>{word(s)} <span className="chip-n">{sorted.filter((p) => p.severity === s).length}</span>
          </button>
        ))}
      </div>
      {shown.map((p) => (
        <article className="pc-card" key={p.id}>
          <header className="pc-head">
            <button type="button" className="pc-title linklike" onClick={() => props.onEntity("path", p.id, shown.map((x) => x.id))}>{p.title}</button>
            <div className="pc-meta">
              <SevChip severity={p.severity} /><LikelihoodChip likelihood={p.likelihood} />
              <span className="muted small">{CAT_LABEL[p.category] ?? p.category}</span>
              {p.nodes[0] && <span className="muted small">enters at <span className="mono">{p.nodes[0]}</span></span>}
            </div>
          </header>
          <PathChain p={p} crowns={crowns} onEntity={props.onEntity} />
          <footer className="pc-foot small muted">
            <span>{p.steps.length} step{p.steps.length === 1 ? "" : "s"} · {p.likelihood === "observed" ? "the weakness was seen" : "inferred, verify before acting"}</span>
            <button type="button" className="linklike" onClick={() => props.onEntity("path", p.id, shown.map((x) => x.id))}>Open path details →</button>
          </footer>
        </article>
      ))}
      <p className="small muted pc-legend"><b>Solid line</b> seen directly · <b>dashed line</b> inferred · ◈ crown jewel · most likely first</p>
    </div>
  );
}
