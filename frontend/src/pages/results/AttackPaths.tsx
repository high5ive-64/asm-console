// The Attack paths tab (Risk): chained findings from entry point to impact.
import { useState } from "react";
import { AttackPath, AttackPathsResponse, GraphSummary, NavLink } from "../../api";
import { useScan } from "../../scanData";
import { Chip, Card, Empty } from "../../components/ui";
import { sharedStart } from "../../transforms";
import { Glance } from "../../components/Glance";
import { BreakIt } from "./AttackPathCards";
import { mitreChips, tagChip } from "./EntityDrawer";
import { CAT_LABEL, SEV_TONE } from "./shared";

const LIKELIHOODS = [["observed", "var(--bad)"], ["plausible", "var(--warn)"], ["theoretical", "var(--muted)"]];
const LIK_TONE: Record<string, "bad" | "warn" | "muted"> = { observed: "bad", plausible: "warn", theoretical: "muted" };

export function AttackPathsTab(props: { scanId: string; go: (l: NavLink) => void }) {
  const data = useScan<AttackPathsResponse>(props.scanId, "/attack-paths").data ?? null;
  const graph = useScan<GraphSummary>(props.scanId, "/graph").data ?? null;
  const [cat, setCat] = useState<string>("");
  const [lik, setLik] = useState("");
  const [open, setOpen] = useState<Set<string>>(new Set());
  if (!data) return <Empty>Loading…</Empty>;
  if (data.paths.length === 0) return <Empty>No attack paths derived — nothing in this scan chains into one yet.</Empty>;
  const paths = data.paths.filter((p) => (!cat || p.category === cat) && (!lik || p.likelihood === lik));
  const s = data.summary, start = cat || lik ? null : sharedStart(data.paths);
  return (
    <div className="stack">
      <Glance name="Attack paths by likelihood" on={(k) => k === lik} onPick={(k) => setLik(k === lik ? "" : k)}
        segs={LIKELIHOODS.map(([key, color]) => ({ key, label: key, color, value: data.paths.filter((p) => p.likelihood === key).length }))}>
        <b>{data.paths.filter((p) => p.likelihood === "observed").length} of {s.total}</b> attack paths start from a weakness the scan saw.
      </Glance>
      <div className="banner banner-info small">
        <strong>Theoretical paths for prioritisation.</strong> Each chains exposure the scan already found — nothing was attempted against your
        systems. "Observed" means the enabling weakness was seen; "plausible" and "theoretical" are weaker signals. Verify before acting.
      </div>
      <div className="toolbar wrap">
        <span className="chips">
          <button className={`chip ${cat === "" ? "on" : ""}`} onClick={() => setCat("")}>
            All <span className="chip-n">{data.paths.length}</span>
          </button>
          {Object.entries(s.by_category)
            .filter(([, n]) => n > 0)
            .map(([c, n]) => (
              <button key={c} className={`chip ${cat === c ? "on" : ""}`} onClick={() => setCat(c)}>
                {CAT_LABEL[c] ?? c} <span className="chip-n">{n}</span>
              </button>
            ))}
        </span>
      </div>
      {Object.keys(s.by_agent_tag).length > 0 && (
        <p className="muted small">
          Agent threat types seen:{" "}
          {Object.entries(s.by_agent_tag)
            .sort((a, b) => b[1] - a[1])
            .map(([t, n]) => `${t} (${n})`)
            .join(" · ")}
        </p>
      )}
      {start && (
        <p className="m-0">
          <b>{start.n === s.total ? `All ${start.n}` : `${start.n} of the ${s.total}`} start the same way:</b> {start.technique}.
        </p>
      )}
      {paths.length === 0 && <Empty>No attack path is both.</Empty>}
      <div className="paths">
        {paths.map((p) => (
          <PathCard key={p.id} p={p} open={open.has(p.id)} toggle={() => {
            const n = new Set(open);
            if (n.has(p.id)) n.delete(p.id); else n.add(p.id);
            setOpen(n);
          }} go={props.go} scanId={props.scanId} />
        ))}
      </div>
      {graph && (graph.summary.shared_certs.length > 0 || graph.summary.co_hosting.length > 0) && (
        <Card title="Blast radius (from the asset graph)">
          {graph.summary.shared_certs.slice(0, 5).map((c) => (
            <p key={c.cert} className="small">
              <Chip tone="warn">shared cert</Chip> <span className="mono">{c.cert}</span> is presented by {c.host_count} hosts — one key leak exposes them all.
            </p>
          ))}
          {graph.summary.co_hosting.slice(0, 5).map((c) => (
            <p key={c.ip} className="small">
              <Chip tone="info">co-hosted</Chip> <span className="mono">{c.ip}</span> carries {c.host_count} hosts
              {c.agent_hosts.length > 0 ? ` (incl. ${c.agent_hosts.length} agent)` : ""}.
            </p>
          ))}
        </Card>
      )}
    </div>
  );
}

function PathCard(props: { p: AttackPath; open: boolean; toggle: () => void; go: (l: NavLink) => void; scanId: string }) {
  const { p } = props;
  return (
    <div className={`fgroup path-${p.category} ${props.open ? "open" : ""}`}>
      <button className="fgroup-head" aria-expanded={props.open} onClick={props.toggle}>
        <Chip tone={SEV_TONE[p.severity]}>{p.severity}</Chip>
        <span className="fgroup-title">{p.title}</span>
        <span className="muted small nowrap">
          {CAT_LABEL[p.category] ?? p.category} · <Chip tone={LIK_TONE[p.likelihood]}>{p.likelihood}</Chip>
        </span>
        <span className="chev">{props.open ? "▾" : "▸"}</span>
      </button>
      <BreakIt p={p} scanId={props.scanId} onFinding={(id) => props.go({ tab: "finding", filter: { id: String(id) } })} />
      {props.open && (
        <div className="fgroup-body">
          <div className="inline wrap small">
            {mitreChips(p.mitre_links, p.mitre)}
            {p.agent_tags.map((t) => tagChip(t, p.tag_refs))}
          </div>
          {p.framing && (p.framing.precondition || p.framing.impact) && (
            <div className="small mt-8">
              {p.framing.precondition && (
                <p style={{ margin: "4px 0" }}>
                  <strong>Precondition:</strong> {p.framing.precondition}
                </p>
              )}
              {p.framing.impact && (
                <p style={{ margin: "4px 0" }}>
                  <strong>Impact:</strong> {p.framing.impact}
                </p>
              )}
              {p.framing.likelihood_reason && <p className="muted" style={{ margin: "4px 0" }}>{p.framing.likelihood_reason}</p>}
            </div>
          )}
          <ol className="steps">
            {p.steps.map((st, i) => (
              <li key={i}>
                <strong>{st.technique}</strong>
                {(st.mitre_links && st.mitre_links.length ? st.mitre_links : st.mitre.map((m) => ({ id: m, url: "" }))).length > 0 && (
                  <span className="inline wrap small" style={{ marginLeft: 6 }}>{mitreChips(st.mitre_links, st.mitre)}</span>
                )}
                <div className="small">{st.description}</div>
                {(st.evidence.host || st.evidence.hosts) && (
                  <div className="small">
                    {(st.evidence.hosts ?? (st.evidence.host ? [st.evidence.host] : [])).slice(0, 8).map((hhh) => (
                      <button key={hhh} className="chip mono" onClick={() => props.go({ tab: "findings", filter: { q: hhh } })}>
                        {hhh}
                      </button>
                    ))}
                  </div>
                )}
              </li>
            ))}
          </ol>
          {p.framing && p.framing.references.length > 0 && (
            <div className="inline wrap small mt-4">
              {p.framing.references.map((r) => (
                <a key={r.url} className="chip" href={r.url} target="_blank" rel="noreferrer">
                  {r.label} ↗
                </a>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ---- findings ---------------------------------------------------------------------------------
