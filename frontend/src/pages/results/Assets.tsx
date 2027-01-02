// The Assets tab (Inventory): hosts, their status, TLS and hosting, and the row that opens each host.
import { Fragment, useMemo, useState } from "react";
import { Asset, NavLink } from "../../api";
import { Chip, Button, Empty, LoadError } from "../../components/ui";
import { Glance, sevSegs } from "../../components/Glance";
import { AssetStatus, EntityChip, HostingChips, NONE, OpenEntity, RiskChip, SEVS, SEV_TONE, TlsChip, clickRow, fileUrl, pickTriage, useUrlFilter, pickFindings } from "./shared";
import { useScan } from "../../scanData";
import { findingLabels, findingsOn, hostSummary } from "../../transforms";
import { WorkChips } from "./WorkState";

const ASSET_FILTERS: { key: string; label: string; test: (a: Asset) => boolean }[] = [
  { key: "live", label: "Live web", test: (a) => a.is_live },
  { key: "issues", label: "Has issues", test: (a) => (a.findings.critical ?? 0) + (a.findings.high ?? 0) + (a.findings.medium ?? 0) > 0 },
  { key: "ports", label: "Open ports", test: (a) => a.ports.length > 0 },
  { key: "risky", label: "Risky ports", test: (a) => a.risky_ports.length > 0 },
  { key: "third_party", label: "Third-party hosted", test: (a) => a.third_party },
  { key: "cdn", label: "Behind CDN", test: (a) => a.cdn },
  { key: "shots", label: "Has screenshot", test: (a) => !!a.screenshot },
  { key: "agent", label: "AI-agent / MCP", test: (a) => (a.tags ?? []).some((t) => ["mcp", "agent", "ai", "twin"].includes(t)) },
];

/** Its worst open finding; "none" when it has none. */
const worstOf = (a: Asset) => SEVS.find((s) => a.findings[s]) ?? "none";

/** An asset's status as Host decisions files it (#104): the status set there, else "cmdb" or "undecided" (Needs review). */
const assetStatusKey = (a: Asset) => a.triage || (a.in_cmdb ? "cmdb" : "undecided");

export function AssetsTab(props: { scanId: string; initial: Record<string, string | boolean>; onEntity: OpenEntity; go: (l: NavLink) => void }) {
  const findings = useScan(props.scanId, "/findings", pickFindings).data;
  const [unfolded, setUnfolded] = useState<Set<string>>(new Set());
  const { data, error: err, reload } = useScan<{ assets: Asset[]; decisions?: Record<string, string> }>(props.scanId, "/assets");
  const assets = data?.assets, decisions = data?.decisions ?? {};
  const [on, setOn] = useState<Set<string>>(
    new Set([
      ...Object.keys(props.initial).filter((k) => props.initial[k] === true),
      ...(props.initial.tag === "agent" ? ["agent"] : []),
    ])
  );
  const [q, setQ] = useUrlFilter("q", typeof props.initial.q === "string" ? props.initial.q : "");
  const [status, setStatus] = useUrlFilter("status", typeof props.initial.status === "string" ? props.initial.status : "");
  const [worst, setWorst] = useUrlFilter("worst", [...SEVS, "none"].find((s) => s === props.initial.worst) ?? "");
  const [sort, setSort] = useState<"host" | "issues" | "expiry">("issues");
  const [limit, setLimit] = useState(100);
  const triage = useScan(props.scanId, "/triage", pickTriage, NONE).data;
  const workOf = useMemo(() => new Map((triage ?? []).map((h) => [h.host, hostSummary(h)])), [triage]);
  const rows = useMemo(() => {
    if (!assets) return [];
    const ql = q.trim().toLowerCase();
    const sevScore = (a: Asset) => (a.findings.critical ?? 0) * 1000 + (a.findings.high ?? 0) * 100 + (a.findings.medium ?? 0) * 10 + (a.findings.low ?? 0);
    return assets
      .filter((a) => ASSET_FILTERS.every((f) => !on.has(f.key) || f.test(a)))
      .filter((a) => !worst || worstOf(a) === worst)
      .filter((a) => !status || assetStatusKey(a) === status)
      .filter((a) => !ql || a.host.includes(ql) || a.ips.some((ip) => ip.includes(ql)) || a.tech.some((t) => t.toLowerCase().includes(ql)))
      .sort((a, b) =>
        sort === "host" ? a.host.localeCompare(b.host) : sort === "expiry" ? (a.tls_expiry ?? "9999").localeCompare(b.tls_expiry ?? "9999") : sevScore(b) - sevScore(a) || a.host.localeCompare(b.host)
      );
  }, [assets, on, q, sort, status, worst]);
  if (err) return <LoadError what="the assets" error={err} onRetry={reload} />;
  if (!assets) return <Empty>Loading…</Empty>;
  const shots = assets.some((a) => a.screenshot && fileUrl(props.scanId, a.screenshot));
  const toggle = (k: string) => {
    const n = new Set(on);
    if (n.has(k)) n.delete(k);
    else n.add(k);
    setOn(n);
  };
  const withWorst = (s: string) => assets.filter((a) => worstOf(a) === s).length, serious = withWorst("critical") + withWorst("high");
  return (
    <div className="stack">
      <Glance name="Hosts by worst open finding" on={(k) => k === worst} onPick={(k) => setWorst(k === worst ? "" : k)}
        segs={[...sevSegs(withWorst), { key: "none", label: "no open finding", value: withWorst("none"), color: "var(--neutral)" }]}>
        <b>{serious} of {assets.length}</b> hosts {serious === 1 ? "has" : "have"} a critical or high finding open.
      </Glance>
      <div className="toolbar wrap">
        <input className="search" placeholder="Search" aria-label="Search this scan by host, IP or technology" value={q} onChange={(e) => setQ(e.target.value)} />
        <span className="chips">
          {ASSET_FILTERS.map((f) => (
            <button key={f.key} className={`chip ${on.has(f.key) ? "on" : ""}`} onClick={() => toggle(f.key)}>
              {f.label} <span className="chip-n">{assets.filter(f.test).length}</span>
            </button>
          ))}
        </span>
        <label className="small muted">
          Asset status{" "}
          <select aria-label="Asset status" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All ({assets.length})</option>
            {["undecided", ...Object.keys(decisions), "cmdb"].map((k) => (
              <option key={k} value={k}>
                {k === "undecided" ? "Needs review" : k === "cmdb" ? "In CMDB" : decisions[k]} ({assets.filter((a) => assetStatusKey(a) === k).length})
              </option>
            ))}
          </select>
        </label>
        <span className="spacer" />
        <label className="small muted">
          Sort{" "}
          <select value={sort} onChange={(e) => setSort(e.target.value as typeof sort)}>
            <option value="issues">Most issues</option>
            <option value="host">Host name</option>
            <option value="expiry">Certificate expiry</option>
          </select>
        </label>
      </div>
      <p className="muted small">
        {rows.length} of {assets.length} assets · Select a host to open its page.
      </p>
      <div className="table-wrap">
        <table className="table assets stack-sm">
          <thead>
            <tr>
              {shots && <th><span className="sr-only">Screenshot</span></th>}
              <th>Host</th>
              <th>Findings</th>
              <th>Owner</th>
              <th>Risk</th>
              <th>Technology</th>
              <th>Ports</th>
              <th>TLS</th>
              <th>Asset status</th>
              <th>Hosting</th>
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, limit).map((a) => {
              const here = unfolded.has(a.host), open = findings ? findingsOn(findings, [a.host]).open.sort((x, y) => SEVS.indexOf(x.severity) - SEVS.indexOf(y.severity)) : null;
              const labels = here && open ? findingLabels(open) : null, who = (triage ?? []).find((h) => h.host === a.host);
              return (
              <Fragment key={a.host}>
              <tr onClick={clickRow}>
                {shots && <td className="thumb-cell">
                  {a.screenshot && fileUrl(props.scanId, a.screenshot) ? <img className="thumb" src={fileUrl(props.scanId, a.screenshot)} alt="" loading="lazy" /> : <span className="thumb none" />}
                </td>}
                <td data-label="Host">
                  <button type="button" className="linklike row-open" onClick={() => props.go({ tab: "host", filter: { id: a.host } })}><span className="mono">{a.host}</span></button>
                  <WorkChips work={workOf.get(a.host)} />
                  <div className="muted small mono nowrap">
                    {[a.ips.length ? a.ips[0] + (a.ips.length > 1 ? ` +${a.ips.length - 1}` : "") : null, a.http_status ?? (a.is_live ? "live" : null)].filter((x) => x != null).join(" · ")}
                  </div>
                </td>
                <td data-label="Findings">
                  {!open ? <span className="muted small">…</span> : !open.length ? <span className="muted small">none open</span> : (
                    <button type="button" className="linklike nowrap" aria-expanded={here} aria-label={`${open.length} open findings on ${a.host}`}
                      onClick={() => { const n = new Set(unfolded); if (here) n.delete(a.host); else n.add(a.host); setUnfolded(n); }}>
                      {here ? "▾" : "▸"} {open.length}
                    </button>
                  )}
                </td>
                <td data-label="Owner" className="small">{[who?.owner, who?.team].filter(Boolean).join(" · ") || <span className="muted">–</span>}</td>
                <td data-label="Risk">
                  <div className="cell-stack">
                    <RiskChip score={a.risk} band={a.risk_band} reasons={a.risk_reasons} />
                    <span className="chips-wrap">
                      {SEVS.slice(0, 3).map((s) => (a.findings[s] ? <Chip key={s} tone={SEV_TONE[s]}>{a.findings[s]} {s}</Chip> : null))}
                    </span>
                  </div>
                </td>
                <td data-label="Technology">
                  <span className="chips-wrap">
                    {a.tech.slice(0, 3).map((t) => <EntityChip key={t} kind="tech" value={t} sev={a.evidence?.tech_severity?.[t]} vendor={a.evidence?.tech_vendor_match?.includes(t)} />)}
                    {a.tech.length > 3 && <span className="muted small">+{a.tech.length - 3}</span>}
                  </span>
                </td>
                <td data-label="Ports">
                  <span className="chips-wrap">
                    {a.ports.slice(0, 4).map((p) => (
                      <EntityChip key={p} kind="port" value={p} mono sev={a.evidence?.port_severity?.[String(p)]} risky={a.risky_ports.includes(p)} />
                    ))}
                    {a.ports.length > 4 && <span className="muted small">+{a.ports.length - 4}</span>}
                  </span>
                </td>
                <td data-label="TLS"><TlsChip expiry={a.tls_expiry} flags={a.tls_flags} /></td>
                <td data-label="Asset status" className="small cat-cell">
                  <AssetStatus inCmdb={a.in_cmdb} status={a.triage} suggestion={a.suggestion} labels={decisions} />
                </td>
                <td data-label="Hosting">
                  <span className="chips-wrap"><HostingChips a={a} /></span>
                </td>
              </tr>
              {labels && open && (
                <tr className="host-findings">
                  <td colSpan={shots ? 10 : 9}>
                    <div className="reflist">
                      {open.map((f) => (
                        <div key={f.id}>
                          <button type="button" className="reflink linklike ta-left" onClick={() => props.go({ tab: "finding", filter: { id: String(f.id) } })}>
                            <Chip tone={SEV_TONE[f.severity]}>{f.severity}</Chip> <span>{labels.get(f.id)}</span>
                          </button>
                        </div>
                      ))}
                    </div>
                  </td>
                </tr>
              )}
              </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      {rows.length > limit && (
        <Button kind="ghost" onClick={() => setLimit(limit + 200)}>
          Show more ({rows.length - limit} left)
        </Button>
      )}
    </div>
  );
}
