// The Assets tab (Inventory): hosts, their status, TLS and hosting, and the asset detail.
import { Fragment, useEffect, useMemo, useState } from "react";
import { api, Asset, NavLink } from "../../api";
import { Chip, Button, Empty, LoadError } from "../../components/ui";
import { EntityChip, HostEvidencePanel, NONE, OpenEntity, RiskChip, SEVS, SEV_TONE, fileUrl, pickTriage, useUrlFilter } from "./shared";
import { useScan } from "../../scanData";
import { hostSummary } from "../../transforms";
import { WorkChips } from "./WorkState";

/** An asset's status, shown the same way in Inventory as it is set in Triage: in the CMDB, a triage
 *  status, or needing review (with the evidence-based suggestion, if there is one). */
function AssetStatus({ inCmdb, status, suggestion, labels }: {
  inCmdb: boolean; status: string | null | undefined; labels: Record<string, string>;
  suggestion?: { decision: string; confidence: string; reasons: string[] } | null;
}) {
  if (status) return <span className={`cat cat-${status}`}>{labels[status] ?? status}{inCmdb && <span className="cat-note"> · in CMDB</span>}</span>;
  if (inCmdb) return <span className="cat cat-cmdb">In CMDB</span>;
  return (
    <span className="cat-stack">
      <span className="cat cat-review">Needs review</span>
      {suggestion && (
        <span className="cat-suggest" title={suggestion.reasons.join(" · ")}>
          <span className={`sg-dot sg-${suggestion.confidence}`} aria-hidden="true" />
          suggested: {labels[suggestion.decision] ?? suggestion.decision}
        </span>
      )}
    </span>
  );
}

/** A certificate as one chip: expired is bad, a self-signed or mismatched certificate or under 30 days left is warn. */
function TlsChip({ expiry, flags }: { expiry: string | null | undefined; flags: string[] }) {
  if (!expiry && !flags.length) return null;
  const days = expiry ? Math.floor((new Date(expiry).getTime() - Date.now()) / 86400000) : NaN;
  const expired = flags.includes("expired") || days < 0;
  const other = flags.filter((f) => f !== "expired").map((f) => f.replace("_", "-"));
  const label = expired ? "expired" : other.length ? other[0] : isNaN(days) ? "certificate" : `${days} d left`;
  const tone = expired ? "bad" : other.length || days < 30 ? "warn" : "muted";
  return <span className={`chip chip-sm tone-${tone}`} title={[expiry && `Certificate expires ${expiry}`, ...flags].filter(Boolean).join(" · ")}>{label}</span>;
}

/** Where a host is served from: third-party hosting, CDN / WAF, or the cloud provider. */
function HostingChips({ a }: { a: Asset }) {
  const edge = a.cdn ? (a.edge?.waf ? `WAF ${a.edge.waf}` : a.edge?.cdn ? `CDN ${a.edge.cdn}` : "CDN") : a.edge?.cloud ?? null;
  return (
    <>
      {a.third_party && <span className="chip chip-sm tone-muted" title="Hosted by a third party">3rd party</span>}
      {edge && <span className="chip chip-sm tone-muted">{edge}</span>}
    </>
  );
}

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

/** An asset's status as Triage files it (#104): the status set there, else "cmdb" or "undecided" (Needs review). */
const assetStatusKey = (a: Asset) => a.triage || (a.in_cmdb ? "cmdb" : "undecided");

export function AssetsTab(props: { scanId: string; initial: Record<string, string | boolean>; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const [assets, setAssets] = useState<Asset[] | null>(null);
  const [on, setOn] = useState<Set<string>>(
    new Set([
      ...Object.keys(props.initial).filter((k) => props.initial[k] === true),
      ...(props.initial.tag === "agent" ? ["agent"] : []),
    ])
  );
  const [q, setQ] = useUrlFilter("q", typeof props.initial.q === "string" ? props.initial.q : "");
  const [status, setStatus] = useUrlFilter("status", typeof props.initial.status === "string" ? props.initial.status : "");
  const [sort, setSort] = useState<"host" | "issues" | "expiry">("issues");
  const [open, setOpen] = useState<string | null>(null);
  const [limit, setLimit] = useState(100);
  const [decisions, setDecisions] = useState<Record<string, string>>({});
  const [err, setErr] = useState<unknown>(null);
  const triage = useScan(props.scanId, "/triage", pickTriage, NONE).data;
  const workOf = useMemo(() => new Map((triage ?? []).map((h) => [h.host, hostSummary(h)])), [triage]);
  const [tries, setTries] = useState(0);
  useEffect(() => {
    setErr(null);
    api<{ assets: Asset[]; decisions?: Record<string, string> }>(`/api/scans/${props.scanId}/assets`).then((r) => {
      setAssets(r.assets);
      if (r.decisions) setDecisions(r.decisions);
    }).catch(setErr);
  }, [props.scanId, tries]);
  const rows = useMemo(() => {
    if (!assets) return [];
    const ql = q.trim().toLowerCase();
    const sevScore = (a: Asset) => (a.findings.critical ?? 0) * 1000 + (a.findings.high ?? 0) * 100 + (a.findings.medium ?? 0) * 10 + (a.findings.low ?? 0);
    return assets
      .filter((a) => ASSET_FILTERS.every((f) => !on.has(f.key) || f.test(a)))
      .filter((a) => !status || assetStatusKey(a) === status)
      .filter((a) => !ql || a.host.includes(ql) || a.ips.some((ip) => ip.includes(ql)) || a.tech.some((t) => t.toLowerCase().includes(ql)))
      .sort((a, b) =>
        sort === "host" ? a.host.localeCompare(b.host) : sort === "expiry" ? (a.tls_expiry ?? "9999").localeCompare(b.tls_expiry ?? "9999") : sevScore(b) - sevScore(a) || a.host.localeCompare(b.host)
      );
  }, [assets, on, q, sort, status]);
  if (err) return <LoadError what="the assets" error={err} onRetry={() => setTries((n) => n + 1)} />;
  if (!assets) return <Empty>Loading…</Empty>;
  const toggle = (k: string) => {
    const n = new Set(on);
    if (n.has(k)) n.delete(k);
    else n.add(k);
    setOn(n);
  };
  return (
    <div className="stack">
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
        {rows.length} of {assets.length} assets
      </p>
      <div className="table-wrap">
        <table className="table assets stack-sm">
          <thead>
            <tr>
              <th />
              <th>Host</th>
              <th>Risk</th>
              <th>Technology</th>
              <th>Ports</th>
              <th>TLS</th>
              <th>Asset status</th>
              <th>Hosting</th>
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, limit).map((a) => (
              <Fragment key={a.host}>
                <tr className={open === a.host ? "sel" : ""} tabIndex={0} role="button" aria-expanded={open === a.host} onClick={() => setOpen(open === a.host ? null : a.host)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); setOpen(open === a.host ? null : a.host); } }}>
                  <td className="thumb-cell">
                    {a.screenshot && fileUrl(props.scanId, a.screenshot) ? <img className="thumb" src={fileUrl(props.scanId, a.screenshot)} alt="" loading="lazy" /> : <span className="thumb none" />}
                  </td>
                  <td data-label="Host">
                    <span className="mono">{a.host}</span>
                    <WorkChips work={workOf.get(a.host)} />
                    <div className="muted small mono nowrap">
                      {[a.ips.length ? a.ips[0] + (a.ips.length > 1 ? ` +${a.ips.length - 1}` : "") : null, a.http_status ?? (a.is_live ? "live" : null)].filter((x) => x != null).join(" · ")}
                    </div>
                  </td>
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
                        <EntityChip key={p} kind="port" value={p} mono sev={a.evidence?.port_severity?.[String(p)] ?? (a.risky_ports.includes(p) ? "high" : undefined)} />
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
                {open === a.host && (
                  <tr className="detail-row">
                    <td colSpan={8}>
                      <AssetDetail scanId={props.scanId} a={a} go={props.go} onEntity={props.onEntity} labels={decisions} />
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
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

function AssetDetail(props: { scanId: string; a: Asset; go: (l: NavLink) => void; onEntity: OpenEntity; labels: Record<string, string> }) {
  const { a } = props;
  return (
    <div className="asset-detail">
      <div className="ad-evidence">
        {a.evidence ? <HostEvidencePanel d={a.evidence} onEntity={props.onEntity} /> : <div className="muted small">No evidence collected for this host.</div>}
      </div>
      <div className="ad-facts">
        {a.screenshot && fileUrl(props.scanId, a.screenshot) && (
          <a href={fileUrl(props.scanId, a.screenshot)} target="_blank" rel="noreferrer">
            <img className="shot" src={fileUrl(props.scanId, a.screenshot)} alt={`Screenshot of ${a.host}`} />
          </a>
        )}
        <dl className="kv small">
          <dt>Asset status</dt>
          <dd><AssetStatus inCmdb={a.in_cmdb} status={a.triage} suggestion={a.suggestion} labels={props.labels} /></dd>
          <dt>Risk</dt>
          <dd>
            <RiskChip score={a.risk} band={a.risk_band} reasons={a.risk_reasons} />
            {a.risk_reasons && a.risk_reasons.length > 0 && <div className="muted">why: {a.risk_reasons.join(", ")}</div>}
          </dd>
          <dt>TLS</dt>
          <dd className="xlinks">
            {a.tls_version ? <span>{a.tls_version}</span> : <span className="muted">not checked</span>} <TlsChip expiry={a.tls_expiry} flags={a.tls_flags} />
          </dd>
          {a.ports_confirmed && (
            <>
              <dt>Confirmed open</dt>
              <dd className="mono">{a.ports_confirmed.join(", ") || "nothing answered the port check"}</dd>
            </>
          )}
          <dt>Hosting</dt>
          <dd className="xlinks"><HostingChips a={a} />{!a.third_party && !a.cdn && !a.edge?.cloud && <span className="muted">no CDN, WAF or cloud provider matched</span>}</dd>
          {a.found_by?.length > 0 && (
            <>
              <dt>Discovered via</dt>
              <dd>{a.found_by.join(", ")}</dd>
            </>
          )}
        </dl>
      <div className="inline">
        <Button small onClick={() => props.go({ tab: "findings", filter: { q: a.host } })}>
          Findings for this host
        </Button>
        <Button small kind="ghost" onClick={() => props.go({ tab: "triage", filter: { q: a.host } })}>
          Set asset status
        </Button>
      </div>
      </div>
    </div>
  );
}

// ---- IP-centric view --------------------------------------------------------------------------
