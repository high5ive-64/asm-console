// The IPs tab (Inventory).
import { Fragment, useMemo, useState } from "react";
import { IpRow, IpsResponse } from "../../api";
import { Chip, Empty, LoadError, SortTh } from "../../components/ui";
import { useScan } from "../../scanData";
import { ipKey, Sort, sortRows } from "../../tableSort";
import { openIdsByHost } from "../../transforms";
import { Glance, shade } from "../../components/Glance";
import { OpenEntity, clickRow, pickFindings } from "./shared";

/** Whose address it is: yours, or the shared platform it sits on. */
const providerOf = (r: IpRow) => (r.shared ? r.owner ?? "Shared platform" : "Yours");

export function IpsTab(props: { scanId: string; onEntity: OpenEntity; initial?: Record<string, string | boolean> }) {
  const initialQ = typeof props.initial?.q === "string" ? props.initial.q : "";
  const [q, setQ] = useState(initialQ);
  const [onlyOwn, setOnlyOwn] = useState(!initialQ);
  const [provider, setProvider] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [sort, setSort] = useState<Sort<"ip" | "hosts" | "findings" | "netblock"> | null>(null);
  const { data, error: err, reload } = useScan<IpsResponse>(props.scanId, "/ips");
  const findings = useScan(props.scanId, "/findings", pickFindings);
  // the same findings the address's drawer lists: open on a host there, or on the address itself
  const openOn = useMemo(() => {
    if (!data || !findings.data) return null;
    const by = openIdsByHost(findings.data);
    return new Map(data.ips.map((r) => [r.ip, new Set([r.ip, ...r.hosts].flatMap((h) => [...(by.get(h) ?? [])])).size]));
  }, [data, findings.data]);
  if (err) return <LoadError what="the IPs" error={err} onRetry={reload} />;
  if (!data) return <Empty>Loading…</Empty>;
  const ql = q.trim().toLowerCase();
  const rows = sortRows(
    data.ips.filter((r) => (provider ? providerOf(r) === provider : !onlyOwn || !r.shared) && (!ql || r.ip.includes(ql) || r.hosts.some((h) => h.includes(ql)) || (r.owner ?? "").toLowerCase().includes(ql))),
    sort, { ip: (r) => ipKey(r.ip), hosts: (r) => r.host_count, findings: (r) => openOn?.get(r.ip) ?? 0, netblock: (r) => r.netblock ?? "" },
  );
  const by = new Map<string, number>();
  for (const r of data.ips) by.set(providerOf(r), (by.get(providerOf(r)) ?? 0) + 1);
  const providers = [...by].sort((a, b) => Number(b[0] === "Yours") - Number(a[0] === "Yours") || b[1] - a[1]);
  return (
    <div className="stack">
      <Glance name="Addresses by provider" on={(k) => k === provider} onPick={(k) => setProvider(k === provider ? "" : k)}
        segs={providers.map(([key, value], i) => ({ key, label: key, value, color: shade(i) }))}>
        <b>{data.summary.own} of {data.summary.total}</b> addresses are yours{data.summary.shared > 0 ? "; the rest belong to a shared platform" : ""}.
      </Glance>
      <p className="muted small">
        {data.summary.own} of your own IPs · {data.summary.shared} on shared platforms · {data.summary.multi_host} carry more than one host. Shared-platform IPs
        (AWS, Cloudflare…) are the provider's, not yours.
        Open findings are those on the hosts at an address, so a host with two addresses counts at both.
        {!!findings.error && " The findings couldn't be loaded, so they aren't counted here."}
      </p>
      <div className="toolbar wrap">
        <input className="search" aria-label="Search IPs" placeholder="Search IP, host or owner…" value={q} onChange={(e) => setQ(e.target.value)} />
        <label className="check small">
          <input type="checkbox" checked={onlyOwn && (!provider || provider === "Yours")} onChange={(e) => { setOnlyOwn(e.target.checked); setProvider(""); }} /> Hide shared-platform IPs
        </label>
        <span className="spacer" />
        <span className="muted small">
          {rows.length} IP{rows.length === 1 ? "" : "s"}
        </span>
      </div>
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th />
              <SortTh k="ip" sort={sort} onSort={setSort}>IP</SortTh>
              <SortTh k="hosts" sort={sort} onSort={setSort} first="desc">Hosts</SortTh>
              <SortTh k="findings" sort={sort} onSort={setSort} first="desc">Open findings</SortTh>
              <SortTh k="netblock" sort={sort} onSort={setSort}>Netblock / ASN</SortTh>
              <th>Ports</th>
              <th>Technologies</th>
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, 300).map((r) => {
              const isOpen = open === r.ip;
              const n = openOn?.get(r.ip);
              return (
                <Fragment key={r.ip}>
                  <tr className={r.agent_hosts.length ? "row-agent" : ""} onClick={clickRow}>
                    <td>
                      <button className="chev" aria-label={`Details of ${r.ip}`} aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : r.ip)}>
                        {isOpen ? "▾" : "▸"}
                      </button>
                    </td>
                    <td className="mono">
                      {r.ip} {r.shared ? <Chip tone="muted">shared</Chip> : <Chip tone="info">yours</Chip>}
                      {r.agent_hosts.length > 0 && <Chip tone="warn">agent</Chip>}
                    </td>
                    <td>
                      {r.host_count === 1
                        ? <button type="button" className="linklike row-open" onClick={() => props.onEntity("host", r.hosts[0])}><span className="mono small">{r.hosts[0]}</span></button>
                        : <button type="button" className="linklike row-open" onClick={() => props.onEntity("host", r.ip)} title={`See the hosts at ${r.ip}`}><strong>{r.host_count} hosts</strong></button>}
                    </td>
                    <td className="nowrap">
                      {n ? <button type="button" className="linklike small" onClick={() => props.onEntity("host", r.ip)} title={`See the open findings at ${r.ip}`}>{n} finding{n === 1 ? "" : "s"}</button>
                        : <span className="muted">{n === 0 ? "none" : "—"}</span>}
                    </td>
                    <td className="small">
                      {r.netblock ? (
                        <>
                          <span className="mono">{r.netblock}</span>
                          {r.net_kind === "own" && <Chip tone="warn">org-owned?</Chip>}
                        </>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td className="small mono">{r.ports.join(", ") || "—"}</td>
                    <td className="small">{r.tech.slice(0, 4).join(", ")}{r.tech.length > 4 ? "…" : ""}</td>
                  </tr>
                  {isOpen && (
                    <tr className="detail-row">
                      <td />
                      <td colSpan={6}>
                        <dl className="kv small">
                          <dt>Hosts ({r.host_count})</dt>
                          <dd>
                            {r.hosts.map((h) => (
                              <button key={h} className="chip mono" onClick={() => props.onEntity("host", h)}>
                                {h}
                              </button>
                            ))}
                          </dd>
                          {r.ptr.length > 0 && (
                            <>
                              <dt>Reverse DNS (PTR)</dt>
                              <dd className="mono">{r.ptr.join(", ")}</dd>
                            </>
                          )}
                          <dt>Netblock</dt>
                          <dd>{r.owner || r.netblock || "not resolved (enable the ASN lookup on the BBOT stage)"}</dd>
                          <dt>Ports</dt>
                          <dd className="mono">
                            {r.ports.join(", ") || "none seen"}
                            {r.ports_confirmed.length > 0 && <span className="muted"> · confirmed open: {r.ports_confirmed.join(", ")}</span>}
                          </dd>
                          <dt>Responds</dt>
                          <dd>{r.live ? "answered HTTP/TLS during the scan" : "no web response observed"}</dd>
                          {r.tech.length > 0 && (
                            <>
                              <dt>Technologies</dt>
                              <dd>{r.tech.join(", ")}</dd>
                            </>
                          )}
                        </dl>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      {rows.length > 300 && <p className="muted small">Showing the first 300.</p>}
    </div>
  );
}

// ---- attack paths (theoretical, AI-agent focused) ---------------------------------------------
