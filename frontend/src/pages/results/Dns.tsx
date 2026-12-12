// The DNS tab (Inventory).
import { useEffect, useState } from "react";
import { api, DnsResponse } from "../../api";
import { Card, Empty, LoadError, SortTh } from "../../components/ui";
import { Sort, sortRows } from "../../tableSort";

export function DnsTab(props: { scanId: string }) {
  const [data, setData] = useState<DnsResponse | null>(null);
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const [sort, setSort] = useState<Sort<"host" | "type" | "value"> | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [tries, setTries] = useState(0);
  useEffect(() => {
    setErr(null);
    api<DnsResponse>(`/api/scans/${props.scanId}/dns`).then(setData).catch(setErr);   // a failure is not "no records"
  }, [props.scanId, tries]);
  if (err) return <LoadError what="the DNS records" error={err} onRetry={() => setTries((n) => n + 1)} />;
  if (!data) return <Empty>Loading…</Empty>;
  const ql = q.trim().toLowerCase();
  const rows = sortRows(
    data.records.filter((d) => (!type || d.rtype === type) && (!ql || d.host.toLowerCase().includes(ql) || d.value.toLowerCase().includes(ql))),
    sort, { host: (d) => d.host, type: (d) => d.rtype, value: (d) => d.value },
  );
  const types = Object.keys(data.types).sort();
  return (
    <Card title={`DNS records (${data.total})`}>
      <p className="muted small" style={{ marginTop: 0, marginBottom: 10 }}>Every resolved record across the scan — A/AAAA, CNAME chains, NS/MX delegations, TXT (SPF, DKIM, verification) and CAA.</p>
      <div className="inline wrap" style={{ gap: 8, marginBottom: 10 }}>
        <input className="search" aria-label="Filter DNS records" placeholder="Filter host or value…" value={q} onChange={(e) => setQ(e.target.value)} />
        <button className={"chip" + (type === "" ? " chip-on" : "")} onClick={() => setType("")}>All</button>
        {types.map((t) => (
          <button key={t} className={"chip mono" + (type === t ? " chip-on" : "")} onClick={() => setType(type === t ? "" : t)}>{t} · {data.types[t]}</button>
        ))}
      </div>
      {rows.length === 0 ? (
        <Empty>No matching DNS records.</Empty>
      ) : (
        <table className="table compact stack-sm">
          <thead><tr><SortTh k="host" sort={sort} onSort={setSort}>Host</SortTh><SortTh k="type" sort={sort} onSort={setSort}>Type</SortTh><SortTh k="value" sort={sort} onSort={setSort}>Value</SortTh></tr></thead>
          <tbody>
            {rows.slice(0, 1000).map((d, i) => (
              <tr key={i}>
                <td className="mono small">{d.host}</td>
                <td><span className="chip mono">{d.rtype}</span></td>
                <td className="mono small" style={{ wordBreak: "break-all" }}>{d.value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {rows.length > 1000 && <p className="muted small">Showing the first 1000 of {rows.length} matching records — narrow with the filter.</p>}
    </Card>
  );
}
