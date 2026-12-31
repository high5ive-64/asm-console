// The DNS tab (Inventory).
import { useEffect, useMemo, useState } from "react";
import { api, DnsResponse, Finding } from "../../api";
import { Card, Empty, LoadError, SortTh } from "../../components/ui";
import { useScan } from "../../scanData";
import { Sort, sortRows } from "../../tableSort";
import { dnsMarks } from "../../transforms";
import { OpenEntity, SEV_TONE, TAG_LABEL, clickRow, pickFindings } from "./shared";

const markLabel = (f: Finding) => TAG_LABEL[["takeover", "spf_broken"].find((t) => f.tags.includes(t)) ?? ""] ?? f.group;

export function DnsTab(props: { scanId: string; onEntity: OpenEntity }) {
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
  const findings = useScan(props.scanId, "/findings", pickFindings);
  const marks = useMemo(() => (data && findings.data ? dnsMarks(data.records, findings.data) : null), [data, findings.data]);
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
      <p className="muted small" style={{ marginTop: 0, marginBottom: 10 }}>Every resolved record across the scan — A/AAAA, CNAME chains, NS/MX delegations, TXT (SPF, DKIM, verification) and CAA. Select a row for its host.
        {marks && <>{" "}<b>{marks.size} record{marks.size === 1 ? " has" : "s have"} an open finding about {marks.size === 1 ? "it" : "them"}.</b> No mark doesn't mean a record is safe.</>}
        {!!findings.error && " The findings couldn't be loaded, so no record is marked."}
      </p>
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
          <thead><tr><SortTh k="host" sort={sort} onSort={setSort}>Host</SortTh><SortTh k="type" sort={sort} onSort={setSort}>Type</SortTh><SortTh k="value" sort={sort} onSort={setSort}>Value</SortTh><th>Needs attention</th></tr></thead>
          <tbody>
            {rows.slice(0, 1000).map((d, i) => (
              <tr key={i} onClick={clickRow}>
                <td className="mono small"><button type="button" className="linklike row-open" onClick={() => props.onEntity("host", d.host)}>{d.host}</button></td>
                <td><span className="chip mono">{d.rtype}</span></td>
                <td className="mono small break-all">{d.value}</td>
                <td>{marks?.get(d)?.map((f) => <button key={f.id} type="button" className={`chip chip-sm chip-link tone-${SEV_TONE[f.severity] ?? "muted"}`} title={f.title} onClick={() => props.onEntity("finding", f.id)}>{markLabel(f)}</button>)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {rows.length > 1000 && <p className="muted small">Showing the first 1000 of {rows.length} matching records — narrow with the filter.</p>}
    </Card>
  );
}
