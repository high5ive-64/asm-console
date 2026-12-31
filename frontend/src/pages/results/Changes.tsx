// The Changes tab (Work): what's new, resolved or regressed since the previous scan.
import { Fragment, useEffect, useState } from "react";
import { api, ChangeFinding, Changes, NavLink } from "../../api";
import { toolLabel } from "../../stages";
import { Chip, Card, Empty, fmtDate, LoadError } from "../../components/ui";
import { FIXED_BY } from "../../transforms";
import { Capped, readView, SEV_TONE } from "./shared";

export function ChangesTab(props: { scanId: string; go: (l: NavLink) => void }) {
  const [against, setAgainst] = useState<string>("");
  const [c, setC] = useState<Changes | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [tries, setTries] = useState(0);
  useEffect(() => {
    setC(null);
    setErr(null);
    api<Changes>(`/api/scans/${props.scanId}/changes${against ? `?against=${encodeURIComponent(against)}` : ""}`).then(setC).catch(setErr);
  }, [props.scanId, against, tries]);
  useEffect(() => {   // the "See which, and why" link (#517); not after choosing another scan to compare with
    if (!c || against || readView().filter.show !== "not_checked") return;
    const el = document.getElementById("not-checked");
    el?.focus({ preventScroll: true });
    el?.scrollIntoView({ block: "start" });
  }, [c, against]);
  if (err) return <LoadError what="the changes" error={err} onRetry={() => setTries((n) => n + 1)} />;
  if (!c) return <Empty>Loading…</Empty>;
  if (!c.against) return <Empty>No earlier finished scan of this domain to compare with. Run another scan later to see what changed.</Empty>;
  const list = (title: string, items: ChangeFinding[], tone: "new" | "gone" | "moved", note?: string) => (
    <Card title={`${title} (${items.length})`}>
      {note && <p className="muted small mt-0">{note}</p>}
      {items.length === 0 ? (
        <p className="muted small">None.</p>
      ) : (
        <Capped items={items} step={300}>{(shown) => (
        <ul className="risk-list">
          {shown.map((f, i) => (
            <li key={i}>
              <button className="risk" onClick={() => props.go({ tab: "findings", filter: { q: f.host ?? f.title } })} disabled={tone === "gone"}>
                <Chip tone={SEV_TONE[f.severity]}>{f.was ? `${f.was} → ${f.severity}` : f.severity}</Chip>
                <span className="risk-title">{f.title}{f.why && <span className="risk-why muted small">{f.why}</span>}</span>
                <span className="muted small">
                  {f.host ?? ""} · {toolLabel(f.tool)}
                </span>
                {f.ticket_open && <span className="tag tag-warn" title="Nothing else is open on this host: check the fix, then close the ticket">ticket still open</span>}
              </button>
            </li>
          ))}
        </ul>
        )}</Capped>
      )}
    </Card>
  );
  const hostList = (title: string, items: string[]) => (
    <Card key={title} title={`${title} (${items.length})`}>
      {items.length === 0 ? (
        <p className="muted small">None.</p>
      ) : (
        <Capped items={items} step={200}>{(shown) => (
        <ul className="chips">
          {shown.map((h) => (
            <li key={h} className="chip mono">
              {h}
            </li>
          ))}
        </ul>
        )}</Capped>
      )}
    </Card>
  );
  const back = (c.findings?.new ?? []).filter((f) => f.regression);
  const fresh = (c.findings?.new ?? []).filter((f) => !f.regression);
  const resolved = c.findings?.resolved ?? [];
  const unchecked = c.findings?.not_checked ?? [];
  const portsUnchecked = c.ports?.not_checked ?? [];
  const portGroups: [string, string[]][] = [
    ["Management ports newly open", (c.ports?.management ?? []).map((p) => `${p.host}:${p.port} (${p.service})`)],
    ["Ports newly open", (c.ports?.opened ?? []).map((p) => `${p.host}:${p.port}`)],
    ["Ports closed", (c.ports?.closed ?? []).map((p) => `${p.host}:${p.port}`)],
  ];
  const groups: [string, string[]][] = [
    ["Hosts that appeared", c.hosts?.added ?? []],
    ["Hosts that disappeared", c.hosts?.removed ?? []],
    ["Newly live", c.live?.added ?? []],
    ["No longer live", c.live?.removed ?? []],
    ["New public IP addresses", (c.ips?.added ?? []).map((x) =>
      x.ip + (x.hosts.some((h) => h !== x.ip) ? ` (${x.hosts.join(", ")})` : "") + (x.moved ? ", moved within the same cloud" : ""))],
    ["Public IP addresses no longer seen", c.ips?.removed ?? []],
    ...(c.certs?.length ? [["New certificates", [...new Set(c.certs.map((x) =>
      `${x.names.join(", ")} (${x.issuer}, ${x.logged.slice(0, 10)})` + (x.new_issuer ? ", issuer not seen before" : "")))]] as [string, string[]]] : []),
    ...portGroups,
    ...(portsUnchecked.length ? [["Ports not checked in this scan", portsUnchecked.map((p) => `${p.host}:${p.port}`)] as [string, string[]]] : []),
  ];
  // The empty lists share one line, except those this scan is known not to have fully checked: they keep their card.
  const keeps = (g: [string, string[]]) => g[1].length > 0 || (portsUnchecked.length > 0 && portGroups.includes(g));
  const cards = groups.filter(keeps);
  const empty = [
    ...(fresh.length || unchecked.length ? [] : [`New findings${back.length ? ` other than the regression${back.length === 1 ? "" : "s"} above` : ""}`]),
    ...(resolved.length || unchecked.length ? [] : ["Resolved findings"]),
    ...groups.filter((g) => !keeps(g)).map(([title]) => title),
  ];
  return (
    <div className="stack">
      <div className="toolbar wrap">
        <label className="small">
          Compare with{" "}
          <select value={against || c.against.id} onChange={(e) => setAgainst(e.target.value)}>
            {c.options.map((o) => (
              <option key={o.id} value={o.id}>
                {fmtDate(o.finished_at)} ({o.status.replace(/_/g, " ")})
              </option>
            ))}
          </select>
        </label>
        {c.rag && (
          <span className="small">
            Status: <span className={`rag-pill rag-pill-${c.rag.before}`}>{c.rag.before}</span> →{" "}
            <span className={`rag-pill rag-pill-${c.rag.after}`}>{c.rag.after}</span>
          </span>
        )}
      </div>
      <Card title="Summary">
        <ul className="headline">
          {c.headline?.map((h, i) => (
            <li key={i}>{h}</li>
          ))}
        </ul>
        {c.metrics && Object.keys(c.metrics).length > 0 && (
          <table className="table compact gap-top">
            <thead>
              <tr>
                <th>Measure</th>
                <th>Before</th>
                <th>Now</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(c.metrics).map(([k, v]) => (
                <tr key={k}>
                  <td>{k.replace(/_/g, " ")}</td>
                  <td>{v.before ?? "—"}</td>
                  <td>{v.after}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      {back.length > 0 && list("Regressions: resolved before, found again", back, "new")}
      {unchecked.length > 0 && <div id="not-checked" tabIndex={-1} role="region" aria-label="Findings not checked">{list("Not checked: neither fixed nor confirmed", unchecked, "gone")}</div>}
      {(fresh.length > 0 || unchecked.length > 0) && list("New findings", fresh, "new", back.length === 0 ? undefined
        : back.length === 1 ? "The regression above is new since that scan too. It isn't repeated here." : `The ${back.length} regressions above are new since that scan too. They aren't repeated here.`)}
      {FIXED_BY.map(([how, label]) => {
        const fs = resolved.filter((f) => (f.fixed_by ?? "none") === how);
        return fs.length > 0 && <Fragment key={how}>{list(`Resolved ${label}`, fs, "gone")}</Fragment>;
      })}
      {resolved.length === 0 && unchecked.length > 0 && list("Resolved findings", [], "gone")}
      {(c.findings?.seen_before?.length ?? 0) > 0 && list("Seen before: the earlier scan didn't finish their stage", c.findings!.seen_before!, "moved")}
      {(c.findings?.changed.length ?? 0) > 0 && list("Severity changed", c.findings!.changed, "moved")}
      {c.dns && c.dns.length > 0 && (
        <Card title={`DNS changes on existing hosts (${c.dns.length})`}>
          <Capped items={c.dns} step={400}>{(shown) => (
          <table className="table compact">
            <thead>
              <tr>
                <th>Host</th>
                <th>Type</th>
                <th>Record</th>
                <th>Change</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((d, i) => (
                <tr key={i}>
                  <td className="mono">{d.host}</td>
                  <td>{d.type}</td>
                  <td className="mono small">{d.value}</td>
                  <td className={d.change === "added" ? "warn-text" : "muted"}>{d.change}</td>
                </tr>
              ))}
            </tbody>
          </table>
          )}</Capped>
        </Card>
      )}
      {cards.length > 0 && <div className="grid-2">{cards.map(([title, items]) => hostList(title, items))}</div>}
      {empty.length > 0 && (
        <p className="muted small" data-testid="changes-empty">
          <b>Nothing new in:</b> {empty.map((t) => t[0].toLowerCase() + t.slice(1)).join(", ")}. A check that was skipped or didn't finish, in either scan, also leaves its list empty.
        </p>
      )}
    </div>
  );
}

// ---- assets -------------------------------------------------------------------------------
