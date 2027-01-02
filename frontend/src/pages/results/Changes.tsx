// The Change page (Overview): what is new, resolved or back since the previous scan. A picture first, then every list.
import { Fragment, useEffect, useState } from "react";
import { api, capabilities, ChangeFinding, Changes, NavLink, Overview } from "../../api";
import { toolLabel } from "../../stages";
import { Chip, Card, Empty, fmtDate, LoadError } from "../../components/ui";
import { FIXED_BY } from "../../transforms";
import { landOn } from "../../landing";
import { useScan } from "../../scanData";
import { ChangeChart, ChipItem, ChipList, earlier, Headline, hostOpener, LiveHosts } from "./ChangeGlance";
import { Capped, NONE, OpenEntity, pickAssets, pickSeries, readView, SEV_TONE, SeriesPoint } from "./shared";
import { Trends } from "./Trends";

type Group = [id: string, title: string, items: ChipItem[]];
const heading = (id: string, text: string) => <span id={`chg-${id}`} tabIndex={-1}>{text}</span>;   // where a bar of the chart lands
const toList = (show: string) => landOn(show === "not_checked" ? "not-checked" : `chg-${show}`, { focus: true });
/** Where a measure with no number card of its own is listed. */
const MEASURES: Record<string, NavLink> = {
  regressions: { tab: "findings", filter: { tag: "regression" } }, likely_exploited: { tab: "findings", filter: { tag: "likely_exploited" } },
  lookalikes_with_mx: { tab: "findings", filter: { tag: "lookalike_mx" } },
};

/** `series`: the scans the page's own window picks, where it has one. */
export function ChangesTab(props: { scanId: string; go: (l: NavLink) => void; onEntity: OpenEntity; series?: SeriesPoint[] | null }) {
  const scans = useScan(props.scanId, "/series", pickSeries, NONE).data ?? null;
  const [against, setAgainst] = useState<string>("");
  const known = useScan(props.scanId, "/assets", pickAssets).data;
  const tiles = useScan<Overview>(props.scanId, "/overview").data?.cards;
  const [c, setC] = useState<Changes | null>(null);
  const [err, setErr] = useState<unknown>(null);
  const [tries, setTries] = useState(0);
  useEffect(() => {
    setC(null);
    setErr(null);
    api<Changes>(`/api/scans/${props.scanId}/changes${against ? `?against=${encodeURIComponent(against)}` : ""}`).then(setC).catch(setErr);
  }, [props.scanId, against, tries]);
  useEffect(() => {   // the "See which, and why" link (#517) and the bars of the Overview's chart; not after choosing another scan to compare with
    const show = readView().filter.show;
    if (!c || against || typeof show !== "string") return;
    toList(show);
  }, [c, against]);
  if (err) return <LoadError what="the changes" error={err} onRetry={() => setTries((n) => n + 1)} />;
  if (!c) return <Empty>Loading…</Empty>;
  const trends = <Trends scanId={props.scanId} series={props.series !== undefined ? props.series : scans?.slice(-4) ?? null} />;
  if (!c.against) return <div className="stack"><Empty>No earlier finished scan of this domain to compare with. Run another scan later to see what changed.</Empty>{trends}</div>;
  const measure = (k: string) => {
    const words = k.replace(/_/g, " "), link = MEASURES[k] ?? tiles?.find((x) => x.key === k)?.link;
    return link && (link.tab !== "files" || capabilities().files) ? <button type="button" className="linklike ta-left" onClick={() => props.go(link)}>{words}</button> : words;
  };
  const openHost = hostOpener(c, props.onEntity);
  const openFinding = (f: ChangeFinding) => (f.finding_id === undefined ? () => props.go({ tab: "findings", filter: { q: f.host ?? f.title } })
    : f.scan_id === props.scanId ? () => props.go({ tab: "finding", filter: { id: String(f.finding_id) } }) : earlier(f.scan_id, `tab=finding&id=${f.finding_id}`));
  const list = (title: string, items: ChangeFinding[], id: string, note?: string) => (
    <Card title={heading(id, `${title} (${items.length})`)}>
      {note && <p className="muted small mt-0">{note}</p>}
      {items.length === 0 ? (
        <p className="muted small">None.</p>
      ) : (
        <Capped items={items} step={300}>{(shown) => (
        <ul className="risk-list">
          {shown.map((f, i) => (
            <li key={i}>
              <button className="risk" onClick={openFinding(f)} disabled={!openFinding(f)} title={openFinding(f) && f.scan_id && f.scan_id !== props.scanId ? "Opens in the earlier scan that has it" : undefined}>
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
  const chipCard = ([id, title, items]: Group) => (
    <Card key={id} title={heading(id, `${title} (${items.length})`)}>
      {items.length === 0 ? (
        <p className="muted small">None.</p>
      ) : (
        <ChipList items={items} />
      )}
    </Card>
  );
  const back = (c.findings?.new ?? []).filter((f) => f.regression);
  const fresh = (c.findings?.new ?? []).filter((f) => !f.regression);
  const resolved = c.findings?.resolved ?? [];
  const firstFixed = FIXED_BY.find(([how]) => resolved.some((f) => (f.fixed_by ?? "none") === how))?.[0];
  const unchecked = c.findings?.not_checked ?? [];
  const portsUnchecked = c.ports?.not_checked ?? [];
  const at = (p: { host: string; port: number }, more = ""): ChipItem => ({ text: `${p.host}:${p.port}${more}`, open: openHost(p.host) });
  const hosts = (hs: string[] | undefined): ChipItem[] => (hs ?? []).map((h) => ({ text: h, open: openHost(h) }));
  const portGroups: Group[] = [
    ["management", "Management ports newly open", (c.ports?.management ?? []).map((p) => at(p, ` (${p.service})`))],
    ["ports-up", "Ports newly open", (c.ports?.opened ?? []).map((p) => at(p))],
    ["ports-down", "Ports closed", (c.ports?.closed ?? []).map((p) => at(p))],
  ];
  const live: Group[] = [["live-up", "Newly live", hosts(c.live?.added)], ["live-down", "No longer live", hosts(c.live?.removed)]];   // shown at the top
  const groups: Group[] = [
    ["hosts-up", "Hosts that appeared", hosts(c.hosts?.added)],
    ["hosts-down", "Hosts that disappeared", hosts(c.hosts?.removed)],
    ...live,
    ["ips-up", "New public IP addresses", (c.ips?.added ?? []).map((x) => ({
      text: x.ip + (x.hosts.some((h) => h !== x.ip) ? ` (${x.hosts.join(", ")})` : "") + (x.moved ? ", moved within the same cloud" : ""),
      open: () => props.go({ tab: "ips", filter: { q: x.ip } }) }))],
    ["ips-down", "Public IP addresses no longer seen", (c.ips?.removed ?? []).map((ip) => ({ text: ip, open: earlier(c.against!.id, `tab=ips&q=${encodeURIComponent(ip)}`) }))],
    ...(c.certs?.length ? [["certs", "New certificates", [...new Map(c.certs.map((x) => {
      const host = x.names.find((n) => known?.some((a) => a.host === n));   // a name only the certificate has can't be opened
      return [`${x.names.join(", ")} (${x.issuer}, ${x.logged.slice(0, 10)})` + (x.new_issuer ? ", issuer not seen before" : ""), host && openHost(host)] as const;
    }))].map(([text, open]) => ({ text, open: open || undefined }))] as Group] : []),
    ...portGroups,
    ...(portsUnchecked.length ? [["ports-left", "Ports not checked in this scan", portsUnchecked.map((p) => at(p))] as Group] : []),
  ];
  // The empty lists share one line, except those this scan is known not to have fully checked: they keep their card.
  const keeps = (g: Group) => g[2].length > 0 || (portsUnchecked.length > 0 && portGroups.includes(g));
  const cards = groups.filter((g) => keeps(g) && !live.includes(g));
  const empty = [
    ...(fresh.length || unchecked.length ? [] : [`New findings${back.length ? ` other than the regression${back.length === 1 ? "" : "s"} above` : ""}`]),
    ...(resolved.length || unchecked.length ? [] : ["Resolved findings"]),
    ...groups.filter((g) => !keeps(g)).map(([, title]) => title),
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
      <LiveHosts c={c} onEntity={props.onEntity} />
      <Card title="Gone and new"><ChangeChart c={c} onPick={toList} /></Card>
      {trends}
      <Card title="Summary">
        <Headline c={c} onPick={toList} />
        {c.metrics && Object.keys(c.metrics).length > 0 && (
          <table className="table compact gap-top chg-measures">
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
                  <td>{measure(k)}</td>
                  <td>{v.before ?? "—"}</td>
                  <td>{v.after}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      {back.length > 0 && list("Regressions: resolved before, found again", back, "back")}
      {unchecked.length > 0 && <div id="not-checked" tabIndex={-1} role="region" aria-label="Findings not checked">{list("Not checked: neither fixed nor confirmed", unchecked, "left")}</div>}
      {(fresh.length > 0 || unchecked.length > 0) && list("New findings", fresh, "new", back.length === 0 ? undefined
        : back.length === 1 ? "The regression above is new since that scan too. It isn't repeated here." : `The ${back.length} regressions above are new since that scan too. They aren't repeated here.`)}
      {FIXED_BY.map(([how, label]) => {
        const fs = resolved.filter((f) => (f.fixed_by ?? "none") === how);
        return fs.length > 0 && <Fragment key={how}>{list(`Resolved ${label}`, fs, how === firstFixed ? "resolved" : `resolved-${how}`)}</Fragment>;
      })}
      {resolved.length === 0 && unchecked.length > 0 && list("Resolved findings", [], "resolved")}
      {(c.findings?.seen_before?.length ?? 0) > 0 && list("Seen before: the earlier scan didn't finish their stage", c.findings!.seen_before!, "before")}
      {(c.findings?.changed.length ?? 0) > 0 && list("Severity changed", c.findings!.changed, "severity")}
      {c.dns && c.dns.length > 0 && (
        <Card title={heading("dns", `DNS changes on existing hosts (${c.dns.length})`)}>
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
                  <td className="mono"><button type="button" className="linklike" onClick={openHost(d.host)}>{d.host}</button></td>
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
      {cards.length > 0 && <div className="grid-2">{cards.map(chipCard)}</div>}
      {empty.length > 0 && (
        <p className="muted small" data-testid="changes-empty">
          <b>Nothing new in:</b> {empty.map((t) => t[0].toLowerCase() + t.slice(1)).join(", ")}. A check that was skipped or didn't finish, in either scan, also leaves its list empty.
        </p>
      )}
    </div>
  );
}

// ---- assets -------------------------------------------------------------------------------
