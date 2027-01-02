// A host's surroundings on the finding's Triage page: what the asset is, what it relies on and what relies on it. Every line is
// tagged by how well it is known, so a scan fact is never mistaken for a guess. Declared dependencies are the only ones a person
// has confirmed; they are typed, imported or synced here and kept across scans (host_links), the rest is read-only evidence.
import { useRef, useState } from "react";
import { api, ApiError, BriefContext, ContextLine } from "../../api";
import { Button, Chip, useToast } from "../../components/ui";
import { OpenEntity, pushView } from "./shared";

const TAG: Record<ContextLine["kind"], { text: string; title: string }> = {
  fact: { text: "fact", title: "A DNS, ASN or TLS record the scan read" },
  shared: { text: "shared", title: "Shares infrastructure with it: shared fate, not a confirmed dependency" },
  web: { text: "web", title: "Mentioned by a front page: a reference, not a confirmed dependency" },
  declared: { text: "declared", title: "Recorded by your team, a CSV import or ServiceNow" },
};
const SOURCE = { manual: "added here", csv: "CSV import", servicenow: "ServiceNow" };

/** The DNS records a line sums up, as a filter of the DNS tab. */
const dnsOf = (label: string, host: string): Record<string, string> | undefined => {
  const zone = /^Name servers for (\S+):/.exec(label)?.[1];
  return zone ? { q: zone, type: "NS" } : label.startsWith("DNS: ") ? { q: host } : label.startsWith("Mail handled by ") ? { type: "MX" } : undefined;
};

function Line(props: { l: ContextLine; on: string; onEntity: OpenEntity; confirm?: () => void; remove?: () => void }) {
  const { l } = props, dns = l.kind === "fact" ? dnsOf(l.label, props.on) : undefined;
  return (
    <li className="ctx-line">
      <span className="ctx-text">
        {l.host ? <button type="button" className="linklike" onClick={() => props.onEntity("host", l.host!)}>{l.label}</button>
          : l.path ? <button type="button" className="linklike ta-left" onClick={() => props.onEntity("path", l.path!)}>{l.label}</button>
          : dns ? <button type="button" className="linklike ta-left" title={dns.q ? "Show the records" : "Show this scan's mail records"} onClick={() => pushView({ tab: "dns", filter: dns })}>{l.label}</button> : l.label}
        {l.crown && <> <Chip tone="warn" size="sm">crown jewel</Chip></>}
        {l.third_party && <> <Chip size="sm">third party</Chip></>}
        {l.kind === "declared" && (l.note || l.source) && <span className="muted small"> · {[l.note, l.source && SOURCE[l.source]].filter(Boolean).join(" · ")}</span>}
      </span>
      <span className="ctx-act">
        {props.confirm && <button type="button" className="linklike small" onClick={props.confirm} title="Record this as a declared dependency">Confirm</button>}
        {props.remove && <button type="button" className="linklike small" onClick={props.remove} aria-label={`Remove: ${l.label}`} title="Remove this declared dependency">×</button>}
        <span className={`ctx-tag ctx-${l.kind}`} title={TAG[l.kind].title}>{TAG[l.kind].text}</span>
      </span>
    </li>
  );
}

export function AssetContext(props: { host: string; ctx: BriefContext; onEntity: OpenEntity; onChanged: () => void; linksOnly?: boolean }) {
  const { host, ctx, linksOnly } = props;
  const toast = useToast();
  const file = useRef<HTMLInputElement>(null);
  const [rel, setRel] = useState<"depends_on" | "used_by">("depends_on");
  const [target, setTarget] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const run = async (fn: () => Promise<void>, fail: string) => {
    setBusy(true);
    try { await fn(); props.onChanged(); } catch (e) { toast(e instanceof ApiError ? e.message : fail, "bad"); } finally { setBusy(false); }
  };
  const save = (relation: string, t: string, n?: string) => run(() => api("/api/host-links", { method: "POST", json: { host, relation, target: t, note: n || undefined } }).then(() => undefined), "Couldn't save the dependency");
  const remove = (l: ContextLine) => run(() => api("/api/host-links", { method: "DELETE", json: { host, relation: l.rel, target: l.target } }).then(() => undefined), "Couldn't remove it");
  const add = async () => { if (!target.trim()) return; await save(rel, target, note); setTarget(""); setNote(""); };
  const importCsv = (f: File) => run(async () => {
    const r = await api<{ added: number; skipped: number; errors: string[] }>("/api/host-links/import", { method: "POST", body: await f.text() });
    toast(`${r.added} dependenc${r.added === 1 ? "y" : "ies"} imported${r.skipped ? `, ${r.skipped} skipped (${r.errors[0] ?? "bad rows"})` : ""}`, r.added ? "good" : undefined);
  }, "Couldn't import the file");
  const sync = () => run(async () => {
    const r = await api<{ links?: number; links_error?: string }>("/api/cmdb/sync", { method: "POST" });
    toast(r.links_error ? `Owners synced. Relationships: ${r.links_error}` : `ServiceNow synced: ${r.links ?? 0} relationship${r.links === 1 ? "" : "s"}`, r.links_error ? undefined : "good");
  }, "Couldn't sync ServiceNow");
  const confirm = (l: ContextLine, up: boolean) => save(up ? "depends_on" : "used_by", (up ? l.target : l.host) ?? "", "Confirmed from the page's web references");
  const list = (lines: ContextLine[], up: boolean, empty: string) => (
    <ul className="ctx-list">
      {lines.map((l) => (
        <Line on={host} key={`${l.kind}${l.label}${l.rel ?? ""}`} l={l} onEntity={props.onEntity}
          confirm={l.kind === "web" && (up ? l.target : l.host) ? () => confirm(l, up) : undefined}
          remove={l.kind === "declared" ? () => remove(l) : undefined} />
      ))}
      {!lines.length && <li className="muted small">{empty}</li>}
    </ul>
  );
  return (
    <section className="ctx" aria-label={linksOnly ? "What it links to" : "What this asset is and what it links to"}>
      {!linksOnly && <>
      <h3 className="ctx-h">What this asset is</h3>
      <p className="mt-0">{ctx.summary}</p>
      {ctx.facts.length > 0 && <dl className="ctx-facts">{ctx.facts.map((f) => <div key={f.label}><dt>{f.label}</dt><dd className="mono">{f.value}</dd></div>)}</dl>}
      </>}
      <h3 className="ctx-h">What it links to</h3>
      <p className="ctx-legend muted small">
        {(Object.keys(TAG) as ContextLine["kind"][]).map((k) => <span key={k}><span className={`ctx-tag ctx-${k}`}>{TAG[k].text}</span> {TAG[k].title.toLowerCase()}</span>)}
      </p>
      <div className="ctx-cols">
        <div><h4>Upstream: what it relies on</h4>{list(ctx.upstream, true, "Nothing recorded.")}</div>
        <div><h4>Downstream: what relies on it or shares its fate</h4>{list(ctx.downstream, false, "Nothing recorded.")}</div>
      </div>
      {!ctx.web_checked && <p className="muted small">Web references weren't collected for this scan (the technology stage didn't finish), so none are shown.</p>}
      <p className="muted small ctx-note">The scan sees DNS, hosting, certificates and shared servers from outside. It can't see which application calls which, so only declared lines are confirmed dependencies.</p>
      <div className="ctx-declare">
        <h4>Declared dependencies</h4>
        <div className="ctx-add">
          <select className="wf-input" value={rel} onChange={(e) => setRel(e.target.value as "depends_on" | "used_by")} aria-label="Relation">
            <option value="depends_on">Depends on</option>
            <option value="used_by">Used by</option>
          </select>
          <input className="wf-input" value={target} maxLength={200} placeholder="Host, service or system name" aria-label="Dependency name"
            onChange={(e) => setTarget(e.target.value)} onKeyDown={(e) => e.key === "Enter" && add()} />
          <input className="wf-input" value={note} maxLength={300} placeholder="Note (optional)" aria-label="Note" onChange={(e) => setNote(e.target.value)} onKeyDown={(e) => e.key === "Enter" && add()} />
          <Button small disabled={busy || !target.trim()} onClick={add}>Add</Button>
        </div>
        <div className="ctx-import">
          <span title="Read relationships from ServiceNow (read-only); owners and criticality sync at the same time"><Button small kind="ghost" disabled={busy} onClick={sync}>Sync from ServiceNow</Button></span>
          <span title="CSV columns: host, relation, target, note"><Button small kind="ghost" disabled={busy} onClick={() => file.current?.click()}>Import CSV</Button></span>
          <input ref={file} type="file" accept=".csv,.txt,text/csv" hidden onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) importCsv(f); }} />
        </div>
      </div>
    </section>
  );
}
