// The finding page's answers in the order an analyst asks them: is it real here, how bad is it, how would it be used. Each piece takes
// facts the server already sent (the finding, its CVE facts, its kill chains, the lead host's brief); the urgency gate and the action
// list are worked out in findingFacts.ts. The one thing written from here is a person's verdict on the finding (verified, or not affected).
import { ReactNode, useRef, useState } from "react";
import { ApiError, Brief, FindingDetail, MitreLink, WorkRow } from "../../api";
import { Button, Chip, useToast } from "../../components/ui";
import { exploitRefsText, headerCommand, HostAction, Light, nvdStatusText, ssvcText, Tone, UrgencyGate } from "../../findingFacts";
import { slaText, WORK_STAGES } from "../../transforms";
import { DismissForm, FpReasonText, saveFindings } from "./DismissForm";
import { KillChainRef } from "./EntityDrawer";
import { RiskChip } from "./shared";
import { ticketLabel } from "./TicketPanel";

/** One numbered question: the question, its answer in a line, then the detail. */
export function Question(props: { n: number; label: string; answer: ReactNode; tone?: Tone; children?: ReactNode }) {
  return (
    <section className="fq" aria-label={props.label}>
      <span className="fq-n" aria-hidden="true">{props.n}</span>
      <div className="fq-body">
        <h3 className="fq-k">{props.label}</h3>
        <div className={`fq-ans${props.tone ? ` fq-${props.tone}` : ""}`}>{props.answer}</div>
        {props.children}
      </div>
    </section>
  );
}

const LADDER = [
  { id: "unconfirmed", label: "Unconfirmed", sub: "product seen, version not read" },
  { id: "probable", label: "Probable", sub: "version fingerprinted" },
  { id: "confirmed", label: "Confirmed", sub: "version in the affected range" },
] as const;

/** Question 1: is the finding real on this environment? The version ladder, what the scan saw, how to check it by hand, and `children`: the person's verdict. */
export function RealCheck(props: { d: FindingDetail; host: string | null; asset: Brief["asset"] | null; gate: UrgencyGate; children?: ReactNode }) {
  const { d, gate, asset, host } = props;
  const toast = useToast();
  const conf = d.version_confidence;
  const rung = d.status === "verified" ? 2 : conf ? LADDER.findIndex((l) => l.id === conf) : -1;
  const fact = d.cve_facts?.[0];
  const cmd = headerCommand(d.title, asset, host);
  const answer = gate.real.tone === "good" ? gate.real.label : gate.real.tone === "muted" ? gate.real.label : `Likely, ${gate.real.label.toLowerCase()}`;
  return (
    <Question n={1} label="Is it real here?" answer={<>{answer} <span className="muted small fq-sub">{gate.real.detail}</span></>} tone={gate.real.tone}>
      {conf && d.status !== "false_positive" && (
        <ol className="fv-ladder" aria-label="How well the version is known">
          {LADDER.map((l, i) => (
            <li key={l.id} className={i === rung ? "cur" : i < rung ? "past" : ""} aria-current={i === rung ? "step" : undefined}>
              <b>{l.label}</b><span className="small">{l.sub}</span>
            </li>
          ))}
        </ol>
      )}
      <dl className="fv-kv small">
        <dt>What the scan saw</dt><dd>{d.evidence?.observed || d.raw.evidence || d.title}</dd>
        {fact && fact.affected.length > 0 && <><dt>Affected versions</dt><dd>{fact.affected.map((a) => `${a.product ? `${a.product} ` : ""}${a.range}`).join("; ")}{fact.affected_by === "vendor" && <span className="muted"> (from the vendor, not checked by NVD)</span>}</dd></>}
        {fact && fact.fixed_in.length > 0 && <><dt>Fixed in</dt><dd>{fact.fixed_in.join(", ")}</dd></>}
        <dt>Reachable</dt><dd>{gate.reachable.label}{gate.reachable.detail ? `, ${gate.reachable.detail}` : ""}</dd>
      </dl>
      {conf && conf !== "confirmed" && d.status === "observation" && (
        <div className="fv-confirm small">
          <b>Confirm it yourself.</b> Read the product's version from the host (a response header, a file's header comment or an admin page) and compare it with the affected versions. That alone can't settle it: an old version can already carry a backported fix, and a header without a version proves nothing, so check the installed package.
          {cmd && " The scan follows redirects and this command doesn't, so if the answer is a redirect, the version may have come from the page it points to."}
          {cmd && (
            <div className="fv-cmd"><code className="mono">{cmd}</code>
              <Button small kind="ghost" onClick={() => navigator.clipboard?.writeText(cmd).then(() => toast("Copied", "good"))}>Copy</Button></div>
          )}
        </div>
      )}
      {props.children}
    </Question>
  );
}

/** The person's verdict, under question 1. With "Try the new Work screens" on, DecisionPanel takes its place. */
export function Verdict(props: { d: FindingDetail; scanId: string; onChanged: () => void; onOpen: (id: number) => void }) {
  const { d } = props;
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [asking, setAsking] = useState(false);
  const verdict = useRef<HTMLDivElement>(null);
  const self = d.members.find((m) => m.id === d.id);
  const alone = self?.top_priority ? d.members.length - 1 : 0;      // a top-priority finding is decided without the rest of its issue
  const ids = [...new Set([d.id, ...d.members.map((m) => m.id)])];
  const set = async (status: string) => {
    setBusy(true);
    try {
      await saveFindings(props.scanId, { ids, status });
      toast(status === "verified" ? "Marked verified" : "Reopened", "good");
      setAsking(false);
      props.onChanged();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't save", "bad");
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <div ref={verdict} tabIndex={-1}>
      {d.status === "verified" || d.status === "false_positive" ? (
        <p className="small fv-verdict">Marked <b>{d.status === "verified" ? "verified" : "not affected"}</b> by a person, for every host of this finding.{" "}
          <Button small kind="ghost" disabled={busy} onClick={() => set("observation")}>Reopen</Button>
          {d.status === "false_positive" && <span><b>Reason:</b> <FpReasonText scanId={props.scanId} reason={d.status_reason} />{d.note && <> · {d.note}</>}</span>}</p>
      ) : d.status === "observation" ? (
        <div className="fv-verdict small">
          <span className="muted">Your call, for every host of this finding</span>
          <Button small disabled={busy} onClick={() => set("verified")}>Real here, mark verified</Button>
          <Button small kind="ghost" disabled={busy} onClick={() => setAsking(true)}>Not affected…</Button>
        </div>
      ) : null}
      </div>
      {asking && (
        <DismissForm scanId={props.scanId} items={self?.top_priority ? [self] : d.members} after={verdict} onOpen={props.onOpen}
          onClose={(saved) => { setAsking(false); if (saved) props.onChanged(); }}>
          {alone > 0 && <p className="m-0">This covers only this finding. The other {alone} in the issue stay{alone === 1 ? "s" : ""} as {alone === 1 ? "it is" : "they are"}.</p>}
        </DismissForm>
      )}
    </>
  );
}

const LIGHTS: { key: keyof Pick<UrgencyGate, "real" | "reachable" | "exploited" | "valuable">; label: string }[] = [
  { key: "real", label: "Real" }, { key: "reachable", label: "Reachable" }, { key: "exploited", label: "Exploited" }, { key: "valuable", label: "Valuable" },
];

/** The side card: the verdict and the four lights behind it, where the lead host stands (stage, SLA, owner, ticket) and your next step. */
export function UrgencyCard(props: { gate: UrgencyGate; lead: WorkRow | null; hosts: number; next: HostAction | null; left: number; onTriage: () => void }) {
  const { gate, lead } = props;
  const stage = WORK_STAGES.find((s) => s.id === lead?.stage);
  const sla = lead?.sla;
  const pct = sla ? Math.min(100, Math.round((sla.age_days / Math.max(1, sla.target_days)) * 100)) : 0;
  return (
    <aside className="fv-side" aria-label="Urgency and status">
      <div className={`fv-gate fv-gate-${gate.tone}`}>
        <div className="lab">Urgency</div>
        <div className="fv-verdict-big">{gate.verdict}</div>
        {gate.caveat && <div className="small muted">{gate.caveat}</div>}
        <ul className="fv-lights">
          {LIGHTS.map(({ key, label }) => {
            const l: Light = gate[key];
            return (
              <li key={key}>
                <span className={`light light-${l.tone}`} aria-hidden="true" />
                <span><b>{label}</b> {l.label}<span className="block muted small">{l.detail}</span></span>
              </li>
            );
          })}
        </ul>
      </div>
      {lead && (
        <div className="fv-stat small">
          {props.hosts > 1 && <div className="muted">{lead.host} and {props.hosts - 1} more</div>}
          <div><span className="lab">Stage</span> <b>{stage?.label ?? lead.stage}</b></div>
          {sla && (
            <div>
              <span className="lab">SLA · {lead.priority ?? "no priority"}</span>
              <div className="fv-bar" role="img" aria-label={slaText(sla)}><i className={sla.overdue ? "bad" : ""} style={{ width: `${pct}%` }} /></div>
              <span className={sla.overdue ? "sla-over" : "muted"}>{slaText(sla)} · due {sla.due}</span>
            </div>
          )}
          <div><span className="lab">Owner</span> {[lead.owner, lead.team].filter(Boolean).join(" · ") || <span className="muted">none yet</span>}</div>
          <div><span className="lab">Ticket</span> {lead.ticket ? <><span className="mono">{ticketLabel(lead.ticket)}</span>{lead.ticket_state ? ` · ${lead.ticket_state}` : ""}</> : <Chip tone="warn" size="sm">none</Chip>}</div>
        </div>
      )}
      <div className="fv-next small">
        <div className="lab">{props.next ? "Next step" : "Nothing for you now"}</div>
        <div>{props.next ? props.next.title : "Everything left is with someone else, or waiting."}</div>
        <Button small kind="primary" onClick={props.onTriage}>Open Triage{props.left > 0 ? ` · ${props.left} to do` : ""}</Button>
      </div>
    </aside>
  );
}

/** Question 2: how bad is it. The risk and its reasons, the CVSS, EPSS and KEV figures, and what the caches know about each CVE. */
export function ThreatSummary({ d }: { d: FindingDetail }) {
  const facts = d.cve_facts ?? [];
  const kev = facts.find((f) => f.kev)?.kev ?? null;
  const cvss = d.cvss ?? facts.find((f) => f.cvss != null)?.cvss ?? null;
  const v4 = cvss == null ? facts.find((f) => f.cvss4)?.cvss4 : null;
  // a v4 score is stored only when the CVE has no v3 or v2 score; one the finding didn't store isn't in its risk
  const scored = facts.find((f) => f.cvss === cvss);
  const isV4 = !!v4 || !!scored?.vector?.startsWith("CVSS:4");
  const epss = d.epss_score ?? null;
  const tiles: { k: string; v: string; sub: string; tone?: Tone }[] = [
    { k: isV4 ? "CVSS v4" : "CVSS", v: (cvss ?? v4?.score)?.toFixed(1) ?? "n/a", sub: isV4 && d.cvss == null ? `${(v4 ?? scored)?.severity?.toLowerCase() ?? "base score"}, not in the risk score` : facts.find((f) => f.severity)?.severity?.toLowerCase() ?? "base score" },
    { k: "EPSS", v: epss != null ? `${Math.round(epss * 100)}%` : d.epss ? "scored" : "n/a", sub: "chance of exploitation in 30 days" },
    { k: "CISA KEV", v: d.kev ? "Listed" : "Not listed", sub: kev?.due ? `fix due ${kev.due}` : d.kev ? "known exploited" : "", tone: d.kev ? "bad" : undefined },
    { k: "Version match", v: d.version_confidence ?? "observed", sub: d.version_confidence ? "how well the version is known" : "seen directly" },
  ];
  return (
    <Question n={2} label="How bad is it?" answer={<>{d.risk_band ? <RiskChip score={d.risk} band={d.risk_band} prefix="Risk " /> : null} <span className="muted small fq-sub">{d.risk_reasons.join(" · ")}</span></>} tone={d.risk_band === "critical" || d.risk_band === "high" ? "bad" : d.risk_band === "medium" ? "warn" : undefined}>
      <div className="fv-tiles">
        {tiles.map((t) => (
          <div key={t.k} className={`fv-tile${t.tone ? ` fv-tile-${t.tone}` : ""}`}><span className="lab">{t.k}</span><b>{t.v}</b><span className="small muted">{t.sub}</span></div>
        ))}
      </div>
      {facts.map((f) => (
        <div key={f.cve} className="fv-cve">
          <div className="inline wrap"><b className="mono">{f.cve}</b>{f.severity && <Chip size="sm">{f.severity.toLowerCase()}</Chip>}{f.cwes.map((c) => <Chip key={c} size="sm">{c}</Chip>)}{f.kev?.ransomware && <Chip tone="bad" size="sm">used in ransomware</Chip>}{!!f.exploits && <Chip tone="warn" size="sm">{exploitRefsText(f.exploits)}</Chip>}</div>
          {f.kev?.name && <div className="small">{f.kev.name}</div>}
          {f.summary && <p className="muted small">{f.summary}</p>}
          {nvdStatusText(f.status) && <p className="muted small">{nvdStatusText(f.status)}</p>}
          {ssvcText(f.ssvc) && <div className="small"><span className="lab">CISA assessment</span> {ssvcText(f.ssvc)}</div>}
          {!!f.links?.length && <div className="small"><span className="lab">Fix links</span> {f.links.map((l, i) => (
            <span key={l.url}>{i > 0 && " · "}<a href={l.url} target="_blank" rel="noreferrer" title={l.url}>{l.kind} ({l.url.split("/")[2]})</a></span>))}</div>}
          {f.kev?.action && <div className="small"><span className="lab">CISA requires</span> {f.kev.action}{f.kev.added ? ` (added ${f.kev.added})` : ""}</div>}
        </div>
      ))}
      {d.cves.length > 0 && facts.length === 0 && <p className="muted small">The scan did not cache NVD or KEV details for {d.cves.length === 1 ? "this CVE" : "these CVEs"}, so only the scores above are known.</p>}
    </Question>
  );
}

const TACTIC_ORDER = ["TA0043", "TA0042", "TA0001", "TA0002", "TA0005", "TA0006", "TA0008", "TA0009", "TA0011", "TA0010", "TA0040"];
const LIKELIHOOD_RANK: Record<string, number> = { observed: 3, plausible: 2, theoretical: 1 };
interface TechRow { link: MitreLink; meaning: string; likelihood: string; here: boolean }

/** One row per ATT&CK technique across the finding's kill chains: its strongest likelihood, and what the step does when it is this finding's own. */
export function techniqueRows(paths: KillChainRef[]): TechRow[] {
  const rows = new Map<string, TechRow>();
  for (const p of paths) {
    const add = (link: MitreLink, meaning: string, here: boolean) => {
      const cur = rows.get(link.id);
      if (!cur) { rows.set(link.id, { link, meaning, likelihood: p.likelihood, here }); return; }
      if ((LIKELIHOOD_RANK[p.likelihood] ?? 0) > (LIKELIHOOD_RANK[cur.likelihood] ?? 0)) cur.likelihood = p.likelihood;
      if ((here && meaning) || !cur.meaning) cur.meaning = meaning || cur.meaning;
      cur.here = cur.here || here;
    };
    if (p.steps?.length) for (const s of p.steps) for (const m of s.mitre) add(m, s.description, s.here);
    else for (const m of p.mitre_links ?? []) add(m, "", false);
  }
  const at = (r: TechRow) => { const i = TACTIC_ORDER.indexOf(r.link.tactic_id ?? ""); return i < 0 ? 99 : i; };
  return [...rows.values()].sort((a, b) => at(a) - at(b) || a.link.id.localeCompare(b.link.id));
}

/** Question 3: how would an attacker use it. The ATT&CK techniques with their names, tactics and whether the path is observed or only modelled. */
export function Techniques({ paths }: { paths: KillChainRef[] | null }) {
  if (paths === null) return <Question n={3} label="How would an attacker use it?" answer={<span className="muted">Loading…</span>} />;
  const rows = techniqueRows(paths);
  const here = rows.find((r) => r.here);
  return (
    <Question n={3} label="How would an attacker use it?"
      answer={rows.length === 0 ? <span className="muted">It is not part of a modelled attack path</span>
        : <>{here ? `${here.link.tactic ?? "A step"}${here.link.name ? `: ${here.link.name}` : ""}` : "As one step in an attack path"} <span className="muted small fq-sub">{rows.length} technique{rows.length === 1 ? "" : "s"} across {paths.length} path{paths.length === 1 ? "" : "s"}</span></>}>
      {rows.length > 0 && (
        <table className="table compact stack-sm fv-tech">
          <thead><tr><th>Technique</th><th>Tactic</th><th>What happens</th><th>In the path</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.link.id}>
                <td data-label="Technique"><a className="chip mitre" href={r.link.url} target="_blank" rel="noreferrer" title={`MITRE ATT&CK ${r.link.id}`}>{r.link.id}</a> {r.link.name ?? ""}</td>
                <td data-label="Tactic">{r.link.tactic ?? <span className="muted">unmapped</span>}</td>
                <td data-label="What happens" className="small">{r.meaning || <span className="muted">part of the path</span>}</td>
                <td data-label="In the path"><span className={`chip${r.likelihood === "observed" ? " sev-critical" : ""}`}>{r.likelihood}</span>{r.here && <span className="small muted"> this finding</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Question>
  );
}
