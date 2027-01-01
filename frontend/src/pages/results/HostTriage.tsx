// One host's triage as four steps with the suggestion first in each: is it ours, how critical, who owns it, what to ask of the owner.
// The page shows where the host stands and the next step to take; each step is a set of options the scan suggests (with the
// evidence), then the other choices, then a custom one. The server owns every fact (GET /triage/brief); a choice is saved on
// click through PUT /triage, for this host or, when ticked, for every host of the finding.
import { useState } from "react";
import { createPortal } from "react-dom";
import { api, ApiError, Brief } from "../../api";
import { AiMark, Button, Chip, OutcomeChip, useToast } from "../../components/ui";
import { capabilities } from "../../api";
import { fixPlan, missingIdentity, priorityTone, slaText } from "../../transforms";
import { invalidateScan } from "../../scanData";
import { TicketMarkdown, TicketPanel, ticketLabel } from "./TicketPanel";
import { CRIT_LABEL, NoteBox } from "./shared";

export const DECISION_LABEL: Record<string, string> = {
  ours_unrecorded: "Ours, not in the CMDB", third_party_ours: "Ours, run by a vendor", should_not_exist: "Shouldn't exist (decommission)",
  not_ours: "Not ours (wrong match)", investigating: "Investigating",
};
export const CRITS = ["crown_jewel", "standard", "low"];
export const CRIT_HELP: Record<string, string> = { crown_jewel: "Losing it would hurt the business", standard: "An ordinary system", low: "Little impact if it goes down" };

type State = "done" | "now" | "todo";
function Step(props: { n: number; title: string; state: State; right?: React.ReactNode; children?: React.ReactNode }) {
  return (
    <section id={`step-${props.n}`} className={`wk-step wk-${props.state}`} aria-label={`Step ${props.n}: ${props.title}`}>
      <div className="wk-step-head">
        <span className={`tag ${props.state === "done" ? "tag-good" : props.state === "now" ? "tag-info" : "tag-muted"}`}>{props.state === "done" ? `${props.n} done` : props.state === "now" ? `${props.n} now` : String(props.n)}</span>
        <b>{props.title}</b>
        {props.right && <span className="wk-right small">{props.right}</span>}
      </div>
      {props.children}
    </section>
  );
}

/** One selectable answer: the radio, its label, the reason it is suggested and where the evidence comes from. */
export function Option(props: { name: string; label: string; on: boolean; suggested?: boolean; help?: string; reasons?: string[]; onPick: () => void }) {
  return (
    <label className={`opt${props.on ? " opt-on" : ""}${props.suggested ? " opt-sug" : ""}`}>
      <input type="radio" name={props.name} checked={props.on} onChange={props.onPick} />
      <span>
        <b>{props.label}</b>{props.suggested && <> <Chip tone="info" size="sm">suggested</Chip></>}
        {props.help && <span className="muted small"> · {props.help}</span>}
        {props.reasons?.map((r) => <span key={r} className="opt-why small">Scan evidence: {r}</span>)}
      </span>
    </label>
  );
}

export function HostTriage(props: { b: Brief; scanId: string; retry: () => void; allHosts?: string[] }) {
  const { b, scanId } = props;
  const w = b.work;
  const sug = b.suggestions;
  const toast = useToast();
  const [all, setAll] = useState(false);
  const [owner, setOwner] = useState(b.triage.owner ?? "");
  const [team, setTeam] = useState(b.triage.team ?? "");
  const [extra, setExtra] = useState("");
  const [ai, setAi] = useState<{ busy: boolean; text: string | null; err: string | null }>({ busy: false, text: null, err: null });
  const [copied, setCopied] = useState(false);
  const [ticketOpen, setTicketOpen] = useState(false);
  const many = (props.allHosts?.length ?? 0) > 1;
  const hosts = all && many ? props.allHosts! : [b.host];
  if (!w) return null;
  const save = async (body: Record<string, unknown>) => {
    try {
      await api(`/api/scans/${scanId}/triage`, { method: "PUT", json: { hosts, ...body } });
      invalidateScan(scanId);
      props.retry();
    } catch (e) { toast(e instanceof ApiError ? e.message : "Couldn't save", "bad"); }
  };
  const toCmdb = async () => {
    try {
      await api(`/api/scans/${scanId}/triage/cmdb`, { method: "POST", json: { hosts } });
      toast(`${hosts.length > 1 ? `${hosts.length} hosts` : b.host} added to the CMDB`, "good");
      invalidateScan(scanId);
      props.retry();
    } catch (e) { toast(e instanceof ApiError ? e.message : "Couldn't add", "bad"); }
  };
  const missing = missingIdentity({ decision: b.triage.decision, in_cmdb: b.asset?.in_cmdb, owner: b.triage.owner, criticality: b.triage.criticality });
  const asset = b.asset;
  const identified = !!b.triage.decision || !!asset?.in_cmdb;
  const hasCrit = !!b.triage.criticality;
  const hasOwner = !!(b.triage.owner || b.triage.team);
  const next = !identified ? 1 : !hasCrit ? 2 : !hasOwner ? 3 : 4;
  const stateOf = (n: number, done: boolean): State => (done ? "done" : n === next ? "now" : "todo");
  const nextText = [
    "", "Say whether this host is yours.", "Set how critical it is, so it ranks properly.",
    "Name who owns it, so the ticket goes to the right person.",
    w.stage === "waiting" ? "Waiting on the owner. Chase it when the due date passes." : "Pick the actions and send them to the owner.",
  ][next];
  const kev = b.issues.filter((i) => i.kev).length;
  const actNow = b.issues.filter((i) => i.exploit === "act_now").length;
  const epss = Math.max(0, ...b.issues.map((i) => i.epss ?? 0));
  const plan = fixPlan(b.issues);
  const why = [...new Set([...w.why, ...b.risk.reasons, ...(b.issues[0]?.risk_reasons ?? [])])];
  const cmdb = sug.cmdb;
  const fromCmdb = (v: string | null, c: string | null | undefined) => !!v && !!c && v === c;
  // the owner's actions: a tick saves which suggested fixes are off and which of the person's own are added
  const lines = w.actions.map((a) => ({ ...a, fixed: !a.custom && a.closes.length === 0, same: plan.find((p) => p.fix === a.text)?.hosts }));
  const saveActions = (next: typeof lines) => save({
    actions: { off: next.filter((a) => !a.custom && !a.fixed && !a.on).map((a) => a.text), extra: next.filter((a) => a.custom).map((a) => a.text) },
  });
  const tick = (text: string) => saveActions(lines.map((a) => (a.text === text ? { ...a, on: !a.on } : a)));
  const addExtra = async () => {
    const t = extra.trim();
    if (!t || lines.some((a) => a.text === t)) return;
    await saveActions([...lines, { text: t, closes: [], on: true, custom: true, fixed: false, same: undefined }]);
    setExtra("");
  };
  const removeExtra = (text: string) => saveActions(lines.filter((a) => a.text !== text));
  const message = [
    `${b.host}: ${w.priority ?? "no"} priority${w.sla ? `, due ${w.sla.due}` : ""}`,
    `Why: ${w.why.join("; ")}`,
    `Risk ${b.risk.score}/100 (${b.risk.band})${kev ? `; ${kev} known-exploited` : ""}${w.crown_links.length ? `; connected to ${w.crown_links.join(", ")}` : ""}`,
    "", "What we need from you:", ...lines.filter((a) => a.on).map((a, i) => `${i + 1}. ${a.text}`),
  ].join("\n");
  const copy = () => { navigator.clipboard?.writeText(message).then(() => { setCopied(true); setTimeout(() => setCopied(false), 2000); }, () => undefined); };
  const suggest = async () => {
    setAi({ busy: true, text: null, err: null });
    try {
      const r = await api<{ content: string }>(`/api/scans/${scanId}/triage/ticket-ai`, { method: "POST", json: { host: b.host } });
      setAi({ busy: false, text: r.content, err: null });
    } catch (e) { setAi({ busy: false, text: null, err: e instanceof ApiError ? e.message : "The model couldn't suggest steps" }); }
  };
  const decisions = Object.entries(DECISION_LABEL);
  const sd = sug.decision;
  const sc = sug.criticality;
  const critNow = b.triage.criticality ?? "standard";
  const riskIf = (c: string) => sug.risk_if[c];
  const goto = (n: number) => document.getElementById(`step-${n}`)?.scrollIntoView({ behavior: "smooth", block: "start" });
  return (
    <div className="host-triage">
      <div className="ht-status" aria-label="Where this host stands">
        {w.priority && <span className={`tag tag-${priorityTone(w.priority)} tag-strong brief-pri`} title={w.why.join(" · ")}>{w.priority}</span>}
        <span className={`brief-score band-${b.risk.band}`} title="Risk score, 0 to 100">{b.risk.score}<small>/100 · {b.risk.band}</small></span>
        {w.sla && <span className={`small ${w.sla.overdue ? "sla-over" : "muted"}`}>Due {w.sla.due} · {slaText(w.sla)}</span>}
        <span className="muted small">{[b.triage.owner, b.triage.team].filter(Boolean).join(" · ") || "No owner yet"}</span>
        {b.ticket?.url ? <Chip tone={b.ticket.state === "closed" ? "good" : "warn"}>{ticketLabel(b.ticket.url)}{b.ticket.state ? ` · ${b.ticket.state}` : ""}</Chip> : <span className="muted small">No ticket</span>}
        <OutcomeChip outcome={w.outcome} />
      </div>
      {w.stage === "closed" ? (
        <p className="muted small" role="note">Marked not ours, so it is out of the queue. Pick another answer in step 1 to reopen it.</p>
      ) : (
        <div className="ht-next" role="note">
          <span className="lab">Next recommended step</span>
          <b>{next}. {nextText}</b>
          <button type="button" className="linklike small" onClick={() => goto(next)}>Go to step {next}</button>
        </div>
      )}
      {many && (
        <label className="ht-all small">
          <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> Apply my choices to all {props.allHosts!.length} hosts of this finding
        </label>
      )}
      <div className="wk-steps">
        <Step n={1} title="Is it ours?" state={stateOf(1, identified)} right={b.triage.decision ? DECISION_LABEL[b.triage.decision] ?? b.triage.decision : asset?.in_cmdb ? "In your CMDB" : "Needs an answer"}>
          {asset && <p className="muted small mt-0">{[asset.ips[0] ? `Resolves to ${asset.ips[0]}` : null, asset.is_live ? `live${asset.http_status ? ` (${asset.http_status})` : ""}` : "not live", asset.ports.length ? `${asset.ports.length} open port${asset.ports.length === 1 ? "" : "s"}` : null, asset.in_cmdb ? "in your CMDB" : "not in your CMDB"].filter(Boolean).join(" · ")}</p>}
          <div className="opts" role="radiogroup" aria-label="Is this host yours?">
            {sd && <Option name={`d-${b.host}`} label={DECISION_LABEL[sd.decision] ?? sd.decision} suggested on={b.triage.decision === sd.decision} help={`${sd.confidence} confidence`} reasons={sd.reasons} onPick={() => save({ decision: sd.decision })} />}
            {decisions.filter(([k]) => k !== sd?.decision).map(([k, v]) => <Option key={k} name={`d-${b.host}`} label={v} on={b.triage.decision === k} onPick={() => save({ decision: k })} />)}
          </div>
          <div className="ht-row">
            <NoteBox initial={b.triage.note ?? ""} placeholder="Add a note (why, who told you, what you checked)" onSave={(n) => save({ note: n })} />
            {!asset?.in_cmdb && <Button small kind="ghost" onClick={toCmdb}>Add to CMDB</Button>}
          </div>
        </Step>
        <Step n={2} title="How critical is it?" state={stateOf(2, hasCrit)} right={hasCrit ? CRIT_LABEL[critNow] : "Counts as standard"}>
          <div className="opts" role="radiogroup" aria-label="Criticality">
            {sc && <Option name={`c-${b.host}`} label={CRIT_LABEL[sc.value] ?? sc.value} suggested on={b.triage.criticality === sc.value} help={riskIf(sc.value) != null ? `risk ${riskIf(critNow)} now → ${riskIf(sc.value)}` : undefined} reasons={sc.reasons} onPick={() => save({ criticality: sc.value })} />}
            {CRITS.filter((c) => c !== sc?.value).map((c) => <Option key={c} name={`c-${b.host}`} label={CRIT_LABEL[c]} on={b.triage.criticality === c} help={[CRIT_HELP[c], riskIf(c) != null && c !== critNow ? `risk ${riskIf(c)}` : ""].filter(Boolean).join(" · ")} onPick={() => save({ criticality: c })} />)}
          </div>
          {fromCmdb(b.triage.criticality, cmdb?.criticality) && <p className="muted small mb-0">Set from your CMDB.</p>}
        </Step>
        <Step n={3} title="Who owns it?" state={stateOf(3, hasOwner)} right={[b.triage.owner, b.triage.team].filter(Boolean).join(" · ") || "No owner yet"}>
          <div className="opts">
            {sug.owners.map((s) => {
              const on = (s.owner ?? null) === (b.triage.owner ?? null) && (s.team ?? null) === (b.triage.team ?? null);
              return <Option key={`${s.owner}${s.team}`} name={`o-${b.host}`} label={[s.owner, s.team].filter(Boolean).join(" · ")} suggested on={on} reasons={[s.why]} onPick={() => save({ ...(s.owner ? { owner: s.owner } : {}), ...(s.team ? { team: s.team } : {}) })} />;
            })}
            {!sug.owners.length && <p className="muted small mt-0">No suggestion: no other host on this server or domain has an owner yet.</p>}
          </div>
          <div className="ht-row">
            <input className="wf-input" value={owner} maxLength={200} placeholder="Owner (a person)" aria-label="Owner" onChange={(e) => setOwner(e.target.value)} />
            <input className="wf-input" value={team} maxLength={200} placeholder="Team" aria-label="Team" onChange={(e) => setTeam(e.target.value)} />
            <Button small disabled={(owner === (b.triage.owner ?? "") && team === (b.triage.team ?? "")) || (!owner && !team)} onClick={() => save({ owner, team })}>Save owner</Button>
          </div>
          {(fromCmdb(b.triage.owner, cmdb?.owner) || fromCmdb(b.triage.team, cmdb?.team)) && <p className="muted small mb-0">From your CMDB.</p>}
        </Step>
        <Step n={4} title={w.stage === "waiting" ? "Waiting on the owner" : "Escalate to the owner"} state={w.stage === "waiting" ? "done" : stateOf(4, false)}
          right={w.sla ? <span className={w.sla.overdue ? "sla-over" : ""}>Due {w.sla.due} · {slaText(w.sla)}</span> : null}>
          <div className="wk-kv">
            <div><span className="lab">Risk</span><b>{b.risk.score} · {b.risk.band}</b></div>
            <div><span className="lab">Exploitability</span><b>{kev ? "Known exploited" : actNow ? "Act now" : "None known"}</b>{epss >= 0.1 && <span className="muted small"> EPSS {(epss * 100).toFixed(0)}%</span>}</div>
            <div><span className="lab">Criticality</span><b>{CRIT_LABEL[critNow]}</b>{w.crown_links.length > 0 && <span className="muted small"> next to {w.crown_links[0]}{w.crown_links.length > 1 ? ` +${w.crown_links.length - 1}` : ""}</span>}</div>
            <div><span className="lab">Exposure</span><b>{asset?.is_live ? "Internet-facing" : "Not live"}</b></div>
          </div>
          <div className="chips wk-why">{why.map((r) => <Chip key={r}>{r}</Chip>)}</div>
          {b.kill_chain.length > 0 && <p className="small"><span className="lab">Kill chain</span> {b.kill_chain.map((t) => t.name).join(" → ")}{w.crown_links.length > 0 ? `, reaching ${w.crown_links.join(", ")} (crown jewel)` : ""}</p>}
          <div className="wk-actions">
            <span className="lab">Actions expected from the owner · untick any you don't want to ask for</span>
            <ul className="ht-acts small">
              {lines.map((a) => (
                <li key={a.text}>
                  <label>
                    <input type="checkbox" checked={a.on} disabled={a.fixed} onChange={() => tick(a.text)} />
                    <span>{a.text}{a.custom && <> <Chip size="sm">added</Chip> <button type="button" className="linklike small" onClick={() => removeExtra(a.text)} aria-label={`Remove: ${a.text}`}>×</button></>}
                      {a.closes.length > 0 && <span className="muted block">Closes: {a.closes.slice(0, 3).join(", ")}{a.closes.length > 3 ? ` and ${a.closes.length - 3} more` : ""}{a.same ? ` · the same fix applies on ${a.same} other host${a.same === 1 ? "" : "s"}` : ""}</span>}
                    </span>
                  </label>
                </li>
              ))}
            </ul>
            <div className="ht-row">
              <input className="wf-input" value={extra} maxLength={500} placeholder="Add your own action" aria-label="Add your own action" onChange={(e) => setExtra(e.target.value)} onKeyDown={(e) => e.key === "Enter" && addExtra()} />
              <Button small disabled={!extra.trim()} onClick={addExtra}>Add</Button>
            </div>
          </div>
          <div className="brief-ai">
            <Button small onClick={copy}>{copied ? "Copied" : "Copy as message"}</Button>{" "}
            <Button small kind={b.ticket?.url ? "secondary" : "primary"} onClick={() => setTicketOpen(true)}>{b.ticket?.url ? `Manage ticket ${ticketLabel(b.ticket.url)}` : "+ Create ticket"}</Button>{" "}
            <span title={capabilities().generate ? "Ask your local model for concrete steps (advisory)" : "Not available in the demo"}>
              <Button small disabled={!capabilities().generate || ai.busy} onClick={suggest}>{ai.busy ? "Thinking…" : "Suggest steps with AI"}</Button>
            </span>
            {ai.err && <span className="muted small" role="alert"> {ai.err}</span>}
          </div>
          {ai.text && <div className="brief-ai-out"><AiMark advisory /><TicketMarkdown md={ai.text} /></div>}
        </Step>
      </div>
      {missing.length === 0 && next === 4 && w.stage !== "waiting" && <p className="muted small">Everything needed to escalate is set.</p>}
      {ticketOpen && createPortal(   // to the body: the brief's drawer slides in, and a transformed parent would trap a fixed panel
        <TicketPanel scanId={scanId} host={b.host} ticket={b.ticket?.url ?? null} ticketLabel={b.ticket?.url ? ticketLabel(b.ticket.url) : ""}
          ticketState={b.ticket?.state} onCreated={() => { invalidateScan(scanId); props.retry(); }}
          onChanged={() => { invalidateScan(scanId); props.retry(); }} onClose={() => setTicketOpen(false)} />, document.body)}
    </div>
  );
}
