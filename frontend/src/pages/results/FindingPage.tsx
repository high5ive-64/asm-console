// A finding on its own page (Work): the Detail tab holds everything needed to fix it, the Triage tab holds the work
// (lifecycle rail, owner, ticket, SLA, and each host's decision). The drawer, the Findings tab and the page's own links open it.
import { useCallback, useEffect, useMemo, useState } from "react";
import { api, ApiError, NavLink, TriageHost } from "../../api";
import { invalidateScan, useScan } from "../../scanData";
import { Button, Empty, useToast } from "../../components/ui";
import { AffectedHosts, AiFindingExplainer, FindingEvidenceSec, FindingFix, FindingGuidance, FindingHeader, FindingInstances, FindingKillChains, FindingReferences, RemediationSteps, useFindingDetail, useFindingPaths } from "./EntityDrawer";
import { TriageWorkflow } from "./HostWorkflow";
import { EntityKind, OpenEntity, pickTriage } from "./shared";
import { TicketPanel, ticketLabel } from "./TicketPanel";
import { FindingWork } from "./WorkState";

/** Each affected host's own decision and work fields: the controls the old Triage tab held, per finding. */
function HostControls({ hosts, scanId }: { hosts: string[]; scanId: string }) {
  const [rows, setRows] = useState<TriageHost[] | null>(null);
  const [decisions, setDecisions] = useState<Record<string, string>>({});
  const [ticketHost, setTicketHost] = useState<string | null>(null);
  const toast = useToast();
  const load = useCallback(
    () => api<{ hosts: TriageHost[]; decisions: Record<string, string> }>(`/api/scans/${scanId}/triage`).then((r) => { setRows(r.hosts); setDecisions(r.decisions); }).catch(() => setRows([])),
    [scanId],
  );
  useEffect(() => { load(); }, [load]);
  const onTicketChange = useCallback(() => { invalidateScan(scanId); load(); }, [scanId, load]);
  if (!rows) return null;
  const mine = hosts.map((h) => rows.find((r) => r.host === h)).filter((h): h is TriageHost => !!h);
  if (!mine.length) return null;
  const save = async (hs: string[], body: { decision?: string | null; note?: string; owner?: string; team?: string; ticket?: string; criticality?: string }) => {
    try {
      await api(`/api/scans/${scanId}/triage`, { method: "PUT", json: { hosts: hs, ...body } });
      invalidateScan(scanId);
      await load();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't save", "bad");
    }
  };
  const toCmdb = async (host: string) => {
    try {
      await api(`/api/scans/${scanId}/triage/cmdb`, { method: "POST", json: { hosts: [host] } });
      toast(`${host} added to the CMDB`, "good");
      invalidateScan(scanId);
      load();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't add", "bad");
    }
  };
  const th = mine.find((h) => h.host === ticketHost);
  const linked = th?.ticket && th.ticket.startsWith("http") ? th.ticket : null;
  return (
    <div className="dsec">
      <h4>Host controls</h4>
      <p className="muted small mt-0">Decide whether each host is yours, set its criticality, owner and team, and link or create its ticket.</p>
      {mine.slice(0, 50).map((h) => (
        <details key={h.host} className="host-ctl" open={mine.length === 1}>
          <summary><span className="mono">{h.host}</span> <span className="muted small">{h.decision ? decisions[h.decision] ?? h.decision : h.in_cmdb ? "In CMDB" : "Needs review"}</span></summary>
          <div className="triage-wf">
            <label className="wf-field">
              <span className="wf-label">Decision</span>
              <select className="wf-input" value={h.decision ?? ""} aria-label={`Decision for ${h.host}`} onChange={(e) => save([h.host], { decision: e.target.value || null })}>
                <option value="">{h.in_cmdb ? "In CMDB" : "Needs review"}</option>
                {Object.entries(decisions).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select>
            </label>
            {!h.in_cmdb && <Button small kind="ghost" onClick={() => toCmdb(h.host)}>Add to CMDB</Button>}
          </div>
          <TriageWorkflow h={h} save={save} openTicket={setTicketHost} scanId={scanId} onTicketChange={onTicketChange} />
        </details>
      ))}
      {ticketHost && (
        <TicketPanel scanId={scanId} host={ticketHost} ticket={linked} ticketLabel={linked ? ticketLabel(linked) : ""} ticketState={th?.ticket_state}
          onCreated={onTicketChange} onChanged={onTicketChange} onClose={() => setTicketHost(null)} />
      )}
    </div>
  );
}

export function FindingPage(props: { scanId: string; initial: Record<string, string | boolean>; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const id = Number(props.initial.id);
  const view = props.initial.view === "triage" ? "triage" : "detail";
  const sibs = useMemo(() => (typeof props.initial.sibs === "string" ? props.initial.sibs.split(",").map(Number).filter(Number.isFinite) : []), [props.initial.sibs]);
  const { d, err } = useFindingDetail(props.scanId, Number.isFinite(id) ? id : null);
  const paths = useFindingPaths(props.scanId, id);
  const triage = useScan<{ hosts: TriageHost[] }, TriageHost[]>(props.scanId, "/triage", pickTriage);
  const crit = useMemo(() => new Map((triage.data ?? []).map((h) => [h.host, h.criticality])), [triage.data]);
  // every link on this page that names a finding stays on the page; the sibling list rides along in the URL
  const open = (fid: number | string, v?: string) =>
    props.go({ tab: "finding", filter: { id: String(fid), ...(v ? { view: v } : {}), ...(sibs.length > 1 ? { sibs: sibs.join(",") } : {}) } });
  const onEntity = (kind: EntityKind, eid: string | number, s?: (string | number)[]) => {
    if (kind !== "finding") return props.onEntity(kind, eid, s);
    props.go({ tab: "finding", filter: { id: String(eid), ...(s && s.length > 1 ? { sibs: s.join(",") } : {}) } });
  };
  if (!Number.isFinite(id)) return <Empty>No finding chosen. Open one from the Findings tab.</Empty>;
  if (err) return <Empty>Couldn't load this finding.</Empty>;
  if (!d) return <Empty>Loading…</Empty>;
  const i = sibs.indexOf(id);
  return (
    <div className="stack finding-page">
      <div className="toolbar" style={{ justifyContent: "space-between" }}>
        <button className="linklike" onClick={() => props.go({ tab: "findings", filter: {} })}>‹ Back to Findings</button>
        {i >= 0 && sibs.length > 1 && (
          <span className="drawer-nav-group">
            <button className="drawer-nav" disabled={i === 0} onClick={() => open(sibs[i - 1], view === "triage" ? "triage" : undefined)} aria-label="Previous finding">↑</button>
            <button className="drawer-nav" disabled={i === sibs.length - 1} onClick={() => open(sibs[i + 1], view === "triage" ? "triage" : undefined)} aria-label="Next finding">↓</button>
            <span className="muted small drawer-pos">{i + 1} / {sibs.length}</span>
          </span>
        )}
      </div>
      <FindingHeader d={d} paths={paths} />
      <nav className="tabs subtabs" role="tablist">
        <button role="tab" aria-selected={view === "detail"} className={view === "detail" ? "tab on" : "tab"} onClick={() => open(id)}>Detail</button>
        <button role="tab" aria-selected={view === "triage"} className={view === "triage" ? "tab on" : "tab"} onClick={() => open(id, "triage")}>Triage</button>
      </nav>
      {view === "detail" ? (
        <>
          <FindingFix d={d} />
          <RemediationSteps key={d.id} d={d} scanId={props.scanId} />
          <div className="fpage-cols">
            <div>
              <FindingGuidance d={d} />
              <AiFindingExplainer scanId={props.scanId} id={d.id} />
              <FindingEvidenceSec d={d} scanId={props.scanId} go={props.go} onEntity={onEntity} />
              <FindingInstances d={d} onEntity={onEntity} />
            </div>
            <div>
              <FindingKillChains paths={paths} onEntity={props.onEntity} />
              {d.hosts.length > 0 && <AffectedHosts d={d} scanId={props.scanId} onEntity={props.onEntity} crit={crit} />}
              <FindingReferences d={d} />
            </div>
          </div>
        </>
      ) : (
        <>
          {d.work?.rows.length ? <FindingWork key={d.id} d={d} scanId={props.scanId} onEntity={props.onEntity} /> : <Empty>No work items for this finding yet.</Empty>}
          <HostControls key={d.id} hosts={d.hosts} scanId={props.scanId} />
        </>
      )}
    </div>
  );
}
