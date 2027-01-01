// A finding on its own page (Work): the Detail tab holds everything needed to fix it, the Triage tab holds the work
// (lifecycle rail, owner, ticket, SLA, and each host's decision). The drawer, the Findings tab and the page's own links open it.
import { Dispatch, SetStateAction, useEffect, useMemo, useRef, useState } from "react";
import { Brief, FindingDetail, NavLink, TriageHost } from "../../api";
import { Decided } from "../../decision";
import { usePrefs } from "../../designs";
import { invalidateScan, refreshScan, useScan } from "../../scanData";
import { Empty, LoadError } from "../../components/ui";
import { briefActions, exploitRefs, nextAction, urgencyGate } from "../../findingFacts";
import { AffectedHosts, AiFindingExplainer, FindingEvidenceSec, FindingFix, FindingGuidance, FindingHeader, FindingHeaderShort, FindingInstances, FindingKillChains, FindingMore, FindingReferences, KillChainRef, RemediationSteps, strongestLikelihood, useFindingDetail, useFindingPaths } from "./EntityDrawer";
import { slaText } from "../../transforms";
import { ActionsRequired } from "./ActionsRequired";
import { AssetContext } from "./AssetContext";
import { DecisionPanel, Draft } from "./DecisionPanel";
import { Question, RealCheck, Techniques, ThreatSummary, UrgencyCard, Verdict } from "./FindingVerdict";
import { HostTriage } from "./HostTriage";
import { HostWindow } from "./HostWindow";
import { EntityKind, OpenEntity, backToList, pickFindings, pickTriage, useCardData } from "./shared";
import { FindingWork } from "./WorkState";

/** What is open and typed in the decision panel, and for which finding. */
export type FindingDraft = Draft & { id: number };

/** The decision panel for this finding and the rest of its issue; a top-priority one is decided alone. When the newest data can't be read
 *  (`behind`: the finding's own), what was last read stays, with one retry for all of it. */
function Decide(props: { d: FindingDetail; scanId: string; last: Decided | null; onLast: (d: Decided | null) => void; draft: FindingDraft | null; onDraft: Dispatch<SetStateAction<FindingDraft | null>>;
  onChanged: () => void; onOpen: (id: number) => void; onHost: (host: string) => void; behind: boolean; onRetry: () => void }) {
  const { d, behind, onRetry, onDraft, ...rest } = props;
  const { data: now, error } = useScan(props.scanId, "/findings", pickFindings);
  const [data, setData] = useState(now);
  if (now && now !== data) setData(now);
  const draft = props.draft?.id === d.id ? props.draft : { id: d.id, choice: null, reason: "", note: "" };
  const clear = () => onDraft((at) => (at?.id === d.id ? null : at));      // a slow save can end on another finding's page, with its own draft
  const panel = {
    ...rest, choice: draft.choice, onChoice: (choice: Draft["choice"]) => (choice ? onDraft({ ...draft, choice }) : clear()), draft, onDraft: (x: Draft) => onDraft({ ...draft, ...x }),
    onHost: (host: string) => { if (draft.note.trim()) onDraft({ ...draft, choice: null }); else clear(); props.onHost(host); },      // what opens is about that host, not this box
  };
  const failed = (error || behind) && <LoadError compact what="the latest of this finding" error={error ?? "no answer"} onRetry={onRetry} />;
  const self = data?.find((f) => f.id === d.id);
  if (failed && !self) return <>{failed}{props.last && <DecisionPanel {...panel} findings={[]} />}</>;
  if (!data || !self) return <Empty>{data ? "This finding isn't in the scan's list, so there is nothing to decide." : "Loading…"}</Empty>;
  const others = d.members.filter((m) => m.id !== d.id).length, alone = self.top_priority !== false;
  return (
    <>
      {failed}
      <DecisionPanel {...panel} findings={alone ? [self] : [self, ...data.filter((f) => f.id !== d.id && d.members.some((m) => m.id === f.id))]}
        note={alone && others > 0 ? `This covers only this finding. The other ${others} in the issue stay${others === 1 ? "s" : ""} as ${others === 1 ? "it is" : "they are"}.` : undefined} />
    </>
  );
}

/** The host being triaged: a chip per affected host, then its four steps and what the asset is and links to. `asked` is the host the
 *  decision panel sent the person here for; `changed` counts the decisions made on this page, each of which moves its facts. */
function HostPanel({ d, hosts, scanId, asked, changed, onEntity, onDetail }: { d: FindingDetail; hosts: string[]; scanId: string; asked?: string; changed: number; onEntity: OpenEntity; onDetail: () => void }) {
  const [picked, setPicked] = useState<string | null>(asked ?? null);
  const host = picked && hosts.includes(picked) ? picked : hosts[0];
  const { data: b, err, retry } = useCardData<Brief>(`/api/scans/${scanId}/triage/brief?host=${encodeURIComponent(host)}`);
  useEffect(() => { if (changed) retry(); }, [changed, retry]);
  const arrive = useRef(!!asked && hosts.includes(asked));
  useEffect(() => {
    const step = b && arrive.current ? document.getElementById("step-1") : null;
    if (!step) return;
    arrive.current = false;
    step.tabIndex = -1;
    step.focus();
  }, [b]);
  const sla = new Map((d.work?.rows ?? []).map((r) => [r.host, r.sla]));
  return (
    <div className="dsec">
      <h4>Host triage</h4>
      {hosts.length > 1 && (
        <div className="chips ht-hosts" role="tablist" aria-label="Affected hosts">
          {hosts.slice(0, 50).map((h) => (
            <button key={h} role="tab" aria-selected={h === host} type="button" className={`chip chip-btn mono${h === host ? " chip-on" : ""}`} onClick={() => setPicked(h)}>
              {h}{sla.get(h) && <span className={`small ${sla.get(h)!.overdue ? "sla-over" : "muted"}`}> · {slaText(sla.get(h))}</span>}
            </button>
          ))}
        </div>
      )}
      {err ? <LoadError what="this host's triage" error={err} onRetry={retry} compact /> : !b ? <Empty>Loading…</Empty> : (
        <>
          <div className="dtitle mono ht-title">{b.host}</div>
          <ActionsRequired actions={briefActions(d, b)} onDetail={onDetail} />
          <HostTriage key={b.host} b={b} scanId={scanId} retry={retry} allHosts={hosts} />
          <AssetContext key={`ctx-${b.host}`} host={b.host} ctx={b.context} onEntity={onEntity} onChanged={() => { invalidateScan(scanId); retry(); }} />
        </>
      )}
    </div>
  );
}

/** The Detail tab: the questions an analyst asks in order (real here, how bad, how used, how to fix) beside a card that says how urgent it is and where it stands. */
function DetailTab(props: {
  d: FindingDetail; scanId: string; paths: KillChainRef[] | null; crit: Map<string, string | null | undefined>;
  go: (l: NavLink) => void; onEntity: OpenEntity; onFinding: OpenEntity; onTriage: () => void; reload: () => void; decides: boolean; changed: number;
}) {
  const { d } = props;
  const lead = d.work?.rows[0] ?? null;
  const host = lead?.host ?? d.hosts[0] ?? "";
  const { data: b, retry } = useCardData<Brief>(`/api/scans/${props.scanId}/triage/brief?host=${encodeURIComponent(host)}`);
  const { changed } = props;
  useEffect(() => { if (changed) retry(); }, [changed, retry]);
  const gate = urgencyGate({
    status: d.status, confidence: d.version_confidence, kev: d.kev, epss: d.epss_score ?? null, exploit: d.exploit, exploitRefs: exploitRefs(d),
    likelihood: strongestLikelihood(props.paths ?? []), band: d.risk_band, asset: b?.asset ?? null,
    criticality: b?.triage.criticality, crown: b?.work?.crown_links ?? [],
  });
  const acts = b ? briefActions(d, b) : [];
  const fixLine = d.guidance.fix.split(/(?<=\.)\s/)[0];
  return (
    <div className="fpage-cols">
      <div>
        <RealCheck d={d} host={host || null} asset={b?.asset ?? null} gate={gate}>
          {!props.decides && <Verdict d={d} scanId={props.scanId} onChanged={props.reload} onOpen={(id) => props.onFinding("finding", id)} />}
        </RealCheck>
        <ThreatSummary d={d} />
        <Techniques paths={props.paths} />
        <Question n={4} label="How do I fix it?" answer={fixLine}>
          <FindingFix d={d} />
          <RemediationSteps key={d.id} d={d} scanId={props.scanId} />
        </Question>
        <FindingGuidance d={d} />
        <AiFindingExplainer scanId={props.scanId} id={d.id} />
        <FindingEvidenceSec d={d} scanId={props.scanId} go={props.go} onEntity={props.onFinding} />
        <FindingInstances d={d} onEntity={props.onFinding} />
      </div>
      <div>
        <UrgencyCard gate={gate} lead={lead} hosts={d.hosts.length} next={nextAction(acts)} left={acts.filter((a) => a.state === "now" && a.who === "you").length} onTriage={props.onTriage} />
        <FindingKillChains paths={props.paths} onEntity={props.onEntity} />
        {d.hosts.length > 0 && <AffectedHosts d={d} scanId={props.scanId} onEntity={props.onEntity} crit={props.crit} />}
        <FindingReferences d={d} />
      </div>
    </div>
  );
}

/** `last` is the last decision made in this visit, and `draft` the one being made. Results keeps both, as every link remounts this page. */
export function FindingPage(props: { scanId: string; initial: Record<string, string | boolean>; go: (l: NavLink) => void; onEntity: OpenEntity; last: Decided | null; onLast: (d: Decided | null) => void;
  draft: FindingDraft | null; onDraft: Dispatch<SetStateAction<FindingDraft | null>> }) {
  const work = usePrefs().work !== false;
  const [changed, setChanged] = useState(0);
  const id = Number(props.initial.id);
  const view = props.initial.view === "triage" ? "triage" : "detail";
  const sibs = useMemo(() => (typeof props.initial.sibs === "string" ? props.initial.sibs.split(",").map(Number).filter(Number.isFinite) : []), [props.initial.sibs]);
  const { d, err, reload } = useFindingDetail(props.scanId, Number.isFinite(id) ? id : null);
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
  const [host, setHost] = useState<string | null>(null);   // the host whose window is open
  // a host the scan's list doesn't have has no window: its step on the Triage tab
  const openHost = (h: string) => (triage.data?.some((x) => x.host === h) ? setHost(h) : props.go({ tab: "finding", filter: { id: String(id), view: "triage", host: h, ...(sibs.length > 1 ? { sibs: sibs.join(",") } : {}) } }));
  const changedHere = () => { reload(); setChanged((n) => n + 1); };
  if (!Number.isFinite(id)) return <Empty>No finding chosen. Open one from the Findings tab.</Empty>;
  if (err && !work) return <Empty>Couldn't load this finding.</Empty>;
  const again = () => { refreshScan(props.scanId); reload(); };
  if (err && !d) return <LoadError what="this finding" error="no answer" onRetry={again} />;
  if (!d) return <Empty>Loading…</Empty>;
  const i = sibs.indexOf(id);
  return (
    <div className="stack finding-page">
      <div className="toolbar" style={{ justifyContent: "space-between" }}>
        <button className="linklike" onClick={() => props.go({ tab: "findings", filter: backToList(props.scanId, id, sibs) })}>‹ Back to Findings</button>
        {i >= 0 && sibs.length > 1 && (
          <span className="drawer-nav-group">
            <button className="drawer-nav" disabled={i === 0} onClick={() => open(sibs[i - 1], view === "triage" ? "triage" : undefined)} aria-label="Previous finding">↑</button>
            <button className="drawer-nav" disabled={i === sibs.length - 1} onClick={() => open(sibs[i + 1], view === "triage" ? "triage" : undefined)} aria-label="Next finding">↓</button>
            <span className="muted small drawer-pos">{i + 1} / {sibs.length}</span>
          </span>
        )}
      </div>
      {work ? <FindingHeaderShort d={d} /> : <FindingHeader d={d} paths={paths} />}
      {work && <Decide key={`decide-${d.id}`} d={d} scanId={props.scanId} last={props.last} onLast={props.onLast} draft={props.draft} onDraft={props.onDraft} behind={err} onRetry={again} onHost={openHost} onOpen={open} onChanged={changedHere} />}
      {host && <HostWindow key={host} scanId={props.scanId} host={host} onSaved={changedHere} onClose={() => setHost(null)} />}
      <nav className="tabs subtabs" role="tablist">
        <button role="tab" aria-selected={view === "detail"} className={view === "detail" ? "tab on" : "tab"} onClick={() => open(id)}>Detail</button>
        <button role="tab" aria-selected={view === "triage"} className={view === "triage" ? "tab on" : "tab"} onClick={() => open(id, "triage")}>Triage</button>
      </nav>
      {view === "detail" ? (
        <DetailTab key={`detail-${d.id}`} d={d} scanId={props.scanId} paths={paths} crit={crit} go={props.go} onEntity={props.onEntity} onFinding={onEntity}
          onTriage={() => open(id, "triage")} reload={reload} decides={!!work} changed={changed} />
      ) : (
        <>
          {work && <FindingMore d={d} paths={paths} />}
          {d.work?.rows.length ? <FindingWork key={changed ? JSON.stringify(d.work) : `work-${d.id}`} d={d} scanId={props.scanId} onEntity={props.onEntity} /> : <Empty>No work items for this finding yet.</Empty>}
          {d.hosts.length > 0 && <HostPanel key={d.id} d={d} hosts={d.hosts} scanId={props.scanId} asked={work && typeof props.initial.host === "string" ? props.initial.host : undefined} changed={changed} onEntity={props.onEntity} onDetail={() => open(id)} />}
        </>
      )}
    </div>
  );
}
