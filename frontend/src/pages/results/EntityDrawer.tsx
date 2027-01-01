// The detail drawer: one pane for a host, finding, port, technology, path step or evidence.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, capabilities, ApiError, AttackPath, Asset, EndpointsResponse, EolInfo, FindingDetail, FindingEvidence, MitreLink, NavLink, RefLink } from "../../api";
import { namedIn } from "../../decision";
import { toolLabel } from "../../stages";
import { invalidateScan, useScan } from "../../scanData";
import { AssetClass, CLASS_LABEL, cveOf, findingLabels, findingsOn, fmtHosts, hostSummary, hostsOf, overdueText, rankIssues, RESOLVED_BY, tilesOf, sevDotClass } from "../../transforms";
import { BriefView } from "./BriefView";
import { WorkChips } from "./WorkState";
import { ClassView, RatingView, TacticView, TechniqueView, VconfView } from "./OverviewDrawers";
import { AiMark, Chip, Button, Card, Empty, fmtDate, useToast } from "../../components/ui";
import { AREA_LABEL, CAT_LABEL, AssetStatus, CRIT_LABEL, Capped, ConfBadge, Entity, EntityChip, HostEvidencePanel, HostingChips, RiskChip, TlsChip, Md, NONE, OpenEntity, PORT_SVC, RISKY_PORTS, SEVS, SEV_TONE, SMAP_CAP, agePhrase, fileUrl, hostSeverity, isClosed, parseVer, pickAssets, pickFindings, pickIssues, pickPaths, pickTriage, portGroups } from "./shared";

const REF_KIND_LABEL: Record<RefLink["kind"], string> = {
  cve: "CVE",
  kev: "KEV",
  epss: "EPSS",
  nist: "NIST",
  cwe: "CWE",
  owasp: "OWASP",
  attack: "ATT&CK",
  ref: "Ref",
};

// Render MITRE technique chips from the backend-supplied links (never build the URL here). Falls back
// to plain, unlinked chips only if an older payload lacks mitre_links.
export function mitreChips(links: MitreLink[] | undefined, ids: string[]) {
  if (links && links.length) {
    return links.map((m) => (
      <a key={m.id} className="chip mitre" href={m.url} target="_blank" rel="noreferrer" title={`MITRE ATT&CK ${m.id}`}>
        {m.id}
      </a>
    ));
  }
  return ids.map((m) => (
    <span key={m} className="chip">
      {m}
    </span>
  ));
}

// shared finding-detail fetch, used by both the overlay drawer and the split-pane triage view
export function useFindingDetail(scanId: string, id: number | null) {
  const [d, setD] = useState<FindingDetail | null>(null);
  const [err, setErr] = useState(false);
  const [tries, setTries] = useState(0);
  useEffect(() => {          // another finding: start from a blank page. A reload (below) keeps the page and swaps the data in.
    setD(null);
    setErr(false);
  }, [scanId, id]);
  useEffect(() => {
    if (id == null) return;
    let live = true;
    api<FindingDetail>(`/api/scans/${scanId}/findings/${id}`)
      .then((x) => { if (live) { setD(x); setErr(false); } })
      .catch(() => live && setErr(true));
    return () => {
      live = false;
    };
  }, [scanId, id, tries]);
  return { d, err, reload: useCallback(() => setTries((n) => n + 1), []) };
}

export function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState(() => (typeof window !== "undefined" ? window.matchMedia(query).matches : false));
  useEffect(() => {
    const mq = window.matchMedia(query);
    const onChange = () => setMatches(mq.matches);
    onChange();
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, [query]);
  return matches;
}

function entityLabel(e: Entity): string {
  if (e.kind === "host") return e.id.length > 28 ? e.id.slice(0, 27) + "…" : e.id;
  if (e.kind === "path") return "attack path";
  if (e.kind === "more") return "more issues";
  if (e.kind === "tech") return e.id;
  if (e.kind === "port") return `port ${e.id}`;
  if (e.kind === "exposed") return "exposed services";
  if (e.kind === "class") return CLASS_LABEL[e.id as AssetClass] ?? "asset class";
  if (e.kind === "tactic") return "ATT&CK tactic";
  if (e.kind === "technique") return e.id;
  if (e.kind === "vconf") return "CVE confidence";
  if (e.kind === "rating") return "Security posture";
  if (e.kind === "brief") return "Remediation brief";
  if (e.kind === "step") { const i = e.id.lastIndexOf("::"); return "step " + (i >= 0 ? Number(e.id.slice(i + 2)) + 1 : ""); }
  return "finding";
}

// generic detail drawer: a stack of entities (finding / host / path) with a breadcrumb trail back to
// wherever the drill-in started. Every cross-link pushes onto the stack rather than leaving the page.
export function EntityDrawer(props: {
  scanId: string;
  stack: Entity[];
  go: (l: NavLink) => void;
  onEntity: OpenEntity;
  onNav: (id: string) => void;
  onBack: () => void;
  onClose: () => void;
}) {
  const top = props.stack[props.stack.length - 1];
  const sibs = top.sibs;
  const sidx = sibs ? sibs.indexOf(top.id) : -1;
  const hasPrev = sidx > 0;
  const hasNext = sidx >= 0 && sidx < (sibs?.length ?? 0) - 1;
  const goPrev = () => { if (sibs && sidx > 0) props.onNav(sibs[sidx - 1]); };
  const goNext = () => { if (sibs && sidx >= 0 && sidx < sibs.length - 1) props.onNav(sibs[sidx + 1]); };
  const closeRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {   // focus moves into the drawer, and goes back to what opened it if that is still on the page
    const from = document.activeElement as HTMLElement | null;
    closeRef.current?.focus();
    return () => { if (from?.isConnected) from.focus(); };
  }, []);
  useEffect(() => {   // what was pressed went away with the last entity: keep the keyboard in the drawer
    if (!document.activeElement || document.activeElement === document.body) closeRef.current?.focus();
  }, [top.kind, top.id]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (document.querySelector("aside.drawer-wide")) return;   // the ticket panel is on top and handles its own Escape (it asks before discarding)
      if (e.key === "Escape") { props.onClose(); return; }
      const t = e.target as HTMLElement | null;
      if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable)) return;
      if (!sibs || sibs.length < 2) return;
      if (e.key === "ArrowDown" || e.key === "j") { e.preventDefault(); if (sidx >= 0 && sidx < sibs.length - 1) props.onNav(sibs[sidx + 1]); }
      else if (e.key === "ArrowUp" || e.key === "k") { e.preventDefault(); if (sidx > 0) props.onNav(sibs[sidx - 1]); }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [props, sibs, sidx]);
  return (
    <>
      <div className="drawer-scrim" aria-hidden="true" onClick={props.onClose} />
      <aside className="drawer" role="dialog" aria-label="Detail">
        <div className="drawer-head">
          {props.stack.length > 1 && (
            <button className="linklike" onClick={props.onBack}>‹ Back</button>
          )}
          <span className="drawer-crumbs">
            {props.stack.map((e, i) => (
              <span key={i} className={i === props.stack.length - 1 ? "cur" : undefined}>
                {i > 0 ? " › " : ""}{entityLabel(e)}
              </span>
            ))}
          </span>
          {sibs && sibs.length > 1 && (
            <span className="drawer-nav-group">
              <button className="drawer-nav" onClick={goPrev} disabled={!hasPrev} aria-label="Previous (k / up arrow)" title="Previous · k / ↑">↑</button>
              <button className="drawer-nav" onClick={goNext} disabled={!hasNext} aria-label="Next (j / down arrow)" title="Next · j / ↓">↓</button>
              <span className="muted small drawer-pos">{sidx + 1} / {sibs.length}</span>
            </span>
          )}
          <button ref={closeRef} className="drawer-close" onClick={props.onClose} aria-label="Close">×</button>
        </div>
        <div className="drawer-body">
          {top.kind === "finding" && <FindingBody key={top.id} scanId={props.scanId} id={Number(top.id)} go={props.go} onEntity={props.onEntity} />}
          {top.kind === "path" && <PathDetailView scanId={props.scanId} id={top.id} go={props.go} onEntity={props.onEntity} />}
          {top.kind === "host" && <HostDetailView scanId={props.scanId} id={top.id} go={props.go} onEntity={props.onEntity} />}
          {top.kind === "more" && <MoreView scanId={props.scanId} minSev={Number(top.id)} onEntity={props.onEntity} />}
          {top.kind === "tech" && <TechView scanId={props.scanId} tech={top.id} go={props.go} onEntity={props.onEntity} />}
          {top.kind === "port" && <PortView scanId={props.scanId} port={Number(top.id)} onEntity={props.onEntity} />}
          {top.kind === "exposed" && <ExposedDrawer scanId={props.scanId} onEntity={props.onEntity} />}
          {top.kind === "class" && <ClassView scanId={props.scanId} cls={top.id as AssetClass} go={props.go} onEntity={props.onEntity} />}
          {top.kind === "tactic" && <TacticView scanId={props.scanId} id={top.id} go={props.go} onEntity={props.onEntity} />}
          {top.kind === "technique" && <TechniqueView scanId={props.scanId} id={top.id} go={props.go} onEntity={props.onEntity} />}
          {top.kind === "brief" && <BriefView scanId={props.scanId} host={top.id} go={props.go} onEntity={props.onEntity} />}
          {top.kind === "rating" && <RatingView scanId={props.scanId} go={props.go} />}
          {top.kind === "vconf" && <VconfView scanId={props.scanId} id={top.id} go={props.go} onEntity={props.onEntity} />}
          {top.kind === "step" && <StepDetailView scanId={props.scanId} id={top.id} go={props.go} onEntity={props.onEntity} />}
        </div>
      </aside>
    </>
  );
}

function FindingBody(props: { scanId: string; id: number; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const { d, err } = useFindingDetail(props.scanId, props.id);
  if (err) return <Empty>Couldn't load this finding.</Empty>;
  if (!d) return <Empty>Loading…</Empty>;
  return <FindingDetailView d={d} scanId={props.scanId} go={props.go} onEntity={props.onEntity} />;
}

function StepDetailView(props: { scanId: string; id: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const sep = props.id.lastIndexOf("::");
  const pathId = sep >= 0 ? props.id.slice(0, sep) : props.id;
  const idx = sep >= 0 ? Number(props.id.slice(sep + 2)) : 0;
  const paths = useScan(props.scanId, "/attack-paths", pickPaths, NONE).data ?? null;
  const assets = useScan(props.scanId, "/assets", pickAssets, NONE).data ?? null;
  const p = paths?.find((x) => x.id === pathId);
  const st = p?.steps[idx];
  const fid = st?.evidence.finding_id ?? null;
  const { d: fd } = useFindingDetail(props.scanId, fid);
  if (!paths || !assets) return <Empty>Loading…</Empty>;
  if (!p || !st) return <Empty>Step not found.</Empty>;
  const hosts = st.evidence.hosts ?? (st.evidence.host ? [st.evidence.host] : []);
  const others = p.nodes.filter((n) => !hosts.includes(n));
  const assetOf = (h: string) => assets.find((a) => a.host === h);
  return (
    <div>
      <div className="dtype">Kill-chain step {idx + 1} of {p.steps.length} · {p.title}</div>
      <div className="dtitle"><Chip tone={SEV_TONE[p.severity]}>{p.severity}</Chip> {st.technique}</div>
      <div className="dsec"><p className="mt-4">{st.description}</p></div>
      {(st.mitre_links?.length || st.mitre.length) ? (
        <div className="dsec"><h4>MITRE ATT&CK</h4><div className="inline wrap kc-chips">{mitreChips(st.mitre_links, st.mitre)}</div></div>
      ) : null}
      {hosts.length > 0 && (
        <div className="dsec">
          <h4>Hosts at this step ({hosts.length})</h4>
          {hosts.map((h) => { const a = assetOf(h); return (
            <div key={h} className="step-host">
              <button className="ev-loc mono linklike" onClick={() => props.onEntity("host", h)} title="Open host">{h}</button>
              <div className="kv step-kv">
                <div className="k">IPs</div><div className="mono small">{a && a.ips.length ? a.ips.join(", ") : "—"}</div>
                <div className="k">Open ports</div>
                <div className="inline wrap">{a && a.ports.length ? a.ports.map((pt) => (
                  <button key={pt} className={"chip mono" + (a.risky_ports.includes(pt) ? " sev-high" : "")} onClick={() => props.onEntity("port", pt)} title="Open port">{pt}</button>
                )) : <span className="muted small">none observed</span>}</div>
                <div className="k">Tech</div><div className="small">{a && a.tech.length ? a.tech.join(", ") : "—"}</div>
              </div>
            </div>
          ); })}
        </div>
      )}
      {fid != null && (
        <div className="dsec">
          <h4>Linked finding</h4>
          {!fd ? <p className="muted small">Loading finding…</p> : (
            <div>
              <button className="reflink linklike ta-left" onClick={() => props.onEntity("finding", fid)} title="Open the full finding">
                <span className="rk">{fd.severity}</span><span>{fd.group}</span>
              </button>
              {(fd.kev || fd.cves.length > 0) && (
                <div className="inline wrap mt-6">
                  {fd.kev && <span className="chip sev-critical">CISA KEV</span>}
                  {fd.cves.map((c) => <span key={c} className="chip mono">{c}</span>)}
                </div>
              )}
              {fd.evidence && fd.evidence.observed && <pre className="ev-raw mt-6">{fd.evidence.observed}</pre>}
              {fd.evidence && fd.evidence.host && <p className="muted small mt-4">on {fd.evidence.host}</p>}
            </div>
          )}
        </div>
      )}
      {others.length > 0 && (
        <div className="dsec">
          <h4>Other assets in this path ({others.length})</h4>
          <div className="inline wrap">{others.map((h) => (
            <button key={h} className="chip mono" onClick={() => props.onEntity("host", h)} title="Open host">{h}</button>
          ))}</div>
        </div>
      )}
      <div className="dsec"><Button small kind="secondary" onClick={() => props.onEntity("path", pathId)}>‹ Back to the full kill chain</Button></div>
    </div>
  );
}

// agent-risk tag -> a chip linking to its canonical reference (backend-supplied); unknown tags stay plain labels
export function tagChip(tag: string, refs?: { tag: string; label: string; url: string }[]) {
  const ref = refs && refs.find((r) => r.tag === tag);
  if (!ref) return <span key={tag} className="chip chip-agent">{tag}</span>;
  return <a key={tag} className="chip chip-agent chip-link" href={ref.url} target="_blank" rel="noreferrer" title={ref.label}>{tag} ↗</a>;
}

// likelihood chip -> opens the finding that supplied the observed evidence, when a step carries one
function likelihoodChip(p: AttackPath, onEntity: OpenEntity) {
  const fid = p.steps.map((s) => s.evidence && s.evidence.finding_id).find((x) => x != null);
  if (fid == null) return <span className="chip">{p.likelihood}</span>;
  return <button className="chip chip-link" onClick={() => onEntity("finding", fid as number)} title="Open the observed evidence">{p.likelihood} ›</button>;
}

function PathDetailView(props: { scanId: string; id: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const paths = useScan(props.scanId, "/attack-paths", pickPaths, NONE).data ?? null;
  if (!paths) return <Empty>Loading…</Empty>;
  const p = paths.find((x) => x.id === props.id);
  if (!p) return <Empty>Attack path not found.</Empty>;
  return (
    <div>
      <div className="dtype">Attack path · {CAT_LABEL[p.category] ?? p.category}</div>
      <div className="dtitle"><Chip tone={SEV_TONE[p.severity]}>{p.severity}</Chip> {p.title}</div>
      <div className="inline wrap small mt-6">
        {likelihoodChip(p, props.onEntity)}
        {p.agent_tags.map((t) => tagChip(t, p.tag_refs))}
      </div>
      {p.framing && (p.framing.precondition || p.framing.impact) && (
        <div className="dsec">
          {p.framing.precondition && <p style={{ margin: "0 0 8px" }}><strong>Precondition.</strong> {p.framing.precondition}</p>}
          {p.framing.impact && <p style={{ margin: "0 0 8px" }}><strong>Impact.</strong> {p.framing.impact}</p>}
          {p.framing.likelihood_reason && <p className="muted small m-0">{p.framing.likelihood_reason}</p>}
        </div>
      )}
      <div className="dsec">
        <h4>Assets involved</h4>
        <div className="inline wrap">
          {p.nodes.map((h) => (
            <button key={h} className="chip mono" onClick={() => props.onEntity("host", h)} title="Open host">{h}</button>
          ))}
        </div>
      </div>
      <div className="dsec">
        <h4>Kill chain</h4>
        <div className={`kc sev-${SEV_TONE[p.severity]}`}>
          <div className="kc-stage kc-cap">
            <div className="kc-marker kc-fill">◢</div>
            <div className="kc-content"><div className="kc-stage-title">Exposure</div><div className="kc-sub muted">the internet-facing weakness</div></div>
          </div>
          {p.steps.map((st, i) => {
            const evHosts = st.evidence.hosts ?? (st.evidence.host ? [st.evidence.host] : []);
            return (
              <div className="kc-stage" key={i}>
                <div className="kc-marker">{i + 1}</div>
                <div className="kc-content kc-click" role="button" tabIndex={0}
                     onClick={() => props.onEntity("step", `${p.id}::${i}`)}
                     onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); props.onEntity("step", `${p.id}::${i}`); } }}
                     title="Drill into this step">
                  <div className="kc-stage-title">{st.technique}<span className="kc-drill"> ›</span></div>
                  <div className="kc-desc">{st.description}</div>
                  <div className="kc-chips" onClick={(e) => e.stopPropagation()}>
                    {mitreChips(st.mitre_links, st.mitre)}
                    {evHosts.map((h) => (
                      <button key={h} className="chip mono" onClick={() => props.onEntity("host", h)} title="Open host">{h}</button>
                    ))}
                    {st.evidence.finding_id != null && (
                      <button className="chip" onClick={() => props.onEntity("finding", st.evidence.finding_id as number)} title="Open the finding">View finding ›</button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
          <div className="kc-stage kc-cap">
            <div className="kc-marker kc-fill kc-target">◉</div>
            <div className="kc-content"><div className="kc-stage-title">Impact</div><div className="kc-sub muted">{p.severity === "critical" || p.severity === "high" ? "high-severity business impact" : "business impact"}</div></div>
          </div>
        </div>
      </div>
      {p.framing && p.framing.references.length > 0 && (
        <div className="dsec">
          <h4>References</h4>
          <div className="reflist">
            {p.framing.references.map((r) => (
              <span key={r.url} className="reflink"><span className="rk">Ref</span><a href={r.url} target="_blank" rel="noreferrer">{r.label}</a></span>
            ))}
          </div>
        </div>
      )}
      <div className="dsec"><div className="reduce"><strong>Reduce it.</strong> {p.recommendation}</div></div>
    </div>
  );
}

function HostDetailView(props: { scanId: string; id: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const assets = useScan(props.scanId, "/assets", pickAssets, NONE).data ?? null;
  const decisions = useScan<{ decisions?: Record<string, string> }>(props.scanId, "/assets").data?.decisions ?? {};
  const { data: findings = null, error: findingsErr } = useScan(props.scanId, "/findings", pickFindings, NONE);
  const triage = useScan(props.scanId, "/triage", pickTriage, NONE).data ?? null;
  const [eps, setEps] = useState<EndpointsResponse | null>(null);
  useEffect(() => {
    let live = true;
    api<EndpointsResponse>(`/api/scans/${props.scanId}/endpoints?host=${encodeURIComponent(props.id)}`).then((x) => live && setEps(x)).catch(() => live && setEps(null));
    return () => { live = false; };
  }, [props.scanId, props.id]);
  if (!assets || !findings) return <Empty>Loading…</Empty>;
  const a = assets.find((x) => x.host === props.id);
  const shot = a?.screenshot ? fileUrl(props.scanId, a.screenshot) : undefined;
  const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(props.id) || (props.id.includes(":") && /^[0-9a-f:]+$/i.test(props.id));
  const onIp = isIp ? assets.filter((x) => x.host !== props.id && (x.ips ?? []).includes(props.id)) : [];
  const ipHosts = onIp.map((x) => x.host);
  const { open, resolved } = findingsOn(findings, [props.id, ...ipHosts]);
  const hf = open
    .sort((x, y) => SEVS.indexOf(x.severity) - SEVS.indexOf(y.severity));
  const where = onIp.length > 0 ? "at this address" : "on this host";
  const labels = findingLabels([...hf, ...resolved.map((r) => r.f)]);
  const listed = a?.evidence ? a.ports.filter((p) => !a.evidence!.ports.map(Number).includes(p)) : [];   // the evidence has the confirmed ports only, once checked
  return (
    <div>
      <div className="dtype">{isIp ? "IP address" : "Host"}</div>
      <div className="dtitle"><span className="mono">{props.id}</span></div>
      {a && a.tags.length > 0 && <div className="inline wrap small mt-6">{a.tags.map((t) => <span key={t} className="chip">{t}</span>)}</div>}
      <div className="mt-6"><WorkChips work={hostSummary(triage?.find((x) => x.host === props.id) ?? {})} /></div>
      {a ? (
        <div className="dsec">
          <h4>Summary</h4>
          <div className="kv">
            <div className="k">HTTP status</div><div className="mono">{a.http_status ?? "—"}</div>
            <div className="k">Live</div><div>{a.is_live ? "yes" : "no"}</div>
            <div className="k">Asset status</div><div><AssetStatus inCmdb={a.in_cmdb} status={a.triage} suggestion={a.suggestion} labels={decisions} /></div>
            <div className="k">security.txt</div><div>{a.security_txt ? <span className="ep-mark ep-ok" title={a.security_txt}>✓ {a.security_txt.startsWith("mailto:") ? a.security_txt.slice(7) : a.security_txt.startsWith("http") ? "advertised" : a.security_txt}</span> : <span className="ep-mark ep-off">✗ none</span>}</div>
            {a.first_seen && (<><div className="k">First seen</div><div>{fmtDate(a.first_seen)} ({agePhrase(a.first_seen)})</div></>)}
            {a.risk_band && (<><div className="k">Risk</div><div><RiskChip score={a.risk} band={a.risk_band} reasons={a.risk_reasons} prefix="" />{!!a.risk_reasons?.length && <div className="muted small">why: {a.risk_reasons.join(", ")}</div>}</div></>)}
            {a.criticality && (<><div className="k">Criticality</div><div>{CRIT_LABEL[a.criticality] ?? a.criticality}</div></>)}
            <div className="k">TLS</div><div className="xlinks">{a.tls_version ?? <span className="muted">not checked</span>} <TlsChip expiry={a.tls_expiry} flags={a.tls_flags} /></div>
            {a.ports_confirmed && (<><div className="k">Confirmed open</div><div className="mono">{a.ports_confirmed.join(", ") || "nothing answered the port check"}</div></>)}
            {listed.length > 0 && (<><div className="k">Listed, not confirmed</div><div className="xlinks">{listed.map((p) => <EntityChip key={p} kind="port" value={p} risky={a.risky_ports.includes(p)} onEntity={props.onEntity} mono />)}</div></>)}
            <div className="k">Hosting</div><div className="xlinks"><HostingChips a={a} />{!a.third_party && !a.cdn && !a.edge?.cloud && <span className="muted">no CDN, WAF or cloud provider matched</span>}</div>
            {a.found_by?.length > 0 && (<><div className="k">Discovered via</div><div>{a.found_by.join(", ")}</div></>)}
          </div>
          {/* its findings are listed below, with the low and info ones too */}
          {a.evidence ? <HostEvidencePanel d={{ ...a.evidence, findings: [] }} risky={a.risky_ports} onEntity={props.onEntity} /> : <p className="muted small">No evidence collected for this host.</p>}
          {shot && <a href={shot} target="_blank" rel="noreferrer"><img className="shot" src={shot} alt={`Screenshot of ${a.host}`} /></a>}
        </div>
      ) : onIp.length === 0 && (
        <p className="muted small">{isIp
          ? "No in-scope asset resolves to this IP — it was seen only in a finding's evidence (e.g. an exposed service on infrastructure outside the discovered asset set)."
          : "This host isn't in the asset table (it may be a DNS-only or out-of-scope name referenced by a finding)."}</p>
      )}
      {onIp.length > 0 && (
        <div className="dsec">
          <h4>Resolves for {onIp.length} host{onIp.length === 1 ? "" : "s"}</h4>
          <p className="muted small mt-0">{a ? "These in-scope hosts resolve to this address too." : "This IP isn't an asset itself — it's the address these in-scope hosts resolve to."} Findings below are aggregated across them.</p>
          <div className="reflist">
            {onIp.map((x) => (
              <button key={x.host} className="reflink linklike ta-left" onClick={() => props.onEntity("host", x.host, onIp.map((y) => y.host))} title="Open host">
                <span className="mono small">{x.host}</span>
                {x.is_live && <span className="muted small"> · live</span>}
              </button>
            ))}
          </div>
        </div>
      )}
      <div className="dsec">
        <h4>Findings {where}{findingsErr ? "" : ` (${hf.length})`}</h4>
        {hf.length === 0 ? (
          <p className="muted small">{findingsErr ? "The findings couldn't be loaded." : `No open findings ${where}.`}</p>
        ) : (
          <Capped items={hf} step={50}>{(shown) => (
            <div className="reflist">
              {shown.map((f) => (
                <button key={f.id} className="reflink linklike ta-left" onClick={() => props.onEntity("finding", f.id)} title="Open finding">
                  <span className="rk">{f.severity}</span>
                  <span>{labels.get(f.id)}</span>
                </button>
              ))}
            </div>
          )}</Capped>
        )}
      </div>
      {resolved.length > 0 && (
        <div className="dsec">
          <h4>Resolved on this host ({resolved.length})</h4>
          <div className="reflist">
            {resolved.slice(0, 50).map(({ f, by }) => (
              <button key={f.id} className="reflink linklike ta-left" onClick={() => props.onEntity("finding", f.id)} title="Open finding">
                <span className="rk">{f.severity}</span>
                <span>{labels.get(f.id)} <span className="muted small">{by}</span></span>
              </button>
            ))}
          </div>
        </div>
      )}
      {eps && (eps.counts.interesting + eps.counts.urls + (eps.counts.robots ?? 0) > 0) && (
        <div className="dsec">
          <h4>Endpoints ({eps.counts.interesting + eps.counts.urls + (eps.counts.robots ?? 0)})</h4>
          {eps.interesting.length > 0 && (
            <>
              <div className="muted small ev-insts-h">Interesting ({eps.counts.interesting})</div>
              <div className="reflist">
                {eps.interesting.map((u, i) => (
                  <a key={i} className="reflink linklike mono small break-all" href={u} target="_blank" rel="noreferrer" title="Open endpoint">{u}</a>
                ))}
              </div>
            </>
          )}
          {eps.robots && eps.robots.length > 0 && (
            <>
              <div className="muted small ev-insts-h mt-8">From robots.txt ({eps.counts.robots})</div>
              <div className="reflist">
                {eps.robots.slice(0, 50).map((u, i) => (
                  <a key={i} className="reflink linklike mono small break-all" href={u} target="_blank" rel="noreferrer" title="Path named in robots.txt">{u}</a>
                ))}
              </div>
              {eps.counts.robots && eps.counts.robots > 50 ? <p className="muted small">+{eps.counts.robots - 50} more from robots.txt.</p> : null}
            </>
          )}
          {eps.urls.length > 0 && (
            <>
              <div className="muted small ev-insts-h mt-8">Discovered URLs ({eps.counts.urls})</div>
              <div className="reflist">
                {eps.urls.slice(0, 50).map((u, i) => (
                  <a key={i} className="reflink linklike mono small break-all" href={u} target="_blank" rel="noreferrer" title="Open endpoint">{u}</a>
                ))}
              </div>
              {eps.counts.urls > 50 && <p className="muted small">+{eps.counts.urls - 50} more — crawled from historical and passive sources.</p>}
            </>
          )}
        </div>
      )}
      <div className="dsec inline wrap">
        {a && <Button small onClick={() => props.go({ tab: "triage", filter: { q: a.host } })}>Set asset status</Button>}
        {(a || !isIp) && <Button small kind="secondary" onClick={() => props.go({ tab: "findings", filter: { q: props.id } })}>Open in Findings ›</Button>}
        <Button small kind="secondary" onClick={() => props.go({ tab: "assets", filter: { q: props.id } })}>Open in Assets ›</Button>
      </div>
    </div>
  );
}

// persistent right-hand detail pane for the split-pane triage layout (wide screens)
export function FindingPane(props: { scanId: string; id: number; go: (l: NavLink) => void; onEntity: OpenEntity; onClose: () => void; onPrev?: () => void; onNext?: () => void; hasPrev?: boolean; hasNext?: boolean; pos?: string }) {
  const { d, err } = useFindingDetail(props.scanId, props.id);
  return (
    <aside className="triage-pane card">
      <div className="triage-pane-head">
        <span className="dtype">Detail{props.pos ? ` · ${props.pos}` : ""}</span>
        <span className="pane-nav">
          <button className="drawer-nav" onClick={props.onPrev} disabled={!props.hasPrev} aria-label="Previous finding (k)" title="Previous · k">↑</button>
          <button className="drawer-nav" onClick={props.onNext} disabled={!props.hasNext} aria-label="Next finding (j)" title="Next · j">↓</button>
          <button className="drawer-close" onClick={props.onClose} aria-label="Close detail">
            ×
          </button>
        </span>
      </div>
      <div className="triage-pane-body">
        {err ? <Empty>Couldn't load this finding.</Empty> : !d ? <Empty>Loading…</Empty> : <FindingDetailView d={d} scanId={props.scanId} go={props.go} onEntity={props.onEntity} />}
      </div>
    </aside>
  );
}

// the issues collapsed off the treemap, as a worst-first list (filtered to exactly the tail), each
// drilling into its finding — the "+N more" tile opens this, with a breadcrumb back to the overview
function MoreView(props: { scanId: string; minSev: number; onEntity: OpenEntity }) {
  const issues = useScan(props.scanId, "/findings", pickIssues, NONE).data ?? null;
  if (!issues) return <Empty>Loading…</Empty>;
  const { tail } = rankIssues(tilesOf(issues), props.minSev, SMAP_CAP);
  const fidOrder = tail.map((x) => x.fid);
  return (
    <div>
      <div className="dtype">Surface map</div>
      <div className="dtitle">{tail.length} more issue type{tail.length === 1 ? "" : "s"}</div>
      <p className="muted small mt-4">Lower-ranked issues collapsed off the treemap, worst first. Click any to open it.</p>
      <div className="dsec">
        <div className="reflist">
          {tail.map((i) => (
            <button key={i.fid} className="reflink linklike ta-left" onClick={() => props.onEntity("finding", i.fid, fidOrder)} title="Open finding">
              <span className="rk">{i.severity}</span>
              <span>{i.title} <span className="muted small">· {i.count} host{i.count === 1 ? "" : "s"}</span></span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

// the detail that distinguishes one instance of a grouped finding — the lookalike domain in
// "Registered lookalike …: riro.com", else the affected host, else the finding title
function memberLabel(m: { title: string; host: string | null }, group: string): string {
  const t = m.title || "";
  if (t.includes(": ")) {
    const tail = t.slice(t.lastIndexOf(": ") + 2).trim();
    // only a single token (a domain/identifier, e.g. "riro.com") distinguishes the instance — a
    // descriptive clause like "the domain can be spoofed" does not, so fall back to the host there
    if (tail && tail !== t && !/\s/.test(tail)) return tail;
  }
  if (m.host) return m.host;
  return t !== group ? t : group;
}

// a visual, port-grouped view of the exposed surface: every open port across the estate, risky ones
// first, each drilling into the hosts that expose it
function ExposedList(props: { assets: Asset[]; onEntity: OpenEntity }) {
  const { rows, sevMap } = useMemo(() => {
    const sm: Record<string, string> = {};
    for (const a of props.assets) sm[a.host] = hostSeverity(a);
    return { rows: portGroups(props.assets), sevMap: sm };
  }, [props.assets]);
  if (rows.length === 0) return <Empty>No open ports were observed.</Empty>;
  const max = Math.max(1, ...rows.map((r) => r.count));   // rows are risky-first, so the first is not the largest (#184)
  const portOrder = rows.map((x) => x.port);
  return (
    <div className="exposed-list">
      {rows.map((r) => {
        const vuln = r.hosts.filter((h) => sevMap[h] === "critical" || sevMap[h] === "high").length;
        return (
          <button key={r.port} className={`exposed-row${r.risky ? " risky" : ""}${vuln ? " has-vuln" : ""}`} onClick={() => props.onEntity("port", r.port, portOrder)} title={`${r.count} host${r.count === 1 ? "" : "s"} expose port ${r.port}${vuln ? ` · ${vuln} with high/critical findings` : ""}`}>
            <span className="exposed-port mono">{r.port}</span>
            <span className="exposed-svc">
              {r.service || (r.web ? "web" : "—")}
              {r.risky && <span className="exposed-flag">risky</span>}
              {vuln > 0 && <span className="exposed-vuln">⚠ {vuln}</span>}
            </span>
            <span className="exposed-track"><span className={`exposed-fill${r.risky || vuln ? " risky" : r.web ? " web" : ""}`} style={{ width: `${Math.round((r.count / max) * 100)}%` }} /></span>
            <span className="exposed-n small muted">{r.count}</span>
            <span className="exposed-chev">›</span>
          </button>
        );
      })}
    </div>
  );
}

export function ExposedServices(props: { assets: Asset[] | null; onEntity: OpenEntity }) {
  if (props.assets === null) return <Card title="Exposed services"><Empty>Loading…</Empty></Card>;
  const rows = portGroups(props.assets);
  if (rows.length === 0) return null;
  const risky = rows.filter((r) => r.risky);
  const nonWeb = rows.filter((r) => !r.web);
  return (
    <Card title="Exposed services" actions={<span className="muted small">{risky.length} risky · {nonWeb.length} non-web ports</span>}>
      <p className="muted small mt-0">Open ports observed across your assets — risky services first. Click a port to see which hosts expose it.</p>
      <ExposedList assets={props.assets} onEntity={props.onEntity} />
    </Card>
  );
}

function ExposedDrawer(props: { scanId: string; onEntity: OpenEntity }) {
  const assets = useScan(props.scanId, "/assets", pickAssets, NONE).data ?? null;
  if (!assets) return <Empty>Loading…</Empty>;
  return (
    <div>
      <div className="dtype">Attack surface</div>
      <div className="dtitle">Exposed services</div>
      <p className="muted small mt-4">Every open port across your assets, risky services first. Click a port for the hosts behind it.</p>
      <div className="dsec"><ExposedList assets={assets} onEntity={props.onEntity} /></div>
    </div>
  );
}

function PortView(props: { scanId: string; port: number; onEntity: OpenEntity }) {
  const assets = useScan(props.scanId, "/assets", pickAssets, NONE).data ?? null;
  if (!assets) return <Empty>Loading…</Empty>;
  const hosts = assets
    .filter((a) => a.ports.includes(props.port))
    .map((a) => ({ a, sev: hostSeverity(a) }))
    .sort((x, y) => (SEVS.indexOf(x.sev) + 1 || 99) - (SEVS.indexOf(y.sev) + 1 || 99));
  const risky = RISKY_PORTS.has(props.port);
  const atRisk = hosts.filter((h) => h.sev === "critical" || h.sev === "high").length;
  return (
    <div>
      <div className="dtype">Exposed port</div>
      <div className="dtitle"><span className="mono">{props.port}</span> {PORT_SVC[props.port] || ""}{risky && <span className="exposed-flag" style={{ marginLeft: 8 }}>risky</span>}</div>
      <p className="muted small mt-4">
        {hosts.length} host{hosts.length === 1 ? "" : "s"} expose this port{atRisk ? `, ${atRisk} with high/critical findings` : ""}.
        {risky ? " Internet-exposed management/data services are prime targets — put them behind a VPN/ZTNA or IP allowlist." : ""}
      </p>
      <div className="dsec">
        <h4>Hosts ({hosts.length}) — most at risk first</h4>
        <div className="reflist">
          {hosts.slice(0, 80).map(({ a, sev }) => (
            <button key={a.host} className="reflink linklike ta-left" onClick={() => props.onEntity("host", a.host, hosts.slice(0, 80).map((y) => y.a.host))} title="Open host">
              <span className={sevDotClass(sev)} aria-hidden="true" />
              <span className="mono small">{a.host}</span>
              {a.cdn ? <span className="muted small"> · CDN</span> : a.edge?.cloud ? <span className="muted small"> · {a.edge.cloud}</span> : null}
            </button>
          ))}
          {hosts.length > 80 && <span className="muted small">…and {hosts.length - 80} more</span>}
        </div>
      </div>
    </div>
  );
}

// drill into one technology: the hosts running it (with the version string seen), and the open issues
// on those hosts — so you can see what's affected and how it relates to findings/CVEs
function EolRow(props: { v: string; e: EolInfo }) {
  const { e } = props;
  let tone = "muted", label = "";
  if (e.status === "current") { tone = "good"; label = `Up to date — latest is ${e.latest_version ?? "the same"}`; }
  else if (e.status === "outdated_patch") { tone = "warn"; label = `Patch behind — latest in this line is ${e.cycle_latest ?? e.latest_version}`; }
  else if (e.status === "outdated") { tone = "warn"; label = `${e.cycles_behind} release line${e.cycles_behind === 1 ? "" : "s"} behind — latest is ${e.latest_version}`; }
  else if (e.status === "eol") { tone = "bad"; label = `End of life${e.eol_date ? ` since ${e.eol_date}` : ""}${e.eol_days_ago ? ` (${Math.round(e.eol_days_ago / 30)} months ago)` : ""} — upgrade to ${e.latest_version}`; }
  else if (e.status === "untracked") { tone = "muted"; label = "Not tracked by endoflife.date"; }
  else if (e.status === "unavailable") { tone = "muted"; label = "Couldn't reach endoflife.date"; }
  else { tone = "muted"; label = "Version not matched to a known release line"; }
  return (
    <div className="eol-row">
      <span className="chip mono">{props.v}</span>
      <span className={`eol-dot eol-${tone}`} aria-hidden="true" />
      <span className="small">{label}</span>
    </div>
  );
}

function TechView(props: { scanId: string; tech: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const assets = useScan(props.scanId, "/assets", pickAssets, NONE).data ?? null;
  const findings = useScan(props.scanId, "/findings", pickFindings, NONE).data ?? null;
  const [eol, setEol] = useState<Record<string, EolInfo>>({});
  useEffect(() => {
    if (!assets) return;
    const tlx = props.tech.toLowerCase();
    const vers = new Set<string>();
    for (const a of assets) {
      for (const d of a.tech_detail ?? []) if ((d.name.toLowerCase() === tlx || d.name.toLowerCase().startsWith(tlx)) && d.version) vers.add(d.version);
      for (const t of a.tech) if (t.split(" ")[0].toLowerCase() === tlx || t.toLowerCase().startsWith(tlx)) { const pv = parseVer(t); if (pv) vers.add(pv); }
    }
    if (vers.size === 0) return;
    let live = true;
    Promise.all([...vers].map((v) =>
      api<EolInfo>(`/api/tech/eol?name=${encodeURIComponent(props.tech)}&version=${encodeURIComponent(v)}`).then((e) => [v, e] as const).catch(() => null)))
      .then((rs) => { if (!live) return; const m: Record<string, EolInfo> = {}; for (const x of rs) if (x) m[x[0]] = x[1]; setEol(m); });
    return () => { live = false; };
  }, [props.scanId, props.tech, assets]);
  if (!assets || !findings) return <Empty>Loading…</Empty>;
  const tl = props.tech.toLowerCase();
  const match = (ts: string) => ts.split(" ")[0].toLowerCase() === tl || ts.toLowerCase().startsWith(tl);
  // host -> the version detected (or null), plus the host's worst finding severity
  const hits: { host: string; version: string | null; sev: string }[] = [];
  for (const a of assets) {
    const strs = a.tech.filter(match);
    const det = (a.tech_detail ?? []).filter((d) => d.name.toLowerCase() === tl || d.name.toLowerCase().startsWith(tl));
    if (!strs.length && !det.length) continue;
    const ver = (det.map((d) => d.version).find(Boolean) as string | undefined) ?? strs.map(parseVer).find(Boolean) ?? null;
    hits.push({ host: a.host, version: ver, sev: hostSeverity(a) });
  }
  hits.sort((x, y) => (SEVS.indexOf(x.sev) + 1 || 99) - (SEVS.indexOf(y.sev) + 1 || 99));
  const hostSet = new Set(hits.map((x) => x.host));
  const versions = [...new Set(hits.map((h) => h.version).filter(Boolean))].sort() as string[];
  const unversioned = hits.filter((h) => !h.version).length;
  const verUrl: Record<string, string> = {};
  for (const a of assets) for (const d of a.tech_detail ?? []) {
    if ((d.name.toLowerCase() === tl || d.name.toLowerCase().startsWith(tl)) && d.version && d.cve_url) verUrl[d.version] = d.cve_url;
  }
  // vulnerabilities (CVE/KEV) on the hosts running this tech — the real "is it out of date / exploitable" signal
  const onHosts = findings.filter((f) => hostsOf(f).some((h) => hostSet.has(h)) && !isClosed(f));
  const cves = onHosts.filter((f) => cveOf(f)).sort((a, b) => Number(!!b.kev) - Number(!!a.kev) || SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity));
  const seen = new Set<string>();
  const other = onHosts.filter((f) => !cveOf(f)).sort((a, b) => SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity)).filter((f) => (seen.has(f.group) ? false : (seen.add(f.group), true)));
  return (
    <div>
      <div className="dtype">Technology</div>
      <div className="dtitle">{props.tech}</div>
      <p className="muted small mt-4">
        Seen on {hits.length} host{hits.length === 1 ? "" : "s"} · {versions.length ? `${versions.length} version${versions.length === 1 ? "" : "s"} detected` : "no version detected"}
        {cves.length ? ` · ${cves.length} CVE finding${cves.length === 1 ? "" : "s"}` : ""}.
      </p>
      <div className="dsec">
        <h4>Versions detected</h4>
        {versions.length > 0 ? (
          <div className="inline wrap">{versions.slice(0, 30).map((v) => verUrl[v] ? (<a key={v} className="chip mono linklike" href={verUrl[v]} target="_blank" rel="noreferrer" title={`Search NVD for ${props.tech} ${v}`}>{v} · CVEs ↗</a>) : (<span key={v} className="chip mono">{v}</span>))}</div>
        ) : (
          <p className="muted small">No version string was exposed by passive fingerprinting{unversioned ? ` on ${unversioned} host${unversioned === 1 ? "" : "s"}` : ""}. An authenticated or active check would be needed to confirm the exact build.</p>
        )}
        {versions.length > 0 && unversioned > 0 && <p className="muted small mt-6">{unversioned} host{unversioned === 1 ? "" : "s"} exposed no version string.</p>}
      </div>
      {Object.keys(eol).length > 0 && (
        <div className="dsec">
          <h4>Version currency</h4>
          {versions.map((v) => { const e = eol[v]; if (!e) return null; return <EolRow key={v} v={v} e={e} />; })}
          <p className="muted small mt-6">Currency and end-of-life data from endoflife.date (cached).</p>
        </div>
      )}
      <div className="dsec">
        <h4>Known vulnerabilities ({cves.length})</h4>
        {cves.length === 0 ? (
          <p className="muted small">No CVEs were matched to this technology in this scan.</p>
        ) : (
          <div className="reflist">
            {cves.slice(0, 30).map((f) => (
              <button key={f.id} className="reflink linklike ta-left" onClick={() => props.onEntity("finding", f.id, cves.slice(0, 30).map((y) => y.id))} title="Open finding">
                <span className="rk">{f.severity}</span>
                <span>
                  <span className="mono">{cveOf(f)}</span>
                  {f.kev && <span className="exposed-flag" style={{ marginLeft: 6 }}>KEV</span>}
                  <span className="muted small"> · {fmtHosts(hostsOf(f))}</span>
                </span>
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="dsec">
        <h4>Hosts running it ({hits.length})</h4>
        <div className="reflist">
          {hits.slice(0, 60).map((x) => (
            <button key={x.host} className="reflink linklike ta-left" onClick={() => props.onEntity("host", x.host, hits.slice(0, 60).map((y) => y.host))} title="Open host">
              <span className={sevDotClass(x.sev)} aria-hidden="true" />
              <span className="mono small">{x.host}</span>
              <span className="muted small">{x.version ? ` · v${x.version}` : " · version n/a"}</span>
            </button>
          ))}
          {hits.length > 60 && <span className="muted small">…and {hits.length - 60} more</span>}
        </div>
      </div>
      {other.length > 0 && (
        <div className="dsec">
          <h4>Other issues on these hosts ({other.length})</h4>
          <div className="reflist">
            {other.slice(0, 20).map((f) => (
              <button key={f.id} className="reflink linklike ta-left" onClick={() => props.onEntity("finding", f.id, other.slice(0, 20).map((y) => y.id))} title="Open finding">
                <span className="rk">{f.severity}</span>
                <span>{f.group} <span className="muted small">· {f.host}</span></span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function EvidenceView(props: { scanId: string; ev: FindingEvidence; onEntity: OpenEntity }) {
  const { ev } = props;
  const loc = (l?: string) => {
    if (!l) return null;
    if (/^https?:\/\//i.test(l)) return (<a className="ev-loc mono" href={l} target="_blank" rel="noreferrer" title="Open location">{l} ↗</a>);
    const host = l.split(":")[0];
    return (<button className="ev-loc mono linklike" onClick={() => props.onEntity("host", host)} title="Open host">{l}</button>);
  };
  return (
    <div className="ev">
      {(ev.location || ev.host) && (<div className="ev-where">{ev.location && loc(ev.location)}{ev.locator && <span className="muted small"> · {ev.locator}</span>}{ev.host && (<><span className="muted small"> · on </span><button className="ev-loc mono linklike" onClick={() => props.onEntity("host", ev.host as string)} title="Open resolved host">{ev.host}</button></>)}</div>)}
      {ev.observed && <pre className="ev-raw">{ev.observed}</pre>}
      {ev.detail && <p className="muted small ev-detail">{ev.detail}</p>}
      {ev.fields && ev.fields.length > 0 && (
        <table className="ev-fields"><tbody>
          {ev.fields.map((f, i) => (<tr key={i}><td className="ev-fl">{f.label}</td><td className="ev-fv mono">{f.value}</td></tr>))}
        </tbody></table>
      )}
      {ev.instances && ev.instances.length > 1 && (
        <div className="ev-insts">
          <div className="muted small ev-insts-h">{ev.instances.length} instances</div>
          {ev.instances.slice(0, 12).map((it, i) => (
            <div className="ev-inst" key={i}>
              <div className="ev-inst-loc">{loc(it.location)}{it.locator && <span className="muted small"> · {it.locator}</span>}</div>
              {it.observed && <div className="ev-inst-obs mono">{it.observed}</div>}
            </div>
          ))}
          {ev.instances.length > 12 && <div className="muted small">+{ev.instances.length - 12} more</div>}
        </div>
      )}
      {ev.fix && <div className="ev-fix"><strong>Fix.</strong> {ev.fix}</div>}
    </div>
  );
}

/** A step of a kill chain as the finding page needs it: what the attacker does, its ATT&CK techniques, and whether this finding is the step. */
export type KillChainStep = { technique: string; description: string; mitre: MitreLink[]; here: boolean };
export type KillChainRef = { id: string; title: string; category: string; severity: string; likelihood: string; mitre?: string[]; mitre_links?: MitreLink[]; steps?: KillChainStep[] };

/** The kill chains that include a finding; null while loading. Fetched lazily because the simulation only runs when a finding is open. */
export function useFindingPaths(scanId: string, id: number): KillChainRef[] | null {
  const [paths, setPaths] = useState<KillChainRef[] | null>(null);
  useEffect(() => {
    let live = true;
    setPaths(null);
    api<{ paths: KillChainRef[] }>(`/api/scans/${scanId}/findings/${id}/paths`)
      .then((r) => { if (live) setPaths(r.paths ?? []); })
      .catch(() => { if (live) setPaths([]); });
    return () => { live = false; };
  }, [scanId, id]);
  return paths;
}

const LIKELIHOOD_RANK: Record<string, number> = { observed: 3, plausible: 2, theoretical: 1 };
/** Whether the finding is seen in the wild or only modelled: the strongest likelihood across its kill chains, "" for none. */
export const strongestLikelihood = (paths: KillChainRef[]): string =>
  paths.reduce((best, p) => ((LIKELIHOOD_RANK[p.likelihood] ?? 0) > (LIKELIHOOD_RANK[best] ?? 0) ? p.likelihood : best), "");

export function FindingKillChains(props: { paths: KillChainRef[] | null; onEntity: OpenEntity }) {
  const { paths } = props;
  if (!paths || paths.length === 0) return null;
  return (
    <div className="dsec">
      <h4>Part of {paths.length === 1 ? "a kill chain" : `${paths.length} kill chains`}</h4>
      <div className="stack" style={{ gap: 6 }}>
        {paths.map((p) => (
          <div key={p.id}>
            <button className="killchain-link" onClick={() => props.onEntity("path", p.id)} title="Open this attack path">
              <span className={`chip sev-${p.severity}`}>{p.severity}</span>
              <span className="kc-title">{p.title}</span>
              <span className={`chip${p.likelihood === "observed" ? " sev-critical" : ""}`}>{p.likelihood}</span>
              <span className="muted small">{p.category} ›</span>
            </button>
            {p.mitre && p.mitre.length > 0 && <div className="inline wrap kc-chips">{mitreChips(p.mitre_links, p.mitre)}</div>}
          </div>
        ))}
      </div>
    </div>
  );
}

export function AiFindingExplainer(props: { scanId: string; id: number }) {
  const [content, setContent] = useState<string | null | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  useEffect(() => {
    let live = true;
    api<{ content: string | null }>(`/api/scans/${props.scanId}/findings/${props.id}/ai`)
      .then((r) => { if (live) setContent(r.content ?? null); })
      .catch(() => { if (live) setContent(null); });
    return () => { live = false; };
  }, [props.scanId, props.id]);
  const gen = async () => {
    setBusy(true);
    try {
      const r = await api<{ content: string }>(`/api/scans/${props.scanId}/findings/${props.id}/ai`, { method: "POST", json: {} });
      setContent(r.content);
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't generate", "bad");
    } finally { setBusy(false); }
  };
  if (content === undefined) return null;                 // still loading
  if (!capabilities().generate && !content) return null;  // nothing stored and nothing can be generated here
  return (
    <div className="dsec ai-finding">
      <div className="toolbar" style={{ justifyContent: "space-between" }}>
        <h4 className="inline m-0"><AiMark advisory /> AI risk explainer</h4>
        {capabilities().generate && (
          <Button small kind="ghost" onClick={gen} disabled={busy}>
            {busy ? "Thinking…" : content ? "Regenerate" : "Explain with AI"}
          </Button>
        )}
      </div>
      {content
        ? <Md text={content} />
        : <p className="muted small">Get a plain-English what / why / impact and a priority verdict for this finding, drafted by your local model.</p>}
    </div>
  );
}

/** The hosts a finding covers. With several, each is resolved on its own (#139): by its ticket, or here by hand. */
export function AffectedHosts(props: { d: FindingDetail; scanId: string; onEntity: OpenEntity; crit?: Map<string, string | null | undefined> }) {
  const { d } = props;
  const critChip = (h: string) => { const c = props.crit?.get(h); return c ? <span className="chip small" title="Host criticality">{CRIT_LABEL[c] ?? c}</span> : null; };
  const [done, setDone] = useState<string[]>(d.hosts_resolved ?? []);
  const [byHand, setByHand] = useState<string[]>([]);   // marked here since the drawer opened
  const by = (h: string) => RESOLVED_BY[byHand.includes(h) ? "manual" : d.hosts_resolved_by?.[h] ?? ""] ?? "";
  const [busy, setBusy] = useState("");
  const toast = useToast();
  const several = d.hosts.length > 1;
  const toggle = async (h: string) => {
    const resolved = !done.includes(h);
    setBusy(h);
    try {
      let status = "";
      for (const fid of d.host_findings?.[h] ?? [d.id]) {
        const r = await api<{ status: string }>(`/api/scans/${props.scanId}/findings/${fid}/hosts`, { method: "PATCH", json: { host: h, resolved } });
        status = r.status;
      }
      setDone(resolved ? [...done, h] : done.filter((x) => x !== h));
      if (resolved) setByHand([...byHand, h]);
      invalidateScan(props.scanId); // the list's "n of m hosts resolved", host risk and counts all move
      if (resolved && status === "resolved") toast("Every host is resolved: the finding is resolved", "good");
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't update the host", "bad");
    } finally {
      setBusy("");
    }
  };
  return (
    <div className="dsec">
      <h4>
        Affected {several ? `hosts (${d.hosts.length})` : "host"}
        {several && done.length > 0 && <span className="muted small"> · {done.length} of {d.hosts.length} resolved</span>}
      </h4>
      {several ? (
        <ul className="host-states">
          {d.hosts.slice(0, 24).map((h) => (
            <li key={h} className="inline">
              <button className={`chip mono${done.includes(h) ? " resolved" : ""}`} onClick={() => props.onEntity("host", h)} title="Open host">
                {h}
              </button>
              {critChip(h)}
              <span className="muted small">{done.includes(h) ? `resolved ${by(h)}` : "open"}</span>
              <span className="spacer" />
              <Button small kind="ghost" disabled={!!busy} onClick={() => toggle(h)}>
                {done.includes(h) ? "Reopen" : "Mark resolved"}
              </Button>
            </li>
          ))}
          {d.hosts.length > 24 && <li className="muted small">…and {d.hosts.length - 24} more</li>}
        </ul>
      ) : (
        <div className="inline wrap">
          <button className="chip mono" onClick={() => props.onEntity("host", d.hosts[0])} title="Open host">
            {d.hosts[0]}
          </button>
          {critChip(d.hosts[0])}
          {/* an open finding's hosts are all its issue's open ones, so not the opened finding's own status */}
          {done.includes(d.hosts[0]) && <span className="muted small">resolved {by(d.hosts[0])}</span>}
        </div>
      )}
    </div>
  );
}

/** The same in three rows, for the finding page with "Try the new Work screens" on: what it is, its title, its facts. The risk's reasons, the
 *  likelihood, the techniques and the CVEs its title names are on the page below (questions 2 and 3, and the kill chains). */
export function FindingHeaderShort({ d }: { d: FindingDetail }) {
  return (
    <>
      <div className="dtype">Finding · {AREA_LABEL[d.area] ?? d.area} · {toolLabel(d.tool)}</div>
      <div className="dtitle"><Chip tone={SEV_TONE[d.severity]}>{d.severity}</Chip> {d.group}</div>
      <div className="inline wrap small mt-6">
        <RiskChip score={d.risk} band={d.risk_band} reasons={d.risk_reasons} prefix="Risk " />
        {d.version_confidence && <ConfBadge c={d.version_confidence} />}
        {d.kev && <span className="chip sev-critical">CISA KEV</span>}
        {overdueText(d) && <span className="chip sev-critical" title="Open longer than the remediation SLA set in Settings">{overdueText(d)}</span>}
        {d.cves.filter((c) => !namedIn(d.group, c)).map((c) => <span key={c} className="chip mono">{c}</span>)}
        {d.first_seen && <span className="muted" title="When this finding was first seen for the target">First seen {fmtDate(d.first_seen)} ({agePhrase(d.first_seen)})</span>}
      </div>
    </>
  );
}

function LikelihoodChip({ paths }: { paths: KillChainRef[] | null }) {
  const like = paths ? strongestLikelihood(paths) : "";
  return like ? <span className={`chip${like === "observed" ? " sev-critical" : ""}`} title="The strongest likelihood across the kill chains this finding is part of">Attack path: {like}</span> : null;
}

function pathTechniques(paths: KillChainRef[] | null) {
  const links = new Map<string, MitreLink>();
  const ids = new Set<string>();
  for (const p of paths ?? []) { (p.mitre ?? []).forEach((m) => ids.add(m)); (p.mitre_links ?? []).forEach((m) => links.set(m.id, m)); }
  return ids.size > 0 ? mitreChips(links.size ? [...links.values()] : undefined, [...ids]) : null;
}

/** What the short header leaves to the Detail tab, for the Triage tab, which has none of it. */
export function FindingMore({ d, paths }: { d: FindingDetail; paths: KillChainRef[] | null }) {
  const techniques = pathTechniques(paths);
  if (!d.risk_reasons.length && !paths?.length) return null;
  return (
    <details className="fp-more small">
      <summary>Why this risk, and how it could be used</summary>
      {d.risk_reasons.length > 0 && <p className="m-0">{d.risk_reasons.join(" · ")}</p>}
      <div className="inline wrap mt-6 kc-chips"><LikelihoodChip paths={paths} />{techniques}</div>
    </details>
  );
}

/** Title, severity, KEV, CVEs, risk and, once the kill chains are known, whether it is observed or only modelled, with its MITRE techniques. */
export function FindingHeader(props: { d: FindingDetail; paths: KillChainRef[] | null }) {
  const { d, paths } = props;
  const techniques = pathTechniques(paths);
  return (
    <>
      <div className="dtype">
        Finding · {AREA_LABEL[d.area] ?? d.area} · {toolLabel(d.tool)}
      </div>
      <div className="dtitle">
        <Chip tone={SEV_TONE[d.severity]}>{d.severity}</Chip> {d.group}
      </div>
      <div className="inline wrap small mt-6">
        <LikelihoodChip paths={paths} />
        {d.version_confidence && <ConfBadge c={d.version_confidence} />}
        {d.kev && <span className="chip sev-critical">CISA KEV</span>}
        {d.cves.map((c) => (
          <span key={c} className="chip mono">
            {c}
          </span>
        ))}
        {d.first_seen && <span className="chip" title="When this finding was first seen for the target">First seen {fmtDate(d.first_seen)} ({agePhrase(d.first_seen)})</span>}
        {overdueText(d) && <span className="chip sev-critical" title="Open longer than the remediation SLA set in Settings">{overdueText(d)}</span>}
      </div>
      {techniques && <div className="inline wrap small mt-6 kc-chips">{techniques}</div>}
      {d.risk_band && (
        <div className="inline wrap small mt-6">
          <RiskChip score={d.risk} band={d.risk_band} prefix="Risk " />
          {d.risk_reasons.length > 0 && <span className="muted small">{d.risk_reasons.join(" · ")}</span>}
        </div>
      )}
    </>
  );
}

export function FindingGuidance({ d }: { d: FindingDetail }) {
  return (
    <>
      {d.guidance.why && (
        <div className="dsec">
          <h4>Why it matters</h4>
          <p className="m-0">{d.guidance.why}</p>
        </div>
      )}
      {d.guidance.what && (
        <div className="dsec">
          <h4>What this is</h4>
          <p className="muted m-0">
            {d.guidance.what}
          </p>
        </div>
      )}
    </>
  );
}

export function FindingEvidenceSec(props: { d: FindingDetail; scanId: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const { d } = props;
  const filesLink: NavLink = { tab: "files", filter: d.raw.files_path ? { path: d.raw.files_path } : {} };
  return (
    <div className="dsec">
      <h4>Evidence</h4>
      {d.evidence && (d.evidence.observed || d.evidence.location || (d.evidence.fields && d.evidence.fields.length) || (d.evidence.instances && d.evidence.instances.length)) ? (
        <EvidenceView scanId={props.scanId} ev={d.evidence} onEntity={props.onEntity} />
      ) : d.raw.evidence ? <pre className="ev-raw">{d.raw.evidence}</pre> : <p className="muted small">No structured evidence string recorded for this finding.</p>}
      <div className="inline wrap">
        {d.raw.file && capabilities().files && (
          <a className="chip" href={fileUrl(props.scanId, d.raw.file)} target="_blank" rel="noreferrer" title="Open the exact artifact this finding came from">
            View raw artifact: {d.raw.file.split("/").pop()} ↗
          </a>
        )}
        {capabilities().files && <Button small kind="secondary" onClick={() => props.go(filesLink)}>
          {d.raw.file || d.raw.files_path ? `Browse ${d.raw.files_path || "run folder"} in Files ›` : "Browse the run folder ›"}
        </Button>}
      </div>
    </div>
  );
}

export function FindingInstances({ d, onEntity }: { d: FindingDetail; onEntity: OpenEntity }) {
  if (d.members.length <= 1) return null;
  return (
    <div className="dsec">
      <h4>Instances ({d.members.length})</h4>
      <div className="reflist">
        {d.members.slice(0, 60).map((m) => {
          const label = memberLabel(m, d.group);
          const secondary = m.host && m.host !== label ? m.host : m.evidence_ref && m.evidence_ref !== label ? m.evidence_ref : "";
          return (
            <button key={m.id} className="reflink linklike ta-left" onClick={() => onEntity("finding", m.id, d.members.slice(0, 60).map((y) => y.id))} title="Open this instance">
              <span className="rk">{m.severity}</span>
              <span><span className="mono small">{label}</span>{secondary ? <span className="muted small"> · {secondary}</span> : null}</span>
            </button>
          );
        })}
        {d.members.length > 60 && <span className="muted small">…and {d.members.length - 60} more</span>}
      </div>
    </div>
  );
}

export function FindingReferences({ d }: { d: FindingDetail }) {
  if (d.references.length === 0) return null;
  return (
    <div className="dsec">
      <h4>References</h4>
      <div className="reflist">
        {d.references.map((r) => (
          <span key={r.url} className="reflink">
            <span className="rk">{REF_KIND_LABEL[r.kind]}</span>
            <a href={r.url} target="_blank" rel="noreferrer">
              {r.label}
            </a>
          </span>
        ))}
      </div>
    </div>
  );
}

export function FindingFix({ d }: { d: FindingDetail }) {
  if (!d.guidance.fix) return null;
  return (
    <div className="dsec">
      <div className="reduce">
        <strong>Remediation.</strong> {d.guidance.fix}
      </div>
    </div>
  );
}

/** A numbered fix plan for one affected host, drafted by the local model (the same call the ticket draft uses). Advisory: never stored. */
export function RemediationSteps(props: { d: FindingDetail; scanId: string }) {
  const { d } = props;
  const open = d.hosts.filter((h) => !(d.hosts_resolved ?? []).includes(h));
  const hosts = open.length ? open : d.hosts;
  const [host, setHost] = useState(hosts[0] ?? "");
  const [steps, setSteps] = useState("");
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  if (!capabilities().generate || hosts.length === 0) return null;
  const gen = async () => {
    setBusy(true);
    try {
      const r = await api<{ content: string }>(`/api/scans/${props.scanId}/triage/ticket-ai`, { method: "POST", json: { host } });
      setSteps(r.content);
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't generate", "bad");
    } finally { setBusy(false); }
  };
  return (
    <div className="dsec">
      <div className="toolbar" style={{ justifyContent: "space-between", flexWrap: "wrap" }}>
        <h4 className="inline m-0"><AiMark advisory /> Fix steps</h4>
        <span className="inline wrap">
          {hosts.length > 1 && (
            <select value={host} onChange={(e) => { setHost(e.target.value); setSteps(""); }} aria-label="Host to draft fix steps for">
              {hosts.map((h) => <option key={h} value={h}>{h}</option>)}
            </select>
          )}
          {steps && <Button small kind="ghost" onClick={() => navigator.clipboard?.writeText(steps).then(() => toast("Copied", "good"))}>Copy</Button>}
          <Button small kind="ghost" onClick={gen} disabled={busy}>{busy ? "Thinking…" : steps ? "Regenerate" : "Generate steps with AI"}</Button>
        </span>
      </div>
      {steps ? <Md text={steps} /> : <p className="muted small">Draft numbered fix steps for {hosts.length > 1 ? "the chosen host" : hosts[0]} with your local model. They are advisory: check them before acting.</p>}
    </div>
  );
}

function FindingDetailView(props: { d: FindingDetail; scanId: string; go: (l: NavLink) => void; onEntity: OpenEntity }) {
  const { d } = props;
  const paths = useFindingPaths(props.scanId, d.id);
  return (
    <div>
      <FindingHeader d={d} paths={paths} />
      <div className="mt-6">
        <Button small kind="secondary" onClick={() => props.go({ tab: "finding", filter: { id: String(d.id) } })}>View full detail ›</Button>
      </div>

      <AiFindingExplainer scanId={props.scanId} id={d.id} />

      <FindingKillChains paths={paths} onEntity={props.onEntity} />

      {d.hosts.length > 0 && <AffectedHosts d={d} scanId={props.scanId} onEntity={props.onEntity} />}

      <FindingGuidance d={d} />
      <FindingEvidenceSec d={d} scanId={props.scanId} go={props.go} onEntity={props.onEntity} />
      <FindingInstances d={d} onEntity={props.onEntity} />
      <FindingReferences d={d} />
      <FindingFix d={d} />
    </div>
  );
}

// ---- surface map (treemap of issues + attack graph) -------------------------------------------
