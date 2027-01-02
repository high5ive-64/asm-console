import { useEffect, useMemo, useState } from "react";
import { enableDemo, disableDemo, demoScan } from "../api";
import { ageless } from "../demoAdapter";
import { Results } from "./Results";
import { SectionsCtx } from "./results/shared";

type Snapshot = { scanId: string; meta: Record<string, unknown>; endpoints: Record<string, unknown> };

export function DemoBanner({ domain }: { domain: string }) {
  return (
    <div className="banner banner-info" style={{ marginBottom: 12 }}>
      <strong>Demo — sample data.</strong> This is a synthetic scan of the fictional company{" "}
      <code>{domain}</code>, built for this demo. The hosts, IPs (documentation ranges), findings and people are
      invented, and exploit-likelihood scores are illustrative. CVE ids, KEV status and standards references (MITRE
      ATT&amp;CK/ATLAS, CWE, OWASP, NVD, EPSS, CISA KEV) are real, so the mappings stay clickable. The data is a
      point-in-time export; report generation and raw-evidence files are disabled.
    </div>
  );
}

/** Mounts the real Results UI against an in-memory sample snapshot. */
export function DemoView({ snap: frozen, standalone }: { snap: Snapshot; standalone?: boolean }) {
  // dates move with the viewer's clock, so the demo story doesn't age (#103)
  const snap = useMemo(() => ageless(frozen), [frozen]);
  // enable synchronously so Results' first data fetches resolve from the snapshot
  enableDemo(snap, standalone);
  // when the in-app Demo tab unmounts, turn demo mode back off so real scans aren't
  // answered from the snapshot (which would, e.g., refuse their raw files and report builds)
  useEffect(() => () => { if (!standalone) disableDemo(); }, [standalone]);
  const root = (demoScan() as { root_domain: string }).root_domain;
  return (
    <div className="page">
      <Results scan={demoScan()} head={
        <div className="results-head scan-id">
          <h1 className="mono">{root}</h1>
          <span className="muted small">Sample data (synthetic)</span>
        </div>
      }>
        <DemoBanner domain={root} />
      </Results>
    </div>
  );
}

/** In-app Demo tab: fetches the bundled snapshot asset, then renders the demo view. */
export function DemoPage() {
  const [snap, setSnap] = useState<Snapshot | null>(null);
  const [err, setErr] = useState(false);
  useEffect(() => {
    fetch("/assets/demo_snapshot.json")
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then(setSnap)
      .catch(() => setErr(true));
  }, []);
  if (err) return <div className="page"><h1>Demo</h1><p className="muted">Demo snapshot not found. Rebuild the image (make build) to bundle it.</p></div>;
  if (!snap) return <div className="page boot">Loading demo…</div>;
  // the sidebar lists the sections of a saved scan only, so here they are all on one page
  return <SectionsCtx.Provider value={false}><DemoView snap={snap} /></SectionsCtx.Provider>;
}
