// The Reports tab (Outputs): generated reports and their previews.
import { useEffect, useState } from "react";
import { api, apiBlob, capabilities, ApiError, NavLink, ReportPreview } from "../../api";
import { Chip, Button, Card, Empty, fmtDate, LoadError, useToast } from "../../components/ui";
import { Glance, sevSegs } from "../../components/Glance";
import { useScan } from "../../scanData";
import { everyFinding, isClosed, pickFindings } from "./shared";

// ---- reports (M6: board-ready PDF export with a review step) -----------------------------------
const KIND_META: Record<string, { reader: string; leaves: boolean; desc: string; audience: string; download?: boolean }> = {
  master: {
    reader: "Your team",
    leaves: false,
    desc: "The full report: executive summary, what changed, every finding with embedded evidence, authoritative references (NVD/KEV/EPSS, CWE, OWASP, NIST 800-53) and remediation, full kill-chain attack paths, and appendices (CVE register, asset inventory, agent surface, email & brand, framework coverage, evidence index).",
    audience: "Your own people, engineers included (one document)",
  },
  "share-zip": {
    reader: "Someone outside",
    leaves: true,
    desc: "The full report, redacted (host names and IPs pseudonymised to asset-01 / ip-07), plus a README — zipped so it's safe to send to a vendor, insurer or the board. CVE ids, severities and all mappings are kept.",
    audience: "Vendors / insurers / board",
    download: true,
  },
};

/** Where the app shows what a section of the report is built from, by the words it starts with. */
const sections = (): [string, NavLink][] => [
  ["Executive summary", { tab: "risk", filter: {} }], ["What changed", { tab: "changes", filter: {} }], ["Detailed findings", { tab: "findings", filter: everyFinding() }],
  ["CVE register", { tab: "findings", filter: { area: "vulns" } }], ["Attack paths", { tab: "paths", filter: {} }], ["AI-agent", { tab: "assets", filter: { tag: "agent" } }], ["Appendices", { tab: "assets", filter: {} }],
];
const sectionLink = (s: string) => sections().find(([start]) => s.startsWith(start))?.[1];

export function ReportsTab(props: { scanId: string; go: (l: NavLink) => void }) {
  const open = useScan(props.scanId, "/findings", pickFindings).data?.filter((f) => !isClosed(f));
  const [kind, setKind] = useState<string>("master");
  const choice = `${props.scanId}/${kind}`;
  const [loaded, setLoaded] = useState<{ choice: string; preview: ReportPreview } | null>(null);
  const prev = loaded?.choice === choice ? loaded.preview : null;
  // the tick is the reader's alone: an answer from the server, however late, only supplies the default
  const [tick, setTick] = useState<{ choice: string; on: boolean } | null>(null);
  const [failed, setFailed] = useState<{ choice: string; error: unknown } | null>(null);
  const [tries, setTries] = useState(0);
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const forcedRedact = kind === "share-zip";
  const redact = forcedRedact || (tick?.choice === choice ? tick.on : prev?.redacted_by_default ?? true);
  useEffect(() => {
    let current = true;
    setFailed(null);
    api<ReportPreview>(`/api/scans/${props.scanId}/report/preview?kind=${kind}`)
      .then((p) => {
        if (current) setLoaded({ choice, preview: p });
      })
      .catch((error: unknown) => { if (current) setFailed({ choice, error }); });   // no preview: no Redact box and no Generate button
    return () => { current = false; };
  }, [props.scanId, kind, choice, tries]);

  async function generate() {
    setBusy(true);
    try {
      const { blob, filename } = await apiBlob(`/api/scans/${props.scanId}/report?kind=${kind}${redact ? "&redacted=1" : ""}`);
      const blobUrl = URL.createObjectURL(blob);
      if (KIND_META[kind]?.download) {
        const a = document.createElement("a");
        a.href = blobUrl;
        a.download = filename ?? `${kind}.zip`;
        document.body.appendChild(a);
        a.click();
        a.remove();
      } else {
        window.open(blobUrl, "_blank", "noopener");
      }
      setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);
      // what was built, not what the box says now: this tab may have been opened afresh meanwhile
      toast(redact ? "Report ready, redacted." : "Report ready, with real host names and IPs: keep it inside your team.", redact ? "good" : "info");
    } catch (e) {
      const msg = e instanceof ApiError ? e.message : "Could not reach the server to build the report.";
      toast(msg.includes("typst") ? "PDF engine unavailable in this build — rebuild the image (make build) to enable reports." : msg, "bad");
    } finally {
      setBusy(false);
    }
  }

  const kinds = prev?.kinds ?? Object.keys(KIND_META).map((k) => ({ kind: k, title: "" }));
  return (
    <div className="stack">
      {open && (
        <Glance name="Open findings by severity" segs={sevSegs((s) => open.filter((f) => f.severity === s).length)} onPick={(s) => props.go({ tab: "findings", filter: { severity: s } })}>
          The report is built from this scan&apos;s <b>{open.length}</b> open finding{open.length === 1 ? "" : "s"}.
        </Glance>
      )}
      <div className="banner banner-info small">
        <strong>Review before you share.</strong> Pick a report, check the summary of what it will contain, then generate the PDF. Reports are built
        from the same data as this dashboard, so nothing here will disagree with the figures above.
      </div>
      <h2 id="report-reader">Who will read it?</h2>
      <div className="report-grid" role="group" aria-labelledby="report-reader">
        {kinds.map((k) => {
          const m = KIND_META[k.kind];
          if (!m) return null;
          return (
            <button key={k.kind} className={`report-card ${kind === k.kind ? "on" : ""}`} onClick={() => setKind(k.kind)} disabled={busy} aria-pressed={kind === k.kind}>
              <span className="report-card-title">
                {m.reader}
                <Chip size="sm" tone={m.leaves ? "warn" : "info"}>{m.leaves ? "leaves your team" : "keep inside your team"}</Chip>
              </span>
              <span className="report-card-title small">
                {k.title || k.kind}
                {m.download && <Chip tone="muted">zip</Chip>}
              </span>
              <span className="small muted">{m.desc}</span>
              <span className="report-card-aud small">For: {m.audience}</span>
            </button>
          );
        })}
      </div>

      <Card title="What this report will contain">
        {!prev ? (
          failed?.choice === choice ? <LoadError what="what the report will contain" error={failed.error} onRetry={() => setTries((n) => n + 1)} /> : <Empty>Loading…</Empty>
        ) : (
          <div className="stack">
            <div className="toolbar wrap">
              <span className="small muted">
                {prev.root_domain} · {prev.rag.toUpperCase()}
                {prev.against && prev.against.finished_at ? ` · compared with the scan from ${fmtDate(prev.against.finished_at)}` : " · no previous scan to compare"}
              </span>
            </div>
            <ul className="report-contents">
              {prev.sections.map((s, i) => (
                <li key={i}>{sectionLink(s) ? <button type="button" className="linklike ta-left" onClick={() => props.go(sectionLink(s)!)}>{s}</button> : s}</li>
              ))}
            </ul>
            <label className={`report-redact ${forcedRedact ? "muted" : ""}`}>
              <input type="checkbox" checked={redact} disabled={forcedRedact || busy || !capabilities().reports} onChange={(e) => setTick({ choice, on: e.target.checked })} />{" "}
              Redact host names and IPs (pseudonyms like asset-01, ip-07){forcedRedact ? " — always on for the share pack" : ""}
            </label>
            {!capabilities().reports ? (
              <div className="toolbar">
                <span className="small muted">Report generation is disabled in the demo. This is a preview of what the full PDF / share pack contains — every host and IP in this snapshot is already pseudonymised (asset-01, ip-07).</span>
              </div>
            ) : (
              <div className="toolbar">
                <Button kind="primary" onClick={generate} disabled={busy}>
                  {busy ? "Generating…" : KIND_META[kind]?.download ? "Generate & download zip" : "Generate PDF"}
                </Button>
                <span className="small muted">Opens in a new tab. Saved under the scan's run folder (reports/).</span>
              </div>
            )}
          </div>
        )}
      </Card>
      {capabilities().reports && (
        <Card title="Machine-readable export">
          <p className="muted small mt-0">A JSON snapshot of every asset and finding — with CVEs, exploitability and first-seen — for external tooling or your own scripts.</p>
          <a className="linklike" href={`/api/scans/${props.scanId}/export.json`} download>Download JSON ↓</a>
        </Card>
      )}
    </div>
  );
}

// ---- finding detail drawer (drill-down to references + raw evidence) -------------------------------
