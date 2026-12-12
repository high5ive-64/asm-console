// The Reports tab (Outputs): generated reports and their previews.
import { useEffect, useState } from "react";
import { api, apiBlob, capabilities, ApiError, ReportPreview } from "../../api";
import { Badge, Button, Card, Empty, fmtDate, useToast } from "../../components/ui";

// ---- reports (M6: board-ready PDF export with a review step) -----------------------------------
const KIND_META: Record<string, { desc: string; audience: string; download?: boolean }> = {
  master: {
    desc: "The full report: executive summary, what changed, every finding with embedded evidence, authoritative references (NVD/KEV/EPSS, CWE, OWASP, NIST 800-53) and remediation, full kill-chain attack paths, and appendices (CVE register, asset inventory, agent surface, email & brand, framework coverage, evidence index).",
    audience: "Board → engineering (one document)",
  },
  "share-zip": {
    desc: "The full report, redacted (host names and IPs pseudonymised to asset-01 / ip-07), plus a README — zipped so it's safe to send to a vendor, insurer or the board. CVE ids, severities and all mappings are kept.",
    audience: "Vendors / insurers / board",
    download: true,
  },
};

export function ReportsTab(props: { scanId: string }) {
  const [kind, setKind] = useState<string>("master");
  const [prev, setPrev] = useState<ReportPreview | null>(null);
  const [redact, setRedact] = useState(false);
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const forcedRedact = kind === "share-zip";
  useEffect(() => {
    setPrev(null);
    api<ReportPreview>(`/api/scans/${props.scanId}/report/preview?kind=${kind}`)
      .then((p) => {
        setPrev(p);
        setRedact(p.redacted_by_default);
      })
      .catch(() => setPrev(null));
  }, [props.scanId, kind]);

  async function generate() {
    const red = forcedRedact || redact;
    setBusy(true);
    try {
      const { blob, filename } = await apiBlob(`/api/scans/${props.scanId}/report?kind=${kind}${red ? "&redacted=1" : ""}`);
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
      <div className="banner banner-info small">
        <strong>Review before you share.</strong> Pick a report, check the summary of what it will contain, then generate the PDF. Reports are built
        from the same data as this dashboard, so nothing here will disagree with the figures above.
      </div>
      <div className="report-grid">
        {kinds.map((k) => {
          const m = KIND_META[k.kind];
          if (!m) return null;
          return (
            <button key={k.kind} className={`report-card ${kind === k.kind ? "on" : ""}`} onClick={() => setKind(k.kind)} aria-pressed={kind === k.kind}>
              <span className="report-card-title">
                {k.title || k.kind}
                {m.download && <Badge tone="muted">zip</Badge>}
              </span>
              <span className="small muted">{m.desc}</span>
              <span className="report-card-aud small">For: {m.audience}</span>
            </button>
          );
        })}
      </div>

      <Card title="What this report will contain">
        {!prev ? (
          <Empty>Loading…</Empty>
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
                <li key={i}>{s}</li>
              ))}
            </ul>
            <label className={`report-redact ${forcedRedact ? "muted" : ""}`}>
              <input type="checkbox" checked={forcedRedact || redact} disabled={forcedRedact || !capabilities().reports} onChange={(e) => setRedact(e.target.checked)} />{" "}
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
          <p className="muted small" style={{ marginTop: 0 }}>A JSON snapshot of every asset and finding — with CVEs, exploitability and first-seen — for external tooling or your own scripts.</p>
          <a className="linklike" href={`/api/scans/${props.scanId}/export.json`} download>Download JSON ↓</a>
        </Card>
      )}
    </div>
  );
}

// ---- finding detail drawer (drill-down to references + raw evidence) -------------------------------
