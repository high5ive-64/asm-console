import { useEffect, useState } from "react";
import { api, Scan, SecretStatus } from "../api";
import { Chip, Button, Card, Empty, fmtDate, Link } from "../components/ui";
import { Glance, sevSegs } from "../components/Glance";
import { navigate } from "../router";
import { daysAgo } from "../transforms";

const STATUS_TONE: Record<string, "good" | "warn" | "bad" | "info" | "muted"> = {
  draft: "muted",
  discovering: "info",
  awaiting_scope: "warn",
  ready: "info",
  running: "info",
  completed: "good",
  completed_with_errors: "warn",
  failed: "bad",
  cancelled: "muted",
  interrupted: "warn",
};

export function HomePage() {
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [missing, setMissing] = useState<string[]>([]);
  const [hist, setHist] = useState<Record<string, { rag: string; values: Record<string, number>; severity: Record<string, number> }>>({});

  useEffect(() => {
    api<{ scans: Scan[] }>("/api/scans").then((r) => setScans(r.scans));
    api<{ scans: typeof hist }>("/api/history").then((r) => setHist(r.scans)).catch(() => {});
    api<{ secrets: SecretStatus[] }>("/api/secrets").then((r) =>
      setMissing(r.secrets.filter((s) => !s.set && ["shodan", "securitytrails", "virustotal"].includes(s.name)).map((s) => s.label))
    );
  }, []);

  const latest = scans?.find((s) => s.finished_at && hist[s.id]);    // newest first; a scan on its first run has no finish time
  return (
    <div className="page">
      <div className="page-head">
        <h1>Scans</h1>
        <Button kind="primary" onClick={() => navigate("/scans/new")}>
          New scan
        </Button>
      </div>

      {latest && <LatestScan scan={latest} hist={hist[latest.id]} />}
      <Card>
        {scans === null ? (
          <Empty>Loading…</Empty>
        ) : scans.length === 0 ? (
          <Empty>No scans yet. Start with a domain you're authorised to assess.</Empty>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Created</th>
                <th>Root domain</th>
                <th>Status</th>
                <th>Result</th>
                <th>Hosts</th>
                <th>High / medium</th>
                <th>Unknown</th>
                <th>Finished</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((s) => (
                <tr key={s.id} className="row-link" tabIndex={0} role="link" onClick={() => navigate(`/scans/${s.id}`)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); navigate(`/scans/${s.id}`); } }}>
                  <td>{fmtDate(s.created_at)}</td>
                  <td className="mono">{s.root_domain}</td>
                  <td>
                    <Chip tone={STATUS_TONE[s.status] ?? "muted"}>{s.status.replace(/_/g, " ")}</Chip>
                  </td>
                  <td>{hist[s.id] ? <span className={`rag-pill rag-pill-${hist[s.id].rag}`}>{hist[s.id].rag}</span> : ""}</td>
                  <td>{hist[s.id]?.values.hosts_in_scope ?? ""}</td>
                  <td>{hist[s.id] ? `${hist[s.id].values.high_findings} / ${hist[s.id].values.medium_findings}` : ""}</td>
                  <td>{hist[s.id]?.values.unknown_hosts ?? ""}</td>
                  <td>{fmtDate(s.finished_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      {missing.length > 0 && (
        <div className="banner banner-warn gap-top">
          Discovery works best with API keys. Not set: {missing.join(", ")}. <Link to="/settings">Add keys in Settings</Link>.
        </div>
      )}
    </div>
  );
}

/** How old the newest result is and what in it needs you, from the figures the list below already has. */
function LatestScan({ scan, hist }: { scan: Scan; hist: { rag: string; values: Record<string, number>; severity: Record<string, number> } }) {
  const { high_findings: high, unknown_hosts: unknown } = hist.values;
  const at = `/scans/${scan.id}`;
  const total = Object.values(hist.severity).reduce((n, v) => n + v, 0);
  return (
    <section className="card" aria-label="Latest scan">
      <div className="card-body">
        <div className="inline wrap">
          <strong className="mono">{scan.root_domain}</strong>
          <span className={`rag-pill rag-pill-${hist.rag}`}>{hist.rag}</span>
          <span className="muted">Last scanned {fmtDate(scan.started_at ?? scan.finished_at)}, {daysAgo(scan.started_at ?? scan.finished_at!)}.</span>
        </div>
        <Glance name="Open findings by severity" segs={sevSegs((s) => hist.severity[s] ?? 0)} onPick={(s) => navigate(`${at}?tab=findings&severity=${s}`)}>
          <b>{total}</b> open finding{total === 1 ? "" : "s"} in the latest scan.
        </Glance>
        <p className="mb-0">
          {high || unknown ? (
            <>
              Needs you:{" "}
              {high > 0 && <Link to={`${at}?tab=findings&severity=critical%2Chigh`}>{high} high or critical finding{high === 1 ? "" : "s"}</Link>}
              {high > 0 && unknown > 0 && " and "}
              {unknown > 0 && <Link to={`${at}?tab=triage&stage=identify&hide_cmdb=true`}>{unknown} unknown host{unknown === 1 ? "" : "s"}</Link>}.
            </>
          ) : "No high or critical findings and no unknown hosts."}
          {scan.status === "running" ? " It is running again, so these figures may change."
            : scan.status !== "completed" && " Some checks didn't finish, so there may be more."}
        </p>
      </div>
    </section>
  );
}
