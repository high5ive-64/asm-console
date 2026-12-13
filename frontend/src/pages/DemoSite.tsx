import { useEffect, useState } from "react";
import { AppearanceTab } from "../components/AppearanceSettings";
import { SideNav } from "../components/SideNav";
import { Button, Card } from "../components/ui";
import { useColorMode } from "../colorMode";
import { Company, SeriesPoint, loadCompanies, loadSnapshot } from "../demoCompanies";
import type { DemoSnapshot } from "../demoAdapter";
import { match, navigate, usePath } from "../router";
import { SectionsCtx } from "./results/shared";
import { DemoView } from "./Demo";

// The public demo (GitHub Pages): the same Rail / Sidebar / Chapters shell as the app, over several invented companies, each
// with a scan history (#185). Routes live in the hash (#/c/kestrel) because Pages can't serve deep links.

const day = (iso: string): string => new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });

const NOTE = "Demo: sample data. Five invented companies with their own scan histories; hosts, IPs (documentation ranges), findings and people are made up.";

function ScansView({ companies }: { companies: Company[] }) {
  return (
    <div className="page">
      <div className="page-head"><h1>Scans</h1></div>
      <div className="banner banner-info">
        <strong>{NOTE.split(":")[0]}:</strong>{NOTE.slice(NOTE.indexOf(":") + 1)} Open a company's latest scan to explore it; the
        earlier scans show how its rating moved, and the Change and trend views use them. The data is a point-in-time export, and
        report generation and raw-evidence files are switched off.
      </div>
      {companies.map((c) => (
        <Card
          key={c.slug}
          title={<><span>{c.label}</span> <span className="mono muted small">{c.domain}</span></>}
          actions={<Button kind="primary" onClick={() => navigate(`/c/${c.slug}`)}>Open latest scan</Button>}
        >
          <p className="muted small mt-0">{c.blurb}</p>
          <table className="table demo-scans">
            <thead>
              <tr><th>Finished</th><th>Result</th><th>High / critical</th><th>Medium</th><th>Low</th><th className="hide-sm">Hosts</th></tr>
            </thead>
            <tbody>
              {[...c.series].reverse().map((s: SeriesPoint, i) => (
                <tr key={s.id} className={i === 0 ? "" : "demo-old"} title={i === 0 ? undefined : "Only the latest scan of each company is included in the demo"}>
                  <td>{day(s.finished_at)}{i === 0 && <small className="muted"> · latest</small>}</td>
                  <td><span className={`rag-pill rag-pill-${s.rag}`}>{s.rag}</span></td>
                  <td>{s.high_critical}</td>
                  <td>{s.medium}</td>
                  <td>{s.low}</td>
                  <td className="hide-sm">{s.hosts_in_scope}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      ))}
    </div>
  );
}

function CompanyPage({ co }: { co: Company }) {
  const [snap, setSnap] = useState<DemoSnapshot | null>(null);
  const [err, setErr] = useState(false);
  useEffect(() => { loadSnapshot(co).then(setSnap).catch(() => setErr(true)); }, [co]);
  if (err) return <div className="page"><h1>{co.label}</h1><p className="muted">This company's sample data didn't load. Reload the page to try again.</p></div>;
  if (!snap) return <div className="page boot">Loading {co.label}…</div>;
  return <DemoView snap={snap} standalone />;
}

const Stub = ({ title, children }: { title: string; children: React.ReactNode }) => (
  <div className="page">
    <div className="page-head"><h1>{title}</h1></div>
    <div className="banner banner-info">{children}</div>
  </div>
);

export function DemoSite() {
  const path = usePath();
  const [mode, setMode] = useColorMode();
  const [companies, setCompanies] = useState<Company[] | null>(null);
  const [err, setErr] = useState(false);
  useEffect(() => { loadCompanies().then(setCompanies).catch(() => setErr(true)); }, []);
  useEffect(() => { window.scrollTo({ top: 0 }); }, [path]);   // a block body: scrollTo may return a Promise, which React would take for a cleanup

  const m = match("/c/:slug", path);
  const co = (m && companies?.find((c) => c.slug === m.slug)) || null;
  let page;
  if (err) page = <Stub title="Demo">The demo data didn't load. Reload the page to try again.</Stub>;
  else if (!companies) page = <div className="page boot">Loading demo…</div>;
  else if (path === "/") page = <ScansView companies={companies} />;
  else if (m) page = co ? <CompanyPage key={co.slug} co={co} /> : <Stub title="Not found">There is no such company in the demo. <a href="#/">Back to Scans</a></Stub>;
  else if (path.startsWith("/settings"))
    page = (
      <div className="page">
        <div className="page-head"><h1>Settings</h1></div>
        <div className="banner banner-info">In the demo only Appearance is available. Credentials, AI and scan settings are in the full app.</div>
        <AppearanceTab demo />
      </div>
    );
  else if (path === "/scans/new") page = <Stub title="New scan">Starting a scan needs the full app and a domain you are authorised to assess. The demo only shows results. <a href="#/">Back to Scans</a></Stub>;
  else page = <Stub title="Not found">There is nothing at this address. <a href="#/">Back to Scans</a></Stub>;

  const latest = co?.series[co.series.length - 1];
  return (
    <div className="shell">
      <SideNav
        key={co?.slug ?? "all"}
        demo
        path={path}
        scanId={co ? co.scanId : null}
        demoScan={co && latest ? { domain: co.domain, date: latest.finished_at } : null}
        mode={mode}
        onMode={setMode}
      />
      <main className="main"><SectionsCtx.Provider value={true}>{page}</SectionsCtx.Provider></main>
    </div>
  );
}
