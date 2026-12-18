import { useEffect, useRef, useState } from "react";
import { api, Scan } from "../api";
import { LAYOUTS, RailMode, setPrefs, usePrefs } from "../designs";
import { navigate } from "../router";
import type { Mode } from "../colorMode";
import { OV_SECTIONS, OvSec, pushView, useResultsOpen, useViewParams } from "../viewState";
import { Brand, Link } from "./ui";
import { DesignPicker } from "./DesignPicker";

const I = (d: string) => (
  <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={d} /></svg>
);
const ICON = {
  scans: "M3 12a9 9 0 1 0 3-6.7L3 8M3 3v5h5M12 8v4l3 2",
  add: "M12 5v14M5 12h14",
  gear: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z",
  theme: "M12 3a9 9 0 1 0 9 9c0-.5-.4-.9-.9-.9a4.5 4.5 0 0 1-4.7-4.7c0-.5-.4-.9-.9-.9A9 9 0 0 0 12 3zM7.5 12h.01M10 7.5h.01M10 16.5h.01",
  out: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9",
  info: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 16v-4M12 8h.01",
  demo: "M12 3l9 5-9 5-9-5zM3 13l9 5 9-5",
  search: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3",
  inv: "M4 7h16M4 12h16M4 17h16",
  risk: "M12 3l9.5 17h-19zM12 10v4M12 17h.01",
  work: "M9 11l3 3 8-8M20 12v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h9",
  out2: "M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9zM14 3v6h6",
};
const DEEP = [
  { id: "inventory", label: "Inventory", tab: "assets", icon: ICON.inv },
  { id: "risk", label: "Risk", tab: "risk", icon: ICON.risk },
  { id: "work", label: "Work", tab: "dashboard", icon: ICON.work },
  { id: "outputs", label: "Outputs", tab: "ai", icon: ICON.out2 },
] as const;
const GROUP: Record<string, string> = { assets: "inventory", ips: "inventory", dns: "inventory", risk: "risk", paths: "risk", dashboard: "work", findings: "work", finding: "work", triage: "work", changes: "work", ai: "outputs", reports: "outputs", files: "outputs" };

const shortDate = (iso: string) => new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short" });

/** The sidebar of the Rail, Sidebar and Chapters layouts (#181): sections of the open scan, the global links, and at the
 *  bottom the scans view, settings, the quick theme controls and sign out. CSS decides how much of it shows. */
export function SideNav(props: { path: string; scanId: string | null; onLogout?: () => void; ai?: React.ReactNode; mode: Mode; onMode: (m: Mode) => void;
  /** The static demo (#185): no search, About or Demo links, no sign out, and the scan button shows `demoScan` instead of asking the API. */
  demo?: boolean; demoScan?: { domain: string; date: string } | null }) {
  const { layout, rail, color, theme } = usePrefs();
  const { tab, sec } = useViewParams(props.path);
  const resultsOpen = useResultsOpen();
  const [scan, setScan] = useState<Scan | null>(null);
  const [pop, setPop] = useState(false);
  const [spy, setSpy] = useState<OvSec>("posture");
  const popRef = useRef<HTMLDivElement>(null);
  const popBtn = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    setScan(null);
    if (!props.scanId || props.demo) return;
    api<{ scans: Scan[] }>("/api/scans").then((r) => setScan(r.scans.find((x) => x.id === props.scanId) ?? null)).catch(() => {});
  }, [props.scanId, props.demo]);

  useEffect(() => {   // the popover closes on Escape (focus returns to its button) and on a click outside it
    if (!pop) return;
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") { setPop(false); popBtn.current?.focus(); } };
    const down = (e: MouseEvent) => { if (!popRef.current?.contains(e.target as Node) && !popBtn.current?.contains(e.target as Node)) setPop(false); };
    document.addEventListener("keydown", key);
    document.addEventListener("mousedown", down);
    return () => { document.removeEventListener("keydown", key); document.removeEventListener("mousedown", down); };
  }, [pop]);
  useEffect(() => setPop(false), [props.path]);

  const chapters = layout === "chapters";
  useEffect(() => {   // Chapters: the section being read lights up in the sidebar
    if (!chapters || !resultsOpen || tab !== "overview") return;
    const on = () => {
      let cur: OvSec = "posture";
      for (const x of OV_SECTIONS) if ((document.getElementById(`sec-${x.id}`)?.getBoundingClientRect().top ?? 1e9) < 140) cur = x.id;
      setSpy(cur);
    };
    on();
    window.addEventListener("scroll", on, { passive: true });
    return () => window.removeEventListener("scroll", on);
  }, [chapters, resultsOpen, tab]);

  const openSec = (id: OvSec) => {
    if (chapters) {
      const go = () => document.getElementById(`sec-${id}`)?.scrollIntoView({ behavior: "smooth", block: "start" });
      if (tab !== "overview") { pushView({ tab: "overview", filter: {} }); setTimeout(go, 250); } else go();
    } else pushView({ tab: "overview", filter: {}, sec: id });
  };
  const here = (id: OvSec) => tab === "overview" && (chapters ? spy === id : sec === id);
  const group = GROUP[tab];
  const showSecs = !!props.scanId && resultsOpen;
  const wide = layout !== "rail" || rail === "pinned";
  const pill = props.demo ? (props.demoScan ? { root_domain: props.demoScan.domain, created_at: props.demoScan.date } : null) : scan;
  const linkOn = (to: string) => (to === "/" ? props.path === "/" : props.path.startsWith(to));

  return (
    <nav className={`rail${pop ? " pop-open" : ""}`} aria-label="Main" data-wide={wide || undefined}>
      <Link to="/" className="rail-brand" title="All scans"><Brand /></Link>
      <div className="rail-scroll">
        {showSecs && (
          <>
            <div className="rail-cap">Overview</div>
            <ul>
              {OV_SECTIONS.map((x, i) => (
                <li key={x.id}>
                  <button className={`rail-link${here(x.id) ? " active" : ""}`} onClick={() => openSec(x.id)} title={x.label} aria-current={here(x.id) ? "true" : undefined}>
                    <span className="rail-ico">{chapters ? <b aria-hidden="true">{String(i + 1).padStart(2, "0")}</b> : I(x.icon)}</span>
                    <span className="rail-txt"><span className="rail-name">{x.label}</span><small>{x.sub}</small></span>
                  </button>
                </li>
              ))}
            </ul>
            <div className="rail-cap">Dig deeper</div>
            <ul>
              {DEEP.map((x) => (
                <li key={x.id}>
                  <button className={`rail-link${group === x.id ? " active" : ""}`} onClick={() => pushView({ tab: x.tab, filter: {} })} title={x.label} aria-current={group === x.id ? "true" : undefined}>
                    <span className="rail-ico">{I(x.icon)}</span>
                    <span className="rail-txt"><span className="rail-name">{x.label}</span></span>
                  </button>
                </li>
              ))}
            </ul>
          </>
        )}
        <div className="rail-cap">Workspace</div>
        <ul>
          <li><Link to="/scans/new" className={`rail-link${linkOn("/scans/new") ? " active" : ""}`} title="New scan"><span className="rail-ico">{I(ICON.add)}</span><span className="rail-txt"><span className="rail-name">New scan</span></span></Link></li>
          {!props.demo && (
            <>
              <li><button className="rail-link" onClick={() => window.dispatchEvent(new Event("cmdk-open"))} title="Command palette"><span className="rail-ico">{I(ICON.search)}</span><span className="rail-txt"><span className="rail-name">Search</span><small>⌘K</small></span></button></li>
              <li><Link to="/about" className={`rail-link${linkOn("/about") ? " active" : ""}`} title="About"><span className="rail-ico">{I(ICON.info)}</span><span className="rail-txt"><span className="rail-name">About</span></span></Link></li>
              <li><Link to="/demo" className={`rail-link${linkOn("/demo") ? " active" : ""}`} title="Demo"><span className="rail-ico">{I(ICON.demo)}</span><span className="rail-txt"><span className="rail-name">Demo</span></span></Link></li>
            </>
          )}
        </ul>
      </div>
      <div className="rail-foot">
        <Link to="/" className={`rail-scan${props.path === "/" ? " active" : ""}`} title="All scans, and start a new one">
          <span className="rail-ico">{I(ICON.scans)}</span>
          <span className="rail-txt">
            <span className="rail-name">{pill ? pill.root_domain : "All scans"}</span>
            <small>{pill ? `${shortDate(pill.created_at)} · all scans` : "History and new scans"}</small>
          </span>
        </Link>
        <div className="rail-icons">
          <Link to="/settings" className={`rail-icon${linkOn("/settings") ? " active" : ""}`} title="Settings" aria-label="Settings">{I(ICON.gear)}</Link>
          <button ref={popBtn} className="rail-icon" title="Theme" aria-label="Theme" aria-expanded={pop} aria-controls="theme-pop" onClick={() => setPop((v) => !v)}>{I(ICON.theme)}</button>
          {props.onLogout && <button className="rail-icon" title="Sign out" aria-label="Sign out" onClick={props.onLogout}>{I(ICON.out)}</button>}
        </div>
        {props.ai && <div className="rail-ai">{props.ai}</div>}
      </div>
      {pop && (
        <div ref={popRef} id="theme-pop" className="theme-pop" role="dialog" aria-label="Theme">
          <div className="tp-h">Colour</div>
          <DesignPicker value={theme ? null : color} onChange={(color) => setPrefs({ color })} label />
          {!theme && (
            <>
              <div className="tp-h">Mode</div>
              <div className="seg" role="radiogroup" aria-label="Light or dark">
                {(color === "classic" ? (["auto", "light", "dark"] as const) : (["light", "dark"] as const)).map((m) => {
                  const on = props.mode === m || (m === "dark" && props.mode === "auto" && color !== "classic");   // the other colours are dark unless light is chosen (#201)
                  return <button key={m} role="radio" aria-checked={on} className={on ? "on" : ""} onClick={() => props.onMode(m)}>{m[0].toUpperCase() + m.slice(1)}</button>;
                })}
              </div>
            </>
          )}
          {layout === "rail" && (
            <>
              <div className="tp-h">Sidebar</div>
              <div className="seg" role="radiogroup" aria-label="Sidebar behaviour">
                {([["hover", "Slide out"], ["pinned", "Expanded"]] as [RailMode, string][]).map(([v, l]) => (
                  <button key={v} role="radio" aria-checked={rail === v} className={rail === v ? "on" : ""} onClick={() => setPrefs({ rail: v })}>{l}</button>
                ))}
              </div>
            </>
          )}
          <div className="tp-h">Layout: {LAYOUTS.find((x) => x.id === layout)?.label}</div>
          <button className="tp-more" onClick={() => { setPop(false); navigate("/settings/appearance"); }}>More theme settings →</button>
        </div>
      )}
    </nav>
  );
}
