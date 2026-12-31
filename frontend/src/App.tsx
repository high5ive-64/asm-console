import { useEffect, useState } from "react";
import { api, setCsrf, setUnauthorisedHandler } from "./api";
import { Chip, Link, Brand, NavMenuButton, useMenu } from "./components/ui";
import { ScanList } from "./components/ScanList";
import { DesignPicker } from "./components/DesignPicker";
import { setPrefs, usePrefs } from "./designs";
import { SideNav } from "./components/SideNav";
import { useColorMode } from "./colorMode";
import { SectionsCtx } from "./pages/results/shared";
import { CommandPalette } from "./components/CommandPalette";
import { match, navigate, usePath } from "./router";
import { LoginPage } from "./pages/Login";
import { HomePage } from "./pages/Home";
import { SettingsPage } from "./pages/Settings";
import { AboutPage } from "./pages/About";
import { NewScanPage } from "./pages/NewScan";
import { ScanPage } from "./pages/Scan";
import { DemoPage } from "./pages/Demo";

const NAV = [
  { to: "/", label: "Home", icon: "⌂" },
  { to: "/scans/new", label: "New scan", icon: "＋" },
  { to: "/settings", label: "Settings", icon: "⚙" },
  { to: "/about", label: "About", icon: "ⓘ" },
  { to: "/demo", label: "Demo", icon: "◈" },
];

function AiChip({ path }: { path: string }) {
  const [cfg, setCfg] = useState<{ configured: boolean; model: string } | null>(null);
  useEffect(() => {
    api<{ configured: boolean; model: string }>("/api/ai/config").then(setCfg).catch(() => setCfg(null));
  }, [path]);
  if (!cfg) return null;
  const on = cfg.configured && !!cfg.model;
  return (
    <Link to="/settings/ai" className={`ai-chip ${on ? "on" : "off"}`} >
      <span className="ai-chip-dot" aria-hidden="true" />
      {on ? <>AI · <b title={cfg.model}>{cfg.model}</b></> : <>Set up AI →</>}
    </Link>
  );
}

export function App() {
  const path = usePath();
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [theme, setTheme] = useColorMode();
  const { layout, color: design, theme: installedTheme } = usePrefs();
  const cycleTheme = () => setTheme((t) => (design === "classic" ? (t === "auto" ? "light" : t === "light" ? "dark" : "auto") : t === "light" ? "dark" : "light"));   // the other colours have no Auto (#201)

  const menu = useMenu();   // the Original layout's phone menu; the others have SideNav's
  const setMenu = menu.setOpen;
  useEffect(() => setMenu(false), [path, setMenu]);

  useEffect(() => {
    setUnauthorisedHandler(() => {
      setCsrf(null);
      setAuthed(false);
    });
    api<{ authenticated: boolean; csrf: string | null }>("/api/auth/status")
      .then((s) => {
        setCsrf(s.csrf);
        setAuthed(s.authenticated);
      })
      .catch(() => setAuthed(false));
  }, []);

  if (authed === null) return <div className="boot">Loading…</div>;
  if (!authed)
    return (
      <LoginPage
        onLogin={(csrf) => {
          setCsrf(csrf);
          setAuthed(true);
        }}
      />
    );

  let page;
  let m: Record<string, string> | null;
  if (path === "/") page = <HomePage />;
  else if (path === "/scans/new") page = <NewScanPage />;
  else if ((m = match("/scans/:id", path))) page = <ScanPage id={m.id} />;
  else if (path.startsWith("/settings")) page = <SettingsPage />;
  else if (path === "/about") page = <AboutPage />;
  else if (path === "/demo") page = <DemoPage />;
  else page = <div className="page"><h1>Not found</h1></div>;

  const logout = async () => {
    await api("/api/auth/logout", { method: "POST" }).catch(() => {});
    setCsrf(null);
    setAuthed(false);
    navigate("/");
  };

  if (layout !== "original") {
    const sm = match("/scans/:id", path);
    return (
      <div className="shell">
        <SideNav path={path} scanId={sm?.id ?? null} onLogout={logout} ai={<AiChip path={path} />} mode={theme} onMode={setTheme} />
        <main className="main"><SectionsCtx.Provider value={true}>{page}</SectionsCtx.Provider></main>
        <CommandPalette />
      </div>
    );
  }

  return (
    <div className="shell">
      <nav className={menu.open ? "sidebar menu-open" : "sidebar"} aria-label="Main"
        onClick={(e) => { if (menu.open && (e.target as Element).closest("a")) menu.close(); }}>
        <Brand />
        <NavMenuButton open={menu.open} onToggle={() => setMenu(!menu.open)} ref={menu.btn} />
        <ul>
          {NAV.map((n) => {
            const active = n.to === "/" ? path === "/" : path.startsWith(n.to);
            return (
              <li key={n.to}>
                <Link to={n.to} className={active ? "nav-link active" : "nav-link"}>
                  <span className="nav-ico" aria-hidden="true">{n.icon}</span>
                  {n.label}
                </Link>
              </li>
            );
          })}
        </ul>
        <ScanList path={path} />
        <div className="sidebar-foot">
          <DesignPicker value={installedTheme ? null : design} onChange={(color) => setPrefs({ color })} />
          <div className="foot-tools">
            <button className="foot-btn" onClick={() => window.dispatchEvent(new Event("cmdk-open"))} title="Command palette">
              <span>Search</span><span className="kbd">⌘K</span>
            </button>
            <button className="foot-btn foot-btn-icon" onClick={cycleTheme} disabled={!!installedTheme} title={installedTheme ? "An installed theme sets its own light or dark" : `Theme: ${theme === "auto" && design !== "classic" ? "dark" : theme} (click to change)`} aria-label={`Theme: ${theme}`}>
              {theme === "light" ? "☀" : theme === "dark" || design !== "classic" ? "☾" : "◐"}
            </button>
          </div>
          <AiChip path={path} />
          <Chip tone="good" className="push-start" title="Active options exist but are off unless you switch them on per scan, with a warning">Passive + light-touch by default</Chip>
          <button className="linklike" onClick={logout}>
            Sign out
          </button>
        </div>
      </nav>
      <main className="main">{page}</main>
      <CommandPalette />
    </div>
  );
}
