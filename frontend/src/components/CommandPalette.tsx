import { useEffect, useMemo, useRef, useState } from "react";
import type { KeyboardEvent as ReactKeyboardEvent } from "react";
import { api, Scan } from "../api";
import { navigate } from "../router";

type Cmd = { id: string; kind: string; label: string; run: () => void };

/** ⌘K / Ctrl-K palette: jump to a page or an existing scan. Self-contained; opens on the
 *  shortcut or on a window "cmdk-open" event (so a button can trigger it too). */
export function CommandPalette() {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [idx, setIdx] = useState(0);
  const [scans, setScans] = useState<Scan[]>([]);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((o) => !o);
      } else if (e.key === "Escape") {
        setOpen(false);
      }
    };
    const onOpen = () => setOpen(true);
    window.addEventListener("keydown", onKey);
    window.addEventListener("cmdk-open", onOpen);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("cmdk-open", onOpen);
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    setQ("");
    setIdx(0);
    api<{ scans: Scan[] }>("/api/scans").then((r) => setScans(r.scans)).catch(() => {});
    const t = setTimeout(() => inputRef.current?.focus(), 0);
    return () => clearTimeout(t);
  }, [open]);

  const cmds = useMemo<Cmd[]>(() => {
    const go = (to: string) => () => {
      setOpen(false);
      navigate(to);
    };
    const base: Cmd[] = [
      { id: "home", kind: "Go", label: "Home", run: go("/") },
      { id: "new", kind: "Go", label: "New scan", run: go("/scans/new") },
      { id: "settings", kind: "Go", label: "Settings", run: go("/settings") },
      { id: "demo", kind: "Go", label: "Demo", run: go("/demo") },
      { id: "about", kind: "Go", label: "About", run: go("/about") },
    ];
    const scanCmds: Cmd[] = scans.slice(0, 30).map((s) => ({
      id: `scan-${s.id}`,
      kind: "Scan",
      label: `${s.root_domain} · ${new Date(s.finished_at || s.created_at).toLocaleDateString()}`,
      run: go(`/scans/${s.id}`),
    }));
    return [...base, ...scanCmds];
  }, [scans]);

  const filtered = useMemo(() => {
    const t = q.trim().toLowerCase();
    return (t ? cmds.filter((c) => c.label.toLowerCase().includes(t)) : cmds).slice(0, 40);
  }, [cmds, q]);

  if (!open) return null;

  const onInputKey = (e: ReactKeyboardEvent) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setIdx((i) => Math.min(i + 1, filtered.length - 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setIdx((i) => Math.max(i - 1, 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      filtered[idx]?.run();
    }
  };

  return (
    <div className="cmdk-scrim" onClick={() => setOpen(false)}>
      <div className="cmdk" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Command palette">
        <input
          ref={inputRef}
          className="cmdk-input"
          placeholder="Jump to a page or scan…"
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setIdx(0);
          }}
          onKeyDown={onInputKey}
          aria-label="Command"
        />
        <ul className="cmdk-list">
          {filtered.length === 0 ? (
            <li className="cmdk-empty">No matches</li>
          ) : (
            filtered.map((c, n) => (
              <li
                key={c.id}
                className={n === idx ? "cmdk-item on" : "cmdk-item"}
                onMouseEnter={() => setIdx(n)}
                onClick={() => c.run()}
              >
                <span className="cmdk-kind">{c.kind}</span>
                <span className="cmdk-label">{c.label}</span>
                {n === idx && <span className="cmdk-enter" aria-hidden="true">↵</span>}
              </li>
            ))
          )}
        </ul>
      </div>
    </div>
  );
}
