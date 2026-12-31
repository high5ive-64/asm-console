import { Component, createContext, ReactNode, Ref, useCallback, useContext, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { hrefFor, navigate } from "../router";
import type { Sort } from "../tableSort";

export function Button(props: {
  children: ReactNode;
  onClick?: () => void;
  kind?: "primary" | "secondary" | "danger" | "ghost";
  type?: "button" | "submit";
  disabled?: boolean;
  small?: boolean;
}) {
  const cls = ["btn", `btn-${props.kind ?? "secondary"}`, props.small ? "btn-sm" : ""].join(" ");
  return (
    <button type={props.type ?? "button"} className={cls} onClick={props.onClick} disabled={props.disabled}>
      {props.children}
    </button>
  );
}

/** Two-step actions (#110): the first press arms, the second runs; it disarms on its own after a few seconds.
 *  `press(run, needs)` runs straight away when `needs` is false (e.g. a change that needs no confirming). */
export function useTwoClick(ms = 5000) {
  const [armed, setArmed] = useState(false);
  useEffect(() => {
    if (!armed) return;
    const t = setTimeout(() => setArmed(false), ms);
    return () => clearTimeout(t);
  }, [armed, ms]);
  const press = useCallback((run: () => void, needs = true) => {
    if (!needs || armed) {
      setArmed(false);
      run();
    } else setArmed(true);
  }, [armed]);
  return { armed, press, disarm: useCallback(() => setArmed(false), []) };
}

/** The one confirmation style for destructive actions (#110): click once to arm (it turns red and says what will
 *  happen), click again to do it. No browser dialog. */
export function ConfirmButton(props: { onConfirm: () => void; armedLabel: ReactNode; children: ReactNode; small?: boolean;
  kind?: "primary" | "secondary" | "danger" | "ghost"; disabled?: boolean }) {
  const { armed, press } = useTwoClick();
  return (
    <Button small={props.small} kind={armed ? "danger" : props.kind} disabled={props.disabled} onClick={() => press(props.onConfirm)}>
      {armed ? <span className="armed-label">{props.armedLabel}</span> : props.children}
    </Button>
  );
}

/** A button that opens a menu or panel (#518). Escape closes it and puts focus back on the button, unless a dialog is open on
 *  top: that one takes Escape first. With `outside`, a press outside `box` and `btn` closes it too. */
export function useMenu(outside = false) {
  const [open, setOpen] = useState(false);
  const btn = useRef<HTMLButtonElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const close = useCallback(() => { setOpen(false); btn.current?.focus(); }, []);
  useEffect(() => {
    if (!open) return;
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape" && [...document.querySelectorAll('[role="dialog"]')].every((d) => d === box.current)) close();
    };
    const down = (e: MouseEvent) => {
      if (outside && ![box, btn].some((r) => r.current?.contains(e.target as Node))) setOpen(false);
    };
    document.addEventListener("keydown", key);
    document.addEventListener("mousedown", down);
    return () => { document.removeEventListener("keydown", key); document.removeEventListener("mousedown", down); };
  }, [open, outside, close]);
  return { open, setOpen, close, btn, box };
}

/** The phone's Menu button, beside the logo; the navigation shows the rest of itself while it is open. */
export function NavMenuButton(props: { open: boolean; onToggle: () => void; ref: Ref<HTMLButtonElement> }) {
  return <button ref={props.ref} type="button" className="btn btn-secondary nav-menu" aria-expanded={props.open} onClick={props.onToggle}>Menu</button>;
}

/** The scan header's "More" menu. Its content is unmounted when it closes, so a half-confirmed action is called off;
 *  it closes when focus moves on, too. */
export function MoreMenu(props: { children: (close: () => void) => ReactNode }) {
  const { open, setOpen, close, btn, box } = useMenu(true);
  return (
    <div className="more" onBlur={(e) => { if (e.relatedTarget && !e.currentTarget.contains(e.relatedTarget)) setOpen(false); }}>
      <button ref={btn} type="button" className="btn btn-secondary btn-sm" aria-label="More actions" aria-expanded={open} onClick={() => setOpen(!open)}>More ▾</button>
      {open && <div ref={box} className="more-panel">{props.children(close)}</div>}
    </div>
  );
}

const NARROW = "(max-width: 900px)";   // the width at which layouts.css and designs.css stack the page
/** Whether the page is stacked for a phone. */
export const useNarrow = (): boolean => useSyncExternalStore(
  (l) => { const m = window.matchMedia(NARROW); m.addEventListener("change", l); return () => m.removeEventListener("change", l); },
  () => window.matchMedia(NARROW).matches);

export function Link(props: { to: string; children: ReactNode; className?: string; title?: string; "aria-label"?: string }) {
  return (
    <a
      href={hrefFor(props.to)}
      className={props.className}
      title={props.title}
      aria-label={props["aria-label"]}
      onClick={(e) => {
        if (e.metaKey || e.ctrlKey) return;
        e.preventDefault();
        navigate(props.to);
      }}
    >
      {props.children}
    </a>
  );
}

export function Card(props: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card${props.className ? " " + props.className : ""}`}>
      {(props.title || props.actions) && (
        <header className="card-head">
          {props.title && <h2>{props.title}</h2>}
          {props.actions && <div className="card-actions">{props.actions}</div>}
        </header>
      )}
      <div className="card-body">{props.children}</div>
    </section>
  );
}

export function Field(props: { label: string; hint?: ReactNode; error?: string; children: ReactNode }) {
  return (
    <label className="field">
      <span className="field-label">{props.label}</span>
      {props.children}
      {props.hint && <span className="field-hint">{props.hint}</span>}
      {props.error && <span className="field-error">{props.error}</span>}
    </label>
  );
}

export type Tone = "good" | "warn" | "bad" | "info" | "muted";

/** A status label (#113): one tone and one size everywhere. "md" for labels in running text and tables, "sm" for the
 *  compact uppercase tags that line up in lists (severity, RAG). `strong` adds weight and a border (critical risk).
 *  Not for things you click: those are `.chip` controls (filters, entity links). */
export function Chip(props: { tone?: Tone; size?: "sm" | "md"; strong?: boolean; title?: string; className?: string; children: ReactNode }) {
  const cls = `tag${props.size === "sm" ? " tag-sm" : ""} tag-${props.tone ?? "muted"}${props.strong ? " tag-strong" : ""}${props.className ? " " + props.className : ""}`;
  return <span className={cls} title={props.title}>{props.children}</span>;
}

/** The next scan's verdict on a closed ticket (work.outcome): Verified in success tone, Reopened in danger tone; nothing otherwise. */
export function OutcomeChip({ outcome }: { outcome?: "verified" | "reopened" | null }) {
  if (!outcome) return null;
  return outcome === "verified"
    ? <Chip tone="good" title="The next scan no longer finds what the closed ticket covered">Verified</Chip>
    : <Chip tone="bad" title="The ticket is closed but the next scan still finds something it covered">Reopened</Chip>;
}

/** A column header that sorts its table: a button inside the th, aria-sort on the th (#109). */
export function SortTh<K extends string>(props: { k: K; sort: Sort<K> | null; onSort: (s: Sort<K>) => void; first?: "asc" | "desc"; children: ReactNode }) {
  const dir = props.sort?.key === props.k ? props.sort.dir : null;
  return (
    <th aria-sort={dir === "asc" ? "ascending" : dir === "desc" ? "descending" : "none"}>
      <button type="button" className="th-sort" onClick={() => props.onSort({ key: props.k, dir: dir ? (dir === "asc" ? "desc" : "asc") : (props.first ?? "asc") })}>
        {props.children}
        <span className={`th-sort-ico ${dir ? "on" : ""}`} aria-hidden="true">{dir === "asc" ? "▲" : dir === "desc" ? "▼" : "↕"}</span>
      </button>
    </th>
  );
}

export function AiMark(props: { label?: string; advisory?: boolean }) {
  return (
    <span className="ai-mark" title="AI-generated — advisory, review before use">
      <svg viewBox="0 0 24 24" width="13" height="13" aria-hidden="true" className="ai-spark">
        <path d="M12 2l1.7 5.1a3 3 0 0 0 1.9 1.9L21 11l-5.4 2a3 3 0 0 0-1.9 1.9L12 20l-1.7-5.1a3 3 0 0 0-1.9-1.9L3 11l5.4-2a3 3 0 0 0 1.9-1.9L12 2z" fill="currentColor"/>
      </svg>
      {props.label && <span className="ai-mark-lbl">{props.label}</span>}
      {props.advisory && <span className="ai-mark-tag">advisory</span>}
    </span>
  );
}

export class ErrorBoundary extends Component<{ resetKey?: string | number; children: ReactNode }, { error: Error | null }> {
  state: { error: Error | null } = { error: null };
  static getDerivedStateFromError(error: Error) { return { error }; }
  componentDidUpdate(prev: { resetKey?: string | number }) {
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null });
  }
  render() {
    if (this.state.error) {
      return (
        <div className="errbox">
          <strong>This view hit an error and could not render.</strong>
          <p className="muted small">{this.state.error.message}</p>
          <button className="btn btn-secondary btn-sm" onClick={() => this.setState({ error: null })}>Try again</button>
        </div>
      );
    }
    return this.props.children;
  }
}

export function Empty(props: { children: ReactNode }) {
  return <div className="empty">{props.children}</div>;
}

/** A fetch that failed, said plainly with a retry: never left showing "Loading…" for ever (#107). */
export function LoadError(props: { what: string; error: unknown; onRetry: () => void; compact?: boolean }) {
  const msg = props.error instanceof Error ? props.error.message : String(props.error);
  return (
    <div className={props.compact ? "load-error-inline small" : "empty"} role="alert">
      Couldn't load {props.what}: {msg}.{" "}
      <button type="button" className="linklike small" onClick={props.onRetry}>Try again</button>
    </div>
  );
}

// ---- toasts --------------------------------------------------------------

type Toast = { id: number; text: string; tone: "good" | "bad" | "info" };
const ToastCtx = createContext<(text: string, tone?: Toast["tone"]) => void>(() => {});

export function ToastProvider(props: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const push = useCallback((text: string, tone: Toast["tone"] = "info") => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t, { id, text, tone }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 4500);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {props.children}
      <div className="toasts" role="status" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast toast-${t.tone}`}>
            {t.text}
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

export const useToast = () => useContext(ToastCtx);

export function fmtDate(iso: string | null): string {
  if (!iso) return "-";
  const d = new Date(iso);
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/** Outsider ASM mark: your perimeter, and the view from just outside it. */
export function Brand(props: { large?: boolean }) {
  return (
    <div className={props.large ? "brand brand-lg" : "brand"}>
      <svg className="brand-mark" viewBox="0 0 24 24" aria-hidden="true">
        <circle cx="10.5" cy="13.5" r="7" fill="none" stroke="currentColor" strokeWidth="2.6" strokeDasharray="33 11" strokeDashoffset="-2.5" strokeLinecap="round" />
        <circle cx="19.6" cy="4.6" r="2.7" fill="currentColor" />
      </svg>
      <span className="brand-name">
        Outsider <span className="brand-sub">ASM</span>
      </span>
    </div>
  );
}

/** Current time, re-rendering every `ms` while `active`. */
export function useNow(active = true, ms = 1000): number {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!active) return;
    setNow(Date.now());
    const t = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t);
  }, [active, ms]);
  return now;
}

/** 3725000 -> "1h 02m 05s"; 125000 -> "2m 05s"; 9000 -> "9s" */
export function fmtDur(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
  const p = (n: number) => String(n).padStart(2, "0");
  if (h) return `${h}h ${p(m)}m ${p(sec)}s`;
  if (m) return `${m}m ${p(sec)}s`;
  return `${sec}s`;
}

export function elapsed(start: string | null, end: string | null, now: number): number {
  if (!start) return 0;
  return (end ? Date.parse(end) : now) - Date.parse(start);
}
