import { useCallback, useEffect, useState } from "react";
import { api, ApiError, Scan } from "../api";
import { navigate } from "../router";
import { Chip, Tone, useToast } from "./ui";

const RAG_TONE: Record<string, Tone> = { red: "bad", amber: "warn", green: "good" };

const LABEL: Record<string, string> = {
  completed: "Completed",
  completed_with_errors: "Partial",
  cancelled: "Cancelled",
  interrupted: "Interrupted",
  failed: "Failed",
  running: "Running",
  discovering: "Discovering",
  awaiting_scope: "Choosing scope",
  scope_confirmed: "Ready to run",
  draft: "Draft",
};
const DOT: Record<string, string> = {
  completed: "good",
  completed_with_errors: "warn",
  interrupted: "warn",
  cancelled: "muted",
  failed: "bad",
  running: "info",
  discovering: "info",
};
const BUSY = ["running", "discovering"];
const FILTERS = {
  all: (_s: Scan) => true,
  finished: (s: Scan) => ["completed", "completed_with_errors", "cancelled", "interrupted", "failed"].includes(s.status),
} as const;

const RAG_COLOR: Record<string, string> = { red: "var(--bad)", amber: "var(--warn)", green: "var(--good)" };

type HistEntry = { rag: string; values: Record<string, number>; severity: Record<string, number> };

function short(iso: string) {
  const d = new Date(iso);
  const today = new Date().toDateString() === d.toDateString();
  return today
    ? d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })
    : d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
}

export function ScanList(props: { path: string }) {
  const [scans, setScans] = useState<Scan[]>([]);
  const [hist, setHist] = useState<Record<string, HistEntry>>({});
  const [confirm, setConfirm] = useState<string | null>(null);
  const [filter, setFilter] = useState<keyof typeof FILTERS>("all");
  const toast = useToast();

  const load = useCallback(() => {
    api<{ scans: Scan[] }>("/api/scans")
      .then((r) => setScans(r.scans))
      .catch(() => {});
    api<{ scans: Record<string, HistEntry> }>("/api/history")
      .then((r) => setHist(r.scans))
      .catch(() => {});
  }, []);
  useEffect(() => {
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [load, props.path]);
  useEffect(() => {
    if (!confirm) return;
    const t = setTimeout(() => setConfirm(null), 4000);
    return () => clearTimeout(t);
  }, [confirm]);

  const remove = async (s: Scan) => {
    if (confirm !== s.id) {
      setConfirm(s.id);
      return;
    }
    try {
      await api(`/api/scans/${s.id}`, { method: "DELETE" });
      toast(`Deleted scan of ${s.root_domain}`, "info");
      setConfirm(null);
      if (props.path === `/scans/${s.id}`) navigate("/");
      load();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Delete failed", "bad");
    }
  };

  const sevTotal = (id: string) => Object.values(hist[id]?.severity ?? {}).reduce((n, x) => n + (x || 0), 0);

  const shown = scans.filter(FILTERS[filter]);
  return (
    <div className="scanlist">
      <div className="scanlist-head">
        <span>Targets</span>
        <span className="seg" role="group" aria-label="Filter scans">
          {(["all", "finished"] as const).map((f) => (
            <button key={f} className={filter === f ? "on" : ""} onClick={() => setFilter(f)}>
              {f === "all" ? "All" : "Finished"}
            </button>
          ))}
        </span>
      </div>
      {shown.length === 0 ? (
        <div className="scanlist-empty">No scans{filter === "finished" ? " finished yet" : " yet"}.</div>
      ) : (
        <ul className="scangroups">
          {(() => {
            const byDom: Record<string, Scan[]> = {};
            const order: string[] = [];
            shown.forEach((s) => {
              if (!byDom[s.root_domain]) { byDom[s.root_domain] = []; order.push(s.root_domain); }
              byDom[s.root_domain].push(s);
            });
            return order.map((dom) => {
              const list = byDom[dom];
              const latest = list[0];
              const latestRag = hist[latest.id]?.rag;
              const withHist = list.filter((s) => hist[s.id]);
              const delta = withHist.length >= 2 ? sevTotal(withHist[0].id) - sevTotal(withHist[1].id) : null;
              return (
                <li key={dom} className="scangroup target">
                  <div className="scangroup-head">
                    {BUSY.includes(latest.status)
                      ? <span className="spinner sm" aria-hidden="true" />
                      : latestRag
                        ? <span className="sdot" style={{ background: RAG_COLOR[latestRag] ?? "var(--muted)" }} aria-hidden="true" />
                        : <span className={`sdot sdot-${DOT[latest.status] ?? "muted"}`} aria-hidden="true" />}
                    <span className="scangroup-name mono">{dom}</span>
                    {latestRag
                      ? <Chip size="sm" tone={RAG_TONE[latestRag] ?? "muted"} className="scan-rag">{latestRag}</Chip>
                      : <span className="scangroup-count">{list.length}</span>}
                  </div>
                  {delta != null && delta !== 0 && (
                    <div className="scangroup-delta">
                      {delta > 0
                        ? <span className="up">▲ +{delta.toLocaleString()} findings</span>
                        : <span className="dn">▼ {delta.toLocaleString()} findings</span>}
                      <span className="muted">vs previous scan</span>
                    </div>
                  )}
                  <ul className="scangroup-list">
                    {list.map((s, i) => {
                      const active = props.path === `/scans/${s.id}`;
                      const busy = BUSY.includes(s.status);
                      const rag = hist[s.id]?.rag;
                      return (
                        <li key={s.id} className={active ? "active" : ""}>
                          <a
                            href={`/scans/${s.id}`}
                            onClick={(e) => { e.preventDefault(); navigate(`/scans/${s.id}`); }}
                          >
                            {busy
                              ? <span className="spinner sm" aria-hidden="true" />
                              : rag
                                ? <span className="sdot" style={{ background: RAG_COLOR[rag] ?? "var(--muted)" }} aria-hidden="true" />
                                : <span className={`sdot sdot-${DOT[s.status] ?? "muted"}`} aria-hidden="true" />}
                            <span className="scanlist-text">
                              <span className="scanlist-meta">
                                {s.origin === "schedule" && (
                                  <svg className="sched-clock" viewBox="0 0 16 16" width="11" height="11" role="img" aria-label="Scheduled run"><title>Scheduled run</title><circle cx="8" cy="8" r="6.3" fill="none" stroke="currentColor" strokeWidth="1.4" /><path d="M8 4.6V8l2.4 1.4" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" /></svg>
                                )}
                                {short(s.finished_at || s.created_at)}
                                {busy ? ` · ${LABEL[s.status] ?? s.status}` : ""}
                              </span>
                            </span>
                            {i === 0 && !busy && <span className="now">now</span>}
                          </a>
                          {!busy && (
                            <button
                              className={`scanlist-del ${confirm === s.id ? "confirm" : ""}`}
                              onClick={() => remove(s)}
                              title={confirm === s.id ? "Click again to delete this scan and its files" : "Delete scan"}
                              aria-label={confirm === s.id ? `Confirm delete ${s.root_domain}` : `Delete ${s.root_domain}`}
                            >
                              {confirm === s.id ? "Delete?" : "×"}
                            </button>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                </li>
              );
            });
          })()}
        </ul>
      )}
    </div>
  );
}
