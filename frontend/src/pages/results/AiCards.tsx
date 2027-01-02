// AI cards shared by the AI tab, the Overview teaser and Triage hints.
import { useCallback, useEffect, useMemo, useState } from "react";
import { api, ApiError, AiOutput, NavLink } from "../../api";
import { useScan } from "../../scanData";
import { AiMark, Button, Card, Empty, useToast } from "../../components/ui";
import { Md, NONE, parseTriageHints, pickAssets } from "./shared";

export function AiExportCard(props: { scanId: string }) {
  const [fmt, setFmt] = useState<"md" | "json">("md");
  const [detail, setDetail] = useState<"full" | "core">("full");
  const [redact, setRedact] = useState(false);
  const [preamble, setPreamble] = useState(true);
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<string | null>(null);
  const toast = useToast();
  const url = () => `/api/scans/${props.scanId}/ai-export?format=${fmt}&detail=${detail}&redact=${redact ? 1 : 0}&preamble=${preamble ? 1 : 0}`;
  const load = () => api<{ content: string; bytes: number }>(url());
  const copy = async () => {
    setBusy(true);
    try {
      const r = await load();
      await navigator.clipboard.writeText(r.content);
      setPreview(r.content);
      toast(`Copied to clipboard (${Math.max(1, Math.round(r.bytes / 1024))} KB)`, "good");
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Couldn't copy — select and copy the preview instead", "bad");
      try { setPreview((await load()).content); } catch { /* ignore */ }
    } finally { setBusy(false); }
  };
  const doPreview = async () => {
    setBusy(true);
    try { setPreview((await load()).content); }
    catch (e) { toast(e instanceof ApiError ? e.message : "Couldn't load", "bad"); }
    finally { setBusy(false); }
  };
  return (
    <Card title={<span className="inline"><AiMark /> Copy for AI</span>}>
      <p className="muted small">
        A structured export of this scan for another AI platform to correlate and enrich. <strong>Full</strong> hands over
        the observed signals — assets, DNS, TLS, technologies, open ports, every finding with its id and evidence, and
        pre-computed infrastructure correlations — so the model can form its own assumptions. <strong>Core</strong> is the
        verdict-and-summary digest only. It is copied to your clipboard; nothing is sent anywhere.
      </p>
      <div className="toolbar wrap" style={{ gap: 10 }}>
        <span className="seg">
          <button className={fmt === "md" ? "on" : ""} onClick={() => setFmt("md")}>Markdown</button>
          <button className={fmt === "json" ? "on" : ""} onClick={() => setFmt("json")}>JSON</button>
        </span>
        <span className="seg">
          <button className={detail === "full" ? "on" : ""} onClick={() => setDetail("full")}>Full data</button>
          <button className={detail === "core" ? "on" : ""} onClick={() => setDetail("core")}>Core</button>
        </span>
        <label className="check small"><input type="checkbox" checked={redact} onChange={(e) => setRedact(e.target.checked)} /> Redact hosts / IPs</label>
        <label className="check small"><input type="checkbox" checked={preamble} onChange={(e) => setPreamble(e.target.checked)} /> Include prompt preamble</label>
        <span className="spacer" />
        <Button small kind="ghost" onClick={doPreview} disabled={busy}>Preview</Button>
        <Button small kind="primary" onClick={copy} disabled={busy}>{busy ? "…" : "Copy"}</Button>
      </div>
      {preview !== null && <textarea className="ai-export-preview mono" readOnly value={preview} rows={14} aria-label="Export preview" />}
    </Card>
  );
}

export function AiOverviewTeaser(props: { scanId: string; go: (l: NavLink) => void }) {
  const [out, setOut] = useState<AiOutput[] | null>(null);
  useEffect(() => {
    api<{ outputs: AiOutput[] }>(`/api/scans/${props.scanId}/ai`).then((r) => setOut(r.outputs)).catch(() => setOut([]));
  }, [props.scanId]);
  if (out === null) return null;
  const nar = out.find((o) => o.feature === "board_narrative");
  const teaser = nar ? nar.content.replace(/\s+/g, " ").trim().slice(0, 260) : "";
  return (
    <div className="ai-teaser">
      <div className="ai-teaser-head"><AiMark advisory /> <strong>AI summary</strong></div>
      {nar ? (
        <>
          <p className="muted small ai-teaser-body">{teaser}{nar.content.length > 260 ? "…" : ""}</p>
          <Button small kind="ghost" onClick={() => props.go({ tab: "ai", filter: {} })}>Read full summary →</Button>
        </>
      ) : (
        <>
          <p className="muted small">Draft a board summary and technical appendix from this scan with your local model — nothing leaves your machine.</p>
          <Button small kind="ghost" onClick={() => props.go({ tab: "ai", filter: {} })}>Generate AI summary →</Button>
        </>
      )}
    </div>
  );
}

export function AiReportCard(props: { scanId: string; go?: (l: NavLink) => void; onOutputs?: (o: AiOutput[]) => void }) {
  const { onOutputs } = props;
  const [outputs, setOutputs] = useState<AiOutput[] | null>(null);
  const [busy, setBusy] = useState<string>("");
  const assetList = useScan(props.scanId, "/assets", pickAssets, NONE).data;
  const hosts = useMemo(() => (assetList ?? []).map((a) => a.host), [assetList]);
  const toast = useToast();
  const load = useCallback(() => {
    api<{ outputs: AiOutput[] }>(`/api/scans/${props.scanId}/ai`).then((r) => { setOutputs(r.outputs); onOutputs?.(r.outputs); }).catch(() => setOutputs([]));
  }, [props.scanId, onOutputs]);
  useEffect(() => { load(); }, [load]);
  const byFeature = (f: string) => outputs?.find((o) => o.feature === f);
  const gen = async (f: string) => {
    setBusy(f);
    try {
      await api(`/api/scans/${props.scanId}/ai/${f}`, { method: "POST", json: {} });
      toast("Generated", "good");
      load();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Generation failed", "bad");
    } finally {
      setBusy("");
    }
  };
  const approve = async (f: string, v: boolean) => {
    try {
      await api(`/api/scans/${props.scanId}/ai/${f}/approve`, { method: "PUT", json: { approved: v } });
      load();
    } catch (e) {
      toast(e instanceof ApiError ? e.message : "Could not update approval", "bad");
    }
  };
  if (!outputs) return null;
  return (
    <Card title={<span className="inline"><AiMark advisory /> AI-assisted summary <span className="muted small">(local model)</span></span>}>
      <p className="muted small">
        Draft a board summary or a technical appendix from this scan's data using your local model
        (set one up in Settings → AI models). The model only reads the data — nothing is sent to a cloud service.
        Approve the board narrative to include it in the master report; the appendix stays here.
      </p>
      {(["board_narrative", "appendix"] as const).map((f) => {
        const o = byFeature(f);
        const label = f === "board_narrative" ? "Board narrative" : "Technical appendix";
        return (
          <div key={f} id={`ai-${f}`} tabIndex={-1} className="stack ai-feature">
            <div className="toolbar" style={{ justifyContent: "space-between" }}>
              <strong>{label}</strong>
              <span className="inline">
                <Button small kind="ghost" onClick={() => gen(f)} disabled={busy === f}>
                  {busy === f ? "Generating…" : o ? "Regenerate" : "Generate"}
                </Button>
                {o && f === "board_narrative" && (
                  <Button small kind={o.approved ? "primary" : "ghost"} onClick={() => approve(f, !o.approved)}>
                    {o.approved ? "Approved for report ✓" : "Approve for report"}
                  </Button>
                )}
              </span>
            </div>
            {o && <Md text={o.content} hosts={hosts} onHost={(h) => props.go?.({ tab: "findings", filter: { q: h } })} />}
          </div>
        );
      })}
    </Card>
  );
}

export function AiTriageHints(props: {
  hint: AiOutput | null | undefined;
  busy: boolean;
  decisions: Record<string, string>;
  onGenerate: () => void;
  onAccept: (host: string, decision: string) => void;
}) {
  const { hint, busy, decisions } = props;
  const rows = hint ? parseTriageHints(hint.content) : [];
  return (
    <Card
      title={<span className="inline"><AiMark advisory /> AI triage hints <span className="muted small">(local model)</span></span>}
      actions={<Button small kind="ghost" onClick={props.onGenerate} disabled={busy}>{busy ? "Generating…" : hint ? "Regenerate" : "Suggest with AI"}</Button>}
    >
      <p className="muted small">
        Your local model's best guess for each unknown host — advisory only, you decide. Accept applies it to that host; the same hint also appears beside the host below.
      </p>
      {hint === undefined ? null : !hint ? (
        <Empty>No AI hints yet — click “Suggest with AI”. Set up a model in Settings → AI models.</Empty>
      ) : rows.length === 0 ? (
        <Md text={hint.content} />
      ) : (
        <table className="data ai-hints">
          <thead><tr><th>Host</th><th>Suggestion</th><th>Why</th><th aria-label="actions"></th></tr></thead>
          <tbody>
            {rows.map((r, i) => {
              const known = !!decisions[r.suggestion];
              return (
                <tr key={i}>
                  <td className="mono">{r.host}</td>
                  <td><span className="sg-dot sg-ai" aria-hidden="true" /> {decisions[r.suggestion] ?? r.suggestion}</td>
                  <td className="muted small">{r.reason}</td>
                  <td>{known && <button className="linklike small" onClick={() => props.onAccept(r.host, r.suggestion)}>Accept</button>}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </Card>
  );
}
