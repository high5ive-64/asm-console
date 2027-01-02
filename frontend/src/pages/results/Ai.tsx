// The AI tab: the scan-level AI report and export cards.
import { useEffect, useState } from "react";
import { AiOutput, AiProvidersResponse, api, capabilities, NavLink } from "../../api";
import { AiMark, Button, Card, Link } from "../../components/ui";
import { Glance } from "../../components/Glance";
import { AiExportCard, AiReportCard } from "./AiCards";

const PIECES = [["board_narrative", "Board narrative"], ["appendix", "Technical appendix"], ["triage_hints", "Triage hints"]];

export function AiScanTab(props: { scanId: string; go: (l: NavLink) => void }) {
  const [noModel, setNoModel] = useState(false);   // only once the server has said so: never while loading or after an error
  const [outputs, setOutputs] = useState<AiOutput[] | null>(null);
  const written = (f: string) => !!outputs?.some((o) => o.feature === f);
  useEffect(() => {
    if (!capabilities().generate) return;
    api<AiProvidersResponse>("/api/ai/providers")
      .then(({ features: f }) => setNoModel(![f.board_narrative, f.appendix].some((x) => x?.provider_id && x.model)))
      .catch(() => {});
  }, []);
  return (
    <div className="stack">
      {outputs && (
        <Glance name="What the AI has written" onPick={(f) => f === "triage_hints" ? props.go({ tab: "triage", filter: {} }) : document.getElementById(`ai-${f}`)?.focus()}
          segs={PIECES.map(([key, label]) => ({ key, label, value: 1, note: written(key) ? "written" : "not written", color: written(key) ? "var(--good)" : "var(--neutral)" }))}>
          <b>{PIECES.filter(([f]) => written(f)).length} of {PIECES.length}</b> AI pieces are written for this scan.
        </Glance>
      )}
      {noModel && (
        <div className="banner banner-warn mb-0">
          No AI model is set up for these summaries, so Generate won't work yet. <Link to="/settings/ai">Set one up in Settings → AI models</Link>. Everything else in the app works without it.
        </div>
      )}
      <AiReportCard scanId={props.scanId} go={props.go} onOutputs={setOutputs} />
      <AiExportCard scanId={props.scanId} />
      <Card title={<span className="inline"><AiMark /> Triage hints</span>}>
        <p className="muted small">Per-host AI suggestions for untriaged assets live on the Host decisions tab, right next to each host.</p>
        <Button small kind="ghost" onClick={() => props.go({ tab: "triage", filter: {} })}>Open Host decisions →</Button>
      </Card>
    </div>
  );
}
