// The AI tab: the scan-level AI report and export cards.
import { useEffect, useState } from "react";
import { AiProvidersResponse, api, capabilities, NavLink } from "../../api";
import { AiMark, Button, Card, Link } from "../../components/ui";
import { AiExportCard, AiReportCard } from "./AiCards";

export function AiScanTab(props: { scanId: string; go: (l: NavLink) => void }) {
  const [noModel, setNoModel] = useState(false);   // only once the server has said so: never while loading or after an error
  useEffect(() => {
    if (!capabilities().generate) return;
    api<AiProvidersResponse>("/api/ai/providers")
      .then(({ features: f }) => setNoModel(![f.board_narrative, f.appendix].some((x) => x?.provider_id && x.model)))
      .catch(() => {});
  }, []);
  return (
    <div className="stack">
      {noModel && (
        <div className="banner banner-warn mb-0">
          No AI model is set up for these summaries, so Generate won't work yet. <Link to="/settings/ai">Set one up in Settings → AI models</Link>. Everything else in the app works without it.
        </div>
      )}
      <AiReportCard scanId={props.scanId} go={props.go} />
      <AiExportCard scanId={props.scanId} />
      <Card title={<span className="inline"><AiMark /> Triage hints</span>}>
        <p className="muted small">Per-host AI suggestions for untriaged assets live on the Host decisions tab, right next to each host.</p>
        <Button small kind="ghost" onClick={() => props.go({ tab: "triage", filter: {} })}>Open Host decisions →</Button>
      </Card>
    </div>
  );
}
