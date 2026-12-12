// The AI tab: the scan-level AI report and export cards.
import { NavLink } from "../../api";
import { AiMark, Button, Card } from "../../components/ui";
import { AiExportCard, AiReportCard } from "./AiCards";

export function AiScanTab(props: { scanId: string; go: (l: NavLink) => void }) {
  return (
    <div className="stack">
      <AiReportCard scanId={props.scanId} go={props.go} />
      <AiExportCard scanId={props.scanId} />
      <Card title={<span className="inline"><AiMark /> Triage hints</span>}>
        <p className="muted small">Per-host AI suggestions for untriaged assets live on the Triage tab, right next to each host.</p>
        <Button small kind="ghost" onClick={() => props.go({ tab: "triage", filter: {} })}>Open Triage →</Button>
      </Card>
    </div>
  );
}
