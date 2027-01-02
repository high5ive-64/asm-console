// Findings over time: one bar per scan, and the same numbers as a line behind a fold.
import { AreaTrend, StackedBars } from "../../components/Charts";
import { Card, Empty, fmtDate } from "../../components/ui";
import { capabilities } from "../../api";
import { scanFindings } from "./ChangeGlance";
import { SeriesPoint } from "./shared";

export function trendOf(series: SeriesPoint[]) {
  const points = series.map((s) => ({ label: s.finished_at ? fmtDate(s.finished_at) : "—", value: s.high_critical + s.medium + s.low }));
  const latest = points[points.length - 1]?.value ?? 0, diff = latest - (points[0]?.value ?? 0);
  return { points, latest, diff, text: diff === 0 ? "no change" : `${Math.abs(diff).toLocaleString()} ${diff > 0 ? "more" : "fewer"} than ${points[0].label}` };
}

function TrendCard({ series }: { series: SeriesPoint[] | null }) {
  if (!series) return null;
  const { points, latest, diff, text } = trendOf(series);
  return (
    <Card title="Findings — trend" className="gpanel-card">
      {points.length < 2 ? (
        <Empty>Only one scan so far — run another to chart the trend.</Empty>
      ) : (
        <div className="trendwrap">
          <div className="trend-head">
            <span className="trend-now">{latest.toLocaleString()}</span>
            <span className={`trend-delta ${diff > 0 ? "worse" : diff < 0 ? "better" : ""}`}>
              {diff !== 0 && <span aria-hidden="true">{diff > 0 ? "▲" : "▼"} </span>}{text}
            </span>
          </div>
          <AreaTrend points={points} stroke="var(--g1)" fillFrom="var(--g1)" fillTo="var(--g2)" />
          <div className="trend-axis small muted">
            <span>{points[0].label}</span>
            <span>{points[points.length - 1].label}</span>
          </div>
        </div>
      )}
    </Card>
  );
}

export function Trends({ scanId, series }: { scanId: string; series: SeriesPoint[] | null }) {
  if (!series || series.length < 2) return <TrendCard series={series} />;
  const { latest, text } = trendOf(series);
  return (
    <>
      <VulnTrendsCard scanId={scanId} series={series} />
      <details className="secondary-detail">
        <summary>The same numbers as one line <span className="small">{latest.toLocaleString()} finding{latest === 1 ? "" : "s"} rated low or higher, {text}</span></summary>
        <div className="secondary-body"><TrendCard series={series} /></div>
      </details>
    </>
  );
}

function VulnTrendsCard({ scanId, series }: { scanId: string; series: SeriesPoint[] | null }) {
  if (!series || series.length < 2) return null;
  const bars = series.map((s) => {
    const sev = s.severity || {};
    const critical = sev.critical ?? 0;
    const high = sev.high ?? Math.max(0, s.high_critical - critical);
    const medium = sev.medium ?? s.medium ?? 0;
    const low = sev.low ?? s.low ?? 0;
    return {
      label: s.finished_at ? fmtDate(s.finished_at) : "—",
      total: critical + high + medium + low,
      segments: [
        { key: "low", value: low, className: "seg-low" },
        { key: "medium", value: medium, className: "seg-med" },
        { key: "high", value: high, className: "seg-high" },
        { key: "critical", value: critical, className: "seg-crit" },
      ],
    };
  });
  return (
    <Card title="Findings over time — by severity">
      <StackedBars bars={bars} onPick={capabilities().files ? (i) => scanFindings(series[i].id, scanId)?.() : undefined} label={`Findings per scan, by severity. ${bars.map((b) => `${b.label}: ${b.total} (${[...b.segments].reverse().map((x) => `${x.value} ${x.key}`).join(", ")})`).join("; ")}`} />
      <div className="chart-legend small muted">
        <span><i className="lg seg-crit" />critical</span>
        <span><i className="lg seg-high" />high</span>
        <span><i className="lg seg-med" />medium</span>
        <span><i className="lg seg-low" />low</span>
      </div>
    </Card>
  );
}
