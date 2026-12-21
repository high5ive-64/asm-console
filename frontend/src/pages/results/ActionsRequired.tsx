// The Triage tab's worklist: what a host still needs, ranked in the order to do it, each with who does it and when it is due.
// It only reads (the list comes from findingFacts.briefActions); a button jumps to the step below that settles the action, or to the
// finding's Detail tab for the version check and the close. What is already done folds into one line.
import { Button, Chip } from "../../components/ui";
import { HostAction, nextAction } from "../../findingFacts";

const STEP_OF: Partial<Record<HostAction["key"], { n: number; label: string }>> = {
  ours: { n: 1, label: "Decide" }, critical: { n: 2, label: "Set" }, owner: { n: 3, label: "Choose" }, escalate: { n: 4, label: "Escalate" },
};
const toStep = (n: number) => document.getElementById(`step-${n}`)?.scrollIntoView({ behavior: "smooth", block: "start" });

export function ActionsRequired(props: { actions: HostAction[]; onDetail: () => void }) {
  const open = props.actions.filter((a) => a.state !== "done");
  const done = props.actions.filter((a) => a.state === "done");
  const mine = open.filter((a) => a.state === "now" && a.who === "you").length;
  const first = nextAction(props.actions);
  if (!props.actions.length) return null;
  return (
    <section className="ar" aria-label="Actions required">
      <div className="ar-head">
        <b>Actions required</b>
        <span className="muted small">{mine ? `${mine} for you now` : open.length ? "nothing for you now, the rest is waiting" : "all done"}</span>
      </div>
      <ol className="ar-list">
        {open.map((a, i) => {
          const step = STEP_OF[a.key];
          const go = step ? () => toStep(step.n) : a.key === "real" || a.key === "close" ? props.onDetail : null;
          const label = step?.label ?? (a.key === "real" ? "Check version" : "Close it");
          return (
            <li key={a.key} className={`ar-row ar-${a.state}${a === first ? " ar-first" : ""}`}>
              <span className="ar-n" aria-hidden="true">{i + 1}</span>
              <div className="ar-main">
                <b>{a.title}</b>
                <span className="muted small block">{a.why}</span>
              </div>
              <span className="ar-meta">
                <Chip size="sm" tone={a.who === "you" ? "info" : "muted"}>{a.who === "you" ? "You" : a.whoName}</Chip>
                {a.state === "waiting" && <Chip size="sm" tone="warn">waiting</Chip>}
                {a.state === "locked" && <Chip size="sm">locked</Chip>}
                {a.due && <Chip size="sm" tone={a.due.tone}>{a.due.text}</Chip>}
              </span>
              {go && a.state === "now" ? <Button small kind={a === first ? "primary" : "secondary"} onClick={go}>{label}</Button> : <span className="ar-gap" />}
            </li>
          );
        })}
      </ol>
      {done.length > 0 && <p className="muted small ar-done">Done: {done.map((a) => a.title).join(" · ")}. Change any of them in the steps below.</p>}
    </section>
  );
}
