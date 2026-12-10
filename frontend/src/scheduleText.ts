import type { Schedule } from "./api";

// must match the reason constants in backend/asm/scheduler.py
export const BUSY_REASON = "scan already in progress";
export const NO_END_DATE_REASON = "has no end date";
export const CLONE_FAILED_REASON = "couldn't prepare the scheduled run";

/** The rule (#72), shown in the wizard and the Schedule menu. */
export const SCHEDULE_END_DATE_RULE = "A schedule needs an authorisation end date: it won't run without one.";

/** What a schedule's stored block reason means for the operator. Authorisation reasons read after "authorisation". */
export function scheduleBlockText(reason: string, at: string): { tag: "waiting" | "failed" | "blocked"; text: string } {
  if (reason === BUSY_REASON) return { tag: "waiting", text: `Waiting ${at}: a scan of this target is already running` };
  if (reason === CLONE_FAILED_REASON) return { tag: "failed", text: `Run failed ${at}: ${reason}. It retries at the next run.` };
  const fix = reason === NO_END_DATE_REASON ? ". Set one below to resume." : "";
  return { tag: "blocked", text: `Blocked ${at}: authorisation ${reason}${fix}` };
}

/** True when this scan's authorisation is what a schedule copies, so its end date can't be empty. */
export const isScheduleTemplate = (scanId: string, schedules: Pick<Schedule, "template_scan_id">[]): boolean =>
  schedules.some((s) => s.template_scan_id === scanId);

export const validUntilHint = (template: boolean): string =>
  template
    ? "Required: a schedule uses this authorisation. Last day the approval covers."
    : `Last day the approval covers. Optional for a one-off scan. ${SCHEDULE_END_DATE_RULE}`;

/** A scan's authorisation block (#62), from GET /authorisation's block_reason: the persistent Run-page warning. */
export function runBlockText(reason: string | null): string | null {
  if (!reason) return null;
  if (reason === "no authorisation") return "Re-runs are blocked: this scan has no completed authorisation.";
  return `Re-runs are blocked: authorisation ${reason}. Renew it in Scan setup → Authorisation.`;
}

/** Whether a launch from the Run page is refused by the authorisation. Consolidate sends no traffic, so it never is. */
export const blockedByAuth = (reason: string | null, stageKey?: string): boolean => !!reason && stageKey !== "consolidate";
