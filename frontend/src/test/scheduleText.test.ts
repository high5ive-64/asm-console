import { describe, expect, it } from "vitest";
import { BUSY_REASON, CLONE_FAILED_REASON, NO_END_DATE_REASON, blockedByAuth, isScheduleTemplate, runBlockText, scheduleBlockText, validUntilHint } from "../scheduleText";

describe("schedule block text (#72)", () => {
  it("tells the operator a missing end date blocks the schedule and where to fix it", () => {
    const b = scheduleBlockText(NO_END_DATE_REASON, "10 Dec");
    expect(b.tag).toBe("blocked");
    expect(b.text).toBe("Blocked 10 Dec: authorisation has no end date. Set one below to resume.");
  });

  it("keeps the expired message distinct from the missing-date one", () => {
    const b = scheduleBlockText("expired on 2026-12-01", "10 Dec");
    expect(b).toEqual({ tag: "blocked", text: "Blocked 10 Dec: authorisation expired on 2026-12-01" });
  });

  it("shows a clone failure as a failed run, not an authorisation problem", () => {
    const b = scheduleBlockText(CLONE_FAILED_REASON, "10 Dec");
    expect(b.tag).toBe("failed");
    expect(b.text).not.toContain("authorisation");
    expect(b.text).toContain("retries at the next run");
  });

  it("still shows a busy skip as waiting", () => {
    expect(scheduleBlockText(BUSY_REASON, "10 Dec").tag).toBe("waiting");
  });
});

describe("wizard end date (#72)", () => {
  const schedules = [{ template_scan_id: "tmpl" }];

  it("is required only when the scan is a schedule template", () => {
    expect(isScheduleTemplate("tmpl", schedules)).toBe(true);
    expect(isScheduleTemplate("other", schedules)).toBe(false);
    expect(isScheduleTemplate("tmpl", [])).toBe(false);
  });

  it("explains the rule in the hint either way", () => {
    expect(validUntilHint(true)).toMatch(/^Required: a schedule uses this authorisation/);
    expect(validUntilHint(false)).toContain("Optional for a one-off scan");
    expect(validUntilHint(false)).toContain("A schedule needs an authorisation end date");
  });
});

describe("Run page authorisation block (#62)", () => {
  it("says why re-runs are blocked and where to renew", () => {
    expect(runBlockText(null)).toBeNull();
    expect(runBlockText("expired on 2026-12-01")).toBe(
      "Re-runs are blocked: authorisation expired on 2026-12-01. Renew it in Scan setup → Authorisation.",
    );
    expect(runBlockText("no authorisation")).toBe("Re-runs are blocked: this scan has no completed authorisation.");
  });

  it("blocks every launch except a consolidate-only retry", () => {
    expect(blockedByAuth(null, "tls")).toBe(false);
    expect(blockedByAuth("expired on 2026-12-01")).toBe(true);
    expect(blockedByAuth("expired on 2026-12-01", "tls")).toBe(true);
    expect(blockedByAuth("expired on 2026-12-01", "bbot_light")).toBe(true);   // re-read output still needs approval
    expect(blockedByAuth("expired on 2026-12-01", "consolidate")).toBe(false);
  });
});
