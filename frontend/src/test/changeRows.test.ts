import { expect, test } from "vitest";
import type { Changes, ChangeFinding } from "../api";
import { changeRows } from "../transforms";

const f = (x: Partial<ChangeFinding> = {}): ChangeFinding => ({ area: "web", severity: "low", title: "t", host: "a", tool: "zap", ...x });
const row = (c: Partial<Changes>, key: string) => changeRows(c as Changes).find((r) => r.key === key)!;

test("counts both sides, and sends the new findings bar to what came back first", () => {
  expect(row({ live: { added: ["a", "b"], removed: ["c"] } }, "live")).toMatchObject({ gained: 2, lost: 1 });
  const r = row({ findings: { new: [f({ regression: true }), f()], resolved: [f()], changed: [], not_checked: [] } }, "findings");
  expect(r).toMatchObject({ gained: 2, lost: 1, up: "back", note: "1 came back" });
  expect(row({ dns: [{ host: "a", type: "A", value: "1", change: "removed" }] }, "dns")).toMatchObject({ gained: 0, lost: 1 });
});

test("nothing gone is only said when everything was looked for", () => {
  const left = { new: [], resolved: [], changed: [], not_checked: [f()] };
  expect(row({ findings: left }, "findings")).toMatchObject({ gained: 0, lost: null, note: "1 not checked" });
  expect(row({ ports: { opened: [], closed: [], not_checked: [{ host: "a", port: 1 }] } }, "ports")).toMatchObject({ lost: null, note: "1 not checked" });
  expect(row({ ports: { opened: [], closed: [], not_checked: [] } }, "ports").lost).toBe(0);
  expect(row({ ports: { opened: [], closed: [] } }, "ports").lost).toBeNull();
});

test("a list the answer leaves out is not known, never none", () => {
  for (const r of changeRows({} as Changes)) expect([r.gained, r.lost]).toEqual([null, null]);
});
