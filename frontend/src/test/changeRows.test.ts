import { expect, test } from "vitest";
import type { Changes, ChangeFinding } from "../api";
import { changeRows, headlineList } from "../transforms";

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

test("a summary line goes to the list it counts, in the server's own words, and nowhere when that list is empty", () => {
  const c = { findings: { new: [f({ regression: true })], resolved: [f()], changed: [], not_checked: [f()], seen_before: [f()] }, hosts: { added: [], removed: ["a"] }, dns: [{ host: "a", type: "A", value: "1", change: "added" }],
    ips: { added: [], removed: ["1.1.1.1"] }, certs: [{}], ports: { opened: [{ host: "a", port: 1 }], closed: [], not_checked: [{ host: "a", port: 2 }] } } as unknown as Changes;
  const to = (line: string, x = c) => headlineList(line, x);
  expect(to("1 new finding (0 high) and 1 resolved (0 high).")).toBe("back");
  expect(to("1 of them is a regression: resolved before, found again.")).toBe("back");
  expect(to("2 earlier findings weren't checked, because the host")).toBe("not_checked");
  expect(to("1 finding was seen before, in a scan older than")).toBe("before");
  expect(to("1 earlier port wasn't checked, because")).toBe("ports-left");
  expect(to("0 hosts appeared and 1 disappeared.")).toBe("hosts-down");
  expect(to("1 DNS record change on existing hosts.")).toBe("dns");
  expect(to("2 hosts changed CNAME target (check for new providers or takeovers).")).toBe("dns");
  expect(to("0 new public IP addresses, 1 no longer seen.")).toBe("ips-down");
  expect(to("1 new certificate issued.")).toBe("certs");
  expect(to("1 port newly open, 0 closed.")).toBe("ports-up");
  expect(to("1 of the resolved findings still has an open ticket, and")).toBe("resolved");
  expect(to("Overall status moved from RED to AMBER.")).toBeUndefined();
  expect(to("1 new certificate issued.", {} as Changes)).toBeUndefined();
});
