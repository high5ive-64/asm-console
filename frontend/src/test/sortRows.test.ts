import { describe, expect, it } from "vitest";
import { ipKey, sortRows } from "../tableSort";

const rows = [
  { host: "b.acme.com", issues: 2 },
  { host: "a.acme.com", issues: 10 },
  { host: "c.acme.com", issues: 1 },
];
const by = { host: (r: (typeof rows)[number]) => r.host, issues: (r: (typeof rows)[number]) => r.issues };

describe("sortable table columns (#109)", () => {
  it("keeps the given order when no column is chosen", () => {
    expect(sortRows(rows, null, by)).toBe(rows);
  });
  it("sorts numbers as numbers, both ways", () => {
    expect(sortRows(rows, { key: "issues", dir: "asc" }, by).map((r) => r.issues)).toEqual([1, 2, 10]);
    expect(sortRows(rows, { key: "issues", dir: "desc" }, by).map((r) => r.issues)).toEqual([10, 2, 1]);
  });
  it("sorts text alphabetically and leaves the input untouched", () => {
    expect(sortRows(rows, { key: "host", dir: "asc" }, by).map((r) => r.host)).toEqual(["a.acme.com", "b.acme.com", "c.acme.com"]);
    expect(rows[0].host).toBe("b.acme.com");
  });
  it("orders IPv4 addresses by number, not as text", () => {
    const ips = ["203.0.113.100", "203.0.113.9", "10.0.0.1"];
    expect([...ips].sort((a, b) => ipKey(a).localeCompare(ipKey(b)))).toEqual(["10.0.0.1", "203.0.113.9", "203.0.113.100"]);
  });
});
