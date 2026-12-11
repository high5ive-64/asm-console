/** Sorting a table by one column (#109). Pure, so it is unit-tested without a DOM. */
export type Sort<K extends string> = { key: K; dir: "asc" | "desc" };

/** Rows ordered by the chosen column; `by` maps a column to a comparable value. No sort keeps the given order. */
export function sortRows<T, K extends string>(rows: T[], sort: Sort<K> | null, by: Record<K, (r: T) => string | number>): T[] {
  if (!sort) return rows;
  const f = by[sort.key];
  const m = sort.dir === "asc" ? 1 : -1;
  return [...rows].sort((a, b) => {
    const x = f(a), y = f(b);
    return m * (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y)));
  });
}

/** An IP as a sort key that orders IPv4 by number (9 before 10); other addresses sort as text. */
export function ipKey(ip: string): string {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) ? ip.split(".").map((n) => n.padStart(3, "0")).join(".") : ip;
}
