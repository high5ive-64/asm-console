// The look of the app (#177). Amber is the default. Every design sets <html data-design="…">; "classic" has no rules in
// designs.css, so it is the original theme (light/dark/auto) exactly as it was. The other three are dark-only.
export const DESIGNS = [
  { id: "classic", label: "Classic" },
  { id: "emerald", label: "Emerald" },
  { id: "violet", label: "Violet" },
  { id: "amber", label: "Amber" },
] as const;

export type DesignId = (typeof DESIGNS)[number]["id"];
export const DEFAULT_DESIGN: DesignId = "amber";
export const DESIGN_KEY = "asm-design";

/** The saved design, or the default when nothing is saved, the value is unknown, or storage is unavailable. */
export function readDesign(): DesignId {
  try {
    const v = localStorage.getItem(DESIGN_KEY);
    return DESIGNS.some((d) => d.id === v) ? (v as DesignId) : DEFAULT_DESIGN;
  } catch {
    return DEFAULT_DESIGN;
  }
}

/** Show a design now and remember it. */
export function applyDesign(id: DesignId): void {
  document.documentElement.setAttribute("data-design", id);
  try {
    localStorage.setItem(DESIGN_KEY, id);
  } catch {
    /* private mode: the design still applies for this visit */
  }
}
