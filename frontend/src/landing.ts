// Scrolling to a part of a page whose cards are still loading: one that arrives above the target pushes it down.
const ACTS = ["wheel", "touchstart", "pointerdown", "click", "keydown", "popstate", "resize"];
let letGo = () => {};

/** Scroll to `id`, and again whenever the page's height changes, until the reader does anything or 15 s pass. It need not be on the page yet. */
export function landOn(id: string, { focus = false, smooth = false } = {}): void {
  letGo();
  let focused = !focus;
  const behavior = smooth && !window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "smooth" : "auto";
  const land = () => {
    const el = document.getElementById(id);
    if (!el) return;
    if (!focused) { el.focus({ preventScroll: true }); focused = true; }
    el.scrollIntoView({ behavior, block: "start" });
  };
  const sizes = new ResizeObserver(land);   // calls back once at the start, too
  const timer = setTimeout(() => letGo(), 15_000);
  letGo = () => { sizes.disconnect(); clearTimeout(timer); for (const a of ACTS) window.removeEventListener(a, letGo, true); letGo = () => {}; };
  for (const a of ACTS) window.addEventListener(a, letGo, { capture: true, passive: true });
  sizes.observe(document.body);
}
