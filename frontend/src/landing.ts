// Scrolling to a part of a page whose cards are still loading: one that arrives above the target pushes it down.
const ACTS = ["wheel", "touchstart", "pointerdown", "click", "keydown", "popstate", "resize"];
let letGo = () => {};

/** Scroll to `id`, and again whenever the page's height changes, until the reader does anything or 15 s pass. It need not be on the page yet. */
export function landOn(id: string, { focus = false, smooth = false } = {}): void {
  letGo();
  let focused = !focus;
  let left: number | null = null;   // the scroll position the last landing ended at; null while a smooth one is under way
  const behavior = smooth && !window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "smooth" : "auto";
  const root = document.documentElement;
  const note = () => { left ??= window.scrollY; };
  const land = () => {
    const el = document.getElementById(id), y = window.scrollY;
    if (!el) return;
    // moved since: the reader scrolled, by scrollbar or screen reader, unless the page got shorter and now ends here
    const shorter = left !== null && y < left && y + window.innerHeight >= root.scrollHeight - 1;
    if (left !== null && Math.abs(y - left) > 1 && !shorter) return letGo();
    if (!focused) { el.focus({ preventScroll: true }); focused = true; }
    left = null;
    const off = el.getBoundingClientRect().top - parseFloat(getComputedStyle(el).scrollMarginTop);
    const there = Math.abs(off) <= 1 || (off > 0 && y + window.innerHeight >= root.scrollHeight - 1);
    el.scrollIntoView({ behavior, block: "start" });
    if (behavior === "auto" || there) note();   // already there: a smooth scroll doesn't move, so sends no scrollend
  };
  root.style.overflowAnchor = "none";   // the browser would move the scroll position for some late cards, which reads as the reader
  const sizes = new ResizeObserver(land);   // calls back once at the start, too
  const timer = setTimeout(() => letGo(), 15_000);
  letGo = () => {
    sizes.disconnect(); clearTimeout(timer);
    root.style.overflowAnchor = "";
    document.removeEventListener("scrollend", note);
    for (const a of ACTS) window.removeEventListener(a, letGo, true);
    letGo = () => {};
  };
  document.addEventListener("scrollend", note);
  for (const a of ACTS) window.addEventListener(a, letGo, { capture: true, passive: true });
  sizes.observe(document.body);
}
