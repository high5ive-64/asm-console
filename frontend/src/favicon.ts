// The tab icon follows the chosen colour (#184): the same mark as assets/favicon.svg, drawn in the colour's accent as a data: URL
// (the CSP allows img-src data:). The static favicon.svg stays as the fallback when scripts are off.
const ICON: Record<string, [string, string]> = {   // [background, mark]
  classic: ["#2f5bea", "#ffffff"],
  emerald: ["#4ade80", "#04140a"],
  violet: ["#8b5cf6", "#ffffff"],
  amber: ["#ff9f43", "#1a1006"],
};

export const faviconSvg = (color: string, own?: [string, string]): string => {
  const [bg, fg] = own ?? ICON[color] ?? ICON.classic;   // `own` is an installed theme's accent and ink, already checked as plain colours
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="5" fill="${bg}"/><g transform="translate(1.2 1.2) scale(0.9)" color="${fg}"><circle cx="10.5" cy="13.5" r="7" fill="none" stroke="currentColor" stroke-width="2.6" stroke-dasharray="33 11" stroke-dashoffset="-2.5" stroke-linecap="round"/><circle cx="19.6" cy="4.6" r="2.7" fill="currentColor"/></g></svg>`;
};

export function setFavicon(color: string, own?: [string, string]): void {
  const link = document.querySelector?.('link[rel="icon"]');
  if (link) link.setAttribute("href", "data:image/svg+xml," + encodeURIComponent(faviconSvg(color, own)));
}
