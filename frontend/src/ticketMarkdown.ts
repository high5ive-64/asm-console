// The ticket Markdown subset (#169), parsed the way backend/asm/tickets/compose.py parses it, so the Triage
// preview shows what GitHub, Jira and ServiceNow will get: ## / ### headings, - bullets, 1. items, paragraphs,
// **bold**, `code`, [label](https://…) and bare https:// links. Backslash escapes are literal text.

export type Span = { kind: "text" | "bold" | "code" | "link"; text: string; url?: string };
export type Block =
  | { type: "heading"; level: number; text: string }
  | { type: "para"; lines: string[] }
  | { type: "bullets" | "numbers"; items: string[] };

const INLINE = /\\(.)|\*\*(.+?)\*\*|`([^`]+)`|\[((?:\\.|[^\]\\])+)\]\((https?:\/\/[^)\s]+)\)|(https?:\/\/[^\s<>()]+[^\s<>().,;:!?'"])/g;

export function spans(text: string): Span[] {
  const out: Span[] = [];
  const add = (kind: Span["kind"], s: string, url?: string) => {
    if (!s) return;
    const last = out[out.length - 1];
    if (kind === "text" && last?.kind === "text") last.text += s;
    else out.push(url ? { kind, text: s, url } : { kind, text: s });
  };
  const plain = (s: string) => spans(s).map((x) => x.text).join("");
  let pos = 0;
  for (const m of text.matchAll(INLINE)) {
    add("text", text.slice(pos, m.index));
    const [, escaped, bold, code, label, url, bare] = m;
    if (escaped !== undefined) add("text", escaped);
    else if (bold !== undefined) add("bold", plain(bold));
    else if (code !== undefined) add("code", code);
    else if (label !== undefined) add("link", plain(label), url);
    else add("link", bare, bare);
    pos = m.index! + m[0].length;
  }
  add("text", text.slice(pos));
  return out;
}

const BULLET = /^\s*[-*] +(.*)$/;
const NUMBER = /^\s*\d+[.)] +(.*)$/;
const HEADING = /^(#{1,6}) +(.*?)\s*#*\s*$/;

export function blocks(md: string): Block[] {
  const out: Block[] = [];
  let para: string[] = [];
  const flush = () => { if (para.length) { out.push({ type: "para", lines: para }); para = []; } };
  for (const raw of (md || "").replace(/\r\n/g, "\n").split("\n")) {
    const line = raw.trimEnd();
    if (!line.trim()) { flush(); continue; }
    const h = HEADING.exec(line), b = BULLET.exec(line), n = NUMBER.exec(line);
    const last = out[out.length - 1];
    if (h) { flush(); out.push({ type: "heading", level: Math.min(h[1].length, 3), text: h[2] }); }
    else if (b || n) {
      flush();
      const type = b ? "bullets" : "numbers";
      const item = (b ?? n)![1];
      if (last && last.type === type) last.items.push(item);
      else out.push({ type, items: [item] });
    } else if (last && (last.type === "bullets" || last.type === "numbers") && /^[ \t]/.test(raw)) {
      last.items[last.items.length - 1] += " " + line.trim();      // a wrapped list item
    } else para.push(line.trim());
  }
  flush();
  return out;
}
