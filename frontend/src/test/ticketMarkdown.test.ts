// The Triage ticket preview (#169) must read the Markdown subset exactly as backend/asm/tickets/compose.py does,
// or the preview would show something other than what GitHub, Jira and ServiceNow receive. SAMPLE and its
// expectations mirror backend/tests/test_ticket_compose.py.
import { describe, expect, it } from "vitest";
import { blocks, spans } from "../ticketMarkdown";

const SAMPLE = `## Description

**www.acme.com** runs \`nginx 1.2\` with [CVE-2024-1](https://nvd.nist.gov/vuln/detail/CVE-2024-1).
Second line of the paragraph.

### Steps

1. Patch
2. Re-scan, see https://acme.com/runbook.

- one
- two
  wrapped`;

describe("ticket Markdown", () => {
  it("reads blocks the way the backend does", () => {
    expect(blocks(SAMPLE)).toEqual([
      { type: "heading", level: 2, text: "Description" },
      { type: "para", lines: ["**www.acme.com** runs `nginx 1.2` with [CVE-2024-1](https://nvd.nist.gov/vuln/detail/CVE-2024-1).", "Second line of the paragraph."] },
      { type: "heading", level: 3, text: "Steps" },
      { type: "numbers", items: ["Patch", "Re-scan, see https://acme.com/runbook."] },
      { type: "bullets", items: ["one", "two wrapped"] },
    ]);
  });

  it("reads inline bold, code and links, and leaves trailing punctuation out of a bare link", () => {
    expect(spans("**www.acme.com** runs `nginx 1.2` with [CVE-2024-1](https://nvd.nist.gov/vuln/detail/CVE-2024-1).")).toEqual([
      { kind: "bold", text: "www.acme.com" },
      { kind: "text", text: " runs " },
      { kind: "code", text: "nginx 1.2" },
      { kind: "text", text: " with " },
      { kind: "link", text: "CVE-2024-1", url: "https://nvd.nist.gov/vuln/detail/CVE-2024-1" },
      { kind: "text", text: "." },
    ]);
    expect(spans("see https://acme.com/runbook.")).toEqual([
      { kind: "text", text: "see " }, { kind: "link", text: "https://acme.com/runbook", url: "https://acme.com/runbook" }, { kind: "text", text: "." },
    ]);
  });

  it("shows escaped scan values as literal text, never as links, images or code", () => {
    // what compose.esc makes of "admin @ops ![x](https://evil.example/p.png) [click](javascript:alert(1)) **b** `c`"
    const escaped = "admin @⁠ops \\!\\[x\\](https\\://evil.example/p.png) \\[click\\](javascript:alert(1)) \\*\\*b\\*\\* \\`c\\`";
    const out = spans(escaped);
    expect(out.every((s) => s.kind === "text")).toBe(true);
    expect(out.map((s) => s.text).join("")).toBe("admin @⁠ops ![x](https://evil.example/p.png) [click](javascript:alert(1)) **b** `c`");
  });

  it("links only http and https", () => {
    expect(spans("[x](javascript:alert(1)) [y](ftp://a) [z](https://ok.example)").filter((s) => s.kind === "link"))
      .toEqual([{ kind: "link", text: "z", url: "https://ok.example" }]);
  });
});
