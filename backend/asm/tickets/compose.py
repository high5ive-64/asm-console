"""Ticket bodies (#169): one small Markdown subset, rendered for each provider.

The draft, the operator's edits and their notes are all this subset: `## ` / `### ` headings, `- ` bullets, `1. `
numbered items, paragraphs, and inline `**bold**`, `` `code` ``, `[label](https://…)` and bare https:// links.
GitHub takes it as is; Jira gets the same structure as an ADF document; ServiceNow gets plain text.
Values that come from a scan go through `esc` first, so a target can't inject markup, images or @mentions.
"""
from __future__ import annotations

import re

WJ = "\u2060"      # word joiner: invisible, and GitHub then doesn't read "@name" as a mention or "#12" as an issue link

LIMITS = {"github": 60_000, "jira": 30_000, "servicenow": 4_000}   # characters of body each provider is sent


def esc(value) -> str:
    """A scan-derived value as literal text: Markdown punctuation escaped, mentions and issue refs defused."""
    s = re.sub(r"([\\`*_\[\]<>!|~])", r"\\\1", " ".join(str(value or "").split()))
    s = re.sub(r"(?i)\b(https?|ftp):(?=//)", r"\1\\:", s)          # no autolink: a URL from a scan is text, not a link
    s = re.sub(r"(?i)\bwww\.", r"www\\.", s)
    return s.replace("@", "@" + WJ).replace("#", "#" + WJ)


def code(value) -> str:
    """A scan-derived value as inline code (evidence, URLs, ports): nothing in it is interpreted."""
    s = " ".join(str(value or "").replace("`", "'").split())
    return f"`{s}`" if s else ""


# ---- parsing ----------------------------------------------------------------------------------------------------------

_INLINE = re.compile(r"\\(.)|\*\*(.+?)\*\*|`([^`]+)`|\[((?:\\.|[^\]\\])+)\]\((https?://[^)\s]+)\)|(https?://[^\s<>()]+[^\s<>().,;:!?'\"])")


def spans(text: str) -> list[tuple[str, str, str]]:
    """Inline pieces as (kind, text, url): kind is text, bold, code or link."""
    out: list[tuple[str, str, str]] = []

    def add(kind: str, s: str, url: str = "") -> None:
        if not s:
            return
        if kind == "text" and out and out[-1][0] == "text":
            out[-1] = ("text", out[-1][1] + s, "")
        else:
            out.append((kind, s, url))

    pos = 0
    for m in _INLINE.finditer(text):
        add("text", text[pos:m.start()])
        escaped, bold, codes, label, url, bare = m.groups()
        if escaped is not None:
            add("text", escaped)
        elif bold is not None:
            add("bold", "".join(s for _, s, _ in spans(bold)))
        elif codes is not None:
            add("code", codes)
        elif label is not None:
            add("link", "".join(s for _, s, _ in spans(label)), url)
        else:
            add("link", bare, bare)
        pos = m.end()
    add("text", text[pos:])
    return out


_BULLET = re.compile(r"^\s*[-*] +(.*)$")
_NUMBER = re.compile(r"^\s*\d+[.)] +(.*)$")
_HEADING = re.compile(r"^(#{1,6}) +(.*?)\s*#*\s*$")


def blocks(md: str) -> list[dict]:
    """Block structure: heading (level, text), para (lines), bullets / numbers (items)."""
    out: list[dict] = []
    para: list[str] = []

    def flush() -> None:
        if para:
            out.append({"type": "para", "lines": para[:]})
            para.clear()

    for raw in (md or "").replace("\r\n", "\n").split("\n"):
        line = raw.rstrip()
        if not line.strip():
            flush()
            continue
        h, b, n = _HEADING.match(line), _BULLET.match(line), _NUMBER.match(line)
        if h:
            flush()
            out.append({"type": "heading", "level": min(len(h.group(1)), 3), "text": h.group(2)})
        elif b or n:
            flush()
            kind = "bullets" if b else "numbers"
            item = (b or n).group(1)                          # type: ignore[union-attr]
            if out and out[-1]["type"] == kind:
                out[-1]["items"].append(item)
            else:
                out.append({"type": kind, "items": [item]})
        elif out and out[-1]["type"] in ("bullets", "numbers") and raw.startswith((" ", "\t")):
            out[-1]["items"][-1] += " " + line.strip()      # a wrapped list item
        else:
            para.append(line.strip())
    flush()
    return out


# ---- renderers --------------------------------------------------------------------------------------------------------

def _plain(text: str) -> str:
    parts = []
    for kind, s, url in spans(text):
        parts.append(f"{s} ({url})" if kind == "link" and s != url else s)
    return "".join(parts)


def to_text(md: str) -> str:
    """ServiceNow: plain text with the same structure (headings in capitals, - bullets, numbered items)."""
    out: list[str] = []
    for b in blocks(md):
        if b["type"] == "heading":
            t = _plain(b["text"])
            out.append(t.upper() if b["level"] <= 2 else t)
        elif b["type"] == "para":
            out.append("\n".join(_plain(line) for line in b["lines"]))
        else:
            out.append("\n".join(f"{'-' if b['type'] == 'bullets' else f'{i}.'} {_plain(it)}"
                                 for i, it in enumerate(b["items"], 1)))
    return "\n\n".join(out)


def _adf_inline(text: str) -> list[dict]:
    nodes = []
    for kind, s, url in spans(text):
        node: dict = {"type": "text", "text": s}
        if kind == "bold":
            node["marks"] = [{"type": "strong"}]
        elif kind == "code":
            node["marks"] = [{"type": "code"}]
        elif kind == "link":
            node["marks"] = [{"type": "link", "attrs": {"href": url}}]
        nodes.append(node)
    return nodes


def _adf_para(lines: list[str]) -> dict:
    content: list[dict] = []
    for i, line in enumerate(lines):
        if i:
            content.append({"type": "hardBreak"})
        content += _adf_inline(line)
    return {"type": "paragraph", "content": content}


def to_adf(md: str) -> dict:
    """Jira: an Atlassian Document Format document with the same headings, lists, links and marks."""
    content: list[dict] = []
    for b in blocks(md):
        if b["type"] == "heading":
            inline = _adf_inline(b["text"])
            if inline:
                content.append({"type": "heading", "attrs": {"level": b["level"]}, "content": inline})
        elif b["type"] == "para":
            content.append(_adf_para(b["lines"]))
        else:
            content.append({"type": "bulletList" if b["type"] == "bullets" else "orderedList",
                            "content": [{"type": "listItem", "content": [_adf_para([it])]} for it in b["items"]]})
    return {"type": "doc", "version": 1, "content": content or [{"type": "paragraph", "content": []}]}


def fit(text: str, limit: int, more: str) -> str:
    """`text` cut to `limit` characters at a line end, with `more` saying where the rest is."""
    if len(text) <= limit:
        return text
    room = max(limit - len(more) - 2, 0)
    cut = text.rfind("\n", 0, room)
    return text[:cut if cut > room // 2 else room].rstrip() + "\n\n" + more
