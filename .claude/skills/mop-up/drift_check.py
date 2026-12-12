"""Mop-up drift check: do README.md, REFERENCE.md and DEV.md still match the code?

Run from the repo root:  PYTHONPATH=backend backend/.venv/bin/python .claude/skills/mop-up/drift_check.py
Prints one line per problem and exits 1 if there are any, so it can gate as well as report.
"""
from __future__ import annotations

import os
import re
import sys

DOCS = ["README.md", "REFERENCE.md", "DEV.md"]
# paths the docs name that only exist after a run (git-ignored), and code spans that look like paths but aren't
GENERATED = {"frontend/e2e/.tmp", "frontend/e2e/screenshots/", "data/", "secrets/master.key", "backend/.venv/bin/python"}
NOT_PATHS = {"tools/list"}  # an MCP method name in the agent-probe text


def read(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


def slug(heading: str) -> str:
    h = re.sub(r"[`*]", "", heading.strip().lower())
    return re.sub(r"[^\w\- ]", "", h).replace(" ", "-")


def check_links(problems: list[str]) -> None:
    anchors = {d: {slug(h) for h in re.findall(r"^#+ (.+)$", read(d), re.M)} for d in DOCS}
    for doc in DOCS:
        text = read(doc)
        for target in re.findall(r"\]\(([^)\s]+)\)", text):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            path, _, frag = target.partition("#")
            if path and not os.path.exists(path):
                problems.append(f"{doc}: link to missing file {path}")
            elif frag and (path or doc).endswith(".md") and frag not in anchors.get(path or doc, set()):
                problems.append(f"{doc}: link to missing anchor {target}")
        for p in set(re.findall(r"`((?:backend|frontend|docker|tools|\.github|\.githooks)/[^`\s<*]*)`", text)):
            if p not in GENERATED and p not in NOT_PATHS and not os.path.exists(p.rstrip("/")):
                problems.append(f"{doc}: names missing path {p}")


def check_counts(problems: list[str]) -> None:
    readme = read("README.md")
    sys.path.insert(0, "backend")
    from asm.stages import STAGES  # noqa: E402 — needs backend on the path first

    m = re.search(r"Every one of the (\d+) stages", readme)
    if not m or int(m.group(1)) != len(STAGES):
        problems.append(f"README.md: stage count says {m and m.group(1)}, code has {len(STAGES)}")
    missing = [s.key for s in STAGES if f"`{s.key}`" not in readme]
    if missing:
        problems.append(f"README.md: stages missing from the stage table: {', '.join(missing)}")

    results = read("frontend/src/pages/Results.tsx")
    tabs = re.findall(r'\{ key: "(\w+)", label: "([^"]+)" \}', results.split("];", 1)[0])
    words = {9: "nine", 10: "ten", 11: "eleven", 12: "twelve", 13: "thirteen"}
    if f"**{words.get(len(tabs), len(tabs))} tabs**" not in readme:
        problems.append(f"README.md: tab count doesn't say {len(tabs)}")
    for _, label in tabs:
        if f"| **{label}** |" not in readme:
            problems.append(f"README.md: tab '{label}' missing from the Results table")

    targets = set(re.findall(r"^([a-z-]+):", read("Makefile.dist"), re.M))
    for t in sorted(set(re.findall(r"`make ([a-z-]+)`", readme)) - targets):
        problems.append(f"README.md: `make {t}` isn't a target in Makefile.dist")

    settings = read("frontend/src/pages/Settings.tsx")
    for path in set(re.findall(r"Settings → ([^|`\n]+?)(?= \||\.\s|,|$| for | in | —)", readme, re.M)):
        for part in (p.strip().split(" (")[0] for p in path.split("→")):
            if f'"{part}' not in settings and f">{part}<" not in settings:
                problems.append(f"README.md: Settings path part '{part}' not found in Settings.tsx")


def check_reference(problems: list[str]) -> None:
    ref = read("REFERENCE.md")
    migrations = "".join(read(os.path.join("backend/asm/migrations", f))
                         for f in os.listdir("backend/asm/migrations") if f.endswith(".sql"))
    for col in ("regression", "cpe", "resolved_at", "resolved_by"):
        if f"`{col}`" in ref and col not in migrations:
            problems.append(f"REFERENCE.md: column {col} not in any migration")
    ci = read(".github/workflows/ci.yml")
    for cmd in re.findall(r"\| `([^`]+)`", ref):
        head = cmd.split(":")[0].split(" — ")[0].strip()
        if head.startswith(("python -m pytest", "pip-audit", "npm ", "node ")) and head.split()[0] not in ci:
            problems.append(f"REFERENCE.md: CI table command '{head}' not in ci.yml")


def check_changelog(problems: list[str]) -> None:
    planned = read("CHANGELOG.md").split("## Planned", 1)
    if len(planned) == 2 and re.search(r"(?i)scheduled|recurring", planned[1]):
        problems.append("CHANGELOG.md: 'Planned' lists scheduled scans, which have shipped")


def main() -> int:
    problems: list[str] = []
    for check in (check_links, check_counts, check_reference, check_changelog):
        check(problems)
    for p in problems:
        print(p)
    print(f"drift: {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
