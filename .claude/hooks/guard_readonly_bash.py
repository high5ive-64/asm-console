"""PreToolUse hook for Bash in the read-only agents (planner, security-reviewer): one read-only git or gh command, nothing
else. Exit 2 blocks. Standard library only, Python 3.9. Tests: python3 .claude/hooks/test_hooks.py
"""
import json
import shlex
import sys

GIT = {"diff", "log", "show", "status", "blame", "ls-files", "merge-base", "rev-parse", "shortlog"}
GH = {"issue": {"list", "view", "status"}, "pr": {"list", "view", "diff", "checks", "status"},
      "run": {"list", "view"}, "release": {"list", "view"}, "label": {"list"}}


def allowed(command):
    if any(ch in command for ch in "\n\r`$"):            # expansions happen even inside double quotes
        return False
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        words = list(lexer)
    except ValueError:
        return False
    if any(w and set(w) <= set("();<>|&") for w in words) or len(words) < 2:
        return False
    if words[0] == "git":
        # --output writes a file (git accepts it shortened); --ext-diff runs a program
        return words[1] in GIT and not any(w.startswith(("--ou", "--ext")) for w in words)
    return words[0] == "gh" and len(words) > 2 and words[2] in GH.get(words[1], ())


if __name__ == "__main__":
    try:
        ok = allowed(json.load(sys.stdin)["tool_input"]["command"])
    except Exception:  # noqa: BLE001 - a guard that can't decide must block
        ok = False
    if not ok:
        print("Blocked: this agent is read-only. Run one git (diff, log, show, status, blame, ls-files, merge-base, rev-parse) or "
              "gh (issue/pr/run list or view, pr diff/checks) command per call, with no pipes, redirects or $. "
              "Use Read, Grep and Glob for files.", file=sys.stderr)
        sys.exit(2)
