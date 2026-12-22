"""Bash hook: did this shell command change a protected file without approval?

`pre` (PreToolUse) saves the protected files' text; `post` (PostToolUse and PostToolUseFailure) compares. A shell command
can't be judged reliably before it runs, so this reports the change instead of preventing it: exit 2 tells Claude to stop
and tell the user. It never reverts anything. Switching branches or pulling is fine, because that text was committed before
the command started.
shortcut: a background command that writes after it returns is missed; use OS file permissions if that ever matters.
Standard library only, Python 3.9. Tests: python3 .claude/hooks/test_hooks.py
"""
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
import time

from protected import ADVICE, is_protected, refusal

FOLDERS = ("backend/asm", ".github/workflows", ".claude/hooks", ".claude")


def git(root, *args):
    r = subprocess.run(["git", "-C", root, *args], check=False, capture_output=True, text=True, timeout=8)
    return r.stdout.strip() if r.returncode == 0 else None


def roots(event):
    """The folder the session started in and the checkout the command ran in, which may be a worktree."""
    cwd = event.get("cwd") or os.getcwd()
    return {os.path.realpath(r) for r in (os.environ.get("CLAUDE_PROJECT_DIR"), git(cwd, "rev-parse", "--show-toplevel")) if r}


def read(found):
    out = {}
    for root in found:
        for path in (p for d in FOLDERS for p in glob.glob(os.path.join(root, d, "*"))):
            if is_protected(path) and os.path.isfile(path):
                with open(path, encoding="utf-8", errors="replace") as f:
                    out[path] = f.read()
    return out


def committed_earlier(root, path, started):
    rel = os.path.relpath(path, root)
    if git(root, "status", "--porcelain", "--", rel) != "":
        return False
    when = git(root, "log", "-1", "--format=%ct", "--", rel) or git(root, "log", "-1", "--format=%ct")
    return bool(when) and int(when) < int(started)


def main(mode):
    event = json.load(sys.stdin)
    folder = os.path.join(tempfile.gettempdir(), f"asm-guard-{os.getuid()}")
    saved = os.path.join(folder, re.sub(r"\W", "_", event["tool_use_id"]) + ".json")
    if mode == "pre":
        os.makedirs(folder, mode=0o700, exist_ok=True)
        found = sorted(roots(event))
        with open(saved, "w", encoding="utf-8") as f:
            json.dump({"started": time.time(), "roots": found, "files": read(found)}, f)
        return 0
    if not os.path.exists(saved):
        print("guard_bash.py has no record from before this command, so protected files were NOT checked.", file=sys.stderr)
        return 2
    with open(saved, encoding="utf-8") as f:
        was = json.load(f)
    os.remove(saved)
    if os.environ.get("ASM_PROTECTED_EDIT_APPROVED") == "1":
        return 0
    before, after = was["files"], read(was["roots"])
    reasons = []
    for path in sorted({*before, *after}):
        why = refusal(path, before.get(path), after.get(path))
        root = max((r for r in was["roots"] if path.startswith(r + os.sep)), key=len)
        if why and not committed_earlier(root, path, was["started"]):
            reasons.append(why.replace(ADVICE, "").strip())
    if reasons:
        print("This command changed protected files without approval:\n- " + "\n- ".join(reasons) + "\nDon't build on the change or "
              "revert it yourself: it may be the user's own. " + ADVICE, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
