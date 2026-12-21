"""PreToolUse hook for Edit and Write. Exit 2 blocks the edit and shows Claude the reason.

1. Protected files can't be edited unless a person started Claude Code with ASM_PROTECTED_EDIT_APPROVED=1.
2. An edit can't introduce shell=True, SHA-1, or an active StageDef that is on by default. Only what the edit adds counts,
   so touching a file that already has one is fine.

Standard library only, and it must run on Python 3.9 (macOS's own python3). Tests: python3 .claude/hooks/test_hooks.py
"""
import ast
import json
import os
import re
import sys
from collections import Counter

PROTECTED = re.compile(r"/(backend/asm/(allowlist|scope|security|safe_http|secrets_store)\.py|\.github/workflows/[^/]+)$", re.IGNORECASE)
SHA1 = re.compile(r"^sha-?1$", re.IGNORECASE)
JS_SHA1 = re.compile(r"""createHash\(\s*["'`]sha-?1|digest\(\s*["'`]sha-?1|\bsha1sum\b""", re.IGNORECASE)
# used only when the edited file doesn't parse, so the syntax tree isn't available
PY_TEXT = {"shell=True": re.compile(r"\bshell\s*=\s*True\b"),
           "SHA-1": re.compile(r"""\bsha1\s*\(|["']sha-?1["']""", re.IGNORECASE),
           "an active StageDef that is on by default":
               re.compile(r"""StageDef\((?:(?!StageDef\(|default\s*=\s*False).)*?["']active["'](?:(?!StageDef\(|default\s*=\s*False).)*?(?=StageDef\(|\Z)""", re.DOTALL)}


def is_protected(path):
    return any(PROTECTED.search(p.replace(os.sep, "/")) for p in (path, os.path.realpath(path)))


def _arg(call, name, position):
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return call.args[position] if len(call.args) > position else None


def _const(node):
    return node.value if isinstance(node, ast.Constant) else None


def python_problems(source):
    """Every banned construct in the source, counted, so before and after can be compared. Raises SyntaxError."""
    found = Counter()
    for n in ast.walk(ast.parse(source)):
        if isinstance(n, ast.Call):
            name = getattr(n.func, "attr", getattr(n.func, "id", ""))
            if any(k.arg == "shell" and _const(k.value) for k in n.keywords):
                found["shell=True"] += 1
            if any(isinstance(_const(a), str) and SHA1.match(_const(a)) for a in [*n.args, *(k.value for k in n.keywords)]):
                found["SHA-1"] += 1                      # hashlib.new("sha1"), hmac.new(..., "sha1")
            # StageDef(key, title, traffic, description, default=True, ...): leaving default out means on
            if name == "StageDef" and _const(_arg(n, "traffic", 2)) == "active" and _const(_arg(n, "default", 4)) is not False:
                found["an active StageDef that is on by default"] += 1
        elif isinstance(n, ast.Attribute) and SHA1.match(n.attr):
            found["SHA-1"] += 1                          # hashlib.sha1, hashes.SHA1
        elif isinstance(n, ast.alias) and SHA1.match(n.name):
            found["SHA-1"] += 1                          # from hashlib import sha1
    return found


def text_problems(source):
    return Counter({k: len(rx.findall(source)) for k, rx in PY_TEXT.items()})


def introduced(path, before, after):
    ext = os.path.splitext(path)[1].lower()
    if ext == ".py":
        try:
            new, old = python_problems(after), python_problems(before)
        except SyntaxError:
            new, old = text_problems(after), text_problems(before)
    elif ext in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh") or os.path.basename(path).startswith(("Dockerfile", "Makefile")):
        new, old = Counter({"SHA-1": len(JS_SHA1.findall(after))}), Counter({"SHA-1": len(JS_SHA1.findall(before))})
    else:
        return []
    return sorted(k for k in new if new[k] > old[k])


def check(event, env):
    """The reason to block this edit, or None."""
    tool = event["tool_input"]
    path = os.path.join(event.get("cwd") or "", tool["file_path"])
    if is_protected(path) and env.get("ASM_PROTECTED_EDIT_APPROVED") != "1":
        return (f"Blocked: {path} is a protected file. Stop and tell the user the exact change you need and why. They can "
                "approve it by starting Claude Code with ASM_PROTECTED_EDIT_APPROVED=1. Don't set it yourself or make "
                "the edit another way.")
    before = ""
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            before = f.read()
    if "content" in tool:
        after = tool["content"]
    else:
        old, new = tool["old_string"], tool["new_string"]
        if old and old in before:
            after = before.replace(old, new) if tool.get("replace_all") else before.replace(old, new, 1)
        else:                                            # no exact match here: judge the new text next to the old file
            after = before + "\n" + new
    bad = introduced(path, before, after)
    if bad:
        return (f"Blocked: this edit to {path} introduces {' and '.join(bad)}. See the hard constraints in CLAUDE.md: argv "
                "lists through runner.py, SHA-256, and default=False on every active stage.")
    return None


if __name__ == "__main__":
    try:
        reason = check(json.load(sys.stdin), os.environ)
    except Exception as e:  # noqa: BLE001 - a guard that can't decide must block
        reason = f"Blocked: guard_edit.py could not check this edit ({type(e).__name__}: {e})."
    if reason:
        print(reason, file=sys.stderr)
        sys.exit(2)
