"""Tests for the hooks, run the way Claude Code runs them: JSON on stdin, exit 2 blocks.  python3 .claude/hooks/test_hooks.py"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ACTIVE = 'StageDef("x", "X", "active", "Sends probes."%s)\n'


def run(script, event, **env):
    base = {k: v for k, v in os.environ.items() if k != "ASM_PROTECTED_EDIT_APPROVED"}
    text = event if isinstance(event, str) else json.dumps(event)
    r = subprocess.run([sys.executable, os.path.join(HERE, script)], check=False, input=text, capture_output=True, text=True, env={**base, **env})
    return r.returncode, r.stderr


class GuardEdit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name

    def path(self, rel, text=None):
        p = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if text is not None:
            with open(p, "w") as f:
                f.write(text)
        return p

    def write(self, rel, content, **env):
        return run("guard_edit.py", {"tool_name": "Write", "tool_input": {"file_path": self.path(rel), "content": content}}, **env)

    def edit(self, rel, before, old, new, **kw):
        return run("guard_edit.py", {"tool_name": "Edit", "tool_input": {"file_path": self.path(rel, before), "old_string": old, "new_string": new, **kw}})

    def test_protected_files_need_approval(self):
        for rel in ("backend/asm/allowlist.py", "backend/asm/scope.py", "backend/asm/security.py", "backend/asm/safe_http.py",
                    "backend/asm/secrets_store.py", ".github/workflows/ci.yml", ".claude/worktrees/x/backend/asm/scope.py",
                    "backend/asm/Scope.py", "backend/asm/../asm/scope.py"):
            code, err = self.write(rel, "x = 1\n")
            self.assertEqual(code, 2, rel)
            self.assertIn("ASM_PROTECTED_EDIT_APPROVED", err)
            self.assertEqual(self.write(rel, "x = 1\n", ASM_PROTECTED_EDIT_APPROVED="1")[0], 0, rel)
        self.assertEqual(self.write("backend/asm/scope.py", "x = 1\n", ASM_PROTECTED_EDIT_APPROVED="0")[0], 2)

    def test_a_symlink_to_a_protected_file_is_protected(self):
        target = self.path("backend/asm/scope.py", "x = 1\n")
        link = self.path("notes.py")
        os.symlink(target, link)
        self.assertEqual(self.write("notes.py", "x = 2\n")[0], 2)

    def test_ordinary_edits_pass(self):
        for rel in ("backend/asm/risk.py", "backend/tests/test_scope.py", "backend/asm/scan_view/scope.py", "README.md"):
            self.assertEqual(self.write(rel, "x = 1\n"), (0, ""), rel)

    def test_approval_does_not_lift_the_content_rules(self):
        self.assertEqual(self.write("backend/asm/scope.py", "run(a, shell=True)\n", ASM_PROTECTED_EDIT_APPROVED="1")[0], 2)

    def test_shell_true(self):
        for text in ("subprocess.run(a, shell=True)\n", "run(a,\n    shell = True)\n", "run(a, shell=1)\n"):
            self.assertEqual(self.write("backend/asm/x.py", text)[0], 2, text)
        for text in ("run(a, shell=False)\n", "# never shell=True\n", 'MSG = "no shell=True"\n'):
            self.assertEqual(self.write("backend/asm/x.py", text)[0], 0, text)

    def test_sha1(self):
        for text in ("import hashlib\nhashlib.sha1(b'')\n", "from hashlib import sha1\n", "hashlib.new('SHA-1')\n", "hmac.new(k, m, 'sha1')\n"):
            self.assertEqual(self.write("backend/asm/x.py", text)[0], 2, text)
        self.assertEqual(self.write("frontend/src/x.ts", 'crypto.subtle.digest("SHA-1", b)')[0], 2)
        self.assertEqual(self.write("docker/Dockerfile", "RUN sha1sum -c x")[0], 2)
        for text in ("hashlib.sha256(b'')\n", "# SHA-1 is banned\n"):
            self.assertEqual(self.write("backend/asm/x.py", text)[0], 0, text)

    def test_active_stage_must_be_off_by_default(self):
        for tail in ("", ", default=True", ", True"):
            self.assertEqual(self.write("backend/asm/stages.py", ACTIVE % tail)[0], 2, tail)
        self.assertEqual(self.write("backend/asm/stages.py", 'StageDef(key="x", title="X", description="", traffic="active")\n')[0], 2)
        for tail in (", default=False", ", False"):
            self.assertEqual(self.write("backend/asm/stages.py", ACTIVE % tail)[0], 0, tail)
        self.assertEqual(self.write("backend/asm/stages.py", 'StageDef("x", "X", "light", "One request.")\n')[0], 0)

    def test_an_edit_is_judged_in_the_whole_file(self):
        off = ACTIVE % ", default=False"
        self.assertEqual(self.edit("backend/asm/stages.py", off, "default=False", "default=True")[0], 2)
        self.assertEqual(self.edit("backend/asm/stages.py", 'StageDef("x", "X", "light", "d")\n', '"light"', '"active"')[0], 2)
        self.assertEqual(self.edit("backend/asm/x.py", "run(a, shell=False)\n", "False", "True")[0], 2)

    def test_what_was_already_there_does_not_block(self):
        self.assertEqual(self.edit("backend/asm/x.py", "run(a, shell=True)\ny = 1\n", "y = 1", "y = 2")[0], 0)
        self.assertEqual(self.edit("backend/asm/x.py", "run(a, shell=True)\n", "shell=True", "shell=False")[0], 0)

    def test_a_file_that_does_not_parse_falls_back_to_text(self):
        self.assertEqual(self.write("backend/asm/x.py", "def f(:\n  run(a, shell=True)\n")[0], 2)
        self.assertEqual(self.write("backend/asm/x.py", "def f(:\n" + ACTIVE % "")[0], 2)
        self.assertEqual(self.write("backend/asm/x.py", "def f(:\n" + ACTIVE % ", default=False")[0], 0)

    def test_input_it_cannot_read_blocks(self):
        self.assertEqual(run("guard_edit.py", "not json")[0], 2)
        self.assertEqual(run("guard_edit.py", {"tool_input": {}})[0], 2)


class ReadOnlyBash(unittest.TestCase):
    def test_reading_is_allowed(self):
        for c in ("git diff main...HEAD", "git log --oneline -40", "git status", "gh issue list --state all --search 'a b'",
                  "gh pr view 283 --json body --jq '.body | length'", "gh pr diff 283"):
            self.assertEqual(run("guard_readonly_bash.py", {"tool_input": {"command": c}})[0], 0, c)

    def test_everything_else_is_blocked(self):
        for c in ("rm x", "git push", "git commit -m x", "git diff; rm x", "git diff && rm x", "git diff | sh", "git diff > f", "git log #a;rm x",
                  "git log a#;rm x", "git log $(rm x)", 'git log "`rm x`"', "git log\nrm x", "git diff --output=f", "git diff --outp f",
                  "git -c core.pager=x log", "X=1 git log", "gh issue create --title x", "gh pr merge 1", "gh api x -f a=b", "git", "", "git log 'x",
                  "git diff <(rm x)", "git log & rm x"):
            self.assertEqual(run("guard_readonly_bash.py", {"tool_input": {"command": c}})[0], 2, c)
        self.assertEqual(run("guard_readonly_bash.py", "not json")[0], 2)


class CheckPython(unittest.TestCase):
    def event(self, path):
        return {"tool_name": "Edit", "tool_input": {"file_path": path}}

    def test_other_files_are_ignored(self):
        self.assertEqual(run("check_python.py", self.event(os.path.join(HERE, "guard_edit.py"))), (0, ""))
        self.assertEqual(run("check_python.py", self.event("/x/README.md")), (0, ""))

    def test_a_missing_venv_is_reported_not_passed(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "backend", "asm", "x.py")
            os.makedirs(os.path.dirname(path))
            open(path, "w").close()
            code, err = run("check_python.py", self.event(path), CLAUDE_PROJECT_DIR=root)
        self.assertEqual(code, 2)
        self.assertIn("did NOT run", err)


if __name__ == "__main__":
    unittest.main()
