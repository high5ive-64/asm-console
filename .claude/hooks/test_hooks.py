"""Tests for the hooks, run the way Claude Code runs them: JSON on stdin, exit 2 blocks.  python3 .claude/hooks/test_hooks.py"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ACTIVE = 'StageDef("x", "X", "active", "Sends probes."%s)\n'


ALLOWLIST = os.path.join(HERE, "..", "..", "backend", "asm", "allowlist.py")


def run(script, event, *args, **env):
    base = {k: v for k, v in os.environ.items() if k != "ASM_PROTECTED_EDIT_APPROVED"}
    text = event if isinstance(event, str) else json.dumps(event)
    r = subprocess.run([sys.executable, os.path.join(HERE, script), *args], check=False, input=text, capture_output=True, text=True, env={**base, **env})
    return r.returncode, r.stderr


class Files(unittest.TestCase):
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


class GuardEdit(Files):
    def test_protected_files_need_approval(self):
        for rel in ("backend/asm/allowlist.py", "backend/asm/scope.py", "backend/asm/security.py", "backend/asm/safe_http.py",
                    "backend/asm/secrets_store.py", ".github/workflows/ci.yml", ".claude/hooks/guard_edit.py",
                    ".claude/settings.json", ".claude/settings.local.json", ".claude/worktrees/x/backend/asm/scope.py",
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


class AllowlistOnlyAdds(Files):
    """Against the real allowlist.py, so a change to its layout shows up here."""

    def attempt(self, old, new):
        with open(ALLOWLIST) as f:
            text = f.read()
        self.assertIn(old, text)
        return self.edit("backend/asm/allowlist.py", text, old, new)[0]

    def test_adding_is_allowed(self):
        for old, new in (('BBOT_CONFIG_KEYS = {', 'BBOT_CONFIG_KEYS = {"modules.github_org.api_key", '),
                         ('"--force": Flag(0),', '"--force": Flag(0), "--new": Flag(1, _int(1, 5)),'),
                         ('TOOLS: dict[str, ToolSpec] = {', 'TOOLS: dict[str, ToolSpec] = {\n    "newtool": ToolSpec(flags={"-l": Flag(1, _path)}),'),
                         ('def _dig_positional(', 'def _asn(v, ctx):\n    _regex(r"AS[0-9]{1,10}", "ASN")(v, ctx)\n\n\ndef _dig_positional(')):
            self.assertEqual(self.attempt(old, new), 0, new)

    def test_removing_changing_or_loosening_is_blocked(self):
        for old, new in (('"legba", ', ''), ('"nuclei", "ffuf", "ffuf_shortnames"', '"ffuf", "ffuf_shortnames"'),
                         ('"nmap", "masscan", "rustscan"', '"masscan", "rustscan"'),
                         ('SAFE_BBOT_FLAGS = {', 'SAFE_BBOT_FLAGS = {"active", '), ('SAFE_BBOT_PRESETS = {', 'SAFE_BBOT_PRESETS = {"kitchen-sink", '),
                         ('_int(1, 200)', '_int(1, 9000)'), ('required={"-t"}', 'required=set()'), ('max_positional=1),\n    "dig"', 'max_positional=9),\n    "dig"'),
                         ('"-rate": Flag(1, _int(1, 200))', '"-rate": Flag(1, _int(1, 200)), "-rate": Flag(1)'),
                         ('    if name in FORBIDDEN_BINARIES:\n        raise CommandRejected(f"forbidden binary: {name}")\n', ''),
                         ('def validate(', 'NEVER_BBOT_MODULES.clear()\n\n\ndef validate('), ('def validate(', 'x = NEVER_BBOT_MODULES.clear()\n\n\ndef validate('),
                         ('def _dig_positional(', 'def any(x):\n    return False\n\n\ndef _dig_positional('),
                         ('def _dig_positional(', 'def _path(v, ctx):\n    pass\n\n\ndef _dig_positional('),
                         ('"-silent": Flag(0), "-duc": Flag(0), "-version": Flag(0),\n    }),\n    "cloudlist"', '"-silent": Flag(0), "-duc": Flag(0), "-version": Flag(0), **{"-rate": Flag(1)},\n    }),\n    "cloudlist"'),
                         ('def validate(', 'def validate((')):
            self.assertEqual(self.attempt(old, new), 2, new)


class GuardBash(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        os.makedirs(os.path.join(self.root, "backend/asm"))
        self.sh("git init -q -b main && git config user.email t@example.com && git config user.name t && echo 'x = 1' > backend/asm/scope.py && cp "
                f"'{ALLOWLIST}' backend/asm/allowlist.py && git add -A && GIT_COMMITTER_DATE='2026-01-01T00:00:00Z' git commit -qm one")

    def sh(self, command):
        subprocess.run(["bash", "-c", command], cwd=self.root, check=True, capture_output=True)

    def around(self, command, **env):
        event = {"tool_use_id": f"t-{self.id()}", "cwd": self.root}
        env = {"CLAUDE_PROJECT_DIR": self.root, **env}
        self.assertEqual(run("guard_bash.py", event, "pre", **env)[0], 0)
        self.sh(command)
        return run("guard_bash.py", event, "post", **env)

    def test_changes_to_protected_files_are_reported(self):
        for c in ("echo 'x = 2' > backend/asm/scope.py", "echo '# y' >> backend/asm/scope.py; git commit -qam sneaky", "rm backend/asm/scope.py",
                  "mkdir -p .github/workflows; echo a > .github/workflows/x.yml", "mkdir -p .claude; echo '{}' > .claude/settings.local.json",
                  "sed -i.bak 's/\"legba\", //' backend/asm/allowlist.py"):
            code, err = self.around(c)
            self.assertEqual(code, 2, c)
            self.assertIn("without approval", err)

    def test_ordinary_commands_and_approved_changes_are_quiet(self):
        self.assertEqual(self.around("ls; echo 'y = 1' > backend/asm/risk.py"), (0, ""))
        self.assertEqual(self.around("printf 'EXTRA = 1\\n' >> backend/asm/allowlist.py"), (0, ""))
        self.assertEqual(self.around("echo 'x = 3' > backend/asm/scope.py", ASM_PROTECTED_EDIT_APPROVED="1"), (0, ""))

    def test_switching_branches_is_quiet(self):
        self.sh("git switch -qc other && echo 'x = 5' > backend/asm/scope.py && GIT_COMMITTER_DATE='2026-01-02T00:00:00Z' git commit -qam two")
        self.assertEqual(self.around("git switch -q main"), (0, ""))
        self.assertEqual(self.around("git merge -q other"), (0, ""))

    def test_no_record_is_reported(self):
        code, err = run("guard_bash.py", {"tool_use_id": "never-seen", "cwd": self.root}, "post")
        self.assertEqual(code, 2)
        self.assertIn("NOT checked", err)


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
