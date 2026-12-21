"""PostToolUse hook for Edit and Write: ruff on the edited backend file, then the architecture test. The edit has already
happened, so exit 2 can't undo it; it shows Claude what failed. Standard library only, Python 3.9.
"""
import json
import os
import subprocess
import sys


def backend_of(path):
    """The backend/ folder this file is in (its own worktree's), or None if CI doesn't lint it."""
    head, sep, rest = os.path.realpath(path).rpartition("/backend/")
    return head + "/backend" if sep and rest.startswith(("asm/", "tests/")) else None


def main():
    path = json.load(sys.stdin)["tool_input"]["file_path"]
    backend = backend_of(path)
    if not path.endswith(".py") or not backend or not os.path.exists(path):
        return 0
    # a worktree has no .venv of its own, so fall back to the one in the folder the session started in
    venvs = [os.path.join(b, ".venv", "bin") for b in (backend, os.path.join(os.environ.get("CLAUDE_PROJECT_DIR", ""), "backend"))]
    venv = next((v for v in venvs if os.path.exists(os.path.join(v, "ruff"))), None)
    if not venv:
        print("ruff and the architecture test did NOT run: no backend/.venv. Create it from backend/requirements-dev.txt.", file=sys.stderr)
        return 2
    failed = False
    for args in ([os.path.join(venv, "ruff"), "check", "--quiet", path],
                 [os.path.join(venv, "python"), "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/test_architecture.py"]):
        r = subprocess.run(args, check=False, cwd=backend, capture_output=True, text=True, timeout=25)
        if r.returncode:
            failed = True
            print((r.stdout + r.stderr)[-4000:], file=sys.stderr)
    return 2 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
