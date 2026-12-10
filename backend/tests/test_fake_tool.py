"""Issue #57: fake tool executables must not depend on a shebang holding the interpreter path (it breaks on a space)."""
import os
import subprocess
import sys

from fake_tool import write_tool


def run(tool, *args):
    return subprocess.run([str(tool), *args], capture_output=True, text=True)


def test_tool_runs_from_a_directory_with_a_space(tmp_path):
    d = tmp_path / "dir with space"; d.mkdir()
    write_tool(d / "faketool", "import sys\nprint('|'.join(sys.argv[1:]))\n")
    out = run(d / "faketool", "a b", "c")
    assert out.returncode == 0 and out.stdout.strip() == "a b|c"


def test_tool_runs_when_the_interpreter_path_has_a_space(tmp_path):
    """The case behind the issue: a venv inside a checkout whose path contains a space."""
    d = tmp_path / "py with space"; d.mkdir()
    os.symlink(sys.executable, d / "python")
    write_tool(tmp_path / "faketool", "print('ok')\n", python=str(d / "python"))
    out = run(tmp_path / "faketool")
    assert out.returncode == 0 and out.stdout.strip() == "ok"
