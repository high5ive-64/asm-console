import shlex
import stat
import sys
import textwrap
from pathlib import Path


def write_tool(path: Path, src: str, python: str = sys.executable) -> None:
    """Install a fake CLI tool written in Python at `path`.

    A `#!{interpreter}` shebang breaks when the interpreter path contains a space (e.g. a venv inside a checkout
    whose path has one), so the executable is a `#!/bin/sh` wrapper that quotes both the interpreter and the script.
    """
    impl = path.with_name(path.name + ".py")
    impl.write_text(textwrap.dedent(src))
    path.write_text(f'#!/bin/sh\nexec {shlex.quote(python)} {shlex.quote(str(impl))} "$@"\n')
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
