"""#425: macOS answers EPERM, not ESRCH, when a process group has exited but isn't reaped yet."""
import asyncio
import os
import signal
from types import SimpleNamespace

import pytest

from asm import runner as rmod


def _denied(*a):
    raise PermissionError(1, "Operation not permitted")


@pytest.mark.parametrize("still_running", [False, True])
@pytest.mark.parametrize("stop", ["kill", "force_kill", "signal"])
def test_eperm_is_reported_only_for_a_tool_that_is_still_running(tmp_path, monkeypatch, stop, still_running):
    monkeypatch.setattr(os, "killpg", _denied)
    monkeypatch.setattr(rmod, "STOP_CHECK_S", 0)
    r = rmod.Runner(tmp_path / "asm.db", "s1", tmp_path, [])
    events = []
    monkeypatch.setattr(r, "event", lambda stage, message, level="info": events.append((level, message)))
    proc = SimpleNamespace(pid=4321, returncode=None)

    async def go():
        {"kill": lambda: r._kill(proc), "force_kill": lambda: r._force_kill(proc), "signal": lambda: r._signal(proc, signal.SIGSTOP)}[stop]()
        if not still_running:
            proc.returncode = 0          # the exit is noticed a moment later
        await asyncio.sleep(0.01)
    asyncio.run(go())
    assert [level for level, _ in events] == (["error"] if still_running else [])
    assert all("4321" in message for _, message in events)
