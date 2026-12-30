"""Cross-platform process-tree termination (shared by pipeline + dashboard).

Windows: `taskkill /PID <pid> /T /F`. POSIX (Kali/Linux): the child is spawned
with `start_new_session=True`, so the whole adapter/agent tree lives in its own
process group and we signal it with SIGTERM, then SIGKILL as a last resort.
"""

from __future__ import annotations

import os
import signal
import subprocess


def tree_kill_plan(os_name: str, pid: int) -> tuple[str, list[str]]:
    """How to kill a spawned process tree: ("taskkill", argv) or ("killpg", [pid])."""
    if os_name == "nt":
        return "taskkill", ["taskkill", "/PID", str(pid), "/T", "/F"]
    return "killpg", [str(pid)]


def _kill_group(pid: int, sig: int) -> None:
    try:
        os.killpg(os.getpgid(pid), sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def terminate_tree(proc, *, grace: float = 2.0) -> None:
    """Terminate proc and its whole tree; never raises, reaps when possible."""
    try:
        if proc.poll() is not None:
            return
    except Exception:
        return
    kind, payload = tree_kill_plan(os.name, proc.pid)
    if kind == "taskkill":
        try:
            subprocess.run(payload, capture_output=True, timeout=10)
        except Exception:
            pass
    else:
        _kill_group(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=grace)
        except Exception:
            pass
        if proc.poll() is None:
            _kill_group(proc.pid, signal.SIGKILL)
    try:
        if proc.poll() is None:
            proc.kill()
    except Exception:
        pass
