"""Cross-platform host facts + OpenCode CLI discovery (Windows and Kali/Linux).

Stdlib-only; every helper here is side-effect free so the dashboard health
payload, the Pipeline host hint and the tests can share one source of truth.
"""

from __future__ import annotations

import os
import platform
import shutil
import sys
from pathlib import Path


def parse_os_release(text: str) -> dict:
    """Parse /etc/os-release style KEY=VALUE lines into a flat dict."""
    out: dict = {}
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        out[key.strip()] = value
    return out


def distro_name(path: Path | None = None) -> str:
    """PRETTY_NAME/NAME from /etc/os-release (Linux/Kali); '' elsewhere."""
    p = Path("/etc/os-release") if path is None else Path(path)
    try:
        fields = parse_os_release(p.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return ""
    return str(fields.get("PRETTY_NAME") or fields.get("NAME") or "")


def host_info() -> dict:
    """Facts about the machine the dashboard/tools/MCPs run on (always local)."""
    return {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "distro": distro_name(),
        "python": sys.version.split()[0],
        "local": True,
    }


def opencode_cli_candidates(*, extra_env: tuple[str, ...] = (),
                            env: dict | None = None,
                            home: Path | None = None) -> list[str]:
    """Ordered opencode-cli lookup paths: env overrides, Windows app dirs,
    Linux install dirs (~/.opencode/bin from the official installer, ~/.local/bin,
    /usr/local/bin, /usr/bin), then PATH lookup."""
    env = os.environ if env is None else env
    home = Path.home() if home is None else Path(home)
    out: list[str] = [str(env.get(k) or "") for k in tuple(extra_env) + ("OPENCODE_CLI",)]
    out += [
        str(Path(env.get("LOCALAPPDATA") or "") /
            "Programs/ai.opencode.desktop/resources/opencode-cli.exe"),
        str(Path(env.get("APPDATA") or "") /
            "ai.opencode.desktop/cli/2.5.1-x64/opencode-cli.exe"),
    ]
    for rel in (".opencode/bin/opencode-cli", ".opencode/bin/opencode",
                ".local/bin/opencode-cli", ".local/bin/opencode"):
        out.append(str(home / rel))
    out += ["/usr/local/bin/opencode-cli", "/usr/local/bin/opencode",
            "/usr/bin/opencode-cli", "/usr/bin/opencode"]
    out += [shutil.which("opencode-cli") or "", shutil.which("opencode") or ""]
    return out
