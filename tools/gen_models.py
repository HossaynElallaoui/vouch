#!/usr/bin/env python3
"""Regenerate opencode/models.json + opencode/models.md from:
  1. the local ~/.config/opencode/opencode.jsonc (provider names, base URLs,
     env vars, model descriptions, agent tiering, Pack A policy), and
  2. the live `opencode-cli models` catalog when the CLI is installed
     (built-in free `opencode/*` models, OpenRouter, ExosAI/GLM 5.3, etc.).

Read-only w.r.t. the config: no API keys are ever written to the output.
Usage: python tools\\gen_models.py [--no-cli]
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CFG = Path.home() / ".config" / "opencode" / "opencode.jsonc"
OUT_JSON = ROOT / "opencode" / "models.json"
OUT_MD = ROOT / "opencode" / "models.md"


def strip_jsonc(text: str) -> str:
    out = []
    i, n, in_str, esc = 0, len(text), False, False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def discover_cli() -> str:
    env = os.environ.get("OPENCODE_CLI")
    candidates = [
        env,
        str(Path(os.environ.get("LOCALAPPDATA", "")) /
            "Programs/ai.opencode.desktop/resources/opencode-cli.exe"),
        str(Path(os.environ.get("APPDATA", "")) /
            "ai.opencode.desktop/cli/2.5.1-x64/opencode-cli.exe"),
        shutil.which("opencode-cli"),
        shutil.which("opencode"),
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return str(c)
    return ""


def live_catalog(cli: str) -> list[str]:
    if not cli:
        return []
    try:
        p = subprocess.run([cli, "models"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=120)
    except Exception as exc:  # noqa: BLE001 - best effort
        print(f"warning: `{cli} models` failed: {exc}", file=sys.stderr)
        return []
    out: list[str] = []
    for line in (p.stdout or "").splitlines():
        line = line.strip()
        if line and "/" in line and " " not in line:
            out.append(line)
    return out


def is_free(mid: str) -> bool:
    return "free" in mid.rsplit("/", 1)[-1].lower()


DISPLAY_NAMES = {
    "openrouter": "OpenRouter",
    "opencode": "OpenCode (built-in)",
}


def plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def main(argv: list[str]) -> int:
    use_cli = "--no-cli" not in argv
    if not CFG.is_file():
        print(f"config not found: {CFG}", file=sys.stderr)
        return 1
    cfg = json.loads(strip_jsonc(CFG.read_text(encoding="utf-8")))
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    providers: dict[str, dict] = {}
    for pid, p in (cfg.get("providers") or {}).items():
        models = p.get("models") or {}
        if not models:
            continue
        settings = p.get("settings") or {}
        env = p.get("env")
        if isinstance(env, str):
            env = [env]
        providers[pid] = {
            "name": p.get("name") or pid,
            "baseURL": settings.get("baseURL", ""),
            "env": list(env or []),
            "package": p.get("package", ""),
            "models": {mid: (m.get("name") or mid) for mid, m in models.items()},
        }

    agents = {a: block["model"] for a, block in (cfg.get("agents") or {}).items()
              if isinstance(block, dict) and block.get("model")}

    cli = discover_cli() if use_cli else ""
    live = live_catalog(cli) if cli else []
    by_provider: dict[str, list[str]] = {}
    for mid in live:
        by_provider.setdefault(mid.split("/", 1)[0], []).append(mid)

    builtin = sorted(by_provider.get("opencode", []))
    live_provider_meta = {}
    for pid in sorted(by_provider):
        if pid == "opencode":
            continue
        items = by_provider[pid]
        live_provider_meta[pid] = {
            "configured": pid in providers,
            "count": len(items),
            "free_count": sum(1 for m in items if is_free(m)),
            "free_models": [m for m in items if is_free(m)],
            "models": items,
        }

    out = {
        "generated": today,
        "note": ("Model inventory derived from the local opencode.jsonc plus the live "
                 "`opencode models` catalog. API keys are NOT included; set them via the "
                 "env vars listed per provider or in your own "
                 "~/.config/opencode/opencode.jsonc."),
        "live_source": ("opencode models" if cli else "none (config only)"),
        "providers": providers,
        "live_catalog": live_provider_meta,
        "builtin_opencode_models": builtin,
        "agents_tiering": agents,
        "policy": {
            "permissions": cfg.get("permissions") or cfg.get("permission") or [],
            "warming": cfg.get("warming"),
            "tool_output": cfg.get("tool_output") or {},
            "compaction": cfg.get("compaction") or {},
            "agents": {a: {"model": m} for a, m in agents.items()},
            "mcp_servers": sorted((cfg.get("mcp") or {}).get("servers") or {}),
        },
    }

    OUT_JSON.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n",
                        encoding="utf-8")

    # ---- markdown ----
    total_cfg = sum(len(p["models"]) for p in providers.values())
    all_pids = sorted(set(providers) | set(live_provider_meta))
    live_free = sum(m["free_count"] for m in live_provider_meta.values())
    lines = [
        "# Models",
        "",
        f"Model inventory generated from the local `opencode.jsonc` and the live "
        f"`opencode models` catalog on {today}. **No API keys are stored here** — set the "
        "environment variable listed for each provider (or add the key to your own "
        "`~/.config/opencode/opencode.jsonc`). Machine-readable copy: "
        "[`models.json`](models.json).",
        "",
        "## Model tiering (agents)",
        "",
        "| Agent | Model |",
        "|---|---|",
    ]
    for a in sorted(agents):
        lines.append(f"| `{a}` | `{agents[a]}` |")

    lines += [
        "",
        "## Providers",
        "",
        "| Provider | Name | Models | Free | Source |",
        "|---|---|---|---|---|",
    ]
    for pid in all_pids:
        p = providers.get(pid)
        meta = live_provider_meta.get(pid)
        name = (p or {}).get("name") or DISPLAY_NAMES.get(pid, pid)
        if meta:
            count, free = meta["count"], meta["free_count"]
            source = "opencode.jsonc + live" if p else "live catalog (built-in/ambient)"
        else:
            count = len(p["models"])
            free = sum(1 for mid in p["models"] if is_free(f"{pid}/{mid}"))
            source = "opencode.jsonc"
        lines.append(f"| `{pid}` | {name} | {count} | {free} | {source} |")
    if builtin:
        lines.append(f"| `opencode` | {DISPLAY_NAMES['opencode']} | {len(builtin)} | "
                     f"{len(builtin)} | live catalog (built-in) |")
    lines.append("")
    if live:
        lines.append(f"Total live catalog: **{len(live)}** models "
                     f"(**{live_free + len(builtin)}** free incl. built-ins); configured in "
                     f"`opencode.jsonc`: **{total_cfg}** models across {len(providers)} providers.")
    else:
        lines.append(f"Total configured models: **{total_cfg}**.")
    lines.append("")

    lines.append("## Built-in `opencode/*` free models")
    lines.append("")
    if builtin:
        for m in builtin:
            lines.append(f"- `{m}`")
    else:
        lines.append("- (run with the OpenCode CLI installed to populate this list)")
    lines.append("")

    lines.append("## Models by provider")
    lines.append("")
    if not live:
        lines += ["(OpenCode CLI not found — run on a machine with `opencode models` "
                  "available, or set `OPENCODE_CLI`, to populate the live catalog.)", ""]
    for pid in all_pids:
        p = providers.get(pid)
        meta = live_provider_meta.get(pid)
        name = (p or {}).get("name") or DISPLAY_NAMES.get(pid, pid)
        prefix = pid + "/"
        if meta:
            free_models = meta["free_models"]
            all_models = list(meta["models"])
            if p:
                seen = {m[len(prefix):] for m in all_models if m.startswith(prefix)}
                for mid in p["models"]:
                    if mid not in seen:
                        all_models.append(prefix + mid)
            lines += [f"### `{pid}` — {name} ({plural(len(all_models), 'model')}, "
                      f"{len(free_models)} free)", ""]
            if p:
                envs = ", ".join(p["env"]) if p["env"] else "—"
                lines += [f"Base URL: `{p['baseURL']}` · env: `{envs}`", ""]
            if free_models:
                lines += [f"**Free models ({len(free_models)}):**", ""]
                for full in free_models:
                    key = full[len(prefix):] if full.startswith(prefix) else full
                    mname = (p or {}).get("models", {}).get(key)
                    if mname and mname != key:
                        lines.append(f"- `{full}` — {mname}")
                    else:
                        lines.append(f"- `{full}`")
                lines.append("")
            lines += [f"**All models ({len(all_models)}):**", ""]
            for full in all_models:
                key = full[len(prefix):] if full.startswith(prefix) else full
                mname = (p or {}).get("models", {}).get(key)
                if mname and mname != key:
                    lines.append(f"- `{full}` — {mname}")
                else:
                    lines.append(f"- `{full}`")
            lines.append("")
        else:
            envs = ", ".join(p["env"]) if p["env"] else "—"
            lines += [
                f"### `{pid}` — {name} ({plural(len(p['models']), 'model')})",
                "",
                f"Base URL: `{p['baseURL']}` · env: `{envs}`",
                "",
            ]
            for mid, mname in p["models"].items():
                if mname and mname != mid:
                    lines.append(f"- `{pid}/{mid}` — {mname}")
                else:
                    lines.append(f"- `{pid}/{mid}`")
            lines.append("")

    policy = out["policy"]
    lines += ["## Policy (Pack A)", "", "```json",
              json.dumps(policy, indent=2, ensure_ascii=False), "```", ""]
    OUT_MD.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {OUT_JSON} (config providers: {total_cfg} models; live: {len(live)}; "
          f"builtin opencode: {len(builtin)})")
    print(f"wrote {OUT_MD}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
