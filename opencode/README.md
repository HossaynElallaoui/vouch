# OpenCode security setup

This folder mirrors the `~/.config/opencode` layout used with **vouch** and the
OpenCode V2 desktop app: the security agents, slash commands, skill library,
Rifteo contexts/skills and helper scripts.

## Contents

| Path | What it is |
|---|---|
| `AGENTS.md` | Global routing: cybersecurity tasks go to `security-lead` (engagements) or `security-helper` (single lookups); the native `skill` tool is hidden on purpose. |
| `agents/security-lead.md` | Primary agent for engagements: plans, fans out to parallel `security-helper` workers, consolidates vouch-backed reports. |
| `agents/security-helper.md` | Subagent that loads skills/contexts from disk on demand, runs Linux tools through WSL, and keeps to the vouch guardrails. |
| `commands/` | Slash commands: `/hunt`, `/chain`, `/triage`, `/report`, `/intel`, `/setup`, `/vouch`. |
| `skills/` | 889 local security skills (`<skill-id>/SKILL.md` + `scripts/`, `references/`, `assets/`). |
| `external/rifteo-skills/` | Clone of [Rifteo/skills](https://github.com/Rifteo/skills) (39 extra skills). |
| `external/rifteo-contexts/` | Clone of [Rifteo/contexts](https://github.com/Rifteo/contexts) (5 engagement contexts: web app, AD, cloud, code audit, Burp MCP). |
| `security/` | `skill-index.md` + `context-index.md` (grep-able indexes), `helper-reference.md` (WSL/Caido/free-intel details), `rebuild-index.py`, `update.ps1`, `update-all.ps1`, `new-engagement.ps1`. |
| `models.md` / `models.json` | Current model inventory generated from the local `opencode.jsonc` and the live `opencode models` catalog **without API keys**: configured providers (TokenRouter, OpenRouter DeepSeek, ExosAI, ExosAI GLM 5.3 Flash Abliterated Free, Meta AI, Sybil) and their 218 models, the full live model picker catalog (663 models, 39 free — built-in `opencode/*`, OpenRouter, ExosAI, ExosAI GLM 5.3, Meta AI, Sybil, TokenRouter), agent model tiering and Pack A policy. Refresh with `python tools\gen_models.py` from the repo root. |

Paths inside the copied agents/indexes use `%USERPROFILE%` instead of a machine-specific
user name. The third-party `external/` trees keep their own licenses.

## Not included (on purpose)

- **`opencode.jsonc`** — the live OpenCode config holds API keys and machine-specific
  paths, so it is intentionally not committed. The providers, base URLs, env var names,
  model lists and agent tiering are mirrored (keys omitted) in
  [`models.md`](models.md) / [`models.json`](models.json). Create
  `~/.config/opencode/opencode.jsonc` yourself with your providers and keys. The policy
  the dashboard expects (Pack A) is:
  - deny the native `skill` tool (`permissions: [{ "action": "skill", "resource": "*", "effect": "deny" }]`)
  - `warming: false`, `tool_output: { "max_lines": 150, "max_bytes": 16384 }`,
    `compaction: { "auto": true, "keep": { "tokens": 10000 }, "buffer": "20%" }`
  - cheap/fast model tiering for helper work:
    `agents: { "security-helper" | "compaction" | "title" | "summary": { "model": "opencode/mimo-v2.6-flash-free" } }`
  - MCP servers under `mcp.servers`: `caido` (local `ebka-caido-ai`, Caido on `127.0.0.1:8080`,
    token stored in `~/.ebka-caido/token.json`) and `burp` (remote, `disabled: true` until used).
- **`service.json`** — local OpenCode service credential.
- **`mcp/ebka-caido-ai/node_modules`** — npm install output. If you use the Caido MCP,
  recreate it with `npm install ebka-caido-ai` inside
  `~/.config/opencode/mcp/ebka-caido-ai/`.

## Install

```powershell
# copy everything except this README into your OpenCode config folder
Copy-Item .\opencode\* "$env:USERPROFILE\.config\opencode\" -Recurse -Exclude "README.md"
# keep the existing config if you already have one, then create/fill opencode.jsonc
Copy-Item .\opencode\AGENTS.md "$env:USERPROFILE\.config\opencode\AGENTS.md" -Force
```

Then:

- `vouch pipeline init --workspace <program>` — pin the program identity + scope snapshot and
  install `.vouch/pipeline/pipeline.json` with the default `bb-methodology` template
  (`osint -> js-grab -> js-analyze -> intel -> dast -> pentest -> triage`, each stage injecting
  its phase, skill IDs, instructions and stop conditions). The `new-engagement.ps1` script runs
  this for you after `vouch init` when `scope.md` is filled. See the root README for the
  stage/artifact contract and VulnMCP knowledge gateway (`VOUCH_VULNMCP_CMD`).

- `python ~/.config/opencode/security/rebuild-index.py` — rebuild `skill-index.md` and
  `context-index.md` after the config is in place (absolute paths are generated from
  `Path.home()`).
- `pwsh ~/.config/opencode/security/update.ps1` — pull the Rifteo repos and rebuild indexes
  (clone if missing; no local git metadata is shipped in `external/`).
- `new-engagement.ps1 -Name <program>` — scaffold a new program workspace (vouch-aware) under
  `VOUCH_PROGRAMS_DIR` / `SECURITY_ENGAGEMENTS_DIR` / `~/Desktop/bug bounty programes` / `~/security-engagements`.
- Restart OpenCode after changing agent prompts, commands, skills or `opencode.jsonc`.

## vouch integration

The [vouch](../README.md) CLI and dashboard live at the repo root. vouch is the ledger the
agents call (`vouch init/status/brief/digest/boundary exec/finding ...`), and the dashboard's
`Run configuration` launches `security-lead` with the chosen main and sub-agent models.
