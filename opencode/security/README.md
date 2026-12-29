# OpenCode security setup

- `skill-index.md` — one grep-able line per skill: id, source, `SKILL.md` path, description (928 skills).
- `context-index.md` — the 5 Rifteo engagement contexts with paths and summaries.
- `rebuild-index.py` — regenerates both indexes from the local skills folder and the cloned repos.
- `update.ps1` — `git pull`s both Rifteo repos and rebuilds the indexes.
- `update-all.ps1` — the above plus Kali package lists and nuclei templates.
- `new-engagement.ps1` — scaffolds `~/security-engagements/<name>/` (or the programs root) from the template, then runs `vouch init` and `vouch pipeline init` so the program is ledger- and pipeline-ready. Use `-Scope site` for a single site authorized in a conversation with its owner, or omit it for a full engagement.

Related config:

- `../agents/security-helper.md` — subagent that loads skills/contexts on demand and runs Linux tools through WSL.
- `../agents/security-lead.md` — primary agent for engagements; fans out to parallel helpers and consolidates reports.
- `../opencode.jsonc` — globally denies the native `skill` tool and configures MCP servers: `caido` (local `ebka-caido-ai` in `../mcp/ebka-caido-ai`, talks to Caido on `127.0.0.1:8080`, OAuth token in `~/.ebka-caido/token.json`) and `burp` (remote, disabled until Burp Pro is installed).
- `../AGENTS.md` — routes cybersecurity tasks to `security-lead` or `security-helper`.
- `../commands/` — `/hunt`, `/chain`, `/triage`, `/report`, `/intel`, `/setup`.
- `~/security-engagements/` — engagement workspaces (scope, notes, findings, evidence, reports).
