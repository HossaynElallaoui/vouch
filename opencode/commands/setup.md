---
description: Audit the OpenCode security installation and report what is missing
agent: security-helper
subagent: true
---

Audit this OpenCode security installation and report a status card. Check each item and show PASS, FAIL, or PENDING with the exact path checked. Do not modify anything.

1. `~/.config/opencode/opencode.jsonc` exists, contains a `skill` deny rule, and has `mcp.servers.caido` and `mcp.servers.burp` entries. Report each server's `disabled` state. Check Caido's token file `%USERPROFILE%\.ebka-caido\token.json` exists (do not print its contents). If the `caido_*` tools are available to you, call `caido_get_tools_version` to confirm the connection.
2. `~/.config/opencode/agents/security-helper.md` exists with `mode: subagent`.
3. `~/.config/opencode/agents/security-lead.md` exists with `mode: primary` and permission to spawn `security-helper`.
4. `~/.config/opencode/security/skill-index.md` exists. Report total skills and the local/rifteo split.
5. `~/.config/opencode/security/context-index.md` exists. Report the number of contexts.
6. Both external repos exist as git checkouts: `~/.config/opencode/external/rifteo-skills` and `~/.config/opencode/external/rifteo-contexts`. Report each HEAD short hash.
7. Command files exist in `~/.config/opencode/commands/`: `hunt.md`, `chain.md`, `triage.md`, `report.md`, `intel.md`, `setup.md`. Report which agent each routes to.
8. Global `~/.config/opencode/AGENTS.md` exists and routes single tasks to `security-helper` and engagements to `security-lead`.
9. WSL distro `kali-linux` responds. Run `wsl -d kali-linux -e bash -lc "nmap --version | head -1; nuclei -version 2>&1 | head -1; ffuf -V 2>&1 | head -1; sqlmap --version 2>&1 | head -1; httpx-toolkit -version 2>&1 | head -1"` and report the versions.
10. `~/security-engagements/_template/scope.md` exists, and `~/.config/opencode/security/new-engagement.ps1` exists.

For every FAIL, give the exact command or file content needed to fix it. For PENDING items (for example Burp MCP before Burp is installed), state what is needed.
