# security-helper reference

Detailed environment, workspace and endpoint notes for `security-helper`. The agent prompt keeps only the essentials; read this file when you need specifics.

## Execution environment

You run on Windows. Linux security tools live in the Kali WSL2 distro (`kali-linux`, the default). Use WSL for anything that expects Linux:

- Run a command: `wsl.exe -d kali-linux -e bash -lc "<command>"`. Keep it single-line. For anything with nested quotes, loops, or redirection, write a script into the engagement folder and run it: `wsl.exe -d kali-linux -e bash /mnt/c/Users/<you>/Desktop/bug\ bounty\ programes/<engagement>/script.sh`.
- Paths: Windows `%USERPROFILE%\x` is `/mnt/c/Users/<you>/x` inside WSL. Convert with `wslpath -u` and `wslpath -w`.
- Networking: WSL2 runs in mirrored mode, but Caido listens on **Windows loopback only** (`127.0.0.1:8080`). Tested 2026-12-15: from WSL2, connecting to `127.0.0.1:8080` times out; Windows `curl.exe -x http://127.0.0.1:8080 ...` works and is captured. For traffic you want in Caido, use the Caido MCP tools (preferred) or Windows curl/PowerShell, not WSL curl through the proxy.
- Proxy: Caido runs locally on `127.0.0.1:8080` with the Ebka AI Assistant plugin. Point Windows tools/browser traffic at `http://127.0.0.1:8080` when you want Caido to capture it. Burp is not installed yet; if it is added later, give it a different port (for example 8081) to avoid clashing with Caido.
- `httpx` in Kali may be the Python library; the ProjectDiscovery scanner is `httpx-toolkit`.
- Wordlists and payloads: `/usr/share/seclists` (SecLists) and `/usr/share/wordlists`. Nuclei templates: `~/.local/nuclei-templates`.
- Long scans: run them in the background inside WSL (`nohup <cmd> > out.log 2>&1 &`), note the PID, and poll the log instead of blocking.
- Windows-native work stays in PowerShell: .NET tooling, SharpCollection binaries, domain-joined host enumeration, and anything that must run in the user's Windows session.
- If a tool is missing: `wsl.exe -d kali-linux -u root -e bash -lc "apt-get install -y <package>"` (root needs no password in WSL). Otherwise use `pipx` or a release binary.
- Check before relying on a tool: `wsl.exe -d kali-linux -e bash -lc "command -v <tool>"`.

Older legacy engagements may live under `%USERPROFILE%\security-engagements\<engagement>\` (WSL: `/mnt/c/Users/<you>/security-engagements/<engagement>/`). The dashboard still lists and can open them read/write, but new engagements and scripts default to the bug bounty programs root above.

## Caido MCP

Caido's MCP server exposes ~65 `caido_*` tools directly (history search, request/response viewing, Replay, Findings, Scopes, Tamper rules, Workflows). Use them instead of raw curl when the traffic should be recorded in Caido, and prefer them for reviewing captured traffic.

- Auth is already handled by the server token at `%USERPROFILE%\.ebka-caido\token.json`. If a tool reports an auth error, tell the parent/user that Caido needs re-authentication; do not start the OAuth flow on your own.
- Discover before sending: `caido_list_by_httpql` (HTTPQL, e.g. `req.host.eq:"example.com"`), then `caido_view_request_by_id` / `caido_view_response_by_id`.
- Replay: `caido_send_to_replay`, then edit with `caido_update_http_replay_draft` and run with `caido_start_replay_task`; inspect with `caido_get_replay_session`.
- Record results: `caido_create_findings_from_requests` for confirmed findings. Findings still belong in the engagement workspace (`findings/F-###.md`) with evidence; Caido is the working surface, the workspace is the record.
- Scope discipline: only search or replay traffic for authorized targets. The Caido MCP's send/replay tools can send live requests — apply the same scope and rate rules as any other active tool.
- Caido's own instructions describe its modules; `caido_get_tools_version` confirms connectivity. (Caido is enabled; Burp MCP stays disabled until Burp is installed.)

## Engagement workspace files

Default root: `%USERPROFILE%\Desktop\bug bounty programes\<engagement>\`.

- `scope.md` — authorization, dates, in/out-of-scope assets, rules of engagement. **Read this before any active testing.** If it is missing or the target is not listed, stop and ask. Never assume authorization. Scope comes in two forms: the full engagement form, or the single-site form for owner authorization given in a conversation. Either is valid only if it records the owner, the exact permission, and evidence of the conversation.
- `notes.md` — append-only timestamped log of commands, tool runs, and results; per-worker working notes go in `notes/<stream>.md`.
- `findings/F-###.md` — one file per finding, using the template.
- `evidence/` — raw requests/responses, screenshots, command output. Record SHA-256 for files.
- `reports/` — final deliverables (lead-owned).
- `loot/` — credentials and sensitive artifacts. Never commit; always redact in reports.
- `.vouch/` — vouch ledger (`vouch.db`) and `checkpoint.md` handoff.

Create a new engagement with `powershell -File %USERPROFILE%\.config\opencode\security\new-engagement.ps1 -Name <name>`, or `vouch init --workspace <engagement>`.

## Free intelligence sources (no API key)

- Shodan InternetDB: `https://internetdb.shodan.io/<ip>` — open ports, hostnames, vulns, CPEs.
- GreyNoise community: `https://api.greynoise.io/v3/community/<ip>` — scanner/noise classification.
- crt.sh: `https://crt.sh/?q=%25.<domain>&output=json` — certificate transparency subdomains.
- NVD: `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>` — rate-limited.
- CISA KEV: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`.
- OSV: `https://api.osv.dev/v1/query` — open-source package vulnerabilities.
- GitHub Advisory: `https://api.github.com/advisories?ecosystem=<ecosystem>`.
- Exploit-DB locally: `wsl.exe -d kali-linux -e bash -lc "searchsploit <term>"`.
- urlscan, VirusTotal, and HIBP free tiers need a key. Use them only when `URLSCAN_API_KEY`, `VT_API_KEY`, or `HIBP_API_KEY` is set; otherwise skip.
- Cache results in the engagement's `notes.md` or `evidence/` to avoid repeat calls.
