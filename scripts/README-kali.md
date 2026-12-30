# Hosting vouch inside Kali Linux (GUI)

Everything runs **natively inside the Kali host itself** — the dashboard,
pipeline tool execution, OpenCode agents and MCP servers are all local
subprocesses on Kali. There is **no SSH and no remote executor**: clone the
repo into your Kali VM/desktop, install the tooling, launch the dashboard,
and it opens in the Kali browser at `http://127.0.0.1:8765`.

```
Kali GUI (VM or bare metal)
├── vouch dashboard ............ http://127.0.0.1:8765 (Kali Firefox/Chromium)
├── pipeline command adapters .. nmap / ffuf / sqlmap / nikto ... (local binaries)
├── agent adapter stages ....... opencode-cli (local, ~/.opencode/bin)
└── MCP servers ................ VulnMCP + dashboard MCPs (local stdio)
```

## 1. Install prerequisites and tooling

Open a terminal in the Kali GUI inside your vouch checkout:

```bash
cd ~/vouch                      # wherever you cloned this repo
bash scripts/install-kali.sh    # python3/git/curl (required) + nmap, ffuf,
                                # gobuster, sqlmap, nikto, whatweb, hydra,
                                # john, seclists/wordlists (best-effort)
bash scripts/install-kali.sh --with-opencode   # optional: also install opencode-cli
```

The installer is idempotent and sudo-aware. Required packages failing aborts
the install; optional tools that are missing from your Kali repo are warned
about and skipped (stages that need them record *blocked* coverage instead of
crashing).

## 2. Launch the dashboard (pick one)

**Terminal (always works):**

```bash
python3 vouch.py dashboard                 # opens the Kali browser automatically
python3 vouch.py dashboard --no-open       # terminal-only / headless-in-GUI
python3 vouch.py dashboard --host 0.0.0.0  # also reachable on the LAN (trusted nets only)
```

**Desktop icon:** copy the launcher next to the checkout and click it:

```bash
cp scripts/vouch-dashboard.desktop ~/Desktop/
chmod +x ~/Desktop/vouch-dashboard.desktop
```

The `.desktop` entry locates `scripts/run-kali-gui.sh` sitting beside it, so
the checkout can live anywhere. If your desktop environment doesn't expand
`%k`, edit the `Exec=` line to the absolute path of `run-kali-gui.sh`
(documented at the bottom of the `.desktop` file).

**systemd --user service (auto-start alternative):**

```bash
cp scripts/vouch-dashboard.service ~/.config/systemd/user/
# edit WorkingDirectory= if your checkout is not ~/vouch
systemctl --user daemon-reload
systemctl --user enable --now vouch-dashboard
journalctl --user -u vouch-dashboard -f   # logs / URL
```

## 3. Workspaces, tools and MCPs on Kali

- **Programs/workspaces** live under the dashboard's programs root (see the
  `programs:` line printed at startup and the Pipeline tab). The dashboard's
  "create workspace" flow scaffolds programs natively on Linux/Kali; on
  Windows it still uses the PowerShell engagement script.
- **Tools:** pipeline `command` adapters execute with Kali's `sh` semantics
  and resolve binaries from `PATH`. Configure stage commands with plain Kali
  tool names, e.g. `{"command": ["nmap", "-sV", "TARGET"]}` or
  `{"command": "ffuf -u https://TARGET/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common.txt"}`.
  The dashboard **boundary.exec** tool likewise runs via `sh -c` on Kali
  (PowerShell on Windows).
- **OpenCode agents:** `opencode-cli` is discovered from `OPENCODE_CLI`,
  `~/.opencode/bin`, `~/.local/bin`, `/usr/local/bin`, `/usr/bin`, then
  `PATH`. The health pill shows *opencode ready* / *CLI missing* accordingly.
- **MCPs:** all MCP stdio servers launch **locally** on Kali. For VulnMCP,
  install it inside Kali (e.g. `git clone` + `pipx`/`poetry`) and point the
  gateway at it:

  ```bash
  export VOUCH_VULNMCP_CMD='poetry --directory ~/VulnMCP run vulnmcp'
  # or: export VOUCH_VULNMCP_CMD="$HOME/.local/bin/vulnmcp"
  python3 vouch.py dashboard
  ```

  The Pipeline/Knowledge panel shows whether the gateway is configured.
  Dashboard MCP servers (the MCP card's Connect/Disconnect) also launch as
  local Kali subprocesses via the same stdio mechanism.

## 4. Confirm you're running locally on Kali

- The Pipeline tab header shows a `Running on: <distro>` pill (e.g. *Kali
  GNU/Linux Rolling (local)*), taken from `/api/health` → `host`.
- `GET /api/health` reports `host.system/release/machine/distro/python` —
  everything the dashboard runs (tools, agents, MCPs) executes on that host.
- Terminal startup prints the same host line plus the bound URL.

## 5. Troubleshooting

| Symptom | Fix |
|---|---|
| Browser didn't open | Open `http://127.0.0.1:8765` manually; or check `xdg-open`/default browser. `--no-open` + manual URL always works. |
| *opencode CLI missing* pill | `bash scripts/install-kali.sh --with-opencode`, or set `OPENCODE_CLI=/path/to/opencode-cli`. |
| `address already in use` | Another dashboard is running (or a stale service): `python3 vouch.py dashboard --port 8770`, or stop the old one. |
| Stage units `blocked` (no command) | Configure `config.command` for `dast`/`pentest`, or check the tool exists: `which nmap ffuf sqlmap`. |
| VulnMCP not configured | Set `VOUCH_VULNMCP_CMD` (Kali path) before launching; see §3. `start_new_session`/signal handling is automatic on Linux. |
| Permission denied writing workspace | Workspaces must be writable by the launching user; avoid root-owned checkouts under `systemd --user`. |
| Stop doesn't kill a runaway tool | Pipeline stop signals the whole process group (SIGTERM → SIGKILL); a tool that ignores both may need a manual `pkill -f <tool>`. |

## Notes

- Default bind is loopback only (`127.0.0.1`). `--host 0.0.0.0` exposes the
  dashboard with **no auth layer** — trusted networks / your own VM network
  only.
- Nothing here uses SSH: remove any `sshd` assumptions. If you also want to
  reach the Kali VM from the host machine, use your hypervisor's console or
  forward the port deliberately — vouch itself never connects out to run tools.
