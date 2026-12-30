# vouch

Deterministic evidence ledger and guardrails for OpenCode security agents.
Built as a standalone Python (stdlib-only) CLI, inspired by ideas from
[BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) but gap-filling the OpenCode
`security-lead` / `security-helper` stack without any model dependency.

## What it does

| Area | Problem | What `vouch` enforces |
|---|---|---|
| **Untrusted-output boundary** | HTTP responses, scan output and target files can carry prompt injection | `vouch boundary exec` saves full stdout/stderr under `evidence/commands/` and returns a **head+tail byte-capped preview** (default 8000 bytes, 2/3 head + 1/3 tail) wrapped in per-run nonce-tagged `<untrusted-output>` markers, with a truncation note pointing at the saved full output; embedded markers are neutralized |
| **Evidence-bound findings** | Agents mark findings confirmed on vibes | `finding status confirmed/fixed` and promoting retests are **refused** unless at least one bound quote is present verbatim in the saved evidence file (raw, gzip/deflate, or HTTP gzip/chunked body) and its SHA-256 still matches |
| **Dual ledger** | No shared picture of what exists vs. what was tested | Asset table (in-scope denominator) + exploration nodes (`goal -> intent -> fact`) anchored to assets; coverage = tested assets / in-scope assets; findings and confirmed facts mark assets tested |
| **Context telemetry** | Prompt bloat and cache-busting are invisible | `prompt log` records per-section byte sizes, stable vs. dynamic split, estimated tokens and optional cache-read ratio; `prompt stats` summarizes per lane |
| **Budgets** | Runs burn tokens until cut off | Named token/turn budgets with a wrap-up reserve (`ok -> wrap_up -> exceeded`); dashboard runs are **enforced**: defaults 300,000 tokens / 40 turns / 15% reserve, two-stage auto-steer (reserve → finalize at 95%) and auto-stop at 100% |
| **Digest + brief** | Long prompts and transcripts burn the context window | `vouch digest` returns a deterministic, byte-capped ledger snapshot (default 4000 bytes); `vouch brief` returns a bounded worker work order (default 3000 bytes: scope excerpt, asset state, top matched skills, stop conditions, strict ≤2000-char return contract); dashboard runs default to digest-mode prompts and auto-log prompt shape |
| **Todo chain + trace search** | Steps are forgotten; logs are scattered | Durable todos with dependencies (`--after fact:FA1`, `finding:F-1`, `asset:url`) auto-unlock on facts; `log`/`events`/`search` cover events, nodes, findings, assets, todos and lessons |
| **Lessons loop** | Repeating closed mistakes | Deterministic extraction on finding disposition (confirmed / false_positive / duplicate / fixed), evidence-gated admission, disposition-aware retraction, `off|shadow|inject` modes, nonce-framed injection capped at 8 lessons / 1800 chars |
| **Modular hunting pipeline** | Linear, stateful hunting leaks context and breaks when stages change | Declarative DAG of reusable stage modules with a default **bb-methodology** template (OSINT → JS grab → JS analyze → INTEL → DAST → PENTEST → TRIAGE) or your own, wired by typed artifact ports; each stage injects its methodology phase, skill IDs, instructions and stop conditions into every work unit; each program pins `program_id` + scope snapshot; stage runs are resumable (deterministic units/checkpoints), budgeted, rate-limited, evidence/signal/human gated, and hand off immutable release snapshots; standalone stages can run from exported bundles |
| **VulnMCP knowledge gateway** | Vulnerability intel/write-up lookups leak target data or flood prompts | Read-only allowlisted VulnMCP MCP calls through a sanitizing, cached, audited gateway + human-approved target-agnostic `technique_card` library |

## Layout

```
vouch/
  vouch.py            entry point
  vouch.cmd           Windows shim for this checkout
  vouch/
    db.py             SQLite schemas + workspace/library resolution
    boundary.py       untrusted framing, evidence-preserving capture, head+tail diet
    ledger.py         assets, exploration nodes, findings, evidence binding, coverage
    telemetry.py      prompt composition telemetry, budgets, todo chain
    context.py        bounded digest, run prompt (digest/full), skill matching, brief
    lessons.py        evidence-gated lessons with shadow mode and retraction
    artifacts.py      typed artifact envelope/store, program identity + scope snapshot, releases/bundles
    stages.py         stage module manifests/registry, pipeline definitions + DAG/type validation
    pipeline.py       resumable stage runner: units, budgets, promotion gates, HITL, adapters
    knowledge.py      read-only VulnMCP MCP gateway (sanitize/cache) + technique cards
    cli.py            argparse CLI
    dashboard/        stdlib HTTP server + single-page operator UI
      data.py         workspaces, reports/evidence, tool bridge, report draft/save
      runner.py       OpenCode / demo run lifecycle, budget enforcement, controls
      server.py       routes + SSE streaming
      static/         index.html, app.css, app.js (no build step)
  tests/test_vouch.py offline end-to-end tests
opencode/             OpenCode security stack: agents, commands, skills, contexts, helper scripts
  agents/             security-lead.md (primary) + security-helper.md (subagent)
  commands/           /hunt, /chain, /triage, /report, /intel, /setup, /vouch
  skills/             889 local security skills (SKILL.md + scripts/references/assets)
  external/           Rifteo skills + engagement contexts (third-party, own licenses)
  security/           skill/context indexes, helper reference, rebuild/update/engagement scripts
  AGENTS.md           global routing for cybersecurity tasks
  README.md           install notes (opencode.jsonc is intentionally not committed)
```

Data locations:

- Workspace DB: `<workspace>/.vouch/vouch.db` (assets, nodes, findings, evidence, retests, prompt events, budgets, todos, events, plus pipeline `artifacts`, `releases`, `pipeline_runs`, `stage_runs`, `stage_units`, `pending_decisions`, `knowledge_queries`)
- Pipeline files: `<workspace>/.vouch/pipeline/pipeline.json`, custom stage manifests in `<workspace>/.vouch/pipeline/stages/*.json`, per-unit adapter I/O under `<workspace>/.vouch/pipeline/runs/<stage_run_id>/`
- Command evidence: `<workspace>/evidence/commands/<UTC-stamp>-<id>/` (`stdout.txt`, `stderr.txt`, `metadata.json`)
- Lessons library DB: `~/.vouch/library.db` (override with `VOUCH_LIBRARY_DB`; also holds global `knowledge_cache` + `technique_cards`)

## Usage

Workspace comes from `--workspace <dir>` or `VOUCH_WORKSPACE`. On Windows a global
shim `%APPDATA%\npm\vouch.cmd` (an on-PATH folder) points at this
checkout so `vouch` works from any shell. Run `vouch <group>` with no action to see
subcommands.

### 1. Untrusted boundary

```powershell
vouch boundary exec --workspace <eng> --source "orders api probe" -- curl.exe -s -i https://target/api/orders/42
vouch boundary wrap --source stdin < response.txt
```

`boundary exec` prints the framed preview and `[vouch] exit_code=... full_output=...`
on stderr; `--json` includes metadata and paths; `--exit-code` propagates the
captured command's return code. `--max-output <bytes>` changes the preview cap
(default 8000): when output exceeds it, the preview keeps 2/3 of the budget from
the head and 1/3 from the tail, neutralizes any embedded boundary markers in both
slices, and inserts `...[truncated by vouch: showed <n> of <total> bytes (head X +
tail Y); full output: <saved path>]...` — the JSON form reports `saved_bytes`,
`total_bytes`, `shown_bytes`, `truncated` and `full_output_path`. The saved files
remain the evidence of record for quote binding.

### 2. Assets, nodes, coverage

```powershell
vouch asset import --workspace <eng> scope-urls.txt
vouch asset list --workspace <eng> --status untested
vouch node add fact --workspace <eng> "Orders API requires no auth on GET" --asset https://target/api/orders
vouch coverage --workspace <eng>
vouch graph --workspace <eng>
```

### 3. Findings + evidence binding

```powershell
vouch finding add F-1 --workspace <eng> --class idor --summary "User B reads user A orders" `
  --target "https://target/api/orders/42" --severity high
vouch finding bind F-1 --workspace <eng> --file evidence/commands/<stamp>/stdout.txt `
  --quote "alice@example.test"
vouch finding status F-1 --workspace <eng> confirmed   # exit 2 REFUSED if not verified
vouch finding verify F-1 --workspace <eng>             # re-checks file hash + quote
vouch finding verify-all --workspace <eng>             # bulk re-check every finding's evidence (exit 1 on drift)
vouch finding retest F-1 --workspace <eng> fixed --note "patched 2026-12-15"
```

Gate details:

- `confirmed` and `fixed` require ≥ 1 verified binding; `refused` exits with code 2 and prints `REFUSED: ...` on stderr.
- Retest verdicts that promote a finding (`fixed`, or `reproduced` on a `fixed` finding) go through the same gate.
- `verify` never overwrites a recorded hash on mismatch — a tampered evidence file stays flagged until the original bytes return.
- `verify-all` re-checks every finding's bindings in one pass (exits 1 on any drift); `vouch digest` runs the same check read-only and adds an evidence line under *Findings by status*, pointing here when any confirmed/fixed finding no longer verifies on disk.

### 4. Prompt telemetry and budgets

```powershell
vouch prompt log --workspace <eng> --lane security-helper `
  --section system=4000 --section role=2000 --section state=1500 --section mail=300 `
  --dynamic state,mail --cache-read 9000 --input-tokens 10000
vouch prompt stats --workspace <eng> --lane security-helper

vouch budget set --workspace <eng> recon --tokens 50000 --turns 12 --reserve-pct 15
vouch budget spend --workspace <eng> recon --tokens 4000 --turns 1
vouch budget status --workspace <eng> recon
```

`--section name=@file` measures a file's bytes. `budget spend` output includes
`state: ok|wrap_up|exceeded` and a `message` telling the agent to wrap up.

### 5. Todo chain, trace log, search

```powershell
vouch todo add --workspace <eng> "Test order export IDOR" --after fact:FA2
vouch node add fact --workspace <eng> "Export endpoint exists"   # unlocks the todo (FA2)
vouch todo list --workspace <eng>
vouch log --workspace <eng> tested.idor --detail "orders/42 with user B token"
vouch events --workspace <eng> --grep idor
vouch search --workspace <eng> orders
```

### 6. Lessons loop

```powershell
vouch lesson mode shadow           # off (default) | shadow | inject
vouch lesson sync --workspace <eng>
vouch lesson list --all
vouch lesson render --workspace <eng> --scope target.example --category idor
vouch lesson stats
```

- `finding status` / `finding retest` auto-run `lesson sync` for that workspace.
- Lesson states: `candidate` (no active evidence) -> `active` (≥1 active source) -> `retired` (all evidence withdrawn after a disposition reversal).
- `shadow` renders and logs usage but returns no text; `inject` returns a nonce-framed block; hard caps: 8 lessons, 1800 chars.

### 7. Context digest and worker brief (token-saving)

```powershell
vouch digest --workspace <eng>                       # bounded ledger digest (4000 bytes)
vouch digest --workspace <eng> --max-bytes 1500 --json
vouch brief --workspace <eng> --asset https://target/api/orders/42 `
  --objective "Probe order lookup for IDOR" --hypothesis "user B reads user A" `
  --stream orders-authz --json                       # bounded worker brief (3000 bytes)
```

- `vouch digest` renders a deterministic, byte-capped Markdown snapshot: scope excerpt,
  coverage and top untested assets, findings by status, ready todos, recent events,
  budgets and key paths. Clipped output ends with a pointer to raise `--max-bytes`.
  Every build is logged as a `digest.build` event.
- `vouch brief` builds a self-contained work order for one `security-helper` worker:
  objective, hypothesis/workstream, scope excerpt, registered asset state (facts and
  findings anchored to that asset, or an explicit "NOT registered in the vouch ledger
  yet" warning), up to 3 matched skills from `skill-index.md` (override the index path
  with `VOUCH_SKILL_INDEX`), output paths, stop conditions, and the strict worker return
  contract (`STATUS / ASSET / RESULT / EVIDENCE / FINDINGS / PATHS / NEXT`, ≤ 2000 chars).
  Clipped briefs end with a pointer to narrow the request. Builds are logged as
  `brief.build` events.
- `vouch prompt` auto-logging: dashboard runs compose the prompt via
  `context.build_run_prompt` — digest mode = digest + run rules + operator focus;
  full mode = focus verbatim — and record the section shape under lane `security-lead`
  (`prompt_events`), so digest/full prompt composition is observable with `vouch prompt stats`.

### 8. Modular hunting pipeline (bb-methodology default template)

Each engagement workspace is also a pipeline **program**: `vouch pipeline init` pins a random
`program_id` + `scope.md` snapshot, writes `.vouch/pipeline/pipeline.json`, and refuses to
run if `scope.md` changes until `vouch pipeline scope-refresh` is run.

Every `pipeline init` installs the default **`default-web` v2** template derived from the
`bb-methodology` five-phase flow: `osint -> js-grab -> js-analyze -> intel -> dast -> pentest
-> triage`. Each built-in stage carries a `methodology` block (`phase`, validated skill IDs from
`opencode/security/skill-index.md`, `contexts`, `instructions`, `stop_conditions`) that is
merged into the unit payload and prompt, so the pipeline runs your skills and methodology keep
being applied on every program. `pipeline init` upgrades an untouched v1 `default-web` file
automatically (and reports `"upgraded_default": true`), leaves customized definitions alone.

Pick a template at init time with `--template <id|file>`: built-ins are `default-web`
(full 7-stage bb-methodology flow), `recon-web` (OSINT -> JS grab -> JS analyze -> Intel) and
`assess-web` (OSINT -> Intel -> DAST -> Pentest -> Triage). Drop your own `*.json` templates in
`<ws>/.vouch/pipeline/templates/` (or `$VOUCH_TEMPLATES_DIR`) and they show up by id/filename in
`vouch pipeline templates`, `pipeline init --template <id>` and the dashboard; a JSON file path
still works too.

```powershell
vouch pipeline init --workspace <eng> --name "Acme" --rate-rps 5 --concurrency 2 `
  --budget-tokens 300000 --budget-calls 100 --wall-seconds 3600 [--template recon-web]
vouch pipeline show --workspace <eng>
vouch pipeline templates
vouch pipeline stages
vouch pipeline validate --file custom-pipeline.json
vouch pipeline define custom-pipeline.json --workspace <eng>   # add/remove/reorder stages
vouch pipeline run --workspace <eng>                          # full pipeline (or --stage <id> standalone)
vouch pipeline run --workspace <eng> --model opencode/big-pickle `
  --stage-model pentest=opencode/other-model                  # global / per-stage model for agent stages
vouch pipeline run --workspace <eng> --stage marker --input-release rel_... --config stage-cfg.json
vouch pipeline run --workspace <eng> --config run-config.json # per-stage config overrides
vouch pipeline status --workspace <eng> [prun_...]
vouch pipeline resume <prun_...> [--model M] [--stage-model STAGE=MODEL] [--max-units N] [--budget-tokens N --budget-calls N --wall-seconds N]
vouch pipeline stop <prun_...>                                # stop a running/paused run; pending units stay resumable
vouch pipeline decide <stage_run_id> <artifact_id> approve|reject --note "..."
vouch pipeline release list|show|export|import ...
vouch pipeline artifact list|show ...
```

**Stage contract** — a stage module is a JSON manifest (`apiVersion: pipeline/v1`,
`kind: StageModule`). Built-ins: `osint`, `js-grab`, `js-analyze`, `intel`, `dast`, `pentest`,
`triage`; add your own in `<ws>/.vouch/pipeline/stages/*.json` or `$VOUCH_STAGES_DIR/*.json`:

- `metadata`: `id`, `version`, `title`, `category`.
- `inputs`: `[{port, accepts:[artifact types], required}]`; `outputs`: `[{port, emits:[...]}]`
  (every module must emit `coverage`, which flows forward so gaps are visible).
- `execution`: `adapter` (`command` | `agent` | `scope_seed` | `vuln_intel`), `unit_source`
  (`scope` | `asset` | `lead` | `observation` | `finding` | `input_artifact`),
  `time_cap_seconds`, `max_units`, `failure`; `agent` stages also take `agent` (default
  `security-helper`).
- `promotion`: per-type boundary rules — `always`, `require_evidence_refs` (file must exist inside
  the workspace and match its SHA-256), `require_trust`, `min_signal`, `min_confidence`,
  `human_gate_when` (`always`, `impact>=high`, `confidence<0.7`, `severity>=high`, ...).
- `ai`: `plane` label + per-stage `budget {tokens, calls, wall_seconds}` (0 = uncapped).
- `knowledge_access`: `mode`, tool allowlist + query quotas; `rate_limits.inherit_program_profile`.
- `methodology`: optional `{phase, skills:[skill ids], contexts:[context ids], instructions,
  stop_conditions:[...]}`; a stage entry can override fields with the same shape, and a
  pipeline-level `methodology {name, context, phases, skill_index, context_index}` supplies
  defaults. The effective block is written to unit input under `methodology` and exported as
  `VOUCH_STAGE_METHODOLOGY_PHASE|SKILLS|CONTEXTS`.

**Artifact + release contract** — immutable typed artifacts (`artifacts` table) carry:
`schema_version, artifact_id, content_digest, type, subtype, program_id, scope_snapshot, producer,
origin` (`observed|derived|inferred|human`), `trust` (`observed|derived|inferred|human_confirmed`),
`lineage {input_artifact_ids, input_digest}`, `evidence_refs [{path, sha256, kind}]`,
`dedupe_key, signal, sensitivity (public|internal|secret), supersedes, payload`.
Types: `asset, observation, lead, finding, coverage, request, decision, intel, technique_card`.
Duplicate `(type, dedupe_key)` returns the existing artifact; cross-program writes are refused;
secret-sensitivity payloads are redacted before being handed to adapters. A completed stage run
creates an immutable **release** snapshot (pinned artifact index + digest). `release export`
writes a self-verifying bundle; `release import` adopts the program in a fresh workspace (or
refuses if the workspace is pinned to another program), so a stage can be run standalone from a
handoff bundle without re-running upstream stages.

**Pipeline wiring** — `pipeline.json` declares stage instances and input ports wired to upstream
output ports, e.g.
`{"id":"dast", "module":"dast", "inputs":{"targets":[{"from":"osint","port":"assets"}],
"knowledge":[{"from":"intel","port":"intel"}]}}`. `validate`/`define` check DAG order (upstream
must appear earlier), port names, accepted/emitted type compatibility, required inputs, and module
versions. Reordering/adding/removing stages is editing this file (or exporting the JSON as a
template for other programs); `--stage <id>` runs one module standalone with optional
`--input-release <release-id|bundle.json>`.

**Command adapter contract** — `dast`/`pentest` (and any module using the `command` adapter)
run `config.command` once per work unit with env vars: `VOUCH_WORKSPACE`,
`VOUCH_STAGE_ID/MODULE/VERSION/RUN_ID/UNIT_KEY`, `VOUCH_STAGE_INPUT` (unit JSON: program profile,
scope excerpt, `unit_artifact`, `artifacts`, active `technique_cards`, `methodology`, budget/usage),
`VOUCH_STAGE_OUTPUT`, `VOUCH_STAGE_CONFIG`, `VOUCH_STAGE_WORKDIR`,
`VOUCH_STAGE_METHODOLOGY_PHASE/SKILLS/CONTEXTS`, `VOUCH_RATE_RPS`,
`VOUCH_CONCURRENCY`, `VOUCH_BUDGET_TOKENS/CALLS/WALL_SECONDS`. The adapter writes JSON
`{"artifacts":[{type, payload, dedupe_key?, origin?, trust?, evidence_refs?, signal?, ...}],
"usage":{tokens, calls, turns, knowledge_calls}}` (or an array/JSONL of artifacts) to
`VOUCH_STAGE_OUTPUT`. Built-in `osint` defaults to `scope_seed` (emits scope.md URLs/domains/IPs
as observed asset artifacts); `intel` defaults to `vuln_intel` (looks up generic
product/version/CWE/CVE keys via the knowledge gateway and emits advisory `intel` artifacts).
A stage with no configured command records blocked coverage and completes `completed_with_gaps`.

**Agent adapter contract** — `js-grab`, `js-analyze` and `triage` (any module with
`execution.adapter: "agent"`) run one OpenCode agent per work unit:
`opencode-cli run --agent <agent> --format json [--model M] [--auto] --title vouch-<stage> <prompt>`
from the workspace, with the same `VOUCH_STAGE_*` env and input payload. The CLI is resolved from
`config.cli`, `VOUCH_OPENCODE_CLI`, `OPENCODE_CLI`, the desktop install paths, or `PATH`; if
missing the unit records `blocked` coverage. The prompt carries the stage methodology (phase,
skills, contexts, instructions, stop conditions) and the mandatory output contract
(`VOUCH_STAGE_OUTPUT` JSON with evidence-hashed artifacts + usage). Token/turn usage is parsed
from the CLI's JSONL `step_finish` events and merged (max per key) with adapter-reported usage,
so agent stages obey the same per-stage budgets. `triage` consumes `finding` artifacts from
`pentest` and emits `decision` artifacts for the 7-question pre-submission gate.

**Resume, budgets and HITL** — work units have deterministic keys and digests; `pipeline resume`
skips completed units and retries pending/failed/blocked ones (no duplicate re-runs). Budgets cap
tokens/calls/wall-time/units (`--max-units`), pausing with `pause_reason` (`budget:tokens`,
`budget:calls`, `time_cap`, `max_units`); raise caps on resume. Promotion gates pause the stage as
`awaiting_human`; `pipeline decide` records approve/reject per pending artifact, then
`pipeline resume <prun>` finalizes the release (rejected artifacts are suppressed, never promoted).
Every unit emits `coverage` (done/failed/blocked/skipped), and stage runs record usage
(`tokens, calls, turns, knowledge_calls, units_*, wall_seconds`). `pipeline stop <prun>` (dashboard
**Stop run**, tool `pipeline.stop`) writes a stop marker for the run, kills active adapter
subprocesses and reconciles paused/in-flight rows to `stopped`; the interrupted unit stays pending so
a later `pipeline resume` continues idempotently. `--model` / `--stage-model STAGE=MODEL` (or
`model` / `stage_models` on the dashboard/tool bridge) override agent-stage models at run or resume
time; per-stage picks win over the global model. `pipeline resume --config <file>` can also revise a
paused/stopped stage's config before re-running it.

### 9. VulnMCP knowledge gateway + technique cards

`vouch knowledge query <tool> [--params JSON]` calls a **read-only allowlist** of VulnMCP tools
over MCP stdio (JSON-RPC 2.0; set `VOUCH_VULNMCP_CMD`, e.g.
`poetry --directory C:\VulnMCP run vulnmcp`, or `profile.knowledge.command`). Automated stages can
never call write tools like `create_sighting` (refused, exit 2). Every call:
- drops forbidden outbound keys (`program_id`, `workspace`, `target`, `host`, `url`, `path`,
  `evidence`, `token`, `secret`, ...) and scrubs URLs/IPs/emails/local paths from string values,
  so target context is never sent;
- caches target-agnostic results globally in the library DB keyed by `(tool, sanitized params)`
  with TTL (`VOUCH_KNOWLEDGE_TTL` or profile `knowledge.ttl_seconds`, default 86400s);
- audits the call in `knowledge_queries` + a `knowledge.query` workspace event and returns source
  citations. The `intel` stage emits `intel` artifacts marked `advisory_only`, `trust: inferred`
  (intel can seed leads but never satisfies the finding evidence gate).

`vouch knowledge cards list|add|approve|retire|render|seed` manages target-agnostic
`technique_cards` (library DB, statuses `draft|active|retired`). `seed --cwe CWE-89 --limit 3`
drafts cards from VulnMCP records; edit/distill them (or `cards add` from a write-up) and
`approve` to make them reusable. Active cards are passed to command adapters in unit input
(`technique_cards`) and renderable with `knowledge cards render --category <class>`.

## Dashboard

```powershell
vouch dashboard                 # http://127.0.0.1:8765, opens the browser
vouch dashboard --port 8770 --no-open
vouch dashboard --host 0.0.0.0  # only on trusted networks — no auth layer
```

A local stdlib-only web console over the same workspace, ledger and OpenCode CLI.

### Hosting in Kali Linux (GUI, everything local)

Run the whole app **inside a Kali GUI VM/desktop** — dashboard, pipeline tool
execution, OpenCode agents and MCP servers are all local subprocesses on Kali.
No SSH, no remote executor.

```bash
bash scripts/install-kali.sh                 # python3/git/curl + nmap/ffuf/gobuster/sqlmap/nikto/whatweb/hydra/john/seclists (best-effort)
bash scripts/install-kali.sh --with-opencode # + opencode-cli (~/.opencode/bin)
python3 vouch.py dashboard                   # http://127.0.0.1:8765, opens the Kali browser
```

Launch options: terminal (`python3 vouch.py dashboard`, `--no-open` for
headless-in-GUI, `--host 0.0.0.0` for trusted LAN access), desktop icon
(`scripts/vouch-dashboard.desktop` → `scripts/run-kali-gui.sh`, copiable to
`~/Desktop`), or a `systemd --user` service (`scripts/vouch-dashboard.service`).
Full walkthrough: [`scripts/README-kali.md`](scripts/README-kali.md).

On Kali, pipeline `command` adapters run via `sh` with binaries resolved from
`PATH` (e.g. `nmap`, `ffuf`), the dashboard **boundary.exec** tool uses
`sh -c`, stop/timeout signals the whole process group (SIGTERM → SIGKILL), and
"create workspace" scaffolds programs natively. `/api/health` reports
`host{system,release,machine,distro,python,local:true}` (distro parsed from
`/etc/os-release` — e.g. *Kali GNU/Linux Rolling*), shown as a **Running on:**
pill in the Pipeline tab and health tooltip, so you can confirm tools/MCPs
execute on that host. VulnMCP runs locally via `VOUCH_VULNMCP_CMD` pointed at
your Kali install (e.g. `poetry --directory ~/VulnMCP run vulnmcp`); dashboard
MCP servers launch as local stdio subprocesses too. OpenCode CLI discovery
covers `OPENCODE_CLI`, `~/.opencode/bin`, `~/.local/bin`, `/usr/local/bin`,
`/usr/bin`, then `PATH`.

**Program chooser (entry screen).** On boot the dashboard opens a full-screen chooser
instead of dropping straight into a workspace. It lists every bug bounty program found
under the programs folder `%USERPROFILE%\Desktop\bug bounty programes` (override with
`VOUCH_PROGRAMS_DIR`, then `SECURITY_ENGAGEMENTS_DIR`) plus programs still living in the
legacy `~/security-engagements` folder (tagged `legacy folder`; fully usable) and any
folders added via **+ Add path** (tagged `external`). A legacy program whose folder name
already exists in the programs folder is not listed twice — the programs-folder copy wins. Each card shows the scope title,
findings / reports / evidence counts, coverage bar and last activity. From the chooser
you can **resume last opened** (`localStorage vouch.workspace`), **+ New program**,
**+ Add path**, **⟳ Refresh**, or click a card to enter. **+ New program** runs
`new-engagement.ps1 -Root <programs folder>` so the whole program — `scope.md`, `notes.md`,
`findings/`, `reports/`, `evidence/`, `notes/` and the `.vouch/` ledger — is created and
kept inside the programs folder. The chooser can be reopened anytime from the top bar
(**⇄ Programs**) or with `Esc` (when a program is already open). Toasts report results,
gate refusals show the `REFUSED:` reason.

**1. Control & Results** — start and stop runs and watch an OpenCode-CLI-style stream.

- **Agent** mode spawns `opencode-cli.exe run --agent <agent> --format json [--model ...] [--auto] [--continue]`
  in the workspace and streams its events over SSE (text, reasoning, tool calls with input,
  step markers, errors, stderr). **Demo** mode replays a scripted walkthrough with no
  model calls and writes no files — useful to explore the UI or when the model is rate-limited.
- **Settings gear (⚙) + model picker** — the top-bar gear opens **Settings**. Check the
  models you want to choose from; only checked models appear in the run config's **Main
  model** and **Sub-agent model** selectors (`localStorage vouch.settings.models`,
  `vouch.settings.model`, `vouch.settings.workerModel`). **All / None / Restore all
  models** and a model search box make picking quick; at least one model is required.
- **Main model + Sub-agent model** — the run config sends both `model` (lead) and
  `worker_model` (child sessions) to `POST /api/run/start`. The lead runs with `--model
  <model>`. Each time the lead spawns a subagent (a new child session is discovered), the
  runner switches that child session to `worker_model` via
  `POST /api/session/<child sid>/model` (once per child, `model_switched` on the worker),
  so subagents use the cheaper tier you chose instead of the default.
- **Budget selected before start, applied in the frontend** — token cap, turn cap and
  reserve % are edited in the run config or in Settings → *Run defaults*; values persist
  in `localStorage vouch.settings.budget`, are restored on boot, and are sent with every
  start (and inherited by **Fresh session**). The fuel gauge, reserve markers and
  `wrap-up → finalize → auto-stop` thresholds use those numbers immediately.
- **Prompt mode** — `Digest (bounded)` is the default: the run prompt is the bounded
  `vouch digest` + run rules + optional operator focus (≤ ~4 KB). `Full brief` sends the
  operator prompt verbatim and is required in full mode for Agent runs. The run header
  shows `prompt: digest|full`; prompt composition is auto-logged.
- **Live fuel gauge + enforced budget** — the run header carries a fuel card with token
  and turn bars, reserve markers and `ok / wrap-up / exceeded` state. Run config defaults
  to **300,000 tokens, 40 turns, 15% reserve**. Each completed step records token usage
  (input + output + reasoning; cache hit % = cache read / (input + cache read)) into the
  run's budget. At the reserve threshold the lead receives an automatic **wrap-up** steer;
  at ≥ 95% a **finalize** steer (no new tool calls, consolidate verified findings, write
  the report); at 100% tokens or turns the run **auto-stops** with `stop_reason` `budget`
  or `turns`. Demo mode simulates usage so the gauge and auto-stop can be exercised
  offline. Zero disables a cap.
- **Run controls** — `Wrap up` steers the lead into consolidation, `Compact context` calls
  `POST /api/session/<sid>/compact` for the lead, `Checkpoint` writes
  `.vouch/checkpoint.md` (run state, usage, budget, workers, operator note, ledger digest)
  and `Fresh session` stops the live run and starts a new digest-mode run in the same
  workspace. In Demo mode wrap-up/compact/fresh are simulated; checkpoint is always real.
- Live console with tag badges (`RUN/TEXT/TOOL/THINK/ERROR/FUEL/CTX/CKPT/...`), elapsed timer, phase stepper
  (Intake → Scope → Plan → Recon → Hunt → Validate → Report → Done), agent **Path** timeline
  (reads, writes, shell commands, HTTP calls, todos), produced **Artifacts** (click to open in
  Reports), **Recent runs** history (persisted under `<ws>/.vouch/dashboard/runs/`; shows
  tokens, prompt mode and stop reason), Stop, copy, clear and autoscroll.
- Provider/quota errors (e.g. `provider.free-limit`) appear in the console and run header;
  pick another model from the picker (populated by `opencode models`) or use Demo.
- **Workers panel** — every subagent the lead spawns (`subagent`/`task` tool events and
  `background_wait` jobs) appears with its worker id, child session id, agent, task prompt,
  status (`running`, `done`, `error`, `stopped`), tokens/cost/model/elapsed and its report
  (last assistant message pulled from the child session via the OpenCode API, capped at
  2000 chars to enforce the worker return contract). Worker events are persisted with the
  run (`workers`, `workers_active` in history/meta).
- **Live instruction** — target the **lead** or any worker (the worker card's **Instruct**
  button selects it) and send text with **steer** (redirect at the next step) or **queue**
  (deliver after the current turn). It posts to `/api/session/<session id>/prompt` for the
  live OpenCode session (`POST /api/run/<id>/instruct`); in Demo mode the exchange is
  simulated in the console. Disabled when the run is not live or has no session id yet.
- **Stop stops for real** — `POST /api/run/<id>/stop` interrupts the OpenCode session tree
  server-side (`/api/session/<sid>/interrupt?resume=false` for the lead and every child
  session returned by `/api/session?parentID=...`), marks unfinished workers `stopped`,
  then kills the CLI process tree (`taskkill /PID <pid> /T /F` on Windows).
- **MCP servers** — the run config card (and the chooser) shows a live MCP strip; the
  Workspace tab has the full **MCP servers** panel with status per server (`connected`,
  `pending`, `needs_auth`, `failed`, `disabled`), error text, **Connect/Disconnect** and
  refresh (`GET /api/mcp`, `POST /api/mcp/action`). Servers are managed through the
  OpenCode API (`/api/mcp`, `/api/experimental/mcp/<server>/<connect|disconnect>`).

**2. Reports & Evidence** — everything generated in the workspace.

- **Reports** (`reports/*.md`) rendered Markdown with raw link, size and SHA-256; **Findings**
  (vouch findings with status/severity/proof badges, evidence cards with quote + hash + reason,
  verified/unverified state, retest history; markdown notes in `findings/`); **Evidence**
  (all files in `evidence/`, up to 400 most recent, filterable).
- Finding controls: Apply status (`finding.status`), Record retest (`finding.retest`),
  Re-verify evidence (`finding.verify`). Evidence files open with the bound quote highlighted
  (`/api/file` decodes gzip / HTTP gzip / chunked bodies when needed; images preview inline).
- **Draft report from vouch** builds a Markdown report from the ledger (coverage, assets,
  findings, bound evidence), lets you edit it in a modal and saves it to `reports/`.

**3. Workspace & Tools** — ledger state and direct tool actions.

- **Sub-agents: Active | Old** (in the Budgets card position) — a two-option view.
  **Active sub-agents** lists the workers of the live run (status, model, tokens, elapsed,
  task/report, **Instruct** targeting, **Open in Control**). **Old sub-agents** collects the
  workers of earlier runs in this workspace from run history (`GET /api/run/<id>/workers`),
  grouped by run with model, prompt mode, sub-agent model and status, each group can be
  reopened. The Budgets card (set budget, `+ spend`, wrap-up states) sits directly below it.
- KPI row (coverage ring, findings with verified proof, evidence count, ready todos, lessons
  mode), init banner for uninitialized workspaces, `scope.md` preview, asset table with
  tested/untested state, asset add and bulk import, exploration graph nodes, todo chain
  (start/done/drop, dependencies, sync), budgets (set, `+ spend` to record usage, wrap-up
  states), lessons (mode `off|shadow|inject`, sync, active list), prompt telemetry.
- Toolbox tabs: **Command** (`boundary.exec` → nonce-framed output saved to
  `evidence/commands/`), **Finding** (`finding.add`), **Bind** (bind quote → verify),
  **Fact** (`node.add` fact, unlocks dependent todos). Every tool shows its JSON result.

- **MCP servers** card (under Exploration graph): status list with Connect/Disconnect and
  refresh; the agent sees the change on its next step.

**4. Pipeline & Knowledge** — the modular hunting pipeline and VulnMCP gateway over the same workspace.

- **Pipeline program** — shows pinned `program_id`, scope snapshot, scope-drift warning, pipeline id/version and counts. **Initialize pipeline** pins the program + scope snapshot and installs `.vouch/pipeline/pipeline.json`; the init form has a **Pipeline template** select (default installed, `default-web`, `recon-web`, `assess-web`, or workspace templates). The template selector + **Apply template** swaps the installed definition without re-initializing the program. **Refresh scope snapshot** re-pins after an authorized `scope.md` change (profile fields: rate limit, concurrency, token/call/wall budgets).
- **Stages & wiring** — renders each declared stage instance with module@version, adapter/unit source, typed input wiring (`targets ← osint.assets`) and outputs, stage model pill when configured, plus the reusable **stage module registry** (ports, adapter, unit source, AI plane, budget). **Validate** checks the installed definition; **Edit definition JSON** validates and installs a reordered/edited pipeline with custom stage plugins.
- **Run pipeline** — modal to run the full pipeline or one standalone stage (`--stage <module>`), with a **model** select for all agent stages plus per-stage model selects (populated from `/api/models`, respecting the models enabled in settings), optional input release ids/bundle paths, per-stage config JSON (e.g. adapter commands), max-units pause, and budget overrides. Paused / `stopped` / `awaiting_human` runs show **Resume** (with the same model, per-stage model and budget overrides); running runs show **Stop run**; every run lists stage status, model, unit counts, token/call/intel usage, pause reason and release link.
- **Human decisions** — pending promotion-gate artifacts with **Approve** / **Reject** actions (`pipeline.decide`); resuming after all decisions finalizes the release.
- **Artifacts & releases** — filterable recent artifact table (type, origin/trust, summary, producer, time) with a JSON viewer for the full envelope; **Releases** lists immutable handoff snapshots (counts, suppressed reasons) with full release JSON on demand.
- **VulnMCP knowledge** — technique-card management (seed draft cards from a CWE, add a card manually, approve/retire/restore with human review, render active cards) and a **Query** pane for sanitized, cached read-only VulnMCP tool calls with citations/redaction display. Shows whether the gateway is configured (`VOUCH_VULNMCP_CMD`), cache size and active-card count.

API notes: all endpoints are JSON under `/api/*` (`/api/health` incl. `programs_root` /
`legacy_root`, `/api/workspaces` incl. `location` / `last_activity` / `title`,
`/api/summary`, `/api/pipeline`, `/api/knowledge`, `/api/reports`, `/api/file`, `/api/raw`, `/api/models`, `/api/agents`,
`/api/runs`, `/api/run/<id>[/events|/stream|/stop|/workers]`, `/api/run/start`,
`/api/run/<id>/instruct`, `/api/run/<id>/wrapup`, `/api/run/<id>/compact`,
`/api/run/<id>/checkpoint`, `/api/run/<id>/fresh`, `/api/mcp`, `/api/mcp/action`,
`/api/tool`, `/api/report/draft`, `/api/report/save`, `/api/workspace/create`).
`POST /api/tool` also exposes pipeline actions (`pipeline.init|scope_refresh|validate|define|templates|install_template|run|resume|stop|decide|status|artifact|release`) and knowledge actions (`knowledge.query|cards|seed|card_add|card_status`); `pipeline.run`/`pipeline.resume` accept `model` and `stage_models` (`{stage_id: model}`).
`POST /api/run/start` accepts `model` (lead), `worker_model` (sub-agents), `budget_tokens`,
`budget_turns`, `reserve_pct` and `prompt_mode` alongside the agent/prompt fields; snapshots
and run history rows echo `worker_model` and the effective budget. File access
is confined to the selected workspace (`safe_path`), previews are capped at 512 KB. Live
runs are tracked in the current server process; runs left `running` after a restart show
as `interrupted`, while persisted worker reports can still be refreshed from their OpenCode
child sessions (`GET /api/run/<id>/workers?workspace=...`). `wrapup` and `compact` need a
live run (404 if not active here, 400 if the run finished or the target/API is invalid);
`checkpoint` and `fresh` also accept a persisted run when `workspace` is passed in the
body.

## Token-saving policy (Pack A)

Ships with the dashboard and is configured in `~/.config/opencode/opencode.jsonc`
(consumed by OpenCode on its next start; the dashboard does not restart OpenCode):

| Lever | Setting |
|---|---|
| Model tiering | `security-helper`, `compaction`, `title`, `summary` agents use `opencode/mimo-v2.6-flash-free`; the operator can still pick the lead model and the **Sub-agent model** in the dashboard (per-run override via the session model endpoint) |
| Tool-output diet | OpenCode `tool_output: { max_lines: 150, max_bytes: 16384 }`; `vouch boundary exec` head+tail preview defaults to 8000 bytes and points at the saved full output |
| Compaction | `compaction: { auto: true, keep: { tokens: 10000 }, buffer: "20%" }`; manual **Compact context** calls the session compact endpoint |
| Warm-up requests | `warming: false` |
| Slim prompts | `security-helper.md` and `security-lead.md` keep only decision rules/workflow; WSL/Caido MCP/free-intel endpoint lists moved to `~/.config/opencode/security/helper-reference.md` (loaded only when needed). Skills stay denied as a tool and are read from disk, max 1–2 per task |
| Run budgets | Default run budget 300,000 tokens / 40 turns / 15% reserve; enforced live with wrap-up → finalize → auto-stop |
| Digest + brief | Dashboard runs default to digest-mode prompts; `vouch brief` is the standard worker dispatch and its ≤ 2000-char return contract is enforced when reports are pulled from child sessions |
| Prompt auto-log | Every dashboard run prompt logs its section byte shape under lane `security-lead` |

## OpenCode setup (skills, agents, commands)

The [`opencode/`](opencode/README.md) folder ships the full OpenCode security stack that
vouch integrates with: `AGENTS.md` routing, the `security-lead` / `security-helper`
agents, slash commands (`/hunt`, `/chain`, `/triage`, `/report`, `/intel`, `/setup`,
`/vouch`), 889 local security skills plus the Rifteo skills and engagement contexts, and
the helper scripts (`rebuild-index.py`, `update.ps1`, `update-all.ps1`,
`new-engagement.ps1`). `opencode/models.md` and `opencode/models.json` list the current
configured providers (TokenRouter, OpenRouter DeepSeek, ExosAI, ExosAI GLM 5.3 Flash
Abliterated Free, Meta AI, Sybil) and the live OpenCode model catalog — 663 models,
including the 9 built-in `opencode/*` free models, OpenRouter, Meta AI, and the free
ExosAI/GLM 5.3 models — plus agent model tiering (refresh with `python tools\gen_models.py`).
Paths in the copied
files use `%USERPROFILE%`; third-party `external/` trees keep their own licenses.

**`opencode.jsonc` is intentionally not committed** — it holds live provider API keys and
machine-specific paths. See [`opencode/README.md`](opencode/README.md) for the settings the
dashboard expects (skill tool denied, model tiering, `warming: false`, tool-output diet,
compaction, MCP servers) and installation steps.

## Tests

```powershell
python tests\test_vouch.py
```

Covers boundary framing + marker neutralization + evidence capture, coverage
denominator, evidence gate (raw, gzip HTTP, tamper detection), bulk `verify-all`
(good path, tamper path, event logging, empty-workspace failure), nodes/unlocking
todos, budgets/wrap-up, prompt telemetry, lesson shadow/inject + retraction,
retest gates, events/search, modular pipeline (program/scope pinning + drift
refusal, DAG/type validation, custom stage plugin, add/remove/reorder wiring,
resumable units/max-units pause, evidence + signal + human promotion gates,
approve/reject decisions, token-budget pause/resume, release export/import with
digest verification + cross-program refusal, standalone stage from bundle,
VulnMCP gateway sanitization/cache/read-only refusal/technique cards + intel
stage, dashboard pipeline/knowledge payloads + tool bridge + Pipeline tab static
markers), plus dashboard backend: path containment, tool
bridge (init/asset/finding/bind/verify/gate/retest/todo/fact/budget/exec),
report draft/save, demo runner start/stop and persisted events, programs-root/env
override and workspace location/title/last-activity fields, demo worker lifecycle and
simulated live instructions, worker extraction from synthetic OpenCode events
(`subagent` tool_use, follow-ups, `background_wait`), message summarization and worker
state refresh with a mocked API, live instruct + real session-tree stop against a mocked
OpenCode API, and MCP list/connect/disconnect parsing. Pack A coverage adds head+tail
boundary preview/JSON fields/marker neutralization and saved-quote binding, budget
defaults/reset/transitions, digest caps/content, run prompt digest vs. full modes and
prompt auto-log, skill-index matching and worker brief content/missing-asset/caps,
staged budget steers with auto-stop reasons `budget`/`turns`, demo usage/budget events,
worker report capping, wrap-up/compact/checkpoint/fresh run controls (demo, mocked API,
and disk fallback), Pack A static assets, and `opencode.jsonc` token-policy sanity
plus the settings/model-picker/sub-agent-model/budget-preference/sub-agents-view
coverage: `worker_model` parsing (`provider/id[#variant]`), one-time child-session
model switch via a mocked OpenCode API, demo-mode no-op, persistence in meta and
`/api/runs`, fresh-session inheritance of `worker_model` + chosen budget, and static
markers for the gear settings modal, filtered model selectors, run-default budget
prefs and the Active/Old sub-agents card (all offline).
