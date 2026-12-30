/* vouch dashboard — single-page frontend (vanilla JS, no build step) */
(() => {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const PHASES_DEFAULT = ["Intake", "Scope", "Plan", "Recon", "Hunt", "Validate", "Report", "Done"];
  const DEFAULT_PROMPT = "Continue this security engagement using the vouch ledger. Read scope.md, run `vouch status`, review coverage and any ready todos, then test the highest-value untested in-scope assets within the rules of engagement. Record assets and facts in vouch, bind verbatim evidence for any finding with `vouch finding bind` and verify it, keep `vouch budget` and `vouch todo` updated, and write or refresh the report in reports/ when you have confirmed results.";

  const BADGE = { run_start: "RUN", text: "TEXT", reasoning: "THINK", tool: "TOOL", error: "ERROR", stdout: "OUT", stderr: "ERR", step_start: "STEP", step_end: "STEP", stop: "STOP", stop_request: "STOP", run_end: "END", event: "EVENT", permission: "PERM", instruction: "INSTR", worker: "WORKER", worker_update: "WORKER", worker_wait: "WAIT", budget_steer: "FUEL", compact: "CTX", checkpoint: "CKPT" };
  const EVCLASS = { text: "text", reasoning: "reasoning", tool: "tool", error: "error", stdout: "stdout", stderr: "stderr", step_start: "step", step_end: "step", run_start: "run", run_end: "run", stop: "stop", stop_request: "stop", event: "stdout", permission: "tool", instruction: "instruct", worker: "worker", worker_update: "worker", worker_wait: "worker", budget_steer: "budget", compact: "step", checkpoint: "step" };
  const CONSOLE_EMPTY = "Console output streams here: agent text, tool calls, reasoning, errors — each tagged and timestamped.";
  const TERMINAL_WORKER = ["done", "error", "stopped", "interrupted"];
  const SETTINGS_MODELS_KEY = "vouch.settings.models";
  const SETTINGS_WORKER_KEY = "vouch.settings.workerModel";
  const SETTINGS_BUDGET_KEY = "vouch.settings.budget";
  const DEFAULT_WORKER_MODEL = "opencode/mimo-v2.6-flash-free";
  const DEFAULT_BUDGET = { tokens: 300000, turns: 40, reserve_pct: 15 };

  const state = {
    health: null,
    workspaces: [],
    workspace: null,
    summary: null,
    reports: null,
    agents: [],
    models: [],
    runs: [],
    tab: "control",
    mode: "opencode",
    activeRun: null,
    activeRunId: null,
    events: [],
    lastSeq: 0,
    es: null,
    liveTimer: null,
    followLive: true,
    starting: false,
    attachToken: 0,
    finishing: null,
    notifiedRunId: null,
    reportSeg: "reports",
    reportFilter: "",
    selectedKey: null,
    toolTab: "command",
    lessonMode: "off",
    chooserOpen: true,
    mcp: null,
    instructDelivery: "steer",
    sendingInstruct: false,
    workersSig: "",
    instructSig: "",
    promptMode: "digest",
    runAction: "",
    subagentView: "active",
    oldWorkers: {},
    subagentSig: "",
    pipeline: null,
    pipelineArtifactPane: "artifacts",
    pipelineArtifactFilter: "",
    knowledgePane: "cards",
  };

  // ---- small utilities ---------------------------------------------------
  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }
  const attr = esc;

  function fmtTime(ts) {
    if (!ts) return "--:--:--";
    const d = new Date(Number(ts) * 1000);
    if (isNaN(d.getTime())) return "--:--:--";
    return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }
  function fmtDate(ts) {
    if (!ts) return "—";
    const d = new Date(Number(ts) * 1000);
    if (isNaN(d.getTime())) return "—";
    return d.toLocaleDateString([], { month: "short", day: "2-digit" }) + " " + d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit" });
  }
  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / 1024 / 1024).toFixed(1) + " MB";
  }
  function fmtElapsed(sec) {
    sec = Math.max(0, Math.floor(Number(sec) || 0));
    const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
    const p = (x) => String(x).padStart(2, "0");
    return h > 0 ? `${h}:${p(m)}:${p(s)}` : `${p(m)}:${p(s)}`;
  }
  function samePath(a, b) {
    return String(a || "").replace(/[\\/]+$/, "").toLowerCase() === String(b || "").replace(/[\\/]+$/, "").toLowerCase();
  }
  function wsParam(extra = "") {
    return `workspace=${encodeURIComponent(state.workspace || "")}${extra}`;
  }
  function loadExtras() {
    try { const v = JSON.parse(localStorage.getItem("vouch.extraWorkspaces") || "[]"); return Array.isArray(v) ? v : []; }
    catch (e) { return []; }
  }
  function isRunLive(run) {
    return !!(run && !run.finished && !["done", "error", "stopped", "interrupted"].includes(String(run.status || "")));
  }
  function canInstruct(run) {
    return isRunLive(run) && (run.mode === "demo" || !!run.session_id);
  }
  function fmtTokens(t) {
    if (!t || typeof t !== "object") return "";
    const total = (Number(t.input) || 0) + (Number(t.output) || 0) + (Number(t.reasoning) || 0);
    if (!total) return "";
    return total >= 1000 ? (total / 1000).toFixed(1) + "k tok" : total + " tok";
  }
  function fmtTok(n) {
    n = Number(n) || 0;
    if (n >= 1e6) { const v = n / 1e6; return (Number.isInteger(v) ? v : v.toFixed(2)) + "M"; }
    if (n >= 1e3) { const v = n / 1e3; return (Number.isInteger(v) ? v : v.toFixed(1)) + "k"; }
    return String(n);
  }
  function fmtPct(n) {
    return (Math.round((Number(n) || 0) * 10) / 10) + "%";
  }
  function programsRoot() {
    const h = state.health || {};
    return h.programs_root || h.security_root || "the bug bounty programs folder";
  }

  // ---- settings: visible models, sub-agent model, pre-start budget -------
  function loadSelectedModels() {
    try {
      const raw = localStorage.getItem(SETTINGS_MODELS_KEY);
      if (raw === null) return null; // null = no filter, show every model
      const v = JSON.parse(raw);
      if (!Array.isArray(v)) return null;
      const ids = v.map(String).filter(Boolean);
      return ids.length ? ids : null;
    } catch (e) { return null; }
  }
  function allowedModels() {
    const sel = loadSelectedModels();
    if (sel === null) return state.models.slice();
    const allow = new Set(sel);
    return state.models.filter(m => allow.has(m));
  }
  function loadBudgetPrefs() {
    try {
      const v = JSON.parse(localStorage.getItem(SETTINGS_BUDGET_KEY) || "null");
      if (v && typeof v === "object") {
        const num = (x, d, max) => { const n = Number(x); return Number.isFinite(n) && n >= 0 ? Math.min(max || 1e9, Math.floor(n)) : d; };
        return { tokens: num(v.tokens, DEFAULT_BUDGET.tokens), turns: num(v.turns, DEFAULT_BUDGET.turns), reserve_pct: num(v.reserve_pct, DEFAULT_BUDGET.reserve_pct, 90) };
      }
    } catch (e) { /* ignore */ }
    return Object.assign({}, DEFAULT_BUDGET);
  }
  function readBudgetInputs() {
    const num = (sel, fallback, max) => {
      const el = $(sel); const v = el ? Number(el.value) : NaN;
      return Number.isFinite(v) && v >= 0 ? Math.min(max || 1e9, Math.floor(v)) : fallback;
    };
    return {
      tokens: num("#run-budget-tokens", DEFAULT_BUDGET.tokens),
      turns: num("#run-budget-turns", DEFAULT_BUDGET.turns),
      reserve_pct: num("#run-reserve-pct", DEFAULT_BUDGET.reserve_pct, 90),
    };
  }
  function saveBudgetPrefs() {
    const b = readBudgetInputs();
    try { localStorage.setItem(SETTINGS_BUDGET_KEY, JSON.stringify(b)); } catch (e) { /* ignore */ }
    updateBudgetHint();
    return b;
  }
  function applyBudgetPrefs() {
    const b = loadBudgetPrefs();
    const set = (sel, val) => { const el = $(sel); if (el) el.value = String(val); };
    set("#run-budget-tokens", b.tokens); set("#run-budget-turns", b.turns); set("#run-reserve-pct", b.reserve_pct);
    updateBudgetHint();
  }
  function updateBudgetHint() {
    const el = $("#budget-pref-hint");
    if (!el) return;
    const b = loadBudgetPrefs();
    el.textContent = `Applied before start: ${b.tokens ? fmtTok(b.tokens) + " tokens" : "no token cap"} · ${b.turns ? b.turns + " turns" : "no turn cap"} · ${b.reserve_pct}% reserve`;
  }

  async function api(path, opts = {}) {
    const init = { method: opts.method || "GET", headers: {} };
    if (opts.body !== undefined && opts.body !== null) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(opts.body);
    }
    let res;
    try { res = await fetch(path, init); }
    catch (e) { throw new Error("network error: " + (e && e.message ? e.message : "request failed")); }
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch (e) { data = { raw: text }; }
    if (!res.ok) throw new Error((data && data.error) || `HTTP ${res.status}`);
    return data;
  }

  function toast(message, kind = "ok") {
    const host = $("#toasts");
    const el = document.createElement("div");
    el.className = "toast " + (kind === "ok" ? "" : kind);
    el.textContent = String(message == null ? "" : message);
    host.appendChild(el);
    setTimeout(() => { el.style.opacity = "0"; el.style.transition = "opacity 0.25s"; setTimeout(() => el.remove(), 300); }, kind === "error" ? 7000 : 4200);
  }

  async function copyText(text) {
    try { await navigator.clipboard.writeText(text); return true; }
    catch (e) {
      const ta = document.createElement("textarea");
      ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.select();
      try { document.execCommand("copy"); } catch (e2) {}
      ta.remove(); return true;
    }
  }

  // ---- modal -------------------------------------------------------------
  function openModal(title, bodyHtml, buttons) {
    $("#modal-title").textContent = title;
    $("#modal-body").innerHTML = bodyHtml;
    const actions = $("#modal-actions");
    actions.innerHTML = "";
    for (const b of (buttons || [])) {
      const btn = document.createElement("button");
      btn.className = "btn " + (b.cls || "btn-ghost");
      btn.textContent = b.label;
      if (b.id) btn.id = b.id;
      btn.addEventListener("click", async () => {
        if (!b.onClick) return;
        try { await b.onClick(btn); } catch (e) { toast((e && e.message) || String(e), "error"); }
      });
      actions.appendChild(btn);
    }
    $("#modal").classList.add("open");
  }
  function closeModal() { $("#modal").classList.remove("open"); }

  // ---- tabs --------------------------------------------------------------
  function switchTab(tab) {
    if (!["control", "reports", "workspace", "pipeline"].includes(tab)) tab = "control";
    state.tab = tab;
    localStorage.setItem("vouch.tab", tab);
    $$(".tab-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === tab));
    $$(".tab-panel").forEach(p => p.classList.toggle("active", p.id === "tab-" + tab));
    if (tab === "reports" && state.workspace) refreshReports().catch(() => {});
    if (tab === "workspace" && state.workspace) {
      refreshSummary().catch(() => {});
      loadMcp().catch(() => {});
      refreshRuns().catch(() => {});
      setSubagentView(state.subagentView);
    }
    if (tab === "pipeline" && state.workspace) refreshPipeline().catch(() => {});
  }

  // ---- health / agents / models -----------------------------------------
  function hostLabel() {
    const h = (state.health && state.health.host) || null;
    if (!h) return "";
    const name = h.distro || h.system || "";
    return name ? `Running on: ${name} (local)` : "";
  }
  function updateHostHint() {
    const el = $("#pipeline-host-hint");
    if (el) el.textContent = hostLabel() || "Running on: local host";
  }
  function updateHealth() {
    const pill = $("#health-pill");
    const h = state.health;
    updateHostHint();
    if (!h) { pill.className = "pill pill-red"; pill.textContent = "dashboard offline"; pill.title = ""; return; }
    const hostTag = (h.host && h.host.system) ? " · " + h.host.system + (h.host.machine ? "/" + h.host.machine : "") : "";
    if (h.opencode_cli) {
      pill.className = "pill pill-green"; pill.textContent = "opencode ready";
      pill.title = h.opencode_cli + " · dashboard " + h.version + " · python " + h.python + hostTag + (h.programs_root ? " · programs " + h.programs_root : "");
    } else {
      pill.className = "pill pill-amber"; pill.textContent = "opencode CLI missing";
      pill.title = "OpenCode CLI not found; set OPENCODE_CLI. Demo mode still works." + hostTag;
    }
  }
  async function loadHealth() {
    try { state.health = await api("/api/health"); } catch (e) { state.health = null; }
    updateHealth();
  }
  async function loadAgentsAndModels() {
    try {
      const [a, m] = await Promise.all([api("/api/agents"), api("/api/models")]);
      state.agents = a.agents || [];
      state.models = m.models || [];
    } catch (e) { /* keep fallbacks */ }
    renderRunSelects();
  }
  function renderRunSelects() {
    const agentSel = $("#run-agent");
    const prevAgent = agentSel.value || "security-lead";
    const agents = state.agents.length ? state.agents : [{ name: "security-lead", mode: "primary", description: "" }, { name: "security-helper", mode: "subagent", description: "" }];
    agentSel.innerHTML = agents.map(a => `<option value="${attr(a.name)}">${esc(a.name)}${a.mode ? " · " + esc(a.mode) : ""}</option>`).join("");
    agentSel.value = agents.some(a => a.name === prevAgent) ? prevAgent : (agents[0] ? agents[0].name : "security-lead");

    const modelSel = $("#run-model");
    const prevModel = modelSel.value || localStorage.getItem("vouch.settings.model") || "";
    const pool = allowedModels();
    if (!pool.length) {
      modelSel.innerHTML = `<option value="">— no models selected —</option>`;
    } else {
      modelSel.innerHTML = pool.map(m => `<option value="${attr(m)}">${esc(m)}</option>`).join("");
      if (pool.includes(prevModel)) modelSel.value = prevModel;
      else modelSel.value = pool[0];
    }

    const workerSel = $("#run-worker-model");
    if (workerSel) {
      const prevWorker = workerSel.value || localStorage.getItem(SETTINGS_WORKER_KEY) || "";
      const wpool = pool.length ? pool.slice() : [DEFAULT_WORKER_MODEL];
      workerSel.innerHTML = wpool.map(m => `<option value="${attr(m)}">${esc(m)}</option>`).join("");
      if (wpool.includes(prevWorker)) workerSel.value = prevWorker;
      else if (wpool.includes(DEFAULT_WORKER_MODEL)) workerSel.value = DEFAULT_WORKER_MODEL;
      else workerSel.value = wpool[0];
    }

    const hint = $("#model-pref-hint");
    if (hint) {
      const filtered = loadSelectedModels() !== null;
      const label = filtered
        ? `${pool.length} of ${state.models.length || pool.length} models selected`
        : `all ${state.models.length} models shown`;
      hint.innerHTML = `${esc(label)} · <button class="link-btn" type="button" data-open-settings="1">choose models</button>`;
    }
  }

  // ---- workspaces --------------------------------------------------------
  function renderWorkspaceSelect() {
    const sel = $("#workspace-select");
    if (!state.workspaces.length) {
      sel.innerHTML = `<option value="">no workspaces</option>`;
      return;
    }
    sel.innerHTML = state.workspaces.map(w => `<option value="${attr(w.path)}">${esc(w.name)}${w.location === "legacy" ? " · legacy" : ""}${w.initialized === false ? " · not initialized" : ""}</option>`).join("");
    if (state.workspace && state.workspaces.some(w => samePath(w.path, state.workspace))) sel.value = state.workspace;
  }

  function showNoWorkspace() {
    state.workspace = null; state.summary = null; state.reports = null; state.runs = [];
    state.oldWorkers = {};
    state.pipeline = null;
    resetToIdle();
    $("#no-workspace").hidden = false;
    renderWorkspaceSelect();
    renderSummary();
    renderReportsList();
    renderRunHistory();
    renderSubagents();
    renderPipeline();
    updateRunButtons(null);
    populateBindSelects();
  }

  async function loadWorkspaces(preferred = null, opts = {}) {
    let serverList = [];
    try { const res = await api("/api/workspaces"); serverList = res.workspaces || []; }
    catch (e) { toast("Could not list workspaces: " + e.message, "error"); }
    const list = serverList.slice();
    for (const ex of loadExtras()) {
      if (ex && ex.path && !list.some(w => samePath(w.path, ex.path))) {
        list.push({ name: ex.name || ex.path.split(/[\\/]/).pop(), path: ex.path, initialized: ex.initialized,
          title: ex.name || ex.path, location: ex.location || "external", last_activity: 0 });
      }
    }
    state.workspaces = list;
    renderWorkspaceSelect();
    renderChooser();
    if (opts.autoSelect === false) {
      // Entry chooser mode: just refresh the list, keep the dashboard as-is.
      if (!state.workspace) showNoWorkspace();
      return;
    }
    const saved = preferred || localStorage.getItem("vouch.workspace");
    let match = list.find(w => samePath(w.path, saved)) || list[0];
    if (!match) { showNoWorkspace(); return; }
    if (state.workspace && samePath(state.workspace, match.path) && state.summary) { $("#workspace-select").value = match.path; return; }
    await selectWorkspace(match.path, list);
  }

  async function selectWorkspace(path, list = null) {
    if (!path) return;
    if (state.chooserOpen) closeChooser();
    const candidates = (list || state.workspaces || []).map(w => w.path);
    if (state.workspace && !samePath(state.workspace, path)) {
      // switching workspace: leave the old run view; live runs keep going server-side
      closeStream(); stopLiveTimer();
      state.activeRun = null; state.activeRunId = null; state.events = []; state.lastSeq = 0; state.followLive = true;
      state.finishing = null; state.notifiedRunId = null;
      resetRunViewUI();
      state.selectedKey = null; clearViewer();
      $("#report-search").value = ""; state.reportFilter = "";
    }
    state.workspace = path;
    localStorage.setItem("vouch.workspace", path);
    const sel = $("#workspace-select");
    if (!Array.from(sel.options).some(o => samePath(o.value, path))) {
      // extra path that is not in the select yet (e.g. freshly added)
      const extra = loadExtras().find(w => samePath(w.path, path));
      const opt = document.createElement("option");
      opt.value = extra ? extra.path : path; opt.textContent = (extra && extra.name) || path;
      sel.appendChild(opt);
    }
    sel.value = Array.from(sel.options).find(o => samePath(o.value, path)).value;
    try {
      await loadWorkspaceData();
      $("#no-workspace").hidden = true;
    } catch (e) {
      toast("Could not load workspace: " + e.message, "error");
      const fallback = candidates.find(c => !samePath(c, path));
      if (fallback) { await selectWorkspace(fallback, (list || state.workspaces || []).filter(w => !samePath(w.path, path))); }
      else { showNoWorkspace(); }
    }
  }

  async function loadWorkspaceData() {
    const requested = state.workspace;
    if (!requested) return;
    const [summary, reports, runs, pipelineData] = await Promise.all([
      api(`/api/summary?${wsParam()}`),
      api(`/api/reports?${wsParam()}`),
      api(`/api/runs?${wsParam()}`),
      api(`/api/pipeline?${wsParam()}`).catch(() => null),
    ]);
    if (state.workspace !== requested) return;
    state.summary = summary;
    state.reports = reports;
    state.runs = runs.runs || [];
    state.pipeline = pipelineData;
    state.oldWorkers = {};
    state.lessonMode = (summary.lessons && summary.lessons.mode) || "off";
    // keep select labels in sync with server-side initialized flag
    const entry = state.workspaces.find(w => samePath(w.path, requested));
    if (entry) { entry.initialized = !!summary.initialized; entry.name = summary.name; renderWorkspaceSelect(); }
    renderSummary();
    renderReportsList();
    renderRunHistory();
    renderSubagents();
    renderPipeline();
    populateBindSelects();
    const live = state.runs.find(r => r.live === true && ["starting", "running", "stopping"].includes(r.status));
    if (live && state.activeRunId !== live.id) attachRun(live.id);
    else if (!state.activeRunId) { resetRunViewUI(); updateRunButtons(null); }
  }

  async function refreshSummary() {
    if (!state.workspace) return;
    const requested = state.workspace;
    const summary = await api(`/api/summary?${wsParam()}`);
    if (state.workspace !== requested) return;
    state.summary = summary;
    state.lessonMode = (summary.lessons && summary.lessons.mode) || "off";
    const entry = state.workspaces.find(w => samePath(w.path, requested));
    if (entry) { entry.initialized = !!summary.initialized; renderWorkspaceSelect(); }
    renderSummary();
    populateBindSelects();
  }

  async function refreshReports() {
    if (!state.workspace) return;
    const requested = state.workspace;
    const reports = await api(`/api/reports?${wsParam()}`);
    if (state.workspace !== requested) return;
    state.reports = reports;
    renderReportsList();
    populateBindSelects();
    const badge = $("#badge-reports");
    const n = (reports.reports || []).length + (reports.findings || []).length + (reports.findings_md || []).length;
    badge.textContent = String(n);
  }

  async function refreshRuns() {
    if (!state.workspace) return;
    const requested = state.workspace;
    const res = await api(`/api/runs?${wsParam()}`);
    if (state.workspace !== requested) return;
    state.runs = res.runs || [];
    renderRunHistory();
    renderSubagents();
  }

  async function refreshAll() {
    await loadHealth();
    loadMcp(true).catch(() => {});
    if (!state.workspace) { await loadWorkspaces(); return; }
    try {
      await Promise.all([refreshSummary(), refreshReports(), refreshRuns(),
        refreshPipeline().catch(() => {})]);
      renderChooser();
    } catch (e) { toast("Refresh failed: " + e.message, "error"); }
  }


  // ---- program chooser ----------------------------------------------------
  function openChooser() {
    state.chooserOpen = true;
    $("#chooser").hidden = false;
    document.body.classList.add("chooser-open");
    renderChooser();
    Promise.allSettled([
      loadMcp(),
      loadHealth().then(() => loadWorkspaces(null, { autoSelect: false })),
    ]).then(() => { if (state.chooserOpen) renderChooser(); });
  }
  function closeChooser() {
    if (!state.chooserOpen) return;
    state.chooserOpen = false;
    $("#chooser").hidden = true;
    document.body.classList.remove("chooser-open");
  }
  async function chooseProgram(path) {
    if (!path) return;
    closeChooser();
    await selectWorkspace(path);
  }

  function renderChooser() {
    const grid = $("#chooser-grid");
    if (!grid) return;
    const root = (state.health && state.health.programs_root) || (state.health && state.health.security_root) || "";
    $("#chooser-root").textContent = root || "…";
    const list = (state.workspaces || []).slice().sort((a, b) => {
      const rank = (w) => w.location === "programs" ? 0 : w.location === "legacy" ? 1 : 2;
      if (rank(a) !== rank(b)) return rank(a) - rank(b);
      return (Number(b.last_activity) || 0) - (Number(a.last_activity) || 0);
    });
    const saved = localStorage.getItem("vouch.workspace");
    const resume = list.find(w => samePath(w.path, saved));
    const resumeBtn = $("#btn-chooser-resume");
    if (resume) {
      resumeBtn.hidden = false;
      resumeBtn.textContent = "↩ Resume last: " + (resume.name || resume.path);
      resumeBtn.dataset.path = resume.path;
    } else {
      resumeBtn.hidden = true;
      resumeBtn.dataset.path = "";
    }
    let html = `<button class="program-card program-new" type="button" id="chooser-new-card">
      <div class="program-new-icon">+</div>
      <div class="program-name" style="font-family:var(--sans);font-size:13px">New program</div>
      <div class="program-title" style="white-space:normal;min-height:0;color:var(--muted)">Create a fresh bug bounty workspace with scope, ledger, evidence and report folders — stored in the programs folder.</div>
    </button>`;
    if (!list.length) {
      html += `<div class="chooser-empty">${state.health ? `No programs found under <code>${esc(root || "the programs folder")}</code>. Create the first one — every file of the program lives in that folder.` : "Dashboard backend is not reachable yet. Start <code>vouch dashboard</code>, then press Refresh."}</div>`;
    }
    for (const w of list) {
      const loc = w.location || "programs";
      const pillCls = loc === "legacy" ? "pill-amber" : loc === "external" ? "pill-muted" : "pill-cyan";
      const pillTxt = loc === "legacy" ? "legacy folder" : loc === "external" ? "external" : "program";
      const pillTitle = loc === "legacy"
        ? "Found in the previous engagements folder — fully usable. New programs are created in " + (root || "the programs folder")
        : w.path;
      const cov = w.coverage || null;
      const pct = cov ? Math.max(0, Math.min(100, Number(cov.pct) || 0)) : 0;
      const findings = Math.max(Number(w.findings_vouch) || 0, Number(w.findings_md) || 0);
      const stats = [
        `${findings} finding${findings === 1 ? "" : "s"}`,
        `${Number(w.reports) || 0} report${Number(w.reports) === 1 ? "" : "s"}`,
        `${Number(w.evidence) || 0} evidence`,
      ];
      const current = state.workspace && samePath(w.path, state.workspace);
      const footLeft = cov
        ? `${Number(cov.tested) || 0}/${Number(cov.total) || 0} assets · ${pct}%`
        : (w.initialized ? "ledger ready · no assets" : "vouch not initialized");
      html += `<button class="program-card ${current ? "program-current" : ""}" type="button" data-program-path="${attr(w.path)}" title="${attr(w.path)}">
        <div class="program-top">
          <span class="program-name">${esc(w.name)}${current ? " ✓" : ""}</span>
          <span class="pill ${pillCls}" title="${attr(pillTitle)}">${esc(pillTxt)}</span>
        </div>
        <div class="program-title">${esc(w.title || w.name)}</div>
        <div class="program-stats">${stats.map(s => `<span>${esc(s)}</span>`).join("")}</div>
        <div class="program-bar" title="${attr(cov ? pct + "% of in-scope assets tested" : "no assets registered yet")}"><div style="width:${Math.max(pct > 0 ? 4 : 0, pct)}%"></div></div>
        <div class="program-foot">
          <span>${esc(footLeft)}</span>
          <span>active ${w.last_activity ? fmtDate(w.last_activity) : "—"}</span>
        </div>
      </button>`;
    }
    grid.innerHTML = html;
    const legacyCount = list.filter(w => w.location === "legacy").length;
    const extCount = list.filter(w => w.location === "external").length;
    const bits = [`${list.length} program${list.length === 1 ? "" : "s"}`];
    if (legacyCount) bits.push(`${legacyCount} from legacy folder`);
    if (extCount) bits.push(`${extCount} external`);
    bits.push("new programs + all their files stay in the programs folder");
    $("#chooser-foot-hint").textContent = bits.join(" · ");
    const closeBtn = $("#btn-chooser-close");
    const currentEntry = state.workspace ? list.find(w => samePath(w.path, state.workspace)) : null;
    closeBtn.hidden = !state.workspace;
    closeBtn.textContent = state.workspace ? "← Back to " + ((currentEntry && currentEntry.name) || "dashboard") : "";
    renderMcpStrip();
  }

  // ---- MCP servers --------------------------------------------------------
  function mcpPillHtml(s) {
    const st = String(s.status || "unknown");
    const cls = ["connected", "pending", "needs_auth", "failed", "disabled"].includes(st) ? st : "";
    const title = [s.name, st, s.error].filter(Boolean).join(" · ");
    return `<span class="mcp-pill ${cls}" title="${attr(title)}"><span class="mcp-dot"></span>${esc(s.name)} · ${esc(st)}</span>`;
  }
  function mcpStripHtml(withManage) {
    const m = state.mcp;
    if (!m) return `<span class="mcp-label">MCP</span><span class="hint">loading…</span>`;
    const servers = m.servers || [];
    let inner = "";
    if (!servers.length) {
      inner = m.error
        ? `<span class="mcp-pill failed" title="${attr(m.error)}"><span class="mcp-dot"></span>MCP unavailable</span>`
        : `<span class="hint">no MCP servers configured</span>`;
    } else {
      inner = servers.map(mcpPillHtml).join("");
      if (m.error) inner += `<span class="mcp-pill failed" title="${attr(m.error)}"><span class="mcp-dot"></span>status stale</span>`;
    }
    return `<span class="mcp-label">MCP</span>${inner}` + (withManage ? `<button class="link-btn" type="button" data-mcp-open="1">manage</button>` : "");
  }
  function renderMcpStrip() {
    const a = $("#mcp-strip"), b = $("#chooser-mcp");
    if (a) a.innerHTML = mcpStripHtml(true);
    if (b) b.innerHTML = mcpStripHtml(false);
  }
  function renderMcpList() {
    const host = $("#mcp-list");
    if (!host) return;
    const m = state.mcp;
    const summary = $("#mcp-summary");
    if (!m) { summary.textContent = "—"; host.innerHTML = `<div class="empty-state">Loading MCP servers…</div>`; return; }
    const servers = m.servers || [];
    const connected = (m.summary && m.summary.connected != null) ? m.summary.connected : servers.filter(s => s.status === "connected").length;
    const total = (m.summary && m.summary.total != null) ? m.summary.total : servers.length;
    summary.textContent = `${connected}/${total} connected`;
    summary.title = m.location ? "OpenCode location: " + m.location : "";
    if (!servers.length) {
      host.innerHTML = m.error
        ? `<div class="empty-state">MCP status unavailable: ${esc(m.error)}</div>`
        : `<div class="empty-state">No MCP servers configured in OpenCode. Add servers in OpenCode (e.g. Caido, Burp) and press refresh.</div>`;
    } else {
      host.innerHTML = servers.map(s => {
        const st = String(s.status || "unknown");
        const cls = ["connected", "pending", "needs_auth", "failed", "disabled"].includes(st) ? st : "";
        const action = st === "connected" || st === "pending" ? "disconnect" : "connect";
        const label = st === "connected" ? "Disconnect" : st === "pending" ? "Cancel" : "Connect";
        return `<div class="mcp-item">
          <span class="mcp-name">${esc(s.name)}</span>
          <span class="mcp-pill ${cls}"><span class="mcp-dot"></span>${esc(st)}</span>
          ${s.error ? `<span class="mcp-err">${esc(s.error)}</span>` : ""}
          <span class="mcp-actions"><button class="mini-btn" type="button" data-mcp-action="${attr(action)}" data-mcp-server="${attr(s.name)}">${esc(label)}</button></span>
        </div>`;
      }).join("");
    }
    const fine = $("#mcp-fine");
    if (fine) fine.textContent = m.cli === false
      ? "OpenCode CLI not found — MCP status unavailable."
      : "OpenCode MCP servers expose extra tools (e.g. Caido) to the agent. Connect or disconnect here; the agent sees the change on its next step.";
  }
  async function loadMcp(force = false) {
    try { state.mcp = await api("/api/mcp" + (force ? "?refresh=1" : "")); }
    catch (e) { state.mcp = { servers: [], summary: { connected: 0, total: 0 }, error: e.message || "unavailable", cli: true }; }
    renderMcpStrip();
    renderMcpList();
    return state.mcp;
  }
  async function mcpAction(server, action, btn) {
    if (!server || !action) return;
    const old = btn ? btn.textContent : "";
    if (btn) { btn.disabled = true; btn.textContent = action === "connect" ? "Connecting…" : "Disconnecting…"; }
    try {
      const res = await api("/api/mcp/action", { method: "POST", body: { server, action } });
      state.mcp = res;
      renderMcpStrip(); renderMcpList();
      const st = (((res && res.servers) || []).find(s => s.name === server) || {}).status || "updated";
      toast(`${server}: ${st}.`, (st === "failed" || st === "needs_auth") ? "warn" : "ok");
    } catch (e) {
      toast(`MCP ${action} failed: ${e.message}`, "error");
      if (btn && btn.isConnected) { btn.disabled = false; btn.textContent = old; }
    }
  }

  // ---- workers + live instructions ---------------------------------------
  function workerStatusPill(status) {
    const s = String(status || "unknown").toLowerCase();
    const map = {
      running: ["RUNNING", "pill-cyan"], done: ["DONE", "pill-green"], error: ["ERROR", "pill-red"],
      stopped: ["STOPPED", "pill-amber"], interrupted: ["INTERRUPTED", "pill-amber"],
    };
    const m = map[s] || [s.toUpperCase(), "pill-muted"];
    return `<span class="pill ${m[1]}">${esc(m[0])}</span>`;
  }

  function renderWorkers(run) {
    renderSubagents();
    const host = $("#workers-list");
    if (!host) return;
    const workers = (run && Array.isArray(run.workers)) ? run.workers : [];
    const liveRun = isRunLive(run);
    const active = workers.filter(w => !TERMINAL_WORKER.includes(String(w.status || "").toLowerCase())).length;
    $("#workers-count").textContent = workers.length
      ? `${workers.length} worker${workers.length === 1 ? "" : "s"} · ${active} active`
      : "0 workers";
    const sig = (liveRun ? "live|" : "idle|") + JSON.stringify(workers.map(w => [
      w.id, w.session_id, w.agent, w.title, w.status, w.updated, String(w.report || "").length,
      w.error, w.last_instruction, w.model, w.tokens, w.cost, w.started, w.ended, w.elapsed,
    ]));
    if (sig === state.workersSig) return;
    const openKeys = new Set($$("#workers-list details[open]").map(d => d.dataset.workerOpen).filter(Boolean));
    state.workersSig = sig;
    if (!workers.length) {
      host.innerHTML = `<div class="empty-mini">Subagents spawned by the lead appear here with their child session, status and report.</div>`;
      return;
    }
    host.innerHTML = workers.map(w => {
      const id = String(w.id || "");
      const st = String(w.status || "unknown").toLowerCase();
      const meta = [];
      if (w.session_id) meta.push(`<span title="child session">${esc(w.session_id)}</span>`);
      if (w.model) meta.push(esc(w.model));
      const tok = fmtTokens(w.tokens);
      if (tok) meta.push(esc(tok));
      if (w.elapsed != null) meta.push(fmtElapsed(w.elapsed));
      if (w.started) meta.push("started " + fmtTime(w.started));
      if (w.ended) meta.push("ended " + fmtTime(w.ended));
      const report = String(w.report || "").trim();
      const task = String(w.task || "").trim();
      const parts = [];
      if (task) {
        const k = id + ":task";
        parts.push(`<details class="worker-report" data-worker-open="${attr(k)}" ${openKeys.has(k) ? "open" : ""}><summary>task prompt</summary><pre>${esc(task)}</pre></details>`);
      }
      if (report) {
        const k = id + ":report";
        const openByDefault = !["running", "pending"].includes(st);
        parts.push(`<details class="worker-report" data-worker-open="${attr(k)}" ${(openKeys.has(k) || openByDefault) ? "open" : ""}><summary>report · ${report.length} chars</summary><pre>${esc(report)}</pre></details>`);
      } else if (st === "running") {
        parts.push(`<div class="hint">waiting for the worker's report…</div>`);
      }
      const actions = [];
      if (liveRun) actions.push(`<button class="mini-btn" type="button" data-instruct-worker="${attr(id)}" title="Target the live instruction composer at this worker">Instruct</button>`);
      if (w.last_instruction) {
        const li = String(w.last_instruction);
        actions.push(`<span class="worker-instr" title="${attr(li)}">last instruction: ${esc(li.slice(0, 90))}${li.length > 90 ? "…" : ""}</span>`);
      }
      return `<div class="worker-item status-${attr(st)}" data-worker-id="${attr(id)}">
        <div class="worker-top">
          <span class="worker-id">${esc(id)}</span>
          <span class="pill pill-purple">${esc(w.agent || "subagent")}</span>
          ${workerStatusPill(st)}
          <span class="hint" style="margin-left:auto">${w.session_id ? esc(String(w.session_id)) : (st === "running" ? "dispatching…" : "")}</span>
        </div>
        <div class="worker-title">${esc(w.title || "subagent task")}</div>
        ${meta.length ? `<div class="worker-meta">${meta.join(" · ")}</div>` : ""}
        ${w.error ? `<div class="worker-error">${esc(w.error)}</div>` : ""}
        ${parts.join("")}
        ${actions.length ? `<div class="worker-actions">${actions.join("")}</div>` : ""}
      </div>`;
    }).join("");
  }

  // ---- workspace tab: sub-agents (active vs old) ---------------------------
  function currentSubagentRun() {
    const run = state.activeRun;
    if (run && isRunLive(run)) return run;
    const live = (state.runs || []).find(r => r.live === true && ["starting", "running", "stopping"].includes(r.status));
    return live || null;
  }

  function subagentCard(w, opts = {}) {
    const st = String(w.status || "unknown").toLowerCase();
    const meta = [];
    if (w.model) meta.push(esc(w.model));
    const tok = fmtTokens(w.tokens);
    if (tok) meta.push(esc(tok));
    if (w.elapsed != null) meta.push(fmtElapsed(w.elapsed));
    if (w.started) meta.push("started " + fmtTime(w.started));
    if (w.ended) meta.push("ended " + fmtTime(w.ended));
    const report = String(w.report || "").trim();
    const task = String(w.task || "").trim();
    const parts = [];
    if (task) parts.push(`<details class="worker-report"><summary>task prompt</summary><pre>${esc(task)}</pre></details>`);
    if (report) parts.push(`<details class="worker-report"><summary>report · ${report.length} chars</summary><pre>${esc(report)}</pre></details>`);
    else if (opts.live && st === "running") parts.push(`<div class="hint">waiting for the worker's report…</div>`);
    const actions = [];
    if (opts.live) actions.push(`<button class="mini-btn" type="button" data-subagent-instruct="${attr(w.id)}" title="Target the live instruction composer at this worker">Instruct</button>`);
    if (w.last_instruction) actions.push(`<span class="worker-instr" title="${attr(w.last_instruction)}">last instruction: ${esc(String(w.last_instruction).slice(0, 90))}</span>`);
    return `<div class="worker-item subagent-item status-${attr(st)}" data-worker-id="${attr(w.id || "")}">
      <div class="worker-top">
        <span class="worker-id">${esc(w.id || "")}</span>
        <span class="pill pill-purple">${esc(w.agent || "subagent")}</span>
        ${workerStatusPill(st)}
        ${w.session_id ? `<span class="hint" style="margin-left:auto">${esc(String(w.session_id))}</span>` : (st === "running" ? `<span class="hint" style="margin-left:auto">dispatching…</span>` : "")}
      </div>
      <div class="worker-title">${esc(w.title || "subagent task")}</div>
      ${meta.length ? `<div class="worker-meta">${meta.join(" · ")}</div>` : ""}
      ${w.error ? `<div class="worker-error">${esc(w.error)}</div>` : ""}
      ${parts.join("")}
      ${actions.length ? `<div class="worker-actions">${actions.join("")}</div>` : ""}
    </div>`;
  }

  function renderSubagents() {
    const activeHost = $("#subagent-active");
    const oldHost = $("#subagent-old");
    const countEl = $("#subagents-count");
    if (!activeHost || !oldHost) return;
    const run = currentSubagentRun();
    const activeWorkers = (run && Array.isArray(run.workers)) ? run.workers : null;
    const activeCount = (activeWorkers || []).filter(w => !TERMINAL_WORKER.includes(String(w.status || "").toLowerCase())).length;

    if (!run) {
      activeHost.innerHTML = `<div class="empty-state">No live run. Sub-agents spawned by the active run appear here as the lead dispatches them.</div>`;
    } else if (!activeWorkers) {
      if (Number(run.workers) > 0) {
        activeHost.innerHTML = `<div class="empty-state">Live run has ${Number(run.workers)} sub-agent${Number(run.workers) === 1 ? "" : "s"}. <button class="mini-btn" type="button" data-run-id="${attr(run.id)}" data-subagent-open-run="1">Open in Control</button> to see details.</div>`;
      } else {
        activeHost.innerHTML = `<div class="empty-state">The live run has not dispatched any sub-agents yet. Workers appear here the moment the lead spawns them.</div>`;
      }
    } else if (!activeWorkers.length) {
      activeHost.innerHTML = `<div class="empty-state">The live run has not dispatched any sub-agents yet. Workers appear here the moment the lead spawns them.</div>`;
    } else {
      activeHost.innerHTML = `<div class="subagent-run-head"><span class="pill pill-cyan">LIVE</span><strong>${esc(run.title || run.id)}</strong><span class="hint">${activeWorkers.length} worker${activeWorkers.length === 1 ? "" : "s"} · ${activeCount} active</span><button class="mini-btn" type="button" data-run-id="${attr(run.id)}" data-subagent-open-run="1">Open in Control</button></div>`
        + `<div class="subagent-list">` + activeWorkers.map(w => subagentCard(w, { live: true })).join("") + `</div>`;
    }

    const oldRuns = (state.runs || []).filter(r => Number(r.workers) > 0 && !(run && r.id === run.id));
    if (!oldRuns.length) {
      oldHost.innerHTML = `<div class="empty-state">No earlier sub-agents in this workspace yet. Workers from finished runs collect here.</div>`;
    } else {
      if (state.subagentView === "old" && oldRuns.some(r => !state.oldWorkers[r.id])) {
        loadOldSubagents();
        return;
      }
      oldHost.innerHTML = oldRuns.map(r => {
        const entry = state.oldWorkers[r.id] || { loading: true, workers: [] };
        let inner;
        if (entry.loading) inner = `<div class="hint pad-sm">Loading ${esc(String(Number(r.workers) || 0))} worker(s)…</div>`;
        else if (entry.error) inner = `<div class="worker-error">${esc(entry.error)}</div>`;
        else if (!entry.workers.length) inner = `<div class="hint pad-sm">No worker detail recorded for this run.</div>`;
        else inner = entry.workers.map(w => subagentCard(w, { live: false })).join("");
        const bits = [r.mode || "opencode", r.status || "?", `${Number(r.workers) || 0} worker(s)`];
        if (r.model) bits.push(r.model);
        if (r.worker_model) bits.push("sub " + r.worker_model);
        bits.push(fmtDate(r.started));
        return `<div class="subagent-run-group" data-run-group="${attr(r.id)}">
          <div class="subagent-run-head"><span class="history-dot ${r.status === "done" ? "done" : (r.status === "error" ? "error" : "stopped")}"></span><strong>${esc(r.title || r.id)}</strong><span class="hint">${esc(bits.join(" · "))}</span><button class="mini-btn" type="button" data-run-id="${attr(r.id)}" data-subagent-open-run="1">Open run</button></div>
          <div class="subagent-list">${inner}</div>
        </div>`;
      }).join("");
    }

    if (countEl) {
      const oldTotal = oldRuns.reduce((n, r) => n + (Number(r.workers) || 0), 0);
      countEl.textContent = state.subagentView === "old"
        ? `${oldRuns.length} old run${oldRuns.length === 1 ? "" : "s"} · ${oldTotal} worker${oldTotal === 1 ? "" : "s"}`
        : `${run ? ((activeWorkers || []).length || Number(run.workers) || 0) : 0} active · ${activeCount} running`;
    }
  }

  async function loadOldSubagents(force = false) {
    if (!state.workspace) return;
    const ws = state.workspace;
    const run = currentSubagentRun();
    const oldRuns = (state.runs || []).filter(r => Number(r.workers) > 0 && !(run && r.id === run.id));
    const todo = oldRuns.filter(r => force || !state.oldWorkers[r.id]);
    if (!todo.length) return;
    const pending = [];
    for (const r of todo) {
      state.oldWorkers[r.id] = { loading: true, workers: [] };
      pending.push((async () => {
        try {
          const res = await api(`/api/run/${encodeURIComponent(r.id)}/workers?${wsParam()}`);
          if (state.workspace !== ws) return;
          state.oldWorkers[r.id] = { loading: false, workers: res.workers || [], error: "" };
        } catch (e) {
          if (state.workspace !== ws) return;
          state.oldWorkers[r.id] = { loading: false, workers: [], error: e.message || "failed to load workers" };
        }
      })());
    }
    renderSubagents();
    await Promise.all(pending);
    if (state.workspace === ws) renderSubagents();
  }

  function setSubagentView(view) {
    state.subagentView = view === "old" ? "old" : "active";
    try { localStorage.setItem("vouch.subagentView", state.subagentView); } catch (e) { /* ignore */ }
    $$("#subagent-seg .seg-btn").forEach(b => b.classList.toggle("active", b.dataset.subagentView === state.subagentView));
    const a = $("#subagent-active"), o = $("#subagent-old");
    if (a) a.hidden = state.subagentView !== "active";
    if (o) o.hidden = state.subagentView !== "old";
    if (state.subagentView === "old") loadOldSubagents();
    renderSubagents();
  }

  // ---- settings modal: models + run defaults -------------------------------
  function settingsModelCount() {
    const total = state.models.length;
    const picked = $$("#settings-models-list [data-settings-model]").filter(c => c.checked).length;
    const el = $("#settings-model-count");
    if (el) el.textContent = `${picked} of ${total} model${total === 1 ? "" : "s"} selected — only selected models appear in the Main model and Sub-agent model selectors.`;
    return picked;
  }
  function filterSettingsModels() {
    const q = String(($("#settings-model-search") || {}).value || "").trim().toLowerCase();
    $$("#settings-models-list [data-model-row]").forEach(row => {
      row.classList.toggle("hidden", !!q && !String(row.dataset.modelRow || "").toLowerCase().includes(q));
    });
  }
  function openSettingsModal() {
    const saved = loadSelectedModels();
    const chosen = new Set(saved === null ? state.models : saved.filter(m => state.models.includes(m)));
    const budget = loadBudgetPrefs();
    const rows = state.models.length
      ? state.models.map(m => `<label class="settings-model-row" data-model-row="${attr(m)}"><input type="checkbox" data-settings-model value="${attr(m)}" ${chosen.has(m) ? "checked" : ""}><span class="settings-model-id">${esc(m)}</span></label>`).join("")
      : `<div class="empty-state">No models returned by <code>opencode-cli models</code>.</div>`;
    const body = `
      <div class="settings-section">
        <div class="settings-head">
          <div><strong>Models in the run dropdown</strong><div class="hint">Check the models you want to choose from when starting a run. Unchecked models are hidden.</div></div>
          <div class="settings-tools"><button class="mini-btn" type="button" id="settings-models-all">All</button><button class="mini-btn" type="button" id="settings-models-none">None</button></div>
        </div>
        <input type="text" id="settings-model-search" class="settings-search" placeholder="Filter models… (e.g. free, claude, mimo)" autocomplete="off">
        <div class="settings-grid" id="settings-models-list">${rows}</div>
        <div class="hint" id="settings-model-count"></div>
      </div>
      <div class="settings-section">
        <strong>Run defaults (selected before start, applied in the frontend)</strong>
        <div class="budget-config-row settings-budget">
          <label class="field"><span>Budget tokens</span><input id="settings-budget-tokens" type="number" min="0" step="1000" value="${budget.tokens}"></label>
          <label class="field"><span>Turns</span><input id="settings-budget-turns" type="number" min="0" value="${budget.turns}"></label>
          <label class="field"><span>Reserve %</span><input id="settings-budget-reserve" type="number" min="0" max="90" value="${budget.reserve_pct}"></label>
        </div>
        <div class="hint">0 disables a cap. These values fill the run configuration, are sent when a run starts, and drive the fuel gauge and auto-stop thresholds.</div>
      </div>`;
    openModal("Settings", body, [
      { label: "Restore all models", cls: "btn-ghost", onClick: () => {
        try { localStorage.removeItem(SETTINGS_MODELS_KEY); } catch (e) { /* ignore */ }
        renderRunSelects();
        $$("#settings-models-list [data-settings-model]").forEach(c => { c.checked = true; });
        settingsModelCount();
        toast("All models will be shown in the run dropdown.", "ok");
      } },
      { label: "Cancel", cls: "btn-ghost", onClick: closeModal },
      { label: "Save settings", cls: "btn-primary", onClick: saveSettingsModal },
    ]);
    const search = $("#settings-model-search");
    if (search) search.addEventListener("input", filterSettingsModels);
    const allBtn = $("#settings-models-all");
    if (allBtn) allBtn.addEventListener("click", () => { $$("#settings-models-list [data-settings-model]").forEach(c => { c.checked = true; }); filterSettingsModels(); settingsModelCount(); });
    const noneBtn = $("#settings-models-none");
    if (noneBtn) noneBtn.addEventListener("click", () => { $$("#settings-models-list [data-settings-model]").forEach(c => { c.checked = false; }); settingsModelCount(); });
    $$("#settings-models-list [data-settings-model]").forEach(c => c.addEventListener("change", settingsModelCount));
    settingsModelCount();
  }
  function saveSettingsModal() {
    const all = state.models.slice();
    const picked = $$("#settings-models-list [data-settings-model]").filter(c => c.checked).map(c => c.value);
    if (all.length && !picked.length) { toast("Select at least one model to show in the run dropdown.", "warn"); return; }
    try {
      if (all.length && picked.length === all.length) localStorage.removeItem(SETTINGS_MODELS_KEY);
      else if (picked.length) localStorage.setItem(SETTINGS_MODELS_KEY, JSON.stringify(picked));
    } catch (e) { /* ignore */ }
    const num = (sel, fallback, max) => {
      const el = $(sel); const v = el ? Number(el.value) : NaN;
      return Number.isFinite(v) && v >= 0 ? Math.min(max || 1e9, Math.floor(v)) : fallback;
    };
    const b = {
      tokens: num("#settings-budget-tokens", DEFAULT_BUDGET.tokens),
      turns: num("#settings-budget-turns", DEFAULT_BUDGET.turns),
      reserve_pct: num("#settings-budget-reserve", DEFAULT_BUDGET.reserve_pct, 90),
    };
    try { localStorage.setItem(SETTINGS_BUDGET_KEY, JSON.stringify(b)); } catch (e) { /* ignore */ }
    applyBudgetPrefs();
    renderRunSelects();
    if (state.activeRun) renderSubagents();
    closeModal();
    toast("Settings saved — run dropdown updated.", "ok");
  }

  function renderInstructTargets(run) {
    const sel = $("#instruct-target");
    if (!sel) return;
    const workers = (run && Array.isArray(run.workers)) ? run.workers : [];
    const live = canInstruct(run);
    const options = [{ value: "lead", label: "lead" + (run && run.agent ? ` (${run.agent})` : "") }];
    for (const w of workers) {
      options.push({ value: String(w.id), label: `${w.id} · ${w.agent || "worker"} — ${String(w.title || "subagent task").slice(0, 52)}` });
    }
    const sig = (live ? "live|" : "idle|") + options.map(o => o.value + ":" + o.label).join("|");
    if (sig === state.instructSig) return;
    const prev = sel.value || "lead";
    state.instructSig = sig;
    sel.innerHTML = options.map(o => `<option value="${attr(o.value)}">${esc(o.label)}</option>`).join("");
    sel.value = options.some(o => o.value === prev) ? prev : "lead";
  }

  function updateInstructUI(run) {
    if (run === undefined) run = state.activeRun;
    const btn = $("#btn-instruct");
    if (!btn) return;
    const text = $("#instruct-text"), sel = $("#instruct-target");
    const stateEl = $("#instruct-state"), hintEl = $("#instruct-hint");
    const live = canInstruct(run);
    renderInstructTargets(run);
    btn.disabled = !live || state.sendingInstruct;
    text.disabled = !live;
    sel.disabled = !live;
    if (live) {
      stateEl.textContent = "live · " + (run.mode === "demo" ? "demo session" : "session " + String(run.session_id || "").slice(0, 14) + "…");
      stateEl.style.color = "var(--accent)";
      hintEl.textContent = "Ctrl+Enter sends. steer redirects at the next step; queue waits for the current turn.";
    } else {
      const pendingSession = isRunLive(run) && !run.session_id;
      stateEl.textContent = run ? (isRunLive(run) ? "waiting for session id…" : "run finished — not live") : "no live session";
      stateEl.style.color = pendingSession ? "var(--amber)" : "var(--muted)";
      hintEl.textContent = run ? "Instructions need a running session with a session id." : "Start a run (Agent or Demo) to send live instructions.";
    }
    $$("#instruct-delivery .seg-btn").forEach(b => b.classList.toggle("active", b.dataset.delivery === state.instructDelivery));
  }

  async function sendInstruction() {
    const id = state.activeRunId;
    if (!id || !isRunLive(state.activeRun)) { toast("No live run to instruct.", "warn"); return; }
    if (state.sendingInstruct) return;
    const textEl = $("#instruct-text");
    const text = textEl.value.trim();
    if (!text) { toast("Write an instruction first.", "warn"); textEl.focus(); return; }
    const target = $("#instruct-target").value || "lead";
    const delivery = state.instructDelivery === "queue" ? "queue" : "steer";
    state.sendingInstruct = true;
    updateInstructUI();
    const btn = $("#btn-instruct");
    const oldLabel = btn.textContent;
    btn.textContent = "Sending…";
    try {
      const res = await api(`/api/run/${encodeURIComponent(id)}/instruct`, { method: "POST", body: { text, delivery, target } });
      if (res && res.run && state.activeRunId === id) applyRunSnapshot(res.run);
      textEl.value = "";
      toast(`Instruction sent to ${(res && res.target) || target} (${delivery}).`, "ok");
    } catch (e) {
      toast("Instruction failed: " + e.message, "error");
    } finally {
      state.sendingInstruct = false;
      if (btn.isConnected) btn.textContent = oldLabel;
      updateInstructUI();
    }
  }

  function upsertWorkerFromEvent(worker) {
    const run = state.activeRun;
    if (!run || !worker || !worker.id) return;
    run.workers = Array.isArray(run.workers) ? run.workers : [];
    const idx = run.workers.findIndex(w => w.id === worker.id);
    if (idx >= 0) run.workers[idx] = Object.assign({}, run.workers[idx], worker);
    else run.workers.push(worker);
    run.workers_active = run.workers.filter(w => !TERMINAL_WORKER.includes(String(w.status || "").toLowerCase())).length;
    renderWorkers(run);
    updateInstructUI(run);
    updateRunCounters();
  }

  // ---- control: mode + console ------------------------------------------
  function setMode(mode) {
    state.mode = mode === "demo" ? "demo" : "opencode";
    $$("#mode-seg .seg-btn").forEach(b => b.classList.toggle("active", b.dataset.mode === state.mode));
    const demo = state.mode === "demo";
    $("#run-agent").disabled = demo;
    $("#run-model").disabled = demo;
    if ($("#run-worker-model")) $("#run-worker-model").disabled = demo;
    $("#cfg-hint").textContent = demo ? "simulated walkthrough" : "opencode run --format json";
    $("#run-hint").textContent = demo
      ? "Demo simulates an agent run step by step (scope → recon → hunt → validate → report) with a simulated fuel gauge. No model calls, no files written. Works without API quota."
      : "Spawns the real OpenCode CLI in the selected workspace with a bounded digest prompt and enforced token/turn budget. Provider/quota errors appear in the console; choose another model if needed.";
    const startBtn = $("#btn-start");
    if (!state.starting) startBtn.textContent = demo ? "▶ Start demo" : "▶ Start run";
  }

  function setPromptMode(mode) {
    state.promptMode = mode === "full" ? "full" : "digest";
    $$("#prompt-mode-seg .seg-btn").forEach(b => b.classList.toggle("active", b.dataset.promptMode === state.promptMode));
    const ta = $("#run-prompt"), label = $("#run-prompt-label");
    if (!ta) return;
    if (state.promptMode === "full") {
      if (label) label.textContent = "Full prompt (sent verbatim)";
      ta.placeholder = "Write the complete prompt for the agent.";
      if (!ta.value.trim()) ta.value = DEFAULT_PROMPT;
    } else {
      if (label) label.textContent = "Operator focus (optional in digest mode)";
      ta.placeholder = "Optional focus, e.g. Test the orders API for IDOR. Leave blank to continue from the digest.";
      if (ta.value.trim() === DEFAULT_PROMPT.trim()) ta.value = "";
    }
  }

  function showConsoleEmpty(message) {
    const el = $("#console");
    el.innerHTML = "";
    const div = document.createElement("div");
    div.className = "console-empty";
    div.textContent = message || CONSOLE_EMPTY;
    el.appendChild(div);
  }

  function consoleLine(ev) {
    const row = document.createElement("div"); row.className = "cl";
    const t = document.createElement("span"); t.className = "cl-time"; t.textContent = fmtTime(ev.ts);
    const kind = String(ev.kind || "event");
    const badge = document.createElement("span"); badge.className = "cl-badge k-" + kind;
    badge.textContent = BADGE[kind] || kind.toUpperCase().slice(0, 6);
    const wrap = document.createElement("div"); wrap.className = "cl-text";
    const span = document.createElement("span"); span.className = "ev-" + (EVCLASS[kind] || "stdout");
    span.textContent = ev.text == null ? "" : String(ev.text);
    wrap.appendChild(span);
    if (kind === "tool" && ev.input && typeof ev.input === "object" && Object.keys(ev.input).length) {
      const details = document.createElement("details");
      const summary = document.createElement("summary"); summary.textContent = "tool input";
      const pre = document.createElement("pre"); pre.className = "tool-json";
      try { pre.textContent = JSON.stringify(ev.input, null, 2); } catch (e) { pre.textContent = String(ev.input); }
      details.appendChild(summary); details.appendChild(pre); wrap.appendChild(details);
    }
    row.appendChild(t); row.appendChild(badge); row.appendChild(wrap);
    return row;
  }

  function renderConsoleAll(events) {
    const el = $("#console");
    state.events = []; state.lastSeq = 0;
    el.innerHTML = "";
    if (!events || !events.length) { showConsoleEmpty(CONSOLE_EMPTY); updateRunCounters(); return; }
    for (const ev of events) {
      if (!ev || typeof ev !== "object") continue;
      state.events.push(ev);
      if (ev.seq) state.lastSeq = Math.max(state.lastSeq, Number(ev.seq) || 0);
      el.appendChild(consoleLine(ev));
    }
    if ($("#console-autoscroll").checked) el.scrollTop = el.scrollHeight;
    updateRunCounters();
  }

  function appendEvent(ev) {
    if (!ev || typeof ev !== "object") return;
    const seq = Number(ev.seq) || 0;
    if (seq && seq <= state.lastSeq) return;
    if (seq) state.lastSeq = seq;
    state.events.push(ev);
    if (state.events.length > 5000) state.events.splice(0, state.events.length - 5000);
    const el = $("#console");
    const empty = el.querySelector(".console-empty");
    if (empty) empty.remove();
    el.appendChild(consoleLine(ev));
    if ($("#console-autoscroll").checked) el.scrollTop = el.scrollHeight;
    if (ev.kind === "tool" && ev.step && state.activeRun) {
      const steps = state.activeRun.path_steps = state.activeRun.path_steps || [];
      const last = steps[steps.length - 1];
      if (!last || last.label !== ev.step.label || last.kind !== ev.step.kind) {
        steps.push({ seq: steps.length + 1, ts: ev.ts, kind: ev.step.kind, label: ev.step.label, detail: ev.step.detail || "", tool: ev.step.tool || ev.tool || "" });
        if (steps.length > 300) steps.splice(0, steps.length - 300);
        renderPath(steps);
      }
    }
    if ((ev.kind === "worker" || ev.kind === "worker_update" || ev.kind === "worker_wait") && ev.worker) {
      upsertWorkerFromEvent(ev.worker);
    }
    if (state.activeRun) {
      let fuelChanged = false;
      if (ev.usage && typeof ev.usage === "object") { state.activeRun.usage = ev.usage; fuelChanged = true; }
      if (ev.budget && typeof ev.budget === "object") { state.activeRun.budget = ev.budget; fuelChanged = true; }
      if (ev.kind === "run_end" && ev.stop_reason && !state.activeRun.stop_reason) state.activeRun.stop_reason = ev.stop_reason;
      if (fuelChanged) renderFuel(state.activeRun);
      state.activeRun.events_count = Math.max(state.activeRun.events_count || 0, state.events.length);
    }
    updateRunCounters();
  }

  // ---- control: run header / path / artifacts ---------------------------
  function renderPhases(run) {
    const host = $("#phase-stepper");
    const phases = (run && Array.isArray(run.phases) && run.phases.length) ? run.phases : PHASES_DEFAULT;
    let idx = -1;
    if (run) {
      idx = Number(run.phase_index) || 0;
      if (run.status === "done" && run.finished) idx = phases.length - 1;
    }
    host.innerHTML = phases.map((p, i) => {
      let cls = "phase";
      if (run) { if (i < idx) cls += " done"; else if (i === idx) cls += " active"; }
      return `<span class="${cls}"><span class="ph-dot"></span>${esc(p)}</span>`;
    }).join("");
  }

  function updateRunCounters() {
    const run = state.activeRun;
    if (!run) {
      $("#run-elapsed").textContent = "00:00"; $("#run-events").textContent = "0"; $("#run-steps").textContent = "0"; $("#run-workers").textContent = "0";
      return;
    }
    $("#run-elapsed").textContent = fmtElapsed(run.elapsed || 0);
    $("#run-events").textContent = String(Math.max(run.events_count || 0, state.events.length));
    $("#run-steps").textContent = String((run.path_steps || []).length);
    $("#run-workers").textContent = String((run.workers || []).length);
  }

  function renderRunHeader(run) {
    const titleEl = $("#run-title-display"), badge = $("#run-mode-badge"), meta = $("#run-meta");
    if (!run) {
      titleEl.textContent = "No active run";
      badge.className = "pill pill-muted"; badge.textContent = "IDLE";
      meta.textContent = state.workspace
        ? "Pick Agent or Demo, add an optional focus (digest mode), and press start. Demo walks through a simulated run without calling a model."
        : "Select or create a workspace to begin.";
      renderFuel(null);
      updateRunControls(null);
      updateRunCounters();
      return;
    }
    titleEl.textContent = run.title || "Untitled run";
    const modeLabel = run.mode === "demo" ? "DEMO" : "AGENT";
    const statusMap = {
      starting: ["STARTING", "pill-cyan"], running: ["RUNNING", "pill-green"],
      stopping: ["STOPPING", "pill-amber"], done: ["DONE", "pill-green"],
      error: ["ERROR", "pill-red"], stopped: ["STOPPED", "pill-amber"],
      interrupted: ["INTERRUPTED", "pill-amber"],
    };
    const sm = statusMap[run.status] || [String(run.status || "?").toUpperCase(), "pill-muted"];
    badge.className = "pill " + (run.mode === "demo" && run.status === "running" ? "pill-purple" : sm[1]);
    badge.textContent = modeLabel + " · " + sm[0];
    const bits = [];
    bits.push("agent " + (run.agent || "—"));
    if (run.model) bits.push("model " + run.model);
    bits.push("prompt " + (run.prompt_mode || "digest"));
    if (run.session_id) bits.push("session " + run.session_id);
    if (run.workspace) bits.push(run.workspace);
    if (run.mode === "demo") bits.push("simulated · no model calls");
    if (run.stop_reason) bits.push("stop: " + run.stop_reason);
    if (run.error) bits.push("error: " + run.error);
    meta.textContent = bits.join("  ·  ");
    if (run.error) meta.title = run.error; else meta.removeAttribute("title");
    renderFuel(run);
    updateRunControls(run);
    updateRunCounters();
  }

  function renderFuel(run) {
    const statePill = $("#fuel-state");
    if (!statePill) return;
    const fill = $("#fuel-fill"), turnsFill = $("#fuel-turns-fill");
    const marker = $("#fuel-marker"), turnsMarker = $("#fuel-turns-marker");
    const readout = $("#fuel-readout"), metaEl = $("#fuel-meta"), modePill = $("#fuel-mode");
    const usage = (run && run.usage && typeof run.usage === "object") ? run.usage : {};
    const budget = (run && run.budget && typeof run.budget === "object") ? run.budget : {};
    if (modePill) modePill.textContent = run ? ("prompt: " + (run.prompt_mode || "digest")) : "prompt: digest";
    if (!run) {
      statePill.className = "pill pill-muted"; statePill.textContent = "idle";
      fill.style.width = "0%"; fill.className = "fuel-fill";
      if (turnsFill) { turnsFill.style.width = "0%"; turnsFill.className = "fuel-turns-fill"; }
      readout.textContent = "—";
      metaEl.textContent = "No run yet — tokens, turns, cache hit % and reserve state appear when a run starts.";
      metaEl.title = "";
      return;
    }
    const total = Number(usage.total) || ((Number(usage.input) || 0) + (Number(usage.output) || 0) + (Number(usage.reasoning) || 0));
    const lt = Number(budget.limit_tokens) || 0, ut = Number(budget.used_tokens) || 0;
    const lu = Number(budget.limit_turns) || 0, uu = Number(budget.used_turns) || 0;
    const reserve = Number(budget.reserve_pct != null ? budget.reserve_pct : 15) || 0;
    const bState = String(budget.state || "ok");
    const tokRatio = lt > 0 ? ut / lt : 0;
    const turnRatio = lu > 0 ? uu / lu : 0;
    const pct = Math.min(100, Math.max(tokRatio, turnRatio) * 100);
    const width = Math.max(pct > 0 ? 2 : 0, pct);
    fill.className = "fuel-fill" + (bState === "exceeded" ? " exceeded" : bState === "wrap_up" ? " wrap" : "");
    fill.style.width = width.toFixed(1) + "%";
    if (turnsFill) {
      const turnPct = lu > 0 ? Math.min(100, turnRatio * 100) : (uu > 0 ? 100 : 0);
      const keep = Math.max(0.01, (100 - reserve) / 100);
      turnsFill.className = "fuel-turns-fill" + (lu > 0 && turnRatio >= 1 ? " exceeded" : (lu > 0 && turnRatio >= keep ? " wrap" : ""));
      turnsFill.style.width = Math.max(turnPct > 0 ? 2 : 0, turnPct).toFixed(1) + "%";
    }
    const markerPct = Math.max(0, Math.min(100, 100 - reserve));
    if (marker) marker.style.left = markerPct + "%";
    if (turnsMarker) turnsMarker.style.left = markerPct + "%";
    if (bState === "exceeded") { statePill.className = "pill pill-red"; statePill.textContent = "exceeded"; }
    else if (bState === "wrap_up") { statePill.className = "pill pill-amber"; statePill.textContent = "wrap-up"; }
    else { statePill.className = "pill pill-green"; statePill.textContent = "ok"; }
    const tokText = lt > 0 ? `${fmtTok(ut)} / ${fmtTok(lt)} tok` : `${fmtTok(total || ut)} tok (no cap)`;
    const turnText = lu > 0 ? `${uu}/${lu} turns` : `${uu} turns`;
    readout.textContent = `${tokText} · ${turnText} · ${fmtPct(pct)}`;
    let hit = usage.cache_hit_pct;
    if (hit == null) {
      const denom = (Number(usage.input) || 0) + (Number(usage.cache_read) || 0);
      hit = denom ? ((Number(usage.cache_read) || 0) / denom) * 100 : 0;
    }
    const bits = [
      `in ${fmtTok(usage.input || 0)} · out ${fmtTok(usage.output || 0)} · think ${fmtTok(usage.reasoning || 0)}`,
      `cache read ${fmtTok(usage.cache_read || 0)} (${fmtPct(hit)} hit)`,
      `reserve ${reserve}%`,
    ];
    if (run.stop_reason) bits.push("stop: " + run.stop_reason);
    if (budget.message) bits.push(budget.message);
    metaEl.textContent = bits.join("  ·  ");
    metaEl.title = budget.message || "";
  }

  function updateRunControls(run) {
    const wrap = $("#btn-wrapup");
    if (!wrap) return;
    const live = isRunLive(run);
    const hasSession = !!(run && (run.mode === "demo" || run.session_id));
    const busy = !!state.runAction;
    const compact = $("#btn-compact"), ckpt = $("#btn-checkpoint"), fresh = $("#btn-fresh");
    wrap.disabled = busy || !live || !hasSession;
    if (compact) compact.disabled = busy || !live || !hasSession;
    if (ckpt) ckpt.disabled = busy || !run;
    if (fresh) fresh.disabled = busy || !run;
    const hint = $("#run-control-hint");
    if (!hint) return;
    hint.textContent = !run
      ? "Start a run to enable wrap-up, compaction, checkpoint and fresh session."
      : live && !hasSession ? "Waiting for the session id — checkpoint and fresh session are available now."
      : live ? (run.mode === "demo"
          ? "Demo mode: wrap-up, compaction and fresh session are simulated; checkpoint writes .vouch/checkpoint.md."
          : "Wrap-up steers the lead; compact summarizes context; checkpoint writes .vouch/checkpoint.md; fresh starts a new digest-mode session.")
      : "Run finished — checkpoint and fresh session remain available.";
  }

  function renderPath(steps) {
    const host = $("#path-list");
    steps = steps || [];
    $("#path-count").textContent = `${steps.length} step${steps.length === 1 ? "" : "s"}`;
    if (!steps.length) { host.innerHTML = `<div class="empty-mini">File reads, commands, HTTP calls and writes appear here as the agent works.</div>`; return; }
    const ico = { shell: "$", write: "W", read: "R", http: "H", agent: "A", todo: "T", tool: "•" };
    host.innerHTML = steps.map(s => {
      const k = esc(s.kind || "tool");
      return `<div class="path-item kind-${k}"><span class="path-ico">${esc(ico[s.kind] || "•")}</span><span class="path-label">${esc(s.label || "")}</span><span class="path-time">${fmtTime(s.ts)}</span></div>`;
    }).join("");
    host.scrollTop = host.scrollHeight;
  }

  function renderArtifacts(arts) {
    const host = $("#artifact-list");
    arts = arts || [];
    $("#artifact-count").textContent = `${arts.length} file${arts.length === 1 ? "" : "s"}`;
    if (!arts.length) { host.innerHTML = `<div class="empty-mini">Files created or modified during the run appear here — click to open.</div>`; return; }
    const label = { reports: "REP", findings: "FND", evidence: "EVD", notes: "NOTE" };
    host.innerHTML = arts.map(a => `<div class="artifact-item" data-artifact="${attr(a.path)}" title="${attr(a.path)}"><span class="path-ico" style="font-size:9px">${esc(label[a.kind] || "FILE")}</span><span class="artifact-name">${esc(a.path)}</span><span class="artifact-meta">${fmtBytes(a.size)}</span></div>`).join("");
  }

  function renderRunHistory() {
    const host = $("#run-history");
    const runs = state.runs || [];
    if (!runs.length) { host.innerHTML = `<div class="empty-mini">No runs yet.</div>`; return; }
    host.innerHTML = runs.map(r => {
      let dot = "history-dot";
      if (r.status === "done") dot += " done";
      else if (r.status === "error") dot += " error";
      else if (r.status === "stopped" || r.status === "interrupted") dot += " stopped";
      else dot += " running";
      const bits = [r.mode || "opencode", r.status || "?"];
      if (r.model) bits.push(r.model);
      if (r.usage && Number(r.usage.total)) bits.push(fmtTok(r.usage.total) + " tok");
      if (r.stop_reason) bits.push("stop:" + r.stop_reason);
      bits.push(fmtDate(r.started));
      if (r.elapsed) bits.push(fmtElapsed(r.elapsed));
      const active = state.activeRunId === r.id ? " style=\"border-color:rgba(61,220,151,0.45)\"" : "";
      return `<div class="history-item" data-run-id="${attr(r.id)}" title="${attr(r.error || r.title || "")}"${active}><span class="${dot}"></span><div style="min-width:0"><div class="history-title">${esc(r.title || r.id)}</div><div class="history-meta">${esc(bits.join(" · "))}</div></div></div>`;
    }).join("");
  }

  // ---- control: run lifecycle + streaming --------------------------------
  function updateRunButtons(run) {
    const live = isRunLive(run);
    $("#btn-stop").disabled = !live || run.status === "stopping";
    $("#btn-start").disabled = live || state.starting;
  }

  function resetRunViewUI() {
    state.activeRun = null;
    state.workersSig = "";
    state.instructSig = "";
    renderRunHeader(null);
    renderPhases(null);
    renderPath([]);
    renderArtifacts([]);
    renderWorkers(null);
    updateInstructUI(null);
    showConsoleEmpty(CONSOLE_EMPTY);
    updateRunCounters();
  }

  function resetToIdle() {
    closeStream(); stopLiveTimer();
    state.attachToken++;
    state.finishing = null; state.notifiedRunId = null;
    state.activeRunId = null; state.followLive = true;
    state.events = []; state.lastSeq = 0;
    resetRunViewUI();
    updateRunButtons(null);
    renderRunHistory();
  }

  function applyRunSnapshot(run) {
    if (!run) return;
    state.activeRun = run;
    renderRunHeader(run);
    renderPhases(run);
    renderPath(run.path_steps || []);
    renderArtifacts(run.artifacts || []);
    renderWorkers(run);
    updateInstructUI(run);
    updateRunButtons(run);
  }

  function closeStream() {
    if (state.es) { try { state.es.close(); } catch (e) {} state.es = null; }
  }
  function stopLiveTimer() {
    if (state.liveTimer) { clearInterval(state.liveTimer); state.liveTimer = null; }
  }

  async function startRun() {
    if (state.starting) return;
    if (!state.workspace) { toast("Select or create a workspace first.", "warn"); return; }
    const mode = state.mode;
    const prompt = $("#run-prompt").value.trim();
    if (mode !== "demo" && state.promptMode === "full" && !prompt) { toast("Write a full prompt for the agent first.", "warn"); $("#run-prompt").focus(); return; }
    const prefs = saveBudgetPrefs();
    const body = {
      workspace: state.workspace, mode,
      agent: $("#run-agent").value || "security-lead",
      model: $("#run-model").value || "",
      worker_model: ($("#run-worker-model") && $("#run-worker-model").value) || "",
      prompt_mode: state.promptMode,
      prompt: mode === "demo" ? (prompt || "Demo walkthrough") : prompt,
      title: $("#run-title").value.trim() || undefined,
      auto: $("#run-auto").checked,
      continue_session: $("#run-continue").checked,
      budget_tokens: prefs.tokens,
      budget_turns: prefs.turns,
      reserve_pct: prefs.reserve_pct,
    };
    state.starting = true;
    $("#btn-start").disabled = true;
    $("#btn-start").textContent = "Starting…";
    try {
      const res = await api("/api/run/start", { method: "POST", body });
      const run = res.run;
      closeStream(); stopLiveTimer();
      state.attachToken++;
      state.finishing = null; state.notifiedRunId = null;
      state.events = []; state.lastSeq = 0; state.followLive = true; state.activeRunId = run.id;
      applyRunSnapshot(run);
      showConsoleEmpty("Starting run…");
      streamRun(run.id, 0);
      startLiveTimer(run.id);
      refreshRuns().catch(() => {});
      toast(mode === "demo" ? "Demo run started." : "Agent run started.", "ok");
    } catch (e) {
      toast("Could not start run: " + e.message, "error");
    } finally {
      state.starting = false;
      setMode(state.mode);
      updateRunButtons(state.activeRun);
    }
  }

  async function stopRun() {
    const id = state.activeRunId;
    if (!id) return;
    $("#btn-stop").disabled = true;
    try {
      const res = await api(`/api/run/${encodeURIComponent(id)}/stop`, { method: "POST", body: {} });
      if (res && res.run) {
        applyRunSnapshot(res.run);
        if (res.run.finished) finishRunView(id);
      }
      toast("Stop requested.", "warn");
    } catch (e) {
      toast("Stop failed: " + e.message, "error");
      updateRunButtons(state.activeRun);
    }
  }

  async function postRunAction(action, body, btn) {
    const id = state.activeRunId;
    if (!id) return null;
    const run = state.activeRun;
    if (action !== "checkpoint" && action !== "fresh" && !isRunLive(run)) { toast("No live run.", "warn"); return null; }
    state.runAction = action;
    updateRunControls(run);
    const old = btn ? btn.textContent : "";
    const busyLabel = { wrapup: "Sending wrap-up…", compact: "Compacting…", checkpoint: "Saving checkpoint…", fresh: "Starting fresh…" }[action] || "Working…";
    if (btn) btn.textContent = busyLabel;
    try {
      return await api(`/api/run/${encodeURIComponent(id)}/${action}`, { method: "POST", body: body || {} });
    } catch (e) {
      toast(`${action} failed: ${e.message}`, "error");
      return null;
    } finally {
      state.runAction = "";
      if (btn && btn.isConnected) btn.textContent = old;
      updateRunControls(state.activeRun);
    }
  }

  async function wrapupRun() {
    const id = state.activeRunId;
    const res = await postRunAction("wrapup", {}, $("#btn-wrapup"));
    if (!res) return;
    if (res.run && state.activeRunId === id) applyRunSnapshot(res.run);
    toast(res.demo ? "Demo wrap-up steer delivered." : "Wrap-up steer sent to the lead.", "ok");
  }

  async function compactRun() {
    const id = state.activeRunId;
    const res = await postRunAction("compact", { target: "lead" }, $("#btn-compact"));
    if (!res) return;
    if (res.run && state.activeRunId === id) applyRunSnapshot(res.run);
    toast(res.demo ? "Demo compaction simulated." : `Context compaction requested for ${res.target || "lead"}.`, "ok");
  }

  async function checkpointRun() {
    const id = state.activeRunId;
    const res = await postRunAction("checkpoint", { workspace: state.workspace }, $("#btn-checkpoint"));
    if (!res) return;
    if (res.run && state.activeRunId === id && state.activeRun) applyRunSnapshot(Object.assign({}, state.activeRun, res.run));
    toast(`Checkpoint saved: ${res.path} (${fmtBytes(res.bytes)}).`, "ok");
    refreshSummary().catch(() => {});
  }

  async function freshRun() {
    const res = await postRunAction("fresh", { workspace: state.workspace }, $("#btn-fresh"));
    if (!res || !res.run) return;
    closeStream(); stopLiveTimer();
    state.attachToken++;
    state.finishing = null; state.notifiedRunId = null;
    state.events = []; state.lastSeq = 0; state.followLive = true;
    state.activeRunId = res.run.id || res.id;
    applyRunSnapshot(res.run);
    showConsoleEmpty("Starting fresh digest-mode session…");
    streamRun(state.activeRunId, 0);
    startLiveTimer(state.activeRunId);
    refreshRuns().catch(() => {});
    toast(`Fresh digest-mode session started${res.stopped ? " (previous run stopped)" : ""}.`, "ok");
  }

  function streamRun(runId, afterSeq) {
    closeStream();
    const es = new EventSource(`/api/run/${encodeURIComponent(runId)}/stream?after=${Number(afterSeq) || 0}`);
    state.es = es;
    es.onmessage = (m) => {
      if (state.es !== es || state.activeRunId !== runId) return;
      let ev; try { ev = JSON.parse(m.data); } catch (e) { return; }
      appendEvent(ev);
    };
    es.addEventListener("end", (m) => {
      if (state.es !== es || state.activeRunId !== runId) return;
      let snap = null; try { snap = JSON.parse(m.data); } catch (e) {}
      closeStream();
      if (snap && state.activeRunId === runId) applyRunSnapshot(snap);
      finishRunView(runId);
    });
    es.onerror = () => {
      if (state.es !== es) return;
      closeStream();
      if (state.activeRunId !== runId) return;
      pollRunOnce(runId).then((res) => {
        if (state.activeRunId !== runId) return;
        if (!res.live) { finishRunView(runId); return; }
        applyRunSnapshot(res.run);
        if (res.run.finished) { finishRunView(runId); return; }
        startLiveTimer(runId);
        toast("Live stream disconnected — polling run status instead.", "warn");
      }).catch(() => { if (state.activeRunId === runId) finishRunView(runId); });
    };
  }

  function pollRunOnce(runId) {
    return api(`/api/run/${encodeURIComponent(runId)}?${wsParam()}`);
  }

  function startLiveTimer(runId) {
    stopLiveTimer();
    state.liveTimer = setInterval(async () => {
      if (state.activeRunId !== runId) return;
      try {
        const res = await pollRunOnce(runId);
        if (state.activeRunId !== runId) return;
        if (!res.live) { finishRunView(runId); return; }
        applyRunSnapshot(res.run);
        if (res.run.finished) finishRunView(runId);
      } catch (e) { /* transient poll error; keep trying */ }
    }, 1000);
  }

  async function finishRunView(runId) {
    stopLiveTimer(); closeStream();
    if (state.activeRunId !== runId) return;
    if (state.finishing === runId) return;
    state.finishing = runId;
    try {
      const [snapRes, evRes] = await Promise.all([
        pollRunOnce(runId),
        api(`/api/run/${encodeURIComponent(runId)}/events?${wsParam("&limit=2000")}`),
      ]);
      if (state.activeRunId !== runId) return;
      const run = snapRes.run;
      if (!snapRes.live) {
        if (["starting", "running", "stopping"].includes(run.status)) run.status = "interrupted";
        run.finished = true;
      }
      applyRunSnapshot(run);
      for (const ev of (evRes.events || [])) appendEvent(ev);
      state.followLive = false;
      updateRunButtons(state.activeRun);
      if (state.notifiedRunId !== runId) {
        state.notifiedRunId = runId;
        const st = run.status;
        if (st === "done") toast("Run finished.", "ok");
        else if (st === "error") toast("Run failed: " + (run.error || "unknown error"), "error");
        else if (st === "stopped") toast("Run stopped.", "warn");
        else if (st === "interrupted") toast("Run was interrupted (no live process).", "warn");
        if (run.artifacts && run.artifacts.length) toast(`${run.artifacts.length} artifact${run.artifacts.length === 1 ? "" : "s"} produced — open them from Artifacts or the Reports tab.`);
      }
      refreshRuns().catch(() => {});
      refreshSummary().catch(() => {});
      refreshReports().catch(() => {});
    } catch (e) {
      /* keep last known snapshot */
    } finally {
      if (state.finishing === runId) state.finishing = null;
    }
  }

  async function attachRun(runId) {
    const token = ++state.attachToken;
    closeStream(); stopLiveTimer();
    state.finishing = null; state.notifiedRunId = null;
    state.activeRunId = runId; state.events = []; state.lastSeq = 0; state.followLive = true;
    showConsoleEmpty("Loading run…");
    let snapRes, evRes;
    try {
      [snapRes, evRes] = await Promise.all([
        pollRunOnce(runId),
        api(`/api/run/${encodeURIComponent(runId)}/events?${wsParam("&limit=2000")}`),
      ]);
    } catch (e) {
      if (token === state.attachToken) { toast("Could not load run: " + e.message, "error"); resetToIdle(); }
      return;
    }
    if (token !== state.attachToken) return;
    const run = snapRes.run;
    const live = !!snapRes.live && !run.finished;
    if (!snapRes.live) {
      run.live = false;
      if (["starting", "running", "stopping"].includes(run.status)) run.status = "interrupted";
      run.finished = true;
    }
    applyRunSnapshot(run);
    renderConsoleAll(evRes.events || []);
    renderRunHistory();
    if (live) {
      streamRun(runId, state.lastSeq);
      startLiveTimer(runId);
    } else {
      state.followLive = false;
      updateRunButtons(run);
    }
  }

  function resumeLiveIfAny() {
    const live = (state.runs || []).find(r => r.live === true && ["starting", "running", "stopping"].includes(r.status));
    if (live) attachRun(live.id); else resetToIdle();
  }


  // ---- shared pills ------------------------------------------------------
  function statusPill(status) {
    const s = String(status || "").toLowerCase();
    const cls = { confirmed: "pill-green", fixed: "pill-cyan", candidate: "pill-amber", risk_accepted: "pill-purple" }[s] || "pill-muted";
    return `<span class="pill ${cls}">${esc(s || "unknown")}</span>`;
  }
  function sevPill(sev) {
    const s = String(sev || "").toLowerCase();
    if (!s) return "";
    const cls = (s === "critical" || s === "high") ? "pill-red" : s === "medium" ? "pill-amber" : s === "low" ? "pill-cyan" : "pill-muted";
    return `<span class="pill ${cls}">${esc(s)}</span>`;
  }
  function proofPill(p) {
    const s = String(p || "none").toLowerCase();
    const cls = s === "verified" ? "pill-green" : s === "unverified" ? "pill-amber" : "pill-muted";
    return `<span class="pill ${cls}">proof: ${esc(s)}</span>`;
  }

  // ---- markdown renderer (safe subset) -----------------------------------
  function renderMarkdown(md) {
    let text = String(md == null ? "" : md).replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
    const blocks = [];
    text = text.replace(/```([^\n`]*)\n([\s\S]*?)```/g, (m, lang, body) => {
      blocks.push({ lang: String(lang || "").trim(), body });
      return `\u0000CODEBLOCK${blocks.length - 1}\u0000`;
    });
    text = esc(text);

    const inline = (s) => {
      let x = s;
      const codes = [];
      x = x.replace(/`([^`\n]+)`/g, (m, c) => { codes.push(c); return `\u0000IC${codes.length - 1}\u0000`; });
      x = x.replace(/\[([^\]\n]+)\]\(([^)\s]+)\)/g, (m, label, url) => {
        let clean = url.replace(/&amp;/g, "&");
        if (/^(https?:\/\/|mailto:|\/|#|\.\.?\/)/i.test(clean)) return `<a href="${url}" target="_blank" rel="noopener">${label}</a>`;
        return label;
      });
      x = x.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
      x = x.replace(/__([^_]+)__/g, "<strong>$1</strong>");
      x = x.replace(/(^|[^*])\*([^*\n]+)\*/g, "$1<em>$2</em>");
      x = x.replace(/~~([^~]+)~~/g, "<del>$1</del>");
      x = x.replace(/\u0000IC(\d+)\u0000/g, (m, i) => `<code>${codes[Number(i)]}</code>`);
      return x;
    };
    const splitRow = (r) => r.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map(c => c.trim());
    const lines = text.split("\n");
    const out = [];
    let para = [];
    let i = 0;
    const flushPara = () => { if (para.length) { out.push(`<p>${para.map(inline).join("<br>")}</p>`); para = []; } };
    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();
      const codeM = trimmed.match(/^\u0000CODEBLOCK(\d+)\u0000$/);
      if (codeM) {
        flushPara();
        const b = blocks[Number(codeM[1])];
        out.push(`<pre class="md-code"><code>${esc(b.body.replace(/\n$/, ""))}</code></pre>`);
        i++; continue;
      }
      if (!trimmed) { flushPara(); i++; continue; }
      const h = trimmed.match(/^(#{1,6})\s+(.*)$/);
      if (h) {
        flushPara();
        const lvl = h[1].length;
        out.push(`<h${lvl}>${inline(h[2].replace(/\s+#+\s*$/, ""))}</h${lvl}>`);
        i++; continue;
      }
      if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) { flushPara(); out.push("<hr>"); i++; continue; }
      if (trimmed.includes("|") && i + 1 < lines.length && /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?\s*$/.test(lines[i + 1])) {
        flushPara();
        const header = splitRow(trimmed);
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].trim() && lines[i].includes("|")) { rows.push(splitRow(lines[i])); i++; }
        let html = `<div class="md-table"><table><thead><tr>${header.map(c => `<th>${inline(c)}</th>`).join("")}</tr></thead><tbody>`;
        for (const r of rows) html += `<tr>${header.map((_, idx) => `<td>${inline(r[idx] || "")}</td>`).join("")}</tr>`;
        html += "</tbody></table></div>";
        out.push(html); continue;
      }
      if (/^&gt;\s?/.test(trimmed)) {
        flushPara();
        const q = [];
        while (i < lines.length && /^\s*&gt;\s?/.test(lines[i])) { q.push(lines[i].trim().replace(/^&gt;\s?/, "")); i++; }
        out.push(`<blockquote>${q.map(inline).join("<br>")}</blockquote>`); continue;
      }
      if (/^([-*+]|\d+[.)])\s+/.test(trimmed)) {
        flushPara();
        const ordered = /^\d/.test(trimmed);
        const tag = ordered ? "ol" : "ul";
        let html = `<${tag}>`;
        while (i < lines.length && /^\s*([-*+]|\d+[.)])\s+/.test(lines[i])) {
          let item = lines[i].trim().replace(/^([-*+]|\d+[.)])\s+/, "");
          item = item.replace(/^\[( |x|X)\]\s+/, (m, c) => (c.trim() ? "☑ " : "☐ "));
          html += `<li>${inline(item)}</li>`;
          i++;
        }
        html += `</${tag}>`;
        out.push(html); continue;
      }
      para.push(trimmed);
      i++;
    }
    flushPara();
    return out.join("\n");
  }

  // ---- reports: list -----------------------------------------------------
  function setReportSeg(seg) {
    state.reportSeg = ["reports", "findings", "evidence"].includes(seg) ? seg : "reports";
    $$("#report-seg .seg-btn").forEach(b => b.classList.toggle("active", b.dataset.seg === state.reportSeg));
    renderReportsList();
  }

  function showViewer(html) {
    $("#viewer-empty").hidden = true;
    const vc = $("#viewer-content");
    vc.hidden = false; vc.innerHTML = html;
  }
  function clearViewer() {
    state.selectedKey = null;
    $("#viewer-empty").hidden = false;
    const vc = $("#viewer-content");
    vc.hidden = true; vc.innerHTML = "";
    markSelected();
  }
  function markSelected() {
    $$("#report-list .rep-item").forEach(el => el.classList.toggle("active", el.dataset.key === state.selectedKey));
  }

  function updateReportsBadge() {
    const r = state.reports;
    const n = r ? ((r.reports || []).length + (r.findings || []).length + (r.findings_md || []).length) : 0;
    $("#badge-reports").textContent = String(n);
  }

  function renderReportsList() {
    const host = $("#report-list");
    const data = state.reports;
    if (!data) { host.innerHTML = `<div class="empty-state">Select a workspace to see reports, findings and evidence.</div>`; return; }
    const q = state.reportFilter.trim().toLowerCase();
    const match = (...vals) => !q || vals.some(v => String(v == null ? "" : v).toLowerCase().includes(q));
    let html = "";
    if (state.reportSeg === "reports") {
      const items = (data.reports || []).filter(r => match(r.title, r.name, r.path));
      if (!items.length) html = `<div class="empty-state">No reports yet.${q ? " Nothing matches your filter." : " Use “Draft report from vouch” or let an agent write reports/*.md."}</div>`;
      for (const r of items) {
        const key = "report:" + r.path;
        html += `<div class="rep-item ${state.selectedKey === key ? "active" : ""}" data-report="${attr(r.path)}" data-key="${attr(key)}">
          <div class="rep-title">${esc(r.title || r.name)}</div>
          <div class="rep-meta"><span>${esc(r.name)}</span><span>${fmtBytes(r.size)}</span><span>${fmtDate(r.mtime)}</span>${r.template ? `<span class="pill pill-muted">template</span>` : ""}</div>
        </div>`;
      }
    } else if (state.reportSeg === "findings") {
      const vf = (data.findings || []).filter(f => match(f.id, f.title, f.summary, f.vuln_class, f.status, f.severity, f.target, f.proof_strength));
      const md = (data.findings_md || []).filter(f => match(f.id, f.title, f.name, f.severity, f.status));
      if (!vf.length && !md.length) html = `<div class="empty-state">No findings yet.${q ? " Nothing matches your filter." : " Create one in the Workspace toolbox, or let the agent add evidence-bound findings."}</div>`;
      for (const f of vf) {
        const key = "finding:" + f.id;
        html += `<div class="rep-item ${state.selectedKey === key ? "active" : ""}" data-finding="${attr(f.id)}" data-key="${attr(key)}">
          <div class="rep-title">${esc(f.id)} — ${esc(f.title || f.summary || "Finding")}</div>
          <div class="rep-meta">${statusPill(f.status)}${sevPill(f.severity)}${proofPill(f.proof_strength)}${f.vuln_class ? `<span>${esc(f.vuln_class)}</span>` : ""}</div>
          ${f.target ? `<div class="rep-sub mono">${esc(f.target)}</div>` : ""}
        </div>`;
      }
      if (md.length) {
        html += `<div class="section-label" style="margin:12px 0 4px">FINDING NOTES · findings/*.md</div>`;
        for (const f of md) {
          const key = "md:" + f.path;
          html += `<div class="rep-item ${state.selectedKey === key ? "active" : ""}" data-md-finding="${attr(f.path)}" data-key="${attr(key)}">
            <div class="rep-title">${esc(f.title || f.id)}</div>
            <div class="rep-meta"><span>${esc(f.name)}</span>${sevPill(f.severity)}${f.status ? statusPill(f.status) : ""}</div>
          </div>`;
        }
      }
    } else {
      const ev = (data.evidence || []).filter(e => match(e.name, e.path));
      if (!ev.length) html = `<div class="empty-state">No evidence files yet.${q ? " Nothing matches your filter." : " Command output captured with vouch boundary exec lands in evidence/commands/."}</div>`;
      for (const e of ev) {
        const key = "evidence:" + e.path;
        const dir = e.path.split("/").slice(0, -1).join("/");
        html += `<div class="rep-item ${state.selectedKey === key ? "active" : ""}" data-evidence="${attr(e.path)}" data-key="${attr(key)}">
          <div class="rep-title mono" style="font-size:11px">${esc(e.name)}</div>
          <div class="rep-meta"><span>${esc(dir)}</span><span>${fmtBytes(e.size)}</span><span>${fmtDate(e.mtime)}</span></div>
        </div>`;
      }
      if (ev.length >= 400) html += `<div class="hint" style="padding:6px 2px">Showing the 400 most recent evidence files — filter to narrow down.</div>`;
    }
    host.innerHTML = html;
    updateReportsBadge();
    markSelected();
  }

  // ---- reports: viewers ---------------------------------------------------
  function rawUrlFor(path) {
    return `/api/raw?workspace=${encodeURIComponent(state.workspace || "")}&path=${encodeURIComponent(path)}`;
  }
  function fileUrlFor(path, quote) {
    return `/api/file?${wsParam("&path=" + encodeURIComponent(path) + (quote ? "&quote=" + encodeURIComponent(quote) : ""))}`;
  }

  async function openReport(item) {
    const key = "report:" + item.path;
    state.selectedKey = key; markSelected();
    try {
      const data = await api(fileUrlFor(item.path));
      if (state.selectedKey !== key) return;
      showViewer(`
        <div class="viewer-toolbar">
          <span class="viewer-path">${esc(data.path)}</span>
          <span class="viewer-sha">${fmtBytes(data.size)} · sha256 ${esc(String(data.sha256 || "").slice(0, 16))}…</span>
          <a class="btn btn-ghost btn-sm" target="_blank" rel="noopener" href="${attr(rawUrlFor(item.path))}">Open raw</a>
        </div>
        ${data.truncated ? `<div class="hint" style="color:var(--amber)">Preview truncated at 512 KB.</div>` : ""}
        <div class="md">${renderMarkdown(data.text)}</div>`);
    } catch (e) { toast("Could not open report: " + e.message, "error"); }
  }

  async function openMdFinding(item) {
    const key = "md:" + item.path;
    state.selectedKey = key; markSelected();
    try {
      const data = await api(fileUrlFor(item.path));
      if (state.selectedKey !== key) return;
      showViewer(`
        <div class="viewer-toolbar">
          <span class="viewer-path">${esc(data.path)}</span>
          <span class="viewer-sha">${fmtBytes(data.size)} · sha256 ${esc(String(data.sha256 || "").slice(0, 16))}…</span>
          <a class="btn btn-ghost btn-sm" target="_blank" rel="noopener" href="${attr(rawUrlFor(item.path))}">Open raw</a>
        </div>
        <div class="md">${renderMarkdown(data.text)}</div>`);
    } catch (e) { toast("Could not open finding note: " + e.message, "error"); }
  }

  async function openRawPath(path) {
    const key = "file:" + path;
    state.selectedKey = key; markSelected();
    try {
      const data = await api(fileUrlFor(path));
      if (state.selectedKey !== key) return;
      const body = data.binary
        ? `<div class="empty-state">Binary file (${fmtBytes(data.size)}). Use “Open raw” to download.</div>`
        : `<pre class="raw-text-view">${esc(data.text)}</pre>`;
      showViewer(`
        <div class="viewer-toolbar">
          <span class="viewer-path">${esc(data.path)}</span>
          <span class="viewer-sha">${fmtBytes(data.size)} · sha256 ${esc(String(data.sha256 || "").slice(0, 16))}…</span>
          <a class="btn btn-ghost btn-sm" target="_blank" rel="noopener" href="${attr(rawUrlFor(path))}">Open raw</a>
        </div>${body}`);
    } catch (e) { toast("Could not open file: " + e.message, "error"); }
  }


  // ---- reports: finding detail -------------------------------------------
  function renderFindingHtml(f) {
    const evPill = (e) => e.verified ? `<span class="pill pill-green">verified</span>` : `<span class="pill pill-amber">unverified</span>`;
    const evidence = (f.evidence || []).map(e => `
      <div class="evidence-card ${e.verified ? "verified" : "unverified"}">
        <div class="evidence-top">
          <span class="evidence-file">evidence#${esc(e.id)} · ${esc(e.file)}</span>
          ${evPill(e)}
          <button class="mini-btn" data-open-evidence="${attr(e.file)}" data-evidence-quote="${attr(e.quote)}">Open evidence</button>
        </div>
        <div class="evidence-quote">${esc(e.quote)}</div>
        <div class="hint mono">sha256 ${esc(String(e.sha256 || "").slice(0, 24))}… · ${esc(e.source || "file")} · ${fmtDate(e.created_at)}${e.reason ? ` · <span style="color:var(--amber)">${esc(e.reason)}</span>` : ""}</div>
      </div>`).join("") || `<div class="empty-state">No evidence bound yet. Bind a verbatim quote from an evidence file — the gate refuses confirmed/fixed without at least one verified quote.</div>`;
    const retests = (f.retests || []).map(r => `<div class="retest-item"><strong>${esc(r.verdict)}</strong> · ${fmtDate(r.created_at)}${r.note ? " — " + esc(r.note) : ""}</div>`).join("") || `<div class="empty-state">No retests recorded.</div>`;
    const statuses = ["candidate", "confirmed", "fixed", "false_positive", "duplicate", "ignored", "risk_accepted"];
    const statusOptions = statuses.map(s => `<option value="${s}" ${s === f.status ? "selected" : ""}>${s}</option>`).join("");
    const title = f.title || f.summary || f.id;
    return `
      <div class="finding-head">
        <div>
          <div class="eyebrow">VOUCH FINDING · ${esc(f.id)}</div>
          <h2 class="finding-title">${esc(title)}</h2>
          <div class="badge-row">${statusPill(f.status)}${sevPill(f.severity)}${proofPill(f.proof_strength)}${f.vuln_class ? `<span class="pill pill-cyan">${esc(f.vuln_class)}</span>` : ""}</div>
        </div>
        <div class="report-actions"><button class="btn btn-ghost btn-sm" data-finding-verify="${attr(f.id)}">Re-verify evidence</button></div>
      </div>
      <div class="info-grid">
        <div class="info-cell"><label>Target</label><span class="mono" style="font-size:11px">${esc(f.target || "—")}</span></div>
        <div class="info-cell"><label>Status</label><span>${esc(f.status || "—")}</span></div>
        <div class="info-cell"><label>Proof strength</label><span>${esc(f.proof_strength || "none")} (${f.verified_quotes || 0}/${f.evidence_count || 0} verified)</span></div>
        <div class="info-cell"><label>Updated</label><span>${fmtDate(f.updated_at || f.mtime || 0)}</span></div>
      </div>
      ${f.summary ? `<div class="section-label">Summary</div><div class="md">${renderMarkdown(f.summary)}</div>` : ""}
      ${f.impact ? `<div class="section-label">Impact</div><div class="md">${renderMarkdown(f.impact)}</div>` : ""}
      <div class="section-label">Evidence bindings (${(f.evidence || []).length})</div>
      ${evidence}
      <div class="section-label">Retests (${(f.retests || []).length})</div>
      ${retests}
      <div class="finding-controls">
        <div class="control-row">
          <label>Status</label>
          <select id="finding-status-select">${statusOptions}</select>
          <button class="btn btn-ghost btn-sm" data-finding-status-btn="${attr(f.id)}">Apply status</button>
        </div>
        <div class="control-row">
          <label>Retest</label>
          <select id="finding-retest-verdict"><option value="reproduced">reproduced</option><option value="fixed">fixed</option><option value="inconclusive">inconclusive</option></select>
          <input id="finding-retest-note" placeholder="note (optional)">
          <button class="btn btn-ghost btn-sm" data-finding-retest-btn="${attr(f.id)}">Record retest</button>
        </div>
        <div class="hint">Gate: <code>confirmed</code>, <code>fixed</code> and promoting retests are refused unless at least one bound quote verifies.</div>
      </div>`;
  }

  function openFinding(f) {
    state.selectedKey = "finding:" + f.id;
    showViewer(renderFindingHtml(f));
    markSelected();
  }

  function rerenderSelectedFinding() {
    if (!state.selectedKey || !state.selectedKey.startsWith("finding:") || !state.reports) return;
    const id = state.selectedKey.slice("finding:".length);
    const f = (state.reports.findings || []).find(x => x.id === id);
    if (f) { showViewer(renderFindingHtml(f)); markSelected(); }
  }

  async function verifyFinding(id, btn) {
    const old = btn ? btn.textContent : "";
    if (btn) { btn.disabled = true; btn.textContent = "Verifying…"; }
    try {
      const res = await callTool("finding.verify", { id });
      const d = (res && res.data && typeof res.data === "object") ? res.data : {};
      if (res && res.ok) {
        toast(`Verified: ${d.verified_count || 0}/${d.total || 0} evidence quotes match (proof: ${d.proof_strength || "verified"}).`, "ok");
      } else {
        const issues = Array.isArray(d.issues) && d.issues.length ? " — " + d.issues.join("; ") : "";
        const detail = (res && res.stderr && res.stderr.trim()) ? " — " + res.stderr.trim() : "";
        toast(`Not verified (${d.proof_strength || "unverified"}): ${d.verified_count || 0}/${d.total || 0} quotes match${issues}${detail}`, "error");
      }
    } catch (e) { toast("Verify failed: " + e.message, "error"); }
    finally { if (btn && btn.isConnected) { btn.disabled = false; btn.textContent = old; } }
    await refreshReports().catch(() => {});
    await refreshSummary().catch(() => {});
    rerenderSelectedFinding();
  }

  async function applyFindingStatus(id, btn) {
    const sel = $("#finding-status-select");
    const status = sel ? sel.value : "";
    if (!status) return;
    const old = btn.textContent; btn.disabled = true; btn.textContent = "Applying…";
    try {
      const res = await callTool("finding.status", { id, status });
      if (res && res.ok) toast(`${id} status set to ${status}.`, "ok");
      else toast(toolErrorText(res), "error");
    } catch (e) { toast(e.message, "error"); }
    finally { if (btn.isConnected) { btn.disabled = false; btn.textContent = old; } }
    await refreshReports().catch(() => {});
    await refreshSummary().catch(() => {});
    rerenderSelectedFinding();
  }

  async function recordRetest(id, btn) {
    const verdictSel = $("#finding-retest-verdict");
    const noteInput = $("#finding-retest-note");
    const verdict = verdictSel ? verdictSel.value : "inconclusive";
    const note = noteInput ? noteInput.value.trim() : "";
    const old = btn.textContent; btn.disabled = true; btn.textContent = "Recording…";
    try {
      const res = await callTool("finding.retest", { id, verdict, note });
      if (res && res.ok) toast(`Retest recorded: ${verdict}.`, "ok");
      else toast(toolErrorText(res), "error");
    } catch (e) { toast(e.message, "error"); }
    finally { if (btn.isConnected) { btn.disabled = false; btn.textContent = old; } }
    await refreshReports().catch(() => {});
    await refreshSummary().catch(() => {});
    rerenderSelectedFinding();
  }

  // ---- reports: evidence viewer ------------------------------------------
  function highlightQuote(text, quote) {
    if (!quote) return esc(text);
    let out = "", pos = 0;
    while (pos <= text.length) {
      const j = text.indexOf(quote, pos);
      if (j < 0) { out += esc(text.slice(pos)); break; }
      out += esc(text.slice(pos, j)) + "<mark>" + esc(text.slice(j, j + quote.length)) + "</mark>";
      pos = j + quote.length;
      if (!quote.length) break;
    }
    return out;
  }

  async function openEvidence(item, quote = "") {
    const key = "evidence:" + item.path;
    state.selectedKey = key; markSelected();
    try {
      const data = await api(fileUrlFor(item.path, quote));
      if (state.selectedKey !== key) return;
      const rawUrl = rawUrlFor(item.path);
      const toolbar = `<div class="viewer-toolbar">
          <span class="viewer-path">${esc(data.path)}</span>
          <span class="viewer-sha">${fmtBytes(data.size)} · sha256 ${esc(data.sha256 || "")}</span>
          <a class="btn btn-ghost btn-sm" target="_blank" rel="noopener" href="${attr(rawUrl)}">Open raw</a>
        </div>`;
      let body = "";
      const ext = String(data.suffix || "").replace(".", "").toLowerCase();
      if (["png", "jpg", "jpeg", "gif", "webp"].includes(ext)) {
        body = `<img class="img-preview" alt="${attr(data.name)}" src="${attr(rawUrl)}">`;
        if (quote && data.text) body += `<pre class="evidence-pre">${highlightQuote(data.text, quote)}</pre>`;
      } else if (data.binary) {
        body = `<div class="empty-state">Binary evidence file (${fmtBytes(data.size)}). Use “Open raw” to download.</div>`;
      } else {
        let notes = "";
        if (quote) {
          if (data.match && data.match.found) notes += `<div class="hint" style="color:var(--accent)">Bound quote found${data.match.normalized ? " (whitespace-normalized)" : ""}${data.decoded ? " in decoded body" : ""}.</div>`;
          else notes += `<div class="hint" style="color:var(--amber)">Bound quote not found in this preview${data.truncated ? " (file truncated)" : ""}.</div>`;
        }
        if (data.truncated) notes += `<div class="hint">Preview truncated at 512 KB.</div>`;
        body = notes + `<pre class="evidence-pre">${quote ? highlightQuote(data.text, quote) : esc(data.text)}</pre>`;
      }
      showViewer(toolbar + body);
      markSelected();
    } catch (e) { toast("Could not open evidence: " + e.message, "error"); }
  }

  // ---- control: open artifacts in Reports tab -----------------------------
  async function openArtifact(path) {
    switchTab("reports");
    await refreshReports().catch(() => {});
    if (path.startsWith("reports/")) {
      const r = (state.reports.reports || []).find(x => x.path === path);
      setReportSeg("reports");
      if (r) return openReport(r);
    } else if (path.startsWith("evidence/")) {
      const ev = (state.reports.evidence || []).find(x => x.path === path);
      setReportSeg("evidence");
      if (ev) return openEvidence(ev);
      return openEvidence({ path, name: path.split("/").pop() });
    } else if (path.startsWith("findings/")) {
      const md = (state.reports.findings_md || []).find(x => x.path === path);
      setReportSeg("findings");
      if (md) return openMdFinding(md);
    }
    return openRawPath(path);
  }


  // ---- workspace: summary rendering ---------------------------------------
  function renderSummary() {
    const s = state.summary;
    if (!s) {
      $("#init-banner").hidden = true;
      $("#kpi-row").innerHTML = `<div class="card kpi" style="grid-column:1/-1"><div class="kpi-label">Select or create a workspace to see coverage, findings, budgets, lessons and tools.</div></div>`;
      $("#asset-tbody").innerHTML = `<tr><td colspan="4"><div class="empty-state">No workspace selected.</div></td></tr>`;
      $("#coverage-label").textContent = "";
      $("#scope-box").hidden = true;
      $("#asset-values-list").innerHTML = "";
      $("#nodes-count").textContent = "0 nodes";
      $("#node-list").innerHTML = `<div class="empty-state">No workspace selected.</div>`;
      $("#todo-list").innerHTML = ``;
      $("#budget-list").innerHTML = ``;
      $("#lesson-list").innerHTML = ``;
      $("#lesson-counts").textContent = "";
      $("#prompt-stats").innerHTML = `<div class="empty-state">No workspace selected.</div>`;
      return;
    }
    $("#init-banner").hidden = !!s.initialized;
    renderKpi(s);
    renderAssets(s);
    renderNodes(s);
    renderTodos(s);
    renderBudgets(s);
    renderLessons(s);
    renderPromptStats(s);
    if (s.scope_markdown) { $("#scope-box").hidden = false; $("#scope-preview").textContent = String(s.scope_markdown).slice(0, 4000); }
    else { $("#scope-box").hidden = true; }
    populateBindSelects();
  }

  function renderKpi(s) {
    const cov = s.coverage || {};
    const pct = Number(cov.coverage_pct || 0);
    const findings = s.findings || [];
    const verifiedFindings = findings.filter(f => (f.proof_strength || "") === "verified").length;
    const verifiedQuotes = findings.reduce((n, f) => n + (Number(f.verified_quotes) || 0), 0);
    const todos = s.todos || [];
    const ready = todos.filter(t => t.status === "ready").length;
    const active = todos.filter(t => t.status === "active").length;
    const les = s.lessons || {};
    const mode = les.mode || "off";
    const color = pct >= 80 ? "var(--accent)" : pct >= 40 ? "var(--cyan)" : "var(--amber)";
    const ring = pct > 0 ? `conic-gradient(${color} ${(pct * 3.6).toFixed(1)}deg, #16263c 0)` : "#16263c";
    $("#kpi-row").innerHTML = `
      <div class="card kpi"><div class="kpi-ring" style="background:${ring}"><span>${pct}%</span></div><div><div class="kpi-value">${cov.tested || 0}/${cov.in_scope_total || 0}</div><div class="kpi-label">assets tested</div></div></div>
      <div class="card kpi"><div class="kpi-icon" style="color:var(--red)">⚑</div><div><div class="kpi-value">${findings.length}</div><div class="kpi-label">findings · ${verifiedFindings} with verified proof</div></div></div>
      <div class="card kpi"><div class="kpi-icon" style="color:var(--cyan)">▤</div><div><div class="kpi-value">${Number(s.evidence_count) || 0}</div><div class="kpi-label">evidence files · ${verifiedQuotes} verified quotes</div></div></div>
      <div class="card kpi"><div class="kpi-icon" style="color:var(--amber)">☰</div><div><div class="kpi-value">${ready}${active ? `<span style="font-size:11px;color:var(--muted)"> +${active} active</span>` : ""}</div><div class="kpi-label">ready todos · ${todos.length} total</div></div></div>
      <div class="card kpi"><div class="kpi-icon" style="color:var(--purple)">◈</div><div><div class="kpi-value" style="font-size:16px">${esc(mode)}</div><div class="kpi-label">lessons mode · ${Number(les.active) || 0} active</div></div></div>`;
  }

  function renderAssets(s) {
    const cov = s.coverage || {};
    const tested = new Set(cov.tested_assets || []);
    const assets = s.assets || [];
    $("#coverage-label").textContent = assets.length
      ? `${cov.tested || 0}/${cov.in_scope_total || 0} in-scope tested · ${cov.coverage_pct || 0}%`
      : (s.initialized ? "no assets registered yet" : "vouch not initialized");
    const tbody = $("#asset-tbody");
    if (!assets.length) {
      tbody.innerHTML = `<tr><td colspan="4"><div class="empty-state">${s.initialized ? "No assets yet — add an endpoint or import a list above to define the coverage denominator." : "Initialize vouch for this workspace, then add assets to define the coverage denominator."}</div></td></tr>`;
    } else {
      tbody.innerHTML = assets.map(a => {
        const scope = a.in_scope ? `<span class="pill pill-cyan">in scope</span>` : `<span class="pill pill-muted">out of scope</span>`;
        const st = !a.in_scope ? `<span class="pill pill-muted">—</span>` : tested.has(a.value) ? `<span class="pill pill-green">tested</span>` : `<span class="pill pill-amber">untested</span>`;
        return `<tr><td class="asset-val">${esc(a.value)}</td><td>${esc(a.kind)}</td><td>${scope}</td><td>${st}</td></tr>`;
      }).join("");
    }
    $("#asset-values-list").innerHTML = assets.slice(0, 600).map(a => `<option value="${attr(a.value)}"></option>`).join("");
  }

  function renderNodes(s) {
    const nodes = s.nodes || [];
    $("#nodes-count").textContent = `${nodes.length} node${nodes.length === 1 ? "" : "s"}`;
    const host = $("#node-list");
    if (!nodes.length) { host.innerHTML = `<div class="empty-state">No exploration nodes yet. Facts added in the toolbox unlock dependent todos.</div>`; return; }
    host.innerHTML = nodes.slice().reverse().map(n => `<div class="node-item"><span class="node-id ${attr(n.kind)}">${esc(n.id)}</span><span class="node-title">${esc(n.title)}</span><span class="node-status">${esc(n.kind)} · ${esc(n.status)}</span></div>`).join("");
  }

  function renderTodos(s) {
    const host = $("#todo-list");
    const todos = s.todos || [];
    if (!todos.length) { host.innerHTML = `<div class="empty-state">No todos yet. Add a step above — dependencies like <code>fact:FA1</code> or <code>finding:F-1</code> stay blocked until the prerequisite is satisfied, then “sync” unlocks them.</div>`; return; }
    const ST = { ready: ["READY", "pill-cyan"], active: ["ACTIVE", "pill-green"], blocked: ["BLOCKED", "pill-muted"], done: ["DONE", "pill-muted"], dropped: ["DROPPED", "pill-muted"] };
    host.innerHTML = todos.map(t => {
      const sm = ST[t.status] || [String(t.status || "?").toUpperCase(), "pill-muted"];
      let actions = "";
      if (t.status === "ready") actions = `<button class="mini-btn" data-todo-action="active" data-todo-id="${esc(t.id)}">Start</button>`;
      else if (t.status === "active") actions = `<button class="mini-btn" data-todo-action="done" data-todo-id="${esc(t.id)}">Done</button><button class="mini-btn" data-todo-action="dropped" data-todo-id="${esc(t.id)}">Drop</button>`;
      else if (t.status === "blocked") actions = `<span class="todo-dep">needs ${esc(t.after_dep)}</span>`;
      const dep = (t.status !== "blocked" && t.after_dep) ? `<span class="todo-dep">after ${esc(t.after_dep)}</span>` : "";
      return `<div class="todo-item ${esc(t.status)}"><span class="pill ${sm[1]}">${sm[0]}</span><span class="todo-title">#${esc(t.id)} ${esc(t.title)}</span>${dep}<span class="todo-actions">${actions}</span></div>`;
    }).join("");
  }

  function renderBudgets(s) {
    const host = $("#budget-list");
    const budgets = s.budgets || [];
    if (!budgets.length) { host.innerHTML = `<div class="empty-state">No budgets yet. Set token/turn limits per run so agents move to wrap-up before exhausting context.</div>`; return; }
    host.innerHTML = budgets.map(b => {
      const tp = b.limit_tokens > 0 ? Math.min(100, (b.used_tokens / b.limit_tokens) * 100) : 0;
      const np = b.limit_turns > 0 ? Math.min(100, (b.used_turns / b.limit_turns) * 100) : 0;
      const pct = Math.max(tp, np);
      const stCls = b.state === "exceeded" ? "pill-red" : b.state === "wrap_up" ? "pill-amber" : "pill-green";
      return `<div class="budget-row ${esc(b.state || "ok")}">
        <div class="budget-top"><span class="budget-name">${esc(b.name)}</span><span style="display:flex;gap:6px;align-items:center"><span class="pill ${stCls}">${esc(b.state || "ok")}</span><button class="mini-btn" data-budget-spend="${attr(b.name)}">+ spend</button></span></div>
        <div class="budget-bar"><div style="width:${Math.max(pct > 0 ? 3 : 0, pct).toFixed(0)}%"></div></div>
        <div class="budget-meta">${b.used_tokens}/${b.limit_tokens} tok · ${b.used_turns}/${b.limit_turns} turns · reserve ${b.reserve_pct}%${b.state !== "ok" && b.message ? " · " + esc(b.message) : ""}</div>
      </div>`;
    }).join("");
  }

  function renderLessons(s) {
    const les = s.lessons || {};
    const mode = les.mode || "off";
    state.lessonMode = mode;
    $$("#lesson-mode-seg .seg-btn").forEach(b => b.classList.toggle("active", b.dataset.lessonMode === mode));
    $("#lesson-counts").textContent = `active ${les.active || 0} · candidate ${les.candidate || 0} · retired ${les.retired || 0}`;
    const items = s.lesson_items || [];
    const host = $("#lesson-list");
    if (!items.length) { host.innerHTML = `<div class="empty-state">No active lessons. Close findings into a disposition (confirmed, fixed, false_positive, duplicate) then “sync” to extract evidence-gated lessons.</div>`; return; }
    host.innerHTML = items.map(l => `<div class="lesson-item">
      <div class="lesson-tags"><span class="pill pill-cyan">${esc(l.kind)}</span><span class="pill pill-muted">${esc(l.category)}</span><span class="pill pill-muted">scope: ${esc(l.scope)}</span><span class="pill pill-purple">support ${esc(l.support)}</span></div>
      <div class="lesson-cue">${esc(l.cue)}</div>
      <div class="lesson-action">${esc(l.action)}</div>
    </div>`).join("");
  }

  function renderPromptStats(s) {
    const host = $("#prompt-stats");
    const p = s.prompt || {};
    if (!p.calls) { host.innerHTML = `<div class="empty-state">No prompt telemetry yet. Agents log context composition with <code>vouch prompt log</code> — calls, stable/dynamic byte split and cache reads show up here.</div>`; return; }
    const cache = p.cache_read_ratio == null ? "—" : String(p.cache_read_ratio);
    let html = `<div class="ps-grid">
      <div class="ps-cell"><span>${esc(p.calls)}</span><label>calls</label></div>
      <div class="ps-cell"><span>${fmtBytes(p.total_bytes || 0)}</span><label>total bytes</label></div>
      <div class="ps-cell"><span>${esc(p.stable_share_pct || 0)}%</span><label>stable prefix</label></div>
      <div class="ps-cell"><span>${esc(p.dynamic_share_pct || 0)}%</span><label>dynamic</label></div>
      <div class="ps-cell"><span>${Math.round(Number(p.avg_bytes_per_call) || 0)} B</span><label>avg / call</label></div>
      <div class="ps-cell"><span>${esc(cache)}</span><label>cache read ratio</label></div>
    </div>`;
    const entries = Object.entries(p.by_lane || {});
    if (entries.length) {
      const max = Math.max(...entries.map(([, v]) => Number(v.total_bytes) || 0), 1);
      html += `<div class="ps-lanes">` + entries.map(([name, v]) => `<div class="ps-lane"><span class="ps-lane-name">${esc(name)}</span><div class="ps-lane-bar"><div style="width:${Math.max(4, Math.round(((Number(v.total_bytes) || 0) / max) * 100))}%"></div></div><span>${esc(v.calls)} calls · ${fmtBytes(v.total_bytes || 0)} · ${esc(v.stable_share_pct || 0)}% stable</span></div>`).join("") + `</div>`;
    }
    host.innerHTML = html;
  }

  function setSelectOptions(sel, options, placeholder) {
    if (!sel) return;
    const prev = sel.value;
    sel.innerHTML = (placeholder !== undefined ? `<option value="">${esc(placeholder)}</option>` : "") + options.map(o => `<option value="${attr(o.value)}">${esc(o.label)}</option>`).join("");
    if (prev && options.some(o => o.value === prev)) sel.value = prev;
  }

  function populateBindSelects() {
    const s = state.summary;
    const findings = (s && s.findings) || [];
    const nodes = (s && s.nodes) || [];
    const evidence = (state.reports && state.reports.evidence) || [];
    setSelectOptions($("#tool-bind-finding"), findings.map(f => ({ value: f.id, label: `${f.id} — ${(f.title || f.summary || f.vuln_class || "finding").slice(0, 60)}` })), findings.length ? undefined : "no findings yet");
    setSelectOptions($("#tool-bind-file"), evidence.map(e => ({ value: e.path, label: e.path })), evidence.length ? undefined : "no evidence files yet");
    const deps = [];
    for (const n of nodes) if (n.kind === "fact") deps.push({ value: "fact:" + n.id, label: `fact ${n.id}: ${n.title}` });
    for (const f of findings) deps.push({ value: "finding:" + f.id, label: `finding ${f.id}: ${(f.title || f.summary || f.vuln_class || "").slice(0, 50)}` });
    setSelectOptions($("#todo-after"), deps, "no dependency");
  }

  // ---- toolbox helpers ----------------------------------------------------
  async function callTool(tool, args) {
    return api("/api/tool", { method: "POST", body: { workspace: state.workspace, tool, args: args || {} } });
  }
  async function safeTool(tool, args) {
    try { return await callTool(tool, args); }
    catch (e) { toast(e.message || String(e), "error"); return null; }
  }
  function toolErrorText(res) {
    if (!res) return "command failed";
    const stderr = String(res.stderr || "").trim();
    if (stderr) return stderr;
    if (typeof res.data === "string" && res.data.trim()) return res.data.trim();
    if (res.data && typeof res.data === "object" && res.data.error) return String(res.data.error);
    return `vouch exited with code ${res.code}`;
  }
  function showToolResult(res, customText) {
    const el = $("#tool-result");
    let text = customText || "";
    if (!text) {
      if (res && res.ok) {
        const d = res.data;
        if (d && typeof d === "object" && typeof d.wrapped === "string") {
          text = `[boundary.exec] exit_code=${d.return_code} · saved ${d.rel_dir}\n\n${d.wrapped}`;
        } else {
          text = typeof d === "string" ? d : JSON.stringify(d, null, 2);
        }
      } else {
        const d = res && res.data;
        text = toolErrorText(res);
        if (typeof d === "string" && d.trim()) text += "\n" + d.trim();
        else if (d && typeof d === "object") text += "\n" + JSON.stringify(d, null, 2);
      }
    }
    if (text.length > 6000) text = text.slice(0, 6000) + "\n… [output truncated in dashboard; full data is saved in the workspace]";
    el.textContent = text || "(no output)";
    el.className = "tool-result " + (res && res.ok ? "ok" : "error");
    el.hidden = false;
    el.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }

  // ---- workspace actions: init, assets ------------------------------------
  async function initWorkspace(btn) {
    const old = btn ? btn.textContent : ""; if (btn) { btn.disabled = true; btn.textContent = "Initializing…"; }
    try {
      const res = await callTool("init", {});
      if (res && res.ok) { toast("Workspace initialized with vouch.", "ok"); await refreshSummary(); await refreshAll(); }
      else toast(toolErrorText(res), "error");
    } catch (e) { toast(e.message, "error"); }
    finally { if (btn && btn.isConnected) { btn.disabled = false; btn.textContent = old; } }
  }

  async function addAsset() {
    const input = $("#asset-value");
    const value = input.value.trim();
    if (!value) { toast("Enter an asset value first.", "warn"); return; }
    const res = await safeTool("asset.add", { value, kind: $("#asset-kind").value });
    if (!res) return;
    if (res.ok) { input.value = ""; toast("Asset added.", "ok"); await refreshSummary(); }
    else toast(toolErrorText(res), "error");
  }

  async function importAssets() {
    const text = $("#asset-import-text").value;
    if (!text.trim()) { toast("Paste one asset per line first.", "warn"); return; }
    const btn = $("#btn-asset-import"); const old = btn.textContent; btn.disabled = true; btn.textContent = "Importing…";
    try {
      const res = await callTool("asset.import", { text, kind: $("#asset-kind").value });
      if (res && res.ok) {
        const d = res.data || {};
        toast(`Assets imported: ${d.processed || 0} processed, ${d.skipped || 0} skipped.`, "ok");
        $("#asset-import-text").value = ""; $("#asset-import-box").hidden = true;
        await refreshSummary();
      } else toast(toolErrorText(res), "error");
    } catch (e) { toast(e.message, "error"); }
    finally { btn.disabled = false; btn.textContent = old; }
  }

  // ---- workspace actions: toolbox -----------------------------------------
  async function toolAddFinding() {
    const id = $("#tool-finding-id").value.trim();
    if (!id) { showToolResult({ ok: false, stderr: "Finding id is required (e.g. F-1)." }); return; }
    const btn = $("#btn-tool-finding"); btn.disabled = true;
    try {
      const res = await callTool("finding.add", {
        id, class: $("#tool-finding-class").value.trim(), severity: $("#tool-finding-severity").value,
        target: $("#tool-finding-target").value.trim(), summary: $("#tool-finding-summary").value.trim(),
      });
      showToolResult(res);
      if (res && res.ok) {
        toast(`Finding ${id} added as candidate.`, "ok");
        $("#tool-finding-id").value = ""; $("#tool-finding-class").value = ""; $("#tool-finding-target").value = ""; $("#tool-finding-summary").value = "";
        await refreshSummary(); await refreshReports();
        const sel = $("#tool-bind-finding"); if (sel && Array.from(sel.options).some(o => o.value === id)) sel.value = id;
      } else if (res) toast(toolErrorText(res), "error");
    } catch (e) { showToolResult({ ok: false, stderr: e.message }); }
    finally { btn.disabled = false; }
  }

  async function toolBind() {
    const id = $("#tool-bind-finding").value, file = $("#tool-bind-file").value, quote = $("#tool-bind-quote").value;
    if (!id || !file || !quote.trim()) { showToolResult({ ok: false, stderr: "Finding, evidence file and verbatim quote are required." }); return; }
    const btn = $("#btn-tool-bind"); btn.disabled = true; btn.textContent = "Binding…";
    try {
      const res = await callTool("finding.bind", { id, file, quote, source: "dashboard" });
      if (res && res.ok && res.data && res.data.ok === false) {
        showToolResult(res, `Quote was NOT found in ${file} — evidence row saved as UNVERIFIED.\nreason: ${res.data.reason || "quote not found"}\nsha256: ${res.data.sha256 || ""}`);
        toast("Evidence bound but the quote was not found — not verified.", "warn");
      } else if (res && res.ok) {
        showToolResult(res);
        toast("Evidence bound and quote verified.", "ok");
        $("#tool-bind-quote").value = "";
      } else if (res) { showToolResult(res); toast(toolErrorText(res), "error"); }
    } catch (e) { showToolResult({ ok: false, stderr: e.message }); }
    finally { btn.disabled = false; btn.textContent = "Bind & verify"; }
    await refreshSummary().catch(() => {});
    await refreshReports().catch(() => {});
    rerenderSelectedFinding();
  }

  async function toolVerify() {
    const id = $("#tool-bind-finding").value;
    if (!id) { toast("Select a finding to verify.", "warn"); return; }
    const btn = $("#btn-tool-verify"); btn.disabled = true;
    try {
      const res = await callTool("finding.verify", { id });
      showToolResult(res);
      if (res && res.ok) toast(`${id} verified.`, "ok");
      else {
        const d = (res && res.data && typeof res.data === "object") ? res.data : {};
        toast(`Verify: ${d.verified_count || 0}/${d.total || 0} quotes match (${d.proof_strength || "unverified"}).`, "warn");
      }
    } catch (e) { showToolResult({ ok: false, stderr: e.message }); }
    finally { btn.disabled = false; }
    await refreshSummary().catch(() => {});
    await refreshReports().catch(() => {});
    rerenderSelectedFinding();
  }

  async function toolAddFact() {
    const title = $("#tool-fact-title").value.trim();
    if (!title) { toast("Enter the fact text first.", "warn"); return; }
    const btn = $("#btn-tool-fact"); btn.disabled = true;
    try {
      const res = await callTool("node.add", { kind: "fact", title, asset: $("#tool-fact-asset").value.trim() });
      showToolResult(res);
      if (res && res.ok) {
        const unlocked = (res.data && Array.isArray(res.data.todos_unlocked)) ? res.data.todos_unlocked.length : 0;
        toast(unlocked ? `Fact recorded — unlocked ${unlocked} todo${unlocked === 1 ? "" : "s"}.` : "Fact recorded.", "ok");
        $("#tool-fact-title").value = "";
        await refreshSummary();
      } else if (res) toast(toolErrorText(res), "error");
    } catch (e) { showToolResult({ ok: false, stderr: e.message }); }
    finally { btn.disabled = false; }
  }

  async function toolRunCommand() {
    const command = $("#tool-cmd").value.trim();
    if (!command) { toast("Enter a command to run.", "warn"); return; }
    const btn = $("#btn-tool-cmd"); const old = btn.textContent; btn.disabled = true; btn.textContent = "Running…";
    try {
      const res = await callTool("boundary.exec", { source: $("#tool-cmd-source").value.trim() || "dashboard", command, timeout: 300 });
      showToolResult(res);
      if (res && res.ok) toast("Command output captured as framed evidence.", "ok");
      else if (res) toast("Command captured with issues — see result.", "warn");
    } catch (e) { showToolResult({ ok: false, stderr: e.message }); }
    finally { btn.disabled = false; btn.textContent = old; }
    await refreshSummary().catch(() => {});
    await refreshReports().catch(() => {});
  }

  // ---- workspace actions: todos -------------------------------------------
  async function addTodo() {
    const title = $("#todo-title").value.trim();
    if (!title) { toast("Enter a todo title.", "warn"); return; }
    const after = $("#todo-after").value;
    const res = await safeTool("todo.add", { title, after });
    if (!res) return;
    if (res.ok) { $("#todo-title").value = ""; toast("Todo added.", "ok"); await refreshSummary(); }
    else toast(toolErrorText(res), "error");
  }
  async function setTodoStatus(id, status) {
    const res = await safeTool("todo.status", { id: Number(id), status });
    if (!res) return;
    if (res.ok) { await refreshSummary(); }
    else toast(toolErrorText(res), "error");
  }
  async function syncTodos() {
    const res = await safeTool("todo.sync", {});
    if (!res) return;
    if (res.ok) { const n = (res.data && res.data.count) || 0; toast(n ? `Unlocked ${n} todo${n === 1 ? "" : "s"}.` : "No blocked todos are ready to unlock yet.", n ? "ok" : "warn"); await refreshSummary(); }
    else toast(toolErrorText(res), "error");
  }

  // ---- workspace actions: budgets + lessons --------------------------------
  async function addBudget() {
    const name = $("#budget-name").value.trim();
    if (!name) { toast("Enter a budget name (e.g. run, recon).", "warn"); return; }
    const tokens = parseInt($("#budget-tokens").value || "0", 10) || 0;
    const turns = parseInt($("#budget-turns").value || "0", 10) || 0;
    if (tokens <= 0 && turns <= 0) { toast("Set a token and/or turn limit.", "warn"); return; }
    const res = await safeTool("budget.set", { name, tokens, turns });
    if (!res) return;
    if (res.ok) { $("#budget-name").value = ""; $("#budget-tokens").value = ""; $("#budget-turns").value = ""; toast(`Budget ${name} set.`, "ok"); await refreshSummary(); }
    else toast(toolErrorText(res), "error");
  }
  function openSpendModal(name) {
    openModal("Record spend — " + name,
      `<label class="field"><span>Budget</span><input value="${attr(name)}" disabled></label>
       <div class="form-grid2">
         <label class="field"><span>Tokens</span><input id="spend-tokens" type="number" min="0" value="1000"></label>
         <label class="field"><span>Turns</span><input id="spend-turns" type="number" min="0" value="0"></label>
       </div>
       <p class="fine">Spend is added to the budget; when usage reaches the wrap-up reserve the state flips to <code>wrap_up</code> and at 100% to <code>exceeded</code>.</p>`,
      [{ label: "Cancel", cls: "btn-ghost", onClick: () => closeModal() },
       { label: "Add spend", cls: "btn-primary", onClick: async (btn) => {
          const tokens = parseInt($("#spend-tokens").value || "0", 10) || 0;
          const turns = parseInt($("#spend-turns").value || "0", 10) || 0;
          if (!tokens && !turns) { toast("Enter tokens and/or turns.", "warn"); return; }
          btn.disabled = true;
          const res = await safeTool("budget.spend", { name, tokens, turns });
          btn.disabled = false;
          if (res && res.ok) {
            const st = (res.data && res.data.state) || "ok";
            closeModal(); toast(`Budget ${name}: ${st}.`, st === "ok" ? "ok" : "warn");
            await refreshSummary();
          } else if (res) toast(toolErrorText(res), "error");
       } }]);
  }
  async function setLessonMode(mode) {
    const res = await safeTool("lesson.mode", { mode });
    if (!res) return;
    if (res.ok) { toast(`Lesson mode: ${mode}.`, "ok"); await refreshSummary(); }
    else toast(toolErrorText(res), "error");
  }
  async function syncLessons() {
    const res = await safeTool("lesson.sync", {});
    if (!res) return;
    if (res.ok) {
      const d = res.data || {};
      toast(`Lessons synced: +${d.lessons_added || 0} lessons, +${d.evidence_added || 0} evidence, ${(d.evidence_withdrawn || []).length} withdrawn, ${d.expected_sources || 0} closed sources.`, "ok");
      await refreshSummary();
    } else toast(toolErrorText(res), "error");
  }


  // ---- modals: draft report / new workspace / add path ---------------------
  async function openDraftModal() {
    if (!state.workspace) { toast("Select a workspace first.", "warn"); return; }
    try {
      const draft = await api("/api/report/draft", { method: "POST", body: { workspace: state.workspace } });
      openModal("Draft report from vouch",
        `<label class="field"><span>File name</span><input id="draft-filename" value="${attr(draft.filename)}"></label>
         <label class="field"><span>Markdown — edit before saving</span><textarea id="draft-markdown" class="draft-area" spellcheck="false">${esc(draft.markdown)}</textarea></label>
         <p class="fine">Generated from the vouch ledger (coverage, findings, bound evidence, assets). Review and add narrative before submission.</p>`,
        [{ label: "Copy markdown", cls: "btn-ghost", onClick: async () => { await copyText($("#draft-markdown").value); toast("Draft copied.", "ok"); } },
         { label: "Cancel", cls: "btn-ghost", onClick: () => closeModal() },
         { label: "Save to reports/", cls: "btn-primary", onClick: async (btn) => {
            btn.disabled = true; btn.textContent = "Saving…";
            try {
              const res = await api("/api/report/save", { method: "POST", body: { workspace: state.workspace, filename: $("#draft-filename").value, markdown: $("#draft-markdown").value } });
              closeModal(); toast(`Saved ${res.path}.`, "ok");
              await refreshReports(); await refreshSummary().catch(() => {});
              const item = (state.reports.reports || []).find(r => r.path === res.path);
              if (item) { setReportSeg("reports"); openReport(item); }
            } catch (e) { toast("Save failed: " + e.message, "error"); btn.disabled = false; btn.textContent = "Save to reports/"; }
         } }]);
    } catch (e) { toast("Draft failed: " + e.message, "error"); }
  }

  function openNewWorkspaceModal() {
    const root = programsRoot();
    openModal("New bug bounty program",
      `<label class="field"><span>Name (folder created inside ${esc(root)})</span><input id="new-ws-name" placeholder="acme-vdp" autocomplete="off"></label>
       <label class="field"><span>Scope template</span><select id="new-ws-scope"><option value="engagement">engagement — scope.md</option><option value="site">site — scope-site.md</option></select></label>
       <p class="fine">Runs <code>new-engagement.ps1 -Root "${esc(root)}"</code>: copies the template (notes.md, scope.md, findings/, reports/, evidence/) into the programs folder and initializes the vouch ledger. Every file of the program lives in that folder.</p>`,
      [{ label: "Cancel", cls: "btn-ghost", onClick: () => closeModal() },
       { label: "Create program", cls: "btn-primary", onClick: async (btn) => {
          const name = ($("#new-ws-name").value || "").trim();
          if (!name) { toast("Enter a program name.", "warn"); return; }
          btn.disabled = true; btn.textContent = "Creating…";
          try {
            const res = await api("/api/workspace/create", { method: "POST", body: { name, scope: $("#new-ws-scope").value } });
            const ws = res.workspace; closeModal(); toast(`Program ${ws.name} created in ${root}.`, "ok");
            closeChooser();
            await loadWorkspaces(ws.path);
          } catch (e) { toast("Create failed: " + e.message, "error"); btn.disabled = false; btn.textContent = "Create program"; }
       } }]);
  }

  function openAddPathModal() {
    openModal("Add program by path",
      `<label class="field"><span>Absolute folder path</span><input id="add-ws-path" placeholder="C:\\\\Users\\\\you\\\\Desktop\\\\bug bounty programes\\\\my-program" autocomplete="off"></label>
       <p class="fine">Any folder on this machine can be opened read/write by the local dashboard, including folders outside the default bug bounty programs directory.</p>`,
      [{ label: "Cancel", cls: "btn-ghost", onClick: () => closeModal() },
       { label: "Add & open", cls: "btn-primary", onClick: async (btn) => {
          const path = ($("#add-ws-path").value || "").trim();
          if (!path) { toast("Enter a folder path.", "warn"); return; }
          btn.disabled = true; btn.textContent = "Checking…";
          try {
            const summary = await api(`/api/summary?workspace=${encodeURIComponent(path)}`);
            const extras = loadExtras().filter(w => !samePath(w.path, summary.workspace));
            extras.push({ name: summary.name, path: summary.workspace, initialized: !!summary.initialized, location: "external" });
            localStorage.setItem("vouch.extraWorkspaces", JSON.stringify(extras));
            closeModal(); toast(`Added ${summary.name}.`, "ok");
            closeChooser();
            await loadWorkspaces(summary.workspace);
          } catch (e) { toast("Not a usable workspace: " + e.message, "error"); btn.disabled = false; btn.textContent = "Add & open"; }
       } }]);
  }

  // ---- toolbox tab ---------------------------------------------------------
  function setToolTab(tool) {
    state.toolTab = tool;
    $$("#tool-seg .seg-btn").forEach(b => b.classList.toggle("active", b.dataset.tool === tool));
    $$(".tool-pane").forEach(p => { p.hidden = p.dataset.tool !== tool; });
  }

  // ---- pipeline + knowledge ------------------------------------------------
  const PIPELINE_PILL = { completed: "pill-green", completed_with_gaps: "pill-amber", paused: "pill-amber", awaiting_human: "pill-purple", running: "pill-cyan", stopped: "pill-red", failed: "pill-red", not_started: "pill-muted" };
  function pipelinePill(status) {
    return `<span class="pill ${PIPELINE_PILL[status] || "pill-muted"}">${esc(status || "?")}</span>`;
  }
  function trustPill(trust) {
    if (trust === "observed" || trust === "human_confirmed") return "pill-green";
    if (trust === "derived") return "pill-cyan";
    if (trust === "inferred") return "pill-amber";
    return "pill-muted";
  }
  function shortId(id, n = 12) {
    const s = String(id || "");
    return s.length > n ? s.slice(0, n) + "…" : s;
  }
  function artifactSummaryText(a) {
    const pl = (a && a.payload) || {};
    const val = pl.value || pl.target || pl.summary || pl.title || pl.class || pl.cve ||
      pl.vulnerability_id || pl.unit_key || (pl.tool ? `${pl.tool}` : "") ||
      (pl.stage_id ? `${pl.stage_id}:${pl.status || ""}` : "");
    const txt = (typeof val === "string" && val) ? val : (a && a.dedupe_key) || "";
    return txt.length > 110 ? txt.slice(0, 107) + "…" : txt;
  }

  async function refreshPipeline() {
    if (!state.workspace) { state.pipeline = null; renderPipeline(); return; }
    const requested = state.workspace;
    const data = await api(`/api/pipeline?${wsParam()}`);
    if (state.workspace !== requested) return;
    state.pipeline = data;
    renderPipeline();
  }

  function renderPipeline() {
    const badge = $("#badge-pipeline");
    const p = state.pipeline;
    updateHostHint();
    const setHtml = (sel, html) => { const el = $(sel); if (el) el.innerHTML = html; };
    const setText = (sel, txt) => { const el = $(sel); if (el) el.textContent = txt; };
    if (!p) {
      if (badge) { badge.textContent = "–"; badge.title = "Pipeline status"; }
      $("#pipeline-banner").hidden = true;
      setHtml("#pipeline-program-info", `<div class="pipeline-empty">Select or create a workspace to view its isolated pipeline program.</div>`);
      setHtml("#pipeline-stages", `<div class="pipeline-empty">No workspace selected.</div>`);
      setHtml("#pipeline-modules", "");
      setHtml("#pipeline-runs", `<div class="pipeline-empty">No workspace selected.</div>`);
      setHtml("#pipeline-pending", `<div class="pipeline-empty">No workspace selected.</div>`);
      setHtml("#pipeline-artifact-tbody", `<tr><td colspan="5"><div class="empty-state">No workspace selected.</div></td></tr>`);
      setHtml("#pipeline-release-list", `<div class="pipeline-empty">No workspace selected.</div>`);
      setHtml("#knowledge-cards", `<div class="pipeline-empty">No workspace selected.</div>`);
      setText("#pipeline-program-hint", "—");
      setText("#pipeline-def-hint", "—");
      setText("#pipeline-runs-hint", "—");
      setText("#pipeline-pending-hint", "—");
      setText("#pipeline-artifacts-hint", "—");
      setText("#knowledge-hint", "—");
      return;
    }
    const pending = p.pending_decisions || [];
    if (badge) {
      badge.textContent = pending.length ? String(pending.length) : String((p.runs || []).length);
      badge.title = pending.length ? `${pending.length} pending human decision(s)` : `${(p.runs || []).length} pipeline run(s)`;
    }
    const program = p.program;
    const banner = $("#pipeline-banner");
    if (banner) {
      banner.hidden = !!program;
      const hint = $("#pipeline-banner-hint");
      if (hint) {
        hint.textContent = p.scope_present
          ? "Pin the program identity + scope snapshot to start the default bb-methodology pipeline (OSINT → JS grab → JS analyze → Intel → DAST → Pentest → Triage)."
          : "scope.md is missing — record authorization/scope in scope.md first, then initialize the pipeline program.";
      }
    }
    const form = $("#pipeline-init-form");
    if (form) form.hidden = !!program;
    const nameInput = $("#pipeline-init-name");
    if (nameInput && !nameInput.value) nameInput.value = (state.summary && state.summary.name) || "";
    const templates = p.templates || [];
    const templateOptions = templates.map(t => `<option value="${attr(t.id)}">${esc(t.title || t.id)} · v${esc(t.version || "?")} · ${Number(t.stage_count) || (t.stages || []).length} stages${t.builtin ? " (built-in)" : " (workspace)"}</option>`).join("");
    const initTplSel = $("#pipeline-init-template");
    if (initTplSel) {
      const prevTpl = initTplSel.value;
      initTplSel.innerHTML = `<option value="">default (installed)</option>` + templateOptions;
      initTplSel.value = templates.some(t => t.id === prevTpl) ? prevTpl : "";
    }
    const tplSel = $("#pipeline-template-select");
    if (tplSel) {
      const prevTpl = tplSel.value || ((p.pipeline && p.pipeline.id) || "");
      tplSel.innerHTML = templateOptions || `<option value="">no templates available</option>`;
      if (templates.some(t => t.id === prevTpl)) tplSel.value = prevTpl;
      else if (templates.length) tplSel.value = templates[0].id;
    }
    setText("#pipeline-program-hint", p.definition_error
      ? "definition error"
      : (p.initialized ? (p.scope_drift ? "scope drift — refresh scope" : "workspace ready") : "not initialized"));

    const cells = [];
    if (program) {
      cells.push({ label: "Program id", value: program.program_id });
      cells.push({ label: "Name", value: program.name || "—" });
      cells.push({ label: "Scope snapshot", value: shortId(program.scope_snapshot, 22) });
      cells.push({ label: "Scope drift", value: p.scope_drift ? "DRIFT — refresh scope" : (p.scope_present ? "in sync" : "scope.md missing"),
        warn: !!p.scope_drift || !p.scope_present });
    } else {
      cells.push({ label: "Program id", value: "not initialized", warn: true });
      cells.push({ label: "Scope snapshot", value: p.scope_present ? shortId(p.scope_snapshot, 22) : "scope.md missing", warn: !p.scope_present });
      cells.push({ label: "Scope drift", value: "—" });
      cells.push({ label: "Initialize", value: "pin program + scope" });
    }
    const counts = p.artifact_counts || {};
    const totalArts = Object.values(counts).reduce((a, b) => a + (Number(b) || 0), 0);
    cells.push({ label: "Pipeline", value: p.pipeline ? `${p.pipeline.id || "?"} v${p.pipeline.version || "1"} · ${(p.pipeline.stages || []).length} stages` : "—" });
    cells.push({ label: "Runs / releases", value: `${(p.runs || []).length} / ${(p.releases || []).length}` });
    cells.push({ label: "Artifacts", value: String(totalArts) });
    cells.push({ label: "Knowledge cards", value: `${((p.knowledge || {}).counts || {}).active || 0} active / ${(((p.knowledge || {}).cards) || []).length} total` });
    setHtml("#pipeline-program-info", cells.map(c => `<div class="kv-cell ${c.warn ? "warn" : ""}"><span>${esc(c.value)}</span><label>${esc(c.label)}</label></div>`).join(""));

    // stages + module registry
    const defStages = (p.pipeline && p.pipeline.stages) || [];
    setText("#pipeline-def-hint", p.definition_error ? "invalid definition" : `${defStages.length} stage(s) · ${(p.stage_modules || []).length} modules`);
    if (p.definition_error) {
      setHtml("#pipeline-stages", `<div class="pipeline-empty">Definition error: ${esc(p.definition_error)}</div>`);
    } else if (!defStages.length) {
      setHtml("#pipeline-stages", `<div class="pipeline-empty">No stages in pipeline definition.</div>`);
    } else {
      setHtml("#pipeline-stages", defStages.map((st, idx) => {
        const mod = (p.stage_modules || []).find(m => m.id === st.module);
        const wires = Object.entries(st.inputs || {}).map(([port, raw]) => {
          const arr = Array.isArray(raw) ? raw : (raw ? [raw] : []);
          return `${port} ← ${arr.map(w => `${w.from}.${w.port}`).join(", ") || "—"}`;
        }).join(" · ") || "no wired inputs (scope-driven)";
        const outs = mod ? (mod.outputs || []).map(o => o.port).join(", ") : "";
        const meth = (mod && mod.methodology) || {};
        const skills = (meth.skills || []).join(", ");
        const methLine = meth.phase || skills
          ? `<div class="pipeline-stage-wire">methodology: ${esc(meth.phase || "—")}${skills ? ` · skills: ${esc(skills)}` : ""}${meth.contexts && meth.contexts.length ? ` · contexts: ${esc(meth.contexts.join(", "))}` : ""}</div>`
          : "";
        const stModel = (st.config && st.config.model) || "";
        return `<div class="pipeline-stage-row">
          <div class="pipeline-stage-head"><span class="pill pill-cyan">${idx + 1}</span><span class="pipeline-stage-name">${esc(st.id)}</span><span class="pill pill-muted">${esc(st.module)}@${esc(st.version || (mod && mod.version) || "?")}</span>${mod && mod.adapter ? `<span class="pill pill-muted">${esc(mod.adapter)}</span>` : ""}${mod && mod.unit_source ? `<span class="pill pill-muted">units: ${esc(mod.unit_source)}</span>` : ""}${stModel ? `<span class="pill pill-green" title="stage model">model: ${esc(stModel)}</span>` : ""}</div>
          <div class="pipeline-stage-wire">inputs: ${esc(wires)}${outs ? ` · outputs: ${esc(outs)}` : ""}</div>
          ${methLine}
        </div>`;
      }).join(""));
    }
    const mods = p.stage_modules || [];
    setHtml("#pipeline-modules", mods.map(m => {
      const b = m.budget || {};
      const ins = (m.inputs || []).map(i => `${i.port}[${(i.accepts || []).join("|")}]${i.required === false ? "?" : ""}`).join(", ") || "none";
      const outs = (m.outputs || []).map(o => o.port).join(", ") || "none";
      const mm = m.methodology || {};
      const mSkills = (mm.skills || []).join(", ");
      const metaLine = mm.phase ? `<br>methodology: ${esc(mm.phase)}${mSkills ? ` · skills: ${esc(mSkills)}` : ""}` : "";
      return `<div class="pipeline-module"><div class="pipeline-module-head"><span class="pipeline-module-name mono">${esc(m.id)}@${esc(m.version)}</span><span class="hint">${esc(m.title || "")}</span></div><div class="pipeline-module-meta">adapter ${esc(m.adapter || "?")} · units ${esc(m.unit_source || "?")} · ${esc(m.category || "stage")} · ai ${esc(m.ai_plane || "none")} · budget ${esc(b.tokens || 0)} tok / ${esc(b.calls || 0)} calls / ${esc(b.wall_seconds || 0)}s<br>in: ${esc(ins)} → out: ${esc(outs)}${metaLine}</div></div>`;
    }).join(""));

    // pending human decisions
    setText("#pipeline-pending-hint", pending.length ? `${pending.length} pending` : "none pending");
    if (!pending.length) {
      setHtml("#pipeline-pending", `<div class="pipeline-empty">No pending human promotion decisions. Human-gated artifacts appear here when a stage finishes its units.</div>`);
    } else {
      setHtml("#pipeline-pending", pending.map(d => `<div class="pipeline-pending-item">
        <div><div><span class="pill pill-purple">awaiting human</span> <button class="mini-btn" data-pipeline-artifact-show="${attr(d.artifact_id)}">${esc(d.artifact_id)}</button> <span class="hint">stage ${esc(d.stage)} · run ${esc(d.run_id)}</span></div>
        <div class="pipeline-pending-reason">${esc(d.reason || "")}</div></div>
        <div class="btn-row">
          <button class="btn btn-primary btn-sm" data-pipeline-decide="approve" data-run-id="${attr(d.run_id)}" data-artifact-id="${attr(d.artifact_id)}">Approve</button>
          <button class="btn btn-danger btn-sm" data-pipeline-decide="reject" data-run-id="${attr(d.run_id)}" data-artifact-id="${attr(d.artifact_id)}">Reject</button>
        </div></div>`).join(""));
    }

    // runs
    const runs = p.runs || [];
    setText("#pipeline-runs-hint", `${runs.length} recent run${runs.length === 1 ? "" : "s"}`);
    if (!runs.length) {
      setHtml("#pipeline-runs", `<div class="pipeline-empty">No pipeline runs yet. Initialize the program, then press Run pipeline (or run a stage standalone from an exported release bundle).</div>`);
    } else {
      setHtml("#pipeline-runs", runs.map(run => {
        const canResume = run.status === "paused" || run.status === "awaiting_human" || run.status === "stopped";
        const canStop = run.status === "running";
        const stagesHtml = (run.stages || []).map(s => {
          const u = s.usage || {};
          const units = Object.entries(s.units || {}).map(([k, v]) => `${k} ${v}`).join(" · ") || "—";
          const usage = `tok ${Number(u.tokens) || 0} · calls ${Number(u.calls) || 0}${u.knowledge_calls ? ` · intel ${u.knowledge_calls}` : ""}${u.wall_seconds ? ` · ${Number(u.wall_seconds).toFixed(1)}s` : ""}`;
          const rel = s.release_id ? `<button class="mini-btn" data-pipeline-release-show="${attr(s.release_id)}">${esc(shortId(s.release_id, 14))}</button>` : "—";
          return `<tr><td><span class="mono">${esc(s.stage_id)}</span>${s.model ? `<div class="hint" title="stage model">${esc(s.model)}</div>` : ""}</td><td>${pipelinePill(s.status)}${s.pause_reason ? `<div class="hint">${esc(s.pause_reason)}</div>` : ""}</td><td>${esc(units)}</td><td class="mono" style="font-size:10px">${esc(usage)}</td><td>${rel}</td></tr>`;
        }).join("");
        const pendN = (run.pending_decisions || []).filter(x => x.status === "pending").length;
        return `<div class="pipeline-run">
          <div class="pipeline-run-head"><div><span class="pipeline-run-id">${esc(run.id)}</span> ${pipelinePill(run.status)} <span class="pill pill-muted">${esc(run.pipeline_id || "?")}</span></div><span class="hint">${esc(fmtDate(run.created_at))}${run.current_stage ? ` · stage ${esc(run.current_stage)}` : ""}</span></div>
          <table class="pipeline-run-stages"><thead><tr><th>Stage</th><th>Status</th><th>Units</th><th>Usage</th><th>Release</th></tr></thead><tbody>${stagesHtml || `<tr><td colspan="5" class="hint">no stages recorded yet</td></tr>`}</tbody></table>
          <div class="pipeline-run-actions">
            ${canResume ? `<button class="btn btn-primary btn-sm" data-pipeline-resume="${attr(run.id)}">▶ Resume ${run.status === "awaiting_human" ? "(after decisions)" : run.status === "stopped" ? "stopped run" : "paused run"}</button>` : ""}
            ${canStop ? `<button class="btn btn-danger btn-sm" data-pipeline-stop="${attr(run.id)}">■ Stop run</button>` : ""}
            ${pendN ? `<span class="pill pill-purple">${pendN} pending decision${pendN === 1 ? "" : "s"}</span>` : ""}
          </div>
        </div>`;
      }).join(""));
    }

    // artifacts + releases
    const typeCounts = p.artifact_counts || {};
    const filter = $("#pipeline-artifact-filter");
    if (filter) {
      const types = Object.keys(typeCounts).sort();
      if (state.pipelineArtifactFilter && !types.includes(state.pipelineArtifactFilter)) state.pipelineArtifactFilter = "";
      filter.innerHTML = `<option value="">all types</option>` + types.map(t => `<option value="${attr(t)}">${esc(t)} (${typeCounts[t]})</option>`).join("");
      filter.value = state.pipelineArtifactFilter;
    }
    const arts = (p.artifacts || []).filter(a => !state.pipelineArtifactFilter || a.type === state.pipelineArtifactFilter);
    setHtml("#pipeline-artifact-tbody", arts.length ? arts.map(a => `<tr>
      <td><span class="pill pill-cyan">${esc(a.type)}</span>${a.subtype ? ` <span class="hint">${esc(a.subtype)}</span>` : ""}</td>
      <td><span class="pill ${trustPill(a.trust)}">${esc(a.trust)}</span>${a.origin && a.origin !== a.trust ? `<div class="hint">${esc(a.origin)}</div>` : ""}</td>
      <td><button class="link-btn" data-pipeline-artifact-show="${attr(a.artifact_id)}">${esc(artifactSummaryText(a))}</button><div class="hint">${esc(a.artifact_id)} · ${esc(a.dedupe_key || "")}</div></td>
      <td><span class="mono" style="font-size:10px">${esc((a.producer && a.producer.stage_id) || "—")}</span></td>
      <td class="hint">${esc(fmtDate(a.created_at))}</td></tr>`).join("")
      : `<tr><td colspan="5"><div class="empty-state">${totalArts ? "No artifacts match the selected filter." : "No artifacts yet — run a stage to emit typed assets, observations, leads, findings, intel and coverage."}</div></td></tr>`);
    setText("#pipeline-artifacts-hint", `${totalArts} artifacts · ${(p.releases || []).length} releases`);
    const rels = p.releases || [];
    setHtml("#pipeline-release-list", rels.length ? rels.map(r => {
      const byType = (r.counts && r.counts.by_type) || {};
      const typeTxt = Object.entries(byType).map(([k, v]) => `${k}:${v}`).join(" ");
      const sup = Object.entries(r.suppressed || {}).map(([k, v]) => `${k}:${v}`).join(" ");
      return `<div class="pipeline-release-item"><div><span class="pipeline-release-id">${esc(r.release_id)}</span> <span class="pill pill-muted">${esc((r.stage && r.stage.id) || "?")}</span><div class="pipeline-release-meta">${esc(typeTxt || "no artifacts")}${sup ? ` · suppressed ${esc(sup)}` : ""} · ${esc(fmtDate(r.created_at))}</div></div><button class="mini-btn" data-pipeline-release-show="${attr(r.release_id)}">show JSON</button></div>`;
    }).join("") : `<div class="pipeline-empty">No releases yet. A stage run publishes an immutable release snapshot after promotion gates pass.</div>`);
    $$("#pipeline-artifact-seg .seg-btn").forEach(b => b.classList.toggle("active", b.dataset.pane === state.pipelineArtifactPane));
    $("#pipeline-artifacts-pane").hidden = state.pipelineArtifactPane !== "artifacts";
    $("#pipeline-releases-pane").hidden = state.pipelineArtifactPane !== "releases";

    renderKnowledge(p);
  }

  function renderKnowledge(p) {
    const kb = (p && p.knowledge) || {};
    const cards = kb.cards || [];
    const counts = kb.counts || {};
    const hint = $("#knowledge-hint");
    if (hint) {
      hint.textContent = kb.configured
        ? `gateway ready · cache ${kb.cache_entries || 0} · active ${counts.active || 0}`
        : `VOUCH_VULNMCP_CMD not set · cache ${kb.cache_entries || 0} · active ${counts.active || 0}`;
    }
    $$("#knowledge-seg .seg-btn").forEach(b => b.classList.toggle("active", b.dataset.pane === state.knowledgePane));
    const cardsPane = $("#knowledge-cards-pane"), queryPane = $("#knowledge-query-pane");
    if (cardsPane) cardsPane.hidden = state.knowledgePane !== "cards";
    if (queryPane) queryPane.hidden = state.knowledgePane !== "query";
    const host = $("#knowledge-cards");
    if (!host) return;
    if (!cards.length) {
      host.innerHTML = `<div class="pipeline-empty">No technique cards yet. Seed drafts from VulnMCP intel for a CWE, add a card from a write-up, then approve it for reuse across programs.</div>`;
      return;
    }
    host.innerHTML = cards.slice().reverse().map(c => {
      const body = c.body || {};
      const notes = (typeof body === "string") ? body : (body.notes || body.summary || "");
      const sources = (c.sources || []).map(s => typeof s === "string" ? s : JSON.stringify(s)).slice(0, 2).join(" · ");
      const stPill = c.status === "active" ? "pill-green" : c.status === "draft" ? "pill-amber" : "pill-muted";
      const action = c.status === "draft"
        ? `<button class="mini-btn" data-knowledge-card-status="active" data-card-id="${attr(c.id)}">Approve</button>`
        : c.status === "active"
          ? `<button class="mini-btn" data-knowledge-card-status="retired" data-card-id="${attr(c.id)}">Retire</button>`
          : `<button class="mini-btn" data-knowledge-card-status="active" data-card-id="${attr(c.id)}">Restore</button>`;
      return `<div class="knowledge-card-item"><div class="knowledge-card-head"><span class="pill pill-cyan">${esc(c.category || "*")}</span><span class="pill ${stPill}">${esc(c.status)}</span><span class="knowledge-card-title">${esc(c.title)}</span><span class="knowledge-card-actions">${action}</span></div>${notes ? `<div class="knowledge-card-notes">${esc(String(notes).slice(0, 400))}</div>` : ""}${sources ? `<div class="knowledge-card-src">${esc(sources)}</div>` : ""}</div>`;
    }).join("");
  }

  function showPipelineOutput(res, targetSel = "#pipeline-result") {
    const el = $(targetSel);
    if (!el) return;
    let text = "";
    if (res && res.ok) {
      const d = res.data;
      text = typeof d === "string" ? d : JSON.stringify(d, null, 2);
    } else if (res) {
      text = [res.stderr || "", (res.data && typeof res.data === "object") ? JSON.stringify(res.data, null, 2) : (res.data || "")].filter(Boolean).join("\n");
    }
    if (text.length > 8000) text = text.slice(0, 8000) + "\n… [truncated in dashboard]";
    el.textContent = text || "(no output)";
    el.className = "tool-result " + (res && res.ok ? "ok" : "error");
    el.hidden = false;
    if (el.scrollIntoView) el.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }

  async function runPipelineAction(tool, args, btn, busyText) {
    const old = btn ? btn.textContent : "";
    if (btn) { btn.disabled = true; if (busyText) btn.textContent = busyText; }
    try {
      const res = await callTool(tool, args || {});
      showPipelineOutput(res);
      if (res && res.ok) toast("Pipeline: " + (res.data && res.data.status ? res.data.status : "ok"), "ok");
      else toast(toolErrorText(res), "error");
      await refreshPipeline().catch(() => {});
      await refreshSummary().catch(() => {});
      return res;
    } catch (e) {
      showPipelineOutput({ ok: false, stderr: e.message || String(e) });
      toast(e.message || String(e), "error");
      return null;
    } finally {
      if (btn && btn.isConnected) { btn.disabled = false; btn.textContent = old; }
    }
  }

  async function pipelineInit(btn) {
    const args = {
      name: ($("#pipeline-init-name").value || "").trim(),
      rate_rps: $("#pipeline-init-rate").value,
      concurrency: $("#pipeline-init-concurrency").value,
      budget_tokens: $("#pipeline-init-tokens").value,
      budget_calls: $("#pipeline-init-calls").value,
      budget_wall_seconds: $("#pipeline-init-wall").value,
      template: ($("#pipeline-init-template") && $("#pipeline-init-template").value) || "",
    };
    await runPipelineAction("pipeline.init", args, btn, "Initializing…");
  }

  async function pipelineApplyTemplate(btn) {
    const sel = $("#pipeline-template-select");
    const tpl = (sel && sel.value) || "";
    if (!tpl) { toast("Select a pipeline template first.", "warn"); return; }
    if (!window.confirm(`Install pipeline template "${tpl}" into this workspace?`)) return;
    await runPipelineAction("pipeline.install_template", { template: tpl }, btn, "Installing…");
  }

  async function pipelineStop(btn) {
    const prid = btn.dataset.pipelineStop;
    if (!prid) return;
    if (!window.confirm(`Stop pipeline run ${prid}? Running adapter work for its current unit is killed; remaining units stay pending so you can resume later.`)) return;
    const old = btn.textContent;
    btn.disabled = true; btn.textContent = "Stopping…";
    try {
      const res = await callTool("pipeline.stop", { pipeline_run_id: prid });
      showPipelineOutput(res);
      if (res && res.ok) toast("Stop requested for " + prid, "warn");
      else toast(toolErrorText(res), "error");
      await refreshPipeline().catch(() => {});
    } catch (e) {
      showPipelineOutput({ ok: false, stderr: e.message || String(e) });
      toast(e.message || String(e), "error");
    } finally {
      if (btn.isConnected) { btn.disabled = false; btn.textContent = old; }
    }
  }

  async function pipelineScopeRefresh(btn) {
    if (!window.confirm("Re-pin scope.md as this program's authorization snapshot?")) return;
    await runPipelineAction("pipeline.scope_refresh", {}, btn, "Refreshing…");
  }

  async function pipelineValidate(btn) {
    await runPipelineAction("pipeline.validate", {}, btn, "Validating…");
  }

  function showPipelineJSONModal(title, obj) {
    openModal(title, `<pre class="tool-result ok" style="white-space:pre-wrap;max-height:62vh;overflow:auto">${esc(JSON.stringify(obj, null, 2))}</pre>`,
      [{ label: "Close", cls: "btn-ghost", onClick: closeModal }]);
  }

  async function showPipelineArtifact(id) {
    let art = ((state.pipeline && state.pipeline.artifacts) || []).find(a => a.artifact_id === id);
    if (!art) {
      const res = await callTool("pipeline.artifact", { artifact_id: id });
      if (!res || !res.ok) { toast(toolErrorText(res), "error"); return; }
      art = res.data;
    }
    showPipelineJSONModal(`Artifact ${id}`, art);
  }

  async function showPipelineRelease(id) {
    try {
      const res = await callTool("pipeline.release", { release_id: id });
      if (!res || !res.ok) { toast(toolErrorText(res), "error"); return; }
      showPipelineJSONModal(`Release ${id}`, res.data);
    } catch (e) { toast(e.message || String(e), "error"); }
  }

  async function pipelineDecide(btn) {
    const decision = btn.dataset.pipelineDecide;
    const runId = btn.dataset.runId, artifactId = btn.dataset.artifactId;
    let note = "";
    if (decision === "reject") note = window.prompt("Reason for rejection (optional)", "") || "";
    btn.disabled = true;
    try {
      const res = await callTool("pipeline.decide", { run_id: runId, artifact_id: artifactId, decision, note });
      if (res && res.ok) {
        showPipelineOutput(res);
        toast(`Decision recorded: ${decision} (${(res.data || {}).pending_remaining || 0} pending).`, "ok");
        await refreshPipeline().catch(() => {});
      } else toast(toolErrorText(res), "error");
    } catch (e) { toast(e.message || String(e), "error"); }
    finally { if (btn.isConnected) btn.disabled = false; }
  }

  function pipelineModelOptions(selected, emptyLabel) {
    const pool = allowedModels();
    const models = pool.length ? pool : state.models.slice();
    const sel = String(selected || "");
    let html = `<option value="">${esc(emptyLabel || "— keep current / stage default —")}</option>`;
    if (sel) html += `<option value="${attr(sel)}" selected>${esc(sel)}</option>`;
    for (const m of models) {
      if (m === sel) continue;
      html += `<option value="${attr(m)}">${esc(m)}</option>`;
    }
    return html;
  }

  async function openPipelineResumeModal(runId) {
    if (!state.models.length) { try { await loadAgentsAndModels(); } catch (e) {} }
    const run = ((state.pipeline && state.pipeline.runs) || []).find(r => r.id === runId) || {};
    const pendingStages = (run.stages || []).filter(s => !["completed", "completed_with_gaps"].includes(s.status));
    const stageRows = (pendingStages.length ? pendingStages : (state.pipeline && state.pipeline.pipeline && state.pipeline.pipeline.stages) || [])
      .map(s => `<label class="field"><span>Model · ${esc(s.stage_id || s.id)}${s.status ? ` (${esc(s.status)})` : ""}</span><select data-resume-model-stage="${attr(s.stage_id || s.id)}">${pipelineModelOptions("", "— keep stage model —")}</select></label>`).join("");
    openModal(`Resume pipeline ${runId}`,
      `<p class="fine">Resume paused/stopped/awaiting-human stages. Remaining work units stay idempotent; completed units are skipped. Pick a model to override the stage config for the remaining work.</p>
       ${stageRows ? `<div class="form-grid2">${stageRows}</div>` : ""}
       <label class="field"><span>Model for remaining stages (overrides per-stage if set)</span><select id="modal-resume-model">${pipelineModelOptions("", "— keep current models —")}</select></label>
       <div class="form-grid2">
         <label class="field"><span>Max units (pause after N)</span><input id="modal-resume-max-units" type="number" min="1"></label>
         <label class="field"><span>Budget tokens override</span><input id="modal-resume-budget-tokens" type="number" min="0"></label>
         <label class="field"><span>Budget calls override</span><input id="modal-resume-budget-calls" type="number" min="0"></label>
         <label class="field"><span>Wall seconds override</span><input id="modal-resume-wall" type="number" min="0"></label>
       </div>`,
      [
        { label: "Cancel", cls: "btn-ghost", onClick: closeModal },
        { label: "▶ Resume pipeline", cls: "btn-primary", id: "modal-pipeline-resume-go", onClick: async (btn) => {
          const stageModels = {};
          $$("#modal-body [data-resume-model-stage]").forEach(sel => {
            if (sel.value) stageModels[sel.dataset.resumeModelStage] = sel.value;
          });
          const args = {
            pipeline_run_id: runId,
            model: ($("#modal-resume-model") || {}).value || "",
            stage_models: stageModels,
            max_units: ($("#modal-resume-max-units") || {}).value || "",
            budget_tokens: ($("#modal-resume-budget-tokens") || {}).value || "",
            budget_calls: ($("#modal-resume-budget-calls") || {}).value || "",
            budget_wall_seconds: ($("#modal-resume-wall") || {}).value || "",
          };
          btn.disabled = true; btn.textContent = "Resuming…";
          try {
            const res = await callTool("pipeline.resume", args);
            showPipelineOutput(res);
            if (res && res.ok) {
              const st = (res.data && res.data.status) || "ok";
              toast(`Pipeline resume: ${st}.`, st === "completed" || st === "completed_with_gaps" ? "ok" : "warn");
              closeModal();
              await refreshPipeline().catch(() => {});
              await refreshSummary().catch(() => {});
            } else toast(toolErrorText(res), "error");
          } catch (e) {
            showPipelineOutput({ ok: false, stderr: e.message || String(e) });
            toast(e.message || String(e), "error");
          } finally {
            if (btn.isConnected) { btn.disabled = false; btn.textContent = "▶ Resume pipeline"; }
          }
        } },
      ]);
  }

  async function pipelineResume(btn) {
    return openPipelineResumeModal(btn.dataset.pipelineResume);
  }

  function openPipelineDefineModal() {
    const p = state.pipeline || {};
    const current = JSON.stringify(p.pipeline || {}, null, 2);
    openModal("Edit pipeline definition",
      `<p class="fine">Stages are wired by typed ports. Reorder/add/remove stages here, then Save (validated before install).</p><label class="field"><span>pipeline.json</span><textarea id="modal-pipeline-def" rows="18" class="mono" style="font-size:11px">${esc(current)}</textarea></label>`,
      [
        { label: "Cancel", cls: "btn-ghost", onClick: closeModal },
        { label: "Save definition", cls: "btn-primary", onClick: async (btn) => {
          let defn;
          try { defn = JSON.parse($("#modal-pipeline-def").value); }
          catch (e) { toast("Definition JSON invalid: " + e.message, "error"); return; }
          btn.disabled = true; btn.textContent = "Saving…";
          try {
            const res = await callTool("pipeline.define", { definition: defn });
            showPipelineOutput(res);
            if (res && res.ok) {
              toast("Pipeline definition installed.", "ok");
              closeModal();
              await refreshPipeline().catch(() => {});
            } else toast(toolErrorText(res), "error");
          } catch (e) { toast(e.message || String(e), "error"); }
          finally { if (btn.isConnected) { btn.disabled = false; btn.textContent = "Save definition"; } }
        } },
      ]);
  }

  function openPipelineRunModal() {
    const mods = ((state.pipeline && state.pipeline.stage_modules) || []);
    const defStages = ((state.pipeline && state.pipeline.pipeline && state.pipeline.pipeline.stages) || []);
    const options = [`<option value="">Full installed pipeline</option>`]
      .concat(mods.map(m => `<option value="${attr(m.id)}">standalone: ${esc(m.id)}@${esc(m.version)} — ${esc(m.title || "")}</option>`)).join("");
    const stageModelRows = defStages.map(st => {
      const cur = (st.config && st.config.model) || "";
      return `<label class="field"><span>Model · ${esc(st.id)}${cur ? ` (stage: ${esc(cur)})` : ""}</span><select data-run-model-stage="${attr(st.id)}">${pipelineModelOptions("", "— keep stage model —")}</select></label>`;
    }).join("");
    const modelHint = state.models.length
      ? `${state.models.length} model(s) available${allowedModels().length !== state.models.length ? ` (${allowedModels().length} enabled in settings)` : ""}`
      : "No models loaded — set a model string via config override.";
    openModal("Run pipeline",
      `<div class="field"><span>Stage (blank = full pipeline, or one standalone stage)</span><select id="modal-pipeline-stage">${options}</select></div>
       <label class="field"><span>Standalone input releases (one release id or exported bundle path per line)</span><textarea id="modal-pipeline-inputs" rows="2" placeholder="rel_... or C:\\path\\bundle.json"></textarea></label>
       <label class="field"><span>Model for all agent stages (overrides per-stage if set)</span><select id="modal-pipeline-model">${pipelineModelOptions("", "— keep configured stage models —")}</select></label>
       ${stageModelRows ? `<div class="form-grid2">${stageModelRows}</div>` : ""}
       <p class="fine">${esc(modelHint)}. Per-stage picks win over the global model; empty leaves the stage config untouched.</p>
       <label class="field"><span>Config override JSON (stage-id → config; standalone stage config)</span><textarea id="modal-pipeline-config" rows="5" class="mono" style="font-size:11px" placeholder='{"dast":{"command":["..."]}}'></textarea></label>
       <div class="form-grid2">
         <label class="field"><span>Max units (pause after N)</span><input id="modal-pipeline-max-units" type="number" min="1"></label>
         <label class="field"><span>Budget tokens override</span><input id="modal-pipeline-budget-tokens" type="number" min="0"></label>
         <label class="field"><span>Budget calls override</span><input id="modal-pipeline-budget-calls" type="number" min="0"></label>
         <label class="field"><span>Wall seconds override</span><input id="modal-pipeline-wall" type="number" min="0"></label>
       </div>
       <p class="fine">Stages without a configured adapter command record blocked coverage and finish completed_with_gaps. Promotion gates pause the run as awaiting_human until decisions are recorded.</p>`,
      [
        { label: "Cancel", cls: "btn-ghost", onClick: closeModal },
        { label: "▶ Run pipeline", cls: "btn-primary", id: "modal-pipeline-run-go", onClick: async (btn) => {
          let cfg = null;
          const cfgTxt = ($("#modal-pipeline-config").value || "").trim();
          if (cfgTxt) {
            try { cfg = JSON.parse(cfgTxt); } catch (e) { toast("Config JSON invalid: " + e.message, "error"); return; }
          }
          const stageModels = {};
          $$("#modal-body [data-run-model-stage]").forEach(sel => {
            if (sel.value) stageModels[sel.dataset.runModelStage] = sel.value;
          });
          const args = {
            stage: $("#modal-pipeline-stage").value || "",
            input_release: $("#modal-pipeline-inputs").value || "",
            config: cfg,
            model: ($("#modal-pipeline-model") || {}).value || "",
            stage_models: stageModels,
            max_units: $("#modal-pipeline-max-units").value || "",
            budget_tokens: $("#modal-pipeline-budget-tokens").value || "",
            budget_calls: $("#modal-pipeline-budget-calls").value || "",
            budget_wall_seconds: $("#modal-pipeline-wall").value || "",
          };
          btn.disabled = true; btn.textContent = "Running…";
          try {
            const res = await callTool("pipeline.run", args);
            showPipelineOutput(res);
            if (res && res.ok) {
              const st = (res.data && res.data.status) || "completed";
              toast(`Pipeline run: ${st}.`, st === "completed" || st === "completed_with_gaps" ? "ok" : "warn");
              closeModal();
              await refreshPipeline().catch(() => {});
              await refreshSummary().catch(() => {});
            } else toast(toolErrorText(res), "error");
          } catch (e) { showPipelineOutput({ ok: false, stderr: e.message || String(e) }); toast(e.message || String(e), "error"); }
          finally { if (btn.isConnected) { btn.disabled = false; btn.textContent = "▶ Run pipeline"; } }
        } },
      ]);
  }

  async function knowledgeSeed(btn) {
    const cwe = ($("#knowledge-cwe").value || "").trim();
    if (!cwe) { toast("Enter a CWE id first (e.g. CWE-89).", "warn"); return; }
    const old = btn.textContent; btn.disabled = true; btn.textContent = "Seeding…";
    try {
      const res = await callTool("knowledge.seed", { cwe, limit: Number($("#knowledge-limit").value) || 3 });
      if (res && res.ok) {
        const d = res.data || {};
        toast(`Drafted ${(d.created || []).length} card(s), skipped ${d.skipped || 0}${d.cache_hit ? " (cached)" : ""}.`, "ok");
        await refreshPipeline().catch(() => {});
      } else toast(toolErrorText(res), "error");
    } catch (e) { toast(e.message || String(e), "error"); }
    finally { if (btn.isConnected) { btn.disabled = false; btn.textContent = old; } }
  }

  async function knowledgeCardAdd(btn) {
    const title = ($("#knowledge-card-title").value || "").trim();
    if (!title) { toast("Enter a technique card title first.", "warn"); return; }
    const old = btn.textContent; btn.disabled = true; btn.textContent = "Adding…";
    try {
      const res = await callTool("knowledge.card_add", {
        title,
        category: ($("#knowledge-card-category").value || "*").trim() || "*",
        body: ($("#knowledge-card-body").value || "").trim(),
      });
      if (res && res.ok) {
        toast("Technique card added as draft.", "ok");
        $("#knowledge-card-title").value = ""; $("#knowledge-card-body").value = "";
        await refreshPipeline().catch(() => {});
      } else toast(toolErrorText(res), "error");
    } catch (e) { toast(e.message || String(e), "error"); }
    finally { if (btn.isConnected) { btn.disabled = false; btn.textContent = old; } }
  }

  async function knowledgeCardStatus(btn) {
    const id = btn.dataset.cardId, status = btn.dataset.knowledgeCardStatus;
    btn.disabled = true;
    try {
      const res = await callTool("knowledge.card_status", { card_id: id, status });
      if (res && res.ok) {
        toast(`Card ${status}.`, "ok");
        await refreshPipeline().catch(() => {});
      } else toast(toolErrorText(res), "error");
    } catch (e) { toast(e.message || String(e), "error"); }
    finally { if (btn.isConnected) btn.disabled = false; }
  }

  async function knowledgeQuery(btn) {
    const tool = ($("#knowledge-tool").value || "").trim();
    if (!tool) { toast("Enter a VulnMCP tool name.", "warn"); return; }
    let params = {};
    const raw = ($("#knowledge-params").value || "").trim();
    if (raw) {
      try { params = JSON.parse(raw); }
      catch (e) { toast("Params JSON invalid: " + e.message, "error"); return; }
    }
    const el = $("#knowledge-result");
    const old = btn.textContent; btn.disabled = true; btn.textContent = "Querying…";
    try {
      const res = await callTool("knowledge.query", { tool, params });
      if (res && res.ok) {
        const d = res.data || {};
        el.textContent = JSON.stringify({
          tool: d.tool, params: d.params, redacted_keys: d.redacted_keys,
          cache_hit: d.cache_hit, digest: d.digest, citations: d.citations,
          result: d.result,
        }, null, 2).slice(0, 8000);
        el.className = "tool-result ok"; el.hidden = false;
        toast(`Knowledge query ok${d.cache_hit ? " (cache hit)" : ""}.`, "ok");
        await refreshPipeline().catch(() => {});
      } else {
        el.textContent = toolErrorText(res);
        el.className = "tool-result error"; el.hidden = false;
        toast(toolErrorText(res), "error");
      }
    } catch (e) {
      el.textContent = e.message || String(e);
      el.className = "tool-result error"; el.hidden = false;
      toast(e.message || String(e), "error");
    } finally { if (btn.isConnected) { btn.disabled = false; btn.textContent = old; } }
  }

  // ---- event bindings ------------------------------------------------------
  function bindEvents() {
    // workspace bar
    $("#workspace-select").addEventListener("change", (e) => selectWorkspace(e.target.value));
    $("#btn-refresh").addEventListener("click", refreshAll);
    $("#btn-settings").addEventListener("click", openSettingsModal);
    document.addEventListener("click", (e) => {
      const b = e.target && e.target.closest ? e.target.closest("[data-open-settings]") : null;
      if (b) { e.preventDefault(); openSettingsModal(); }
    });
    const saveModelChoice = (sel, key) => {
      const el = $(sel);
      if (el) el.addEventListener("change", () => { try { localStorage.setItem(key, el.value || ""); } catch (e) { /* ignore */ } });
    };
    saveModelChoice("#run-model", "vouch.settings.model");
    saveModelChoice("#run-worker-model", SETTINGS_WORKER_KEY);
    ["#run-budget-tokens", "#run-budget-turns", "#run-reserve-pct"].forEach(sel => {
      const el = $(sel);
      if (el) { el.addEventListener("change", saveBudgetPrefs); el.addEventListener("input", updateBudgetHint); }
    });
    $$("#subagent-seg .seg-btn").forEach(b => b.addEventListener("click", () => setSubagentView(b.dataset.subagentView)));
    $("#subagents-card").addEventListener("click", (e) => {
      const t = e.target;
      if (!t || !t.closest) return;
      const open = t.closest("[data-subagent-open-run]");
      if (open) {
        const grp = open.closest("[data-run-group]");
        const rid = open.dataset.runId || (grp && grp.dataset.runGroup) || "";
        if (rid) { switchTab("control"); attachRun(rid); }
        return;
      }
      const ins = t.closest("[data-subagent-instruct]");
      if (ins) {
        const sel = $("#instruct-target");
        const val = ins.dataset.subagentInstruct || "";
        if (sel && Array.from(sel.options).some(o => o.value === val)) {
          sel.value = val;
          const ta = $("#instruct-text");
          if (ta && !ta.disabled) { ta.focus(); if (ta.scrollIntoView) ta.scrollIntoView({ block: "nearest", behavior: "smooth" }); }
          const hint = $("#instruct-hint");
          if (hint && canInstruct(state.activeRun)) hint.textContent = `Targeted at worker ${val} — it will receive the instruction in its child session.`;
          toast(`Instruction target: worker ${val}.`, "ok");
        }
      }
    });
    $("#btn-new-workspace").addEventListener("click", openNewWorkspaceModal);
    $("#btn-onboard-new").addEventListener("click", openNewWorkspaceModal);
    $("#btn-add-workspace").addEventListener("click", openAddPathModal);
    $("#btn-onboard-path").addEventListener("click", openAddPathModal);
    $("#btn-onboard-choose").addEventListener("click", openChooser);

    // program chooser
    $("#btn-chooser").addEventListener("click", openChooser);
    $("#btn-chooser-new").addEventListener("click", openNewWorkspaceModal);
    $("#btn-chooser-path").addEventListener("click", openAddPathModal);
    $("#btn-chooser-close").addEventListener("click", () => { if (state.workspace) closeChooser(); });
    $("#btn-chooser-resume").addEventListener("click", (e) => { const p = e.currentTarget.dataset.path; if (p) chooseProgram(p); });
    $("#btn-chooser-refresh").addEventListener("click", async () => {
      await loadHealth();
      await loadWorkspaces(null, { autoSelect: false });
      await loadMcp(true).catch(() => {});
      if (state.chooserOpen) renderChooser();
    });
    $("#chooser-grid").addEventListener("click", (e) => {
      const t = e.target;
      if (!t || !t.closest) return;
      if (t.closest("#chooser-new-card")) { openNewWorkspaceModal(); return; }
      const card = t.closest("[data-program-path]");
      if (card) chooseProgram(card.dataset.programPath);
    });

    // tabs
    $$(".tab-btn").forEach(b => b.addEventListener("click", () => switchTab(b.dataset.tab)));

    // modal
    $("#btn-modal-close").addEventListener("click", closeModal);
    $("#modal").addEventListener("click", (e) => { if (e.target && e.target.matches && e.target.matches("[data-close]")) closeModal(); });
    document.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      if ($("#modal").classList.contains("open")) { closeModal(); return; }
      if (state.chooserOpen && state.workspace) closeChooser();
    });

    // control
    $$("#mode-seg .seg-btn").forEach(b => b.addEventListener("click", () => setMode(b.dataset.mode)));
    $("#btn-start").addEventListener("click", startRun);
    $("#btn-stop").addEventListener("click", stopRun);
    $("#btn-live-view").addEventListener("click", resumeLiveIfAny);
    $$("#prompt-mode-seg .seg-btn").forEach(b => b.addEventListener("click", () => setPromptMode(b.dataset.promptMode)));
    $("#btn-wrapup").addEventListener("click", wrapupRun);
    $("#btn-compact").addEventListener("click", compactRun);
    $("#btn-checkpoint").addEventListener("click", checkpointRun);
    $("#btn-fresh").addEventListener("click", freshRun);

    // live instructions
    $$("#instruct-delivery .seg-btn").forEach(b => b.addEventListener("click", () => {
      state.instructDelivery = b.dataset.delivery === "queue" ? "queue" : "steer";
      $$("#instruct-delivery .seg-btn").forEach(x => x.classList.toggle("active", x.dataset.delivery === state.instructDelivery));
    }));
    $("#btn-instruct").addEventListener("click", sendInstruction);
    $("#instruct-text").addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); sendInstruction(); }
    });
    $("#workers-list").addEventListener("click", (e) => {
      const b = e.target.closest ? e.target.closest("[data-instruct-worker]") : null;
      if (!b) return;
      const sel = $("#instruct-target");
      const val = b.dataset.instructWorker || "";
      if (sel && Array.from(sel.options).some(o => o.value === val)) {
        sel.value = val;
        const t = $("#instruct-text");
        if (t && !t.disabled) { t.focus(); if (t.scrollIntoView) t.scrollIntoView({ block: "nearest", behavior: "smooth" }); }
        const hint = $("#instruct-hint");
        if (hint && canInstruct(state.activeRun)) hint.textContent = `Targeted at worker ${val} — it will receive the instruction in its child session.`;
        toast(`Instruction target: worker ${val}.`, "ok");
      }
    });

    // MCP
    $("#btn-mcp-refresh").addEventListener("click", async () => { await loadMcp(true); toast("MCP status refreshed.", "ok"); });
    $("#mcp-list").addEventListener("click", (e) => {
      const b = e.target.closest ? e.target.closest("[data-mcp-action]") : null;
      if (b) mcpAction(b.dataset.mcpServer, b.dataset.mcpAction, b);
    });
    $("#mcp-strip").addEventListener("click", (e) => {
      const b = e.target.closest ? e.target.closest("[data-mcp-open]") : null;
      if (!b) return;
      switchTab("workspace");
      loadMcp().catch(() => {});
      const card = $("#mcp-card");
      if (card && card.scrollIntoView) card.scrollIntoView({ behavior: "smooth", block: "center" });
    });
    $("#run-prompt").addEventListener("keydown", (e) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); startRun(); } });
    $("#btn-console-copy").addEventListener("click", async () => {
      if (!state.events.length) { toast("Console is empty.", "warn"); return; }
      const text = state.events.map(ev => `[${fmtTime(ev.ts)}] ${BADGE[ev.kind] || ev.kind} ${ev.text || ""}`).join("\n");
      await copyText(text); toast("Console copied.", "ok");
    });
    $("#btn-console-clear").addEventListener("click", () => {
      if (state.activeRunId || state.activeRun) showConsoleEmpty("Console cleared — new output keeps streaming below.");
      else showConsoleEmpty(CONSOLE_EMPTY);
    });
    $("#artifact-list").addEventListener("click", (e) => {
      const item = e.target.closest ? e.target.closest("[data-artifact]") : null;
      if (item) { setReportSeg((item.dataset.artifact || "").startsWith("findings/") ? "findings" : (item.dataset.artifact || "").startsWith("evidence/") ? "evidence" : "reports"); openArtifact(item.dataset.artifact).catch(err => toast(err.message, "error")); }
    });
    $("#run-history").addEventListener("click", (e) => {
      const item = e.target.closest ? e.target.closest("[data-run-id]") : null;
      if (item) attachRun(item.dataset.runId);
    });

    // reports
    $$("#report-seg .seg-btn").forEach(b => b.addEventListener("click", () => setReportSeg(b.dataset.seg)));
    $("#report-search").addEventListener("input", (e) => { state.reportFilter = e.target.value || ""; renderReportsList(); });
    $("#btn-draft-report").addEventListener("click", openDraftModal);
    $("#report-list").addEventListener("click", (e) => {
      const item = e.target.closest ? e.target.closest(".rep-item") : null;
      if (!item || !state.reports) return;
      if (item.dataset.report) {
        const r = (state.reports.reports || []).find(x => x.path === item.dataset.report);
        if (r) openReport(r);
      } else if (item.dataset.finding) {
        const f = (state.reports.findings || []).find(x => x.id === item.dataset.finding);
        if (f) openFinding(f);
      } else if (item.dataset.mdFinding) {
        const f = (state.reports.findings_md || []).find(x => x.path === item.dataset.mdFinding);
        if (f) openMdFinding(f);
      } else if (item.dataset.evidence) {
        const ev = (state.reports.evidence || []).find(x => x.path === item.dataset.evidence);
        if (ev) openEvidence(ev);
      }
    });
    $("#viewer-content").addEventListener("click", async (e) => {
      const t = e.target;
      if (!t || !t.closest) return;
      const verifyBtn = t.closest("[data-finding-verify]");
      if (verifyBtn) { await verifyFinding(verifyBtn.dataset.findingVerify, verifyBtn); return; }
      const statusBtn = t.closest("[data-finding-status-btn]");
      if (statusBtn) { await applyFindingStatus(statusBtn.dataset.findingStatusBtn, statusBtn); return; }
      const retestBtn = t.closest("[data-finding-retest-btn]");
      if (retestBtn) { await recordRetest(retestBtn.dataset.findingRetestBtn, retestBtn); return; }
      const openEv = t.closest("[data-open-evidence]");
      if (openEv) {
        const file = openEv.dataset.openEvidence;
        const quote = openEv.dataset.evidenceQuote || "";
        const item = (state.reports && (state.reports.evidence || []).find(x => x.path === file)) || { path: file, name: file.split("/").pop() };
        await openEvidence(item, quote);
        return;
      }
    });

    // workspace
    $("#btn-init-workspace").addEventListener("click", () => initWorkspace($("#btn-init-workspace")));
    $("#btn-asset-add").addEventListener("click", addAsset);
    $("#asset-value").addEventListener("keydown", (e) => { if (e.key === "Enter") addAsset(); });
    $("#btn-asset-import-toggle").addEventListener("click", () => { const box = $("#asset-import-box"); box.hidden = !box.hidden; });
    $("#btn-asset-import").addEventListener("click", importAssets);
    $$("#tool-seg .seg-btn").forEach(b => b.addEventListener("click", () => setToolTab(b.dataset.tool)));
    $("#btn-tool-cmd").addEventListener("click", toolRunCommand);
    $("#btn-tool-finding").addEventListener("click", toolAddFinding);
    $("#btn-tool-bind").addEventListener("click", toolBind);
    $("#btn-tool-verify").addEventListener("click", toolVerify);
    $("#btn-tool-fact").addEventListener("click", toolAddFact);
    $("#btn-todo-add").addEventListener("click", addTodo);
    $("#todo-title").addEventListener("keydown", (e) => { if (e.key === "Enter") addTodo(); });
    $("#btn-todo-sync").addEventListener("click", syncTodos);
    $("#todo-list").addEventListener("click", (e) => {
      const b = e.target.closest ? e.target.closest("[data-todo-action]") : null;
      if (b) setTodoStatus(b.dataset.todoId, b.dataset.todoAction);
    });
    $("#btn-budget-add").addEventListener("click", addBudget);
    $("#budget-list").addEventListener("click", (e) => {
      const b = e.target.closest ? e.target.closest("[data-budget-spend]") : null;
      if (b) openSpendModal(b.dataset.budgetSpend);
    });
    $$("#lesson-mode-seg .seg-btn").forEach(b => b.addEventListener("click", () => setLessonMode(b.dataset.lessonMode)));
    $("#btn-lesson-sync").addEventListener("click", syncLessons);

    // pipeline + knowledge
    $("#btn-pipeline-init").addEventListener("click", (e) => pipelineInit(e.currentTarget));
    $("#btn-pipeline-refresh").addEventListener("click", async () => {
      try { await refreshPipeline(); toast("Pipeline refreshed.", "ok"); }
      catch (e) { toast(e.message || String(e), "error"); }
    });
    $("#btn-pipeline-scope-refresh").addEventListener("click", (e) => pipelineScopeRefresh(e.currentTarget));
    $("#btn-pipeline-validate").addEventListener("click", (e) => pipelineValidate(e.currentTarget));
    $("#btn-pipeline-define").addEventListener("click", openPipelineDefineModal);
    $("#btn-pipeline-run").addEventListener("click", openPipelineRunModal);
    $("#btn-pipeline-template-apply").addEventListener("click", (e) => pipelineApplyTemplate(e.currentTarget));
    $$("#pipeline-artifact-seg .seg-btn").forEach(b => b.addEventListener("click", () => {
      state.pipelineArtifactPane = b.dataset.pane === "releases" ? "releases" : "artifacts";
      renderPipeline();
    }));
    $("#pipeline-artifact-filter").addEventListener("change", (e) => {
      state.pipelineArtifactFilter = e.target.value || "";
      renderPipeline();
    });
    $("#pipeline-runs").addEventListener("click", (e) => {
      const t = e.target; if (!t || !t.closest) return;
      const resume = t.closest("[data-pipeline-resume]");
      if (resume) { pipelineResume(resume); return; }
      const stop = t.closest("[data-pipeline-stop]");
      if (stop) { pipelineStop(stop); return; }
      const rel = t.closest("[data-pipeline-release-show]");
      if (rel) { showPipelineRelease(rel.dataset.pipelineReleaseShow); return; }
      const art = t.closest("[data-pipeline-artifact-show]");
      if (art) showPipelineArtifact(art.dataset.pipelineArtifactShow);
    });
    $("#pipeline-pending").addEventListener("click", (e) => {
      const t = e.target; if (!t || !t.closest) return;
      const dec = t.closest("[data-pipeline-decide]");
      if (dec) { pipelineDecide(dec); return; }
      const art = t.closest("[data-pipeline-artifact-show]");
      if (art) showPipelineArtifact(art.dataset.pipelineArtifactShow);
    });
    $("#pipeline-artifact-tbody").addEventListener("click", (e) => {
      const art = e.target && e.target.closest ? e.target.closest("[data-pipeline-artifact-show]") : null;
      if (art) showPipelineArtifact(art.dataset.pipelineArtifactShow);
    });
    $("#pipeline-release-list").addEventListener("click", (e) => {
      const rel = e.target && e.target.closest ? e.target.closest("[data-pipeline-release-show]") : null;
      if (rel) showPipelineRelease(rel.dataset.pipelineReleaseShow);
    });
    $$("#knowledge-seg .seg-btn").forEach(b => b.addEventListener("click", () => {
      state.knowledgePane = b.dataset.pane === "query" ? "query" : "cards";
      renderPipeline();
    }));
    $("#btn-knowledge-seed").addEventListener("click", (e) => knowledgeSeed(e.currentTarget));
    $("#btn-knowledge-card-add").addEventListener("click", (e) => knowledgeCardAdd(e.currentTarget));
    $("#btn-knowledge-query").addEventListener("click", (e) => knowledgeQuery(e.currentTarget));
    $("#knowledge-cards").addEventListener("click", (e) => {
      const b = e.target && e.target.closest ? e.target.closest("[data-knowledge-card-status]") : null;
      if (b) knowledgeCardStatus(b);
    });
  }

  // ---- boot ----------------------------------------------------------------
  async function init() {
    bindEvents();
    applyBudgetPrefs();
    try { state.subagentView = localStorage.getItem("vouch.subagentView") === "old" ? "old" : "active"; } catch (e) { state.subagentView = "active"; }
    setSubagentView(state.subagentView);
    setMode("opencode");
    setToolTab("command");
    setPromptMode("digest");
    renderPhases(null);
    resetRunViewUI();
    switchTab(localStorage.getItem("vouch.tab") || "control");
    if (state.chooserOpen) {
      $("#chooser").hidden = false;
      document.body.classList.add("chooser-open");
      renderChooser();
    }
    await Promise.all([loadHealth(), loadAgentsAndModels(), loadMcp()]);
    // Entry chooser first: list programs (and the MCP strip) without entering one.
    await loadWorkspaces(null, { autoSelect: false });
    if (state.chooserOpen) renderChooser();
  }

  init().catch((err) => {
    console.error(err);
    toast("Dashboard failed to initialize: " + ((err && err.message) || err), "error");
  });
})();
