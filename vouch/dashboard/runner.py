"""Run OpenCode agents (or a demo simulation) and stream structured events."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlencode

from vouch import context, db, telemetry

PHASES = ["Intake", "Scope", "Plan", "Recon", "Hunt", "Validate", "Report", "Done"]
_RUNS: dict[str, "Run"] = {}
_RUNS_LOCK = threading.Lock()
_SAFE = re.compile(r"^[A-Za-z0-9._:/#@+-]{0,200}$")
TERMINAL_WORKER = ("done", "error", "stopped", "interrupted")
_MCP_CACHE: dict = {"ts": 0.0, "workspace": None, "data": None}
_MCP_LOCK = threading.Lock()


def now() -> float:
    return time.time()


def iso(ts: float | None) -> str:
    if not ts:
        return ""
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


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


# ---- OpenCode V2 API bridge --------------------------------------------

def opencode_api(method: str, path: str, body: dict | None = None,
                 query: dict | None = None, timeout: float = 20.0) -> dict:
    """Call the running OpenCode server through the CLI (handles auth).

    Query parameters must be appended to the path: the CLI's --param flag
    ignores query parameters, so we urlencode them ourselves.
    """
    cli = discover_cli()
    if not cli:
        raise RuntimeError("OpenCode CLI not found. Set OPENCODE_CLI or install OpenCode.")
    if query:
        sep = "&" if "?" in path else "?"
        path = f"{path}{sep}{urlencode(query)}"
    cmd = [cli, "api", str(method).upper(), path]
    if body is not None:
        cmd += ["-d", json.dumps(body, ensure_ascii=False)]
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout, creationflags=flags)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"OpenCode API timed out: {method} {path}")
    except OSError as exc:
        raise RuntimeError(f"OpenCode API failed: {exc}")
    raw = (p.stdout or "").strip()
    try:
        data = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        data = {"raw": raw}
    if p.returncode != 0:
        msg = ""
        if isinstance(data, dict):
            msg = str(data.get("message") or data.get("error") or data.get("_tag") or "")
        msg = msg or (p.stderr or "").strip() or f"exit code {p.returncode}"
        raise RuntimeError(f"OpenCode API error: {msg}")
    return data


def _active_session_ids() -> set[str]:
    try:
        d = opencode_api("GET", "/api/session/active", timeout=10)
        data = d.get("data") if isinstance(d, dict) else {}
        return set(data.keys()) if isinstance(data, dict) else set()
    except Exception:
        return set()


def _session_info(sid: str) -> dict | None:
    if not sid:
        return None
    try:
        d = opencode_api("GET", f"/api/session/{sid}", timeout=12)
    except Exception:
        return None
    data = d.get("data") if isinstance(d, dict) else None
    return data if isinstance(data, dict) else None


def _session_messages(sid: str, limit: int = 6) -> list[dict]:
    if not sid:
        return []
    try:
        d = opencode_api("GET", f"/api/session/{sid}/message",
                         query={"order": "desc", "limit": max(1, int(limit))}, timeout=15)
    except Exception:
        return []
    data = d.get("data") if isinstance(d, dict) else None
    return [m for m in (data or []) if isinstance(m, dict)]


def _cap_worker_report(text: str) -> str:
    limit = context.WORKER_REPORT_MAX_CHARS
    if len(text) <= limit:
        return text
    note = (f"\n…[report clipped at {limit} chars by vouch; full detail: worker files, "
            "reports/ and evidence/ in the workspace]…")
    return text[:max(0, limit - len(note))] + note


def _summarize_messages(messages: list[dict]) -> tuple[str, str, str]:
    """Return (last assistant text, error, idle outcome) from newest messages."""
    report = ""
    error = ""
    idle_outcome = ""
    for m in messages:
        typ = m.get("type")
        if typ == "idle":
            idle_outcome = str(m.get("outcome") or "")
            err = m.get("error") if isinstance(m.get("error"), dict) else {}
            if not error and (err.get("message") or err.get("type")):
                error = str(err.get("message") or err.get("type"))
        elif typ == "assistant":
            content = m.get("content") or []
            if isinstance(content, list):
                text = "\n".join(str(p.get("text") or "").strip() for p in content
                                 if isinstance(p, dict) and p.get("type") == "text").strip()
                if text and not report:
                    report = text
            if m.get("finish") == "error" and not error:
                err = m.get("error") if isinstance(m.get("error"), dict) else {}
                if err.get("message") or err.get("type"):
                    error = str(err.get("message") or err.get("type"))
        if report and error and idle_outcome:
            break
    return _cap_worker_report(report), error[:800], idle_outcome


def _worker_state(worker: dict, active: set[str]) -> dict:
    """Query the child session and return changed worker fields."""
    sid = str(worker.get("session_id") or "")
    if not sid:
        return {}
    info = _session_info(sid)
    if not info:
        return {}
    changed: dict = {}
    outcome = str(info.get("outcome") or "")
    if sid in active:
        status = "running"
    elif outcome == "succeeded":
        status = "done"
    elif outcome == "failed":
        status = "error"
    elif outcome == "interrupted":
        status = "stopped"
    elif outcome:
        status = outcome
    else:
        status = "done"
    if status != worker.get("status"):
        changed["status"] = status
    if info.get("tokens") and info.get("tokens") != worker.get("tokens"):
        changed["tokens"] = info.get("tokens")
    if info.get("cost") is not None and info.get("cost") != worker.get("cost"):
        changed["cost"] = info.get("cost")
    model = info.get("model") if isinstance(info.get("model"), dict) else {}
    model_name = "/".join(str(x) for x in (model.get("providerID"), model.get("id")) if x)
    if model_name and model_name != worker.get("model") and not worker.get("model_switched"):
        changed["model"] = model_name
    if info.get("title") and not worker.get("title"):
        changed["title"] = str(info.get("title"))[:300]
    report, error, _ = _summarize_messages(_session_messages(sid, 6))
    if report and report != worker.get("report"):
        changed["report"] = report
    if error and error != worker.get("error"):
        changed["error"] = error
    return changed


def _runs_dir(ws: Path) -> Path:
    d = Path(ws) / ".vouch" / "dashboard" / "runs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _empty_usage() -> dict:
    return {"input": 0, "output": 0, "reasoning": 0, "cache_read": 0,
            "cache_write": 0, "total": 0, "turns": 0}


def _cfg_int(cfg: dict, key: str, default: int, nested_key: str | None = None) -> int:
    val = cfg.get(key)
    if val is None or val == "":
        nested = cfg.get("budget") if isinstance(cfg.get("budget"), dict) else {}
        val = nested.get(nested_key or key)
    if val is None or val == "":
        return int(default)
    try:
        return max(0, int(val))
    except (TypeError, ValueError):
        return int(default)


def _as_count(value) -> int:
    try:
        n = int(value or 0)
    except (TypeError, ValueError):
        return 0
    return max(0, n)


def _token_counts(tokens) -> dict:
    if not isinstance(tokens, dict):
        return {"input": 0, "output": 0, "reasoning": 0,
                "cache_read": 0, "cache_write": 0, "total": 0}
    cache = tokens.get("cache") if isinstance(tokens.get("cache"), dict) else {}
    inp = _as_count(tokens.get("input"))
    out = _as_count(tokens.get("output"))
    reasoning = _as_count(tokens.get("reasoning"))
    cache_read = _as_count(tokens.get("cache_read") or tokens.get("cacheRead")
                           or cache.get("read"))
    cache_write = _as_count(tokens.get("cache_write") or tokens.get("cacheWrite")
                            or cache.get("write"))
    return {"input": inp, "output": out, "reasoning": reasoning,
            "cache_read": cache_read, "cache_write": cache_write,
            "total": inp + out + reasoning}


def _model_ref(model: str) -> dict | None:
    """Parse 'provider/id[#variant]' into the OpenCode Model.Ref shape."""
    raw = str(model or "").strip()
    if not raw or "/" not in raw:
        return None
    prov, rest = raw.split("/", 1)
    variant = ""
    if "#" in rest:
        rest, variant = rest.split("#", 1)
    prov, rest = prov.strip(), rest.strip()
    if not prov or not rest:
        return None
    ref = {"providerID": prov, "id": rest}
    if variant.strip():
        ref["variant"] = variant.strip()
    return ref


def _switch_worker_model(run: "Run", worker_id: str, session_id: str) -> None:
    """Switch a freshly discovered child session to the selected worker model."""
    ref = _model_ref(run.worker_model)
    if not ref:
        run.update_worker(worker_id=worker_id, model_switch="failed",
                          model_error="invalid worker_model")
        return
    try:
        opencode_api("POST", f"/api/session/{quote(session_id, safe='')}/model",
                     {"model": ref}, timeout=15.0)
        snap = run.update_worker(worker_id=worker_id, model=run.worker_model,
                                 model_switched=True, model_switch="done",
                                 model_error="")
        if snap:
            run.emit("worker_update",
                     f"sub-agent model switched to {run.worker_model} ({worker_id})",
                     worker=snap, event="model")
    except Exception as exc:
        snap = run.update_worker(worker_id=worker_id, model_switch="failed",
                                 model_error=str(exc)[:200])
        if snap:
            run.emit("worker_update",
                     f"could not switch {worker_id} to {run.worker_model}: {str(exc)[:160]}",
                     worker=snap, event="model")


class Run:
    def __init__(self, ws: Path, cfg: dict):
        self.id = "run_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + \
            os.urandom(3).hex()
        self.workspace = str(ws)
        self.mode = cfg.get("mode") or "opencode"
        self.agent = cfg.get("agent") or "security-lead"
        self.model = cfg.get("model") or ""
        self.worker_model = str(cfg.get("worker_model") or "").strip()
        self.title = cfg.get("title") or f"Dashboard run — {Path(ws).name}"
        self.prompt_mode = "full" if str(cfg.get("prompt_mode") or "").strip().lower().startswith("full") else "digest"
        self.focus = str(cfg.get("prompt") or "").strip()
        self.prompt = self.focus
        if self.mode != "demo":
            try:
                self.prompt = context.build_run_prompt(
                    Path(ws), self.focus, self.prompt_mode, log=True)
            except Exception:
                self.prompt = self.focus
        elif not self.prompt:
            self.prompt = "Demo walkthrough"
        self.auto = bool(cfg.get("auto", True))
        self.continue_session = bool(cfg.get("continue_session"))
        self.status = "starting"
        self.phase = "Intake"
        self.phase_index = 0
        self.started = now()
        self.ended: float | None = None
        self.error = ""
        self.stop_reason = ""
        self.session_id = ""
        self.exit_code: int | None = None
        self.stop_requested = False
        self.proc: subprocess.Popen | None = None
        self.events: list[dict] = []
        self.path_steps: list[dict] = []
        self.artifacts: list[dict] = []
        self.workers: list[dict] = []
        self.cond = threading.Condition()
        self.finished = False
        self._file_lock = threading.Lock()
        self._worker_lock = threading.Lock()
        self._monitor_lock = threading.Lock()
        self._monitor_started = False
        self._budget_steers = {"reserve": False, "final": False, "auto_stop": False}
        self.budget_name = "run"
        self.budget_tokens = _cfg_int(cfg, "budget_tokens",
                                      telemetry.DEFAULT_RUN_BUDGET_TOKENS, "tokens")
        self.budget_turns = _cfg_int(cfg, "budget_turns",
                                     telemetry.DEFAULT_RUN_BUDGET_TURNS, "turns")
        self.reserve_pct = min(90, _cfg_int(cfg, "reserve_pct",
                                            telemetry.DEFAULT_RESERVE_PCT, "reserve_pct"))
        self.usage = _empty_usage()
        self.budget: dict = {}
        self._runs_dir = _runs_dir(ws)
        self.events_path = self._runs_dir / f"{self.id}.jsonl"
        self.meta_path = self._runs_dir / f"{self.id}.meta.json"
        self._log = self.events_path.open("a", encoding="utf-8", buffering=1)
        self._init_budget()
        self._write_meta()

    def _init_budget(self) -> None:
        try:
            con = db.connect_workspace(Path(self.workspace))
            with con:
                st = telemetry.reset_budget(
                    con, self.budget_name, limit_tokens=self.budget_tokens,
                    limit_turns=self.budget_turns, reserve_pct=self.reserve_pct)
            con.close()
            st["limit_tokens"] = self.budget_tokens
            st["limit_turns"] = self.budget_turns
            st["reserve_pct"] = self.reserve_pct
            self.budget = st
        except Exception:
            self.budget = {
                "name": self.budget_name, "limit_tokens": self.budget_tokens,
                "limit_turns": self.budget_turns, "used_tokens": 0, "used_turns": 0,
                "reserve_pct": self.reserve_pct, "remaining_tokens": self.budget_tokens or None,
                "remaining_turns": self.budget_turns or None, "state": "ok", "message": "",
            }

    def _usage_snapshot(self) -> dict:
        u = dict(self.usage)
        u["total"] = int(u.get("input", 0)) + int(u.get("output", 0)) + int(u.get("reasoning", 0))
        denom = int(u.get("input", 0)) + int(u.get("cache_read", 0))
        u["cache_hit_pct"] = round(int(u.get("cache_read", 0)) / denom * 100.0, 1) if denom else 0.0
        return u

    # -- events -----------------------------------------------------------
    def emit(self, kind: str, text: str = "", **extra) -> dict:
        with self.cond:
            ev = {"seq": len(self.events) + 1, "ts": now(), "kind": kind,
                  "text": str(text if text is not None else "")[:20000]}
            ev.update(extra)
            self.events.append(ev)
            self.cond.notify_all()
        try:
            with self._file_lock:
                self._log.write(json.dumps(ev, ensure_ascii=False) + "\n")
        except Exception:
            pass
        return ev

    def add_path_step(self, kind: str, label: str, detail: str = "", tool: str = "") -> None:
        if not label:
            return
        step = {"seq": len(self.path_steps) + 1, "ts": now(), "kind": kind,
                "label": str(label)[:400], "detail": str(detail)[:800], "tool": tool}
        with self.cond:
            if self.path_steps and self.path_steps[-1]["label"] == step["label"] and \
                    self.path_steps[-1]["kind"] == step["kind"]:
                return
            self.path_steps.append(step)
            if len(self.path_steps) > 300:
                self.path_steps = self.path_steps[-300:]
            self.cond.notify_all()

    def set_phase(self, phase: str) -> None:
        if phase not in PHASES:
            return
        idx = PHASES.index(phase)
        if idx > self.phase_index:
            self.phase_index = idx
            self.phase = phase

    # -- workers ----------------------------------------------------------
    def _ensure_monitor(self) -> None:
        if self.mode != "opencode":
            return
        with self._monitor_lock:
            if self._monitor_started:
                return
            self._monitor_started = True
        threading.Thread(target=_worker_monitor, args=(self,), daemon=True,
                         name=f"vouch-workers-{self.id}").start()

    def add_worker(self, agent: str = "", title: str = "", task: str = "",
                   session_id: str = "", status: str = "running") -> dict:
        """Create (or refresh) a worker entry and emit a worker event."""
        session_id = str(session_id or "")
        title = str(title or "subagent task")[:300]
        created = False
        with self.cond:
            worker = None
            if session_id:
                worker = next((w for w in self.workers
                               if w.get("session_id") == session_id), None)
            if worker is None:
                # A pending dispatch has no session id yet; upgrade it in place
                # once the child session id arrives (or on the background wait).
                worker = next((w for w in self.workers
                               if not w.get("session_id") and w.get("title") == title), None)
            if worker is None:
                worker = {
                    "id": f"w{len(self.workers) + 1}",
                    "session_id": session_id,
                    "agent": str(agent or "security-helper"),
                    "title": title,
                    "task": str(task or "")[:4000],
                    "status": str(status or "running"),
                    "started": now(),
                    "updated": now(),
                    "ended": None,
                    "elapsed": 0.0,
                    "report": "",
                    "error": "",
                    "tokens": None,
                    "cost": None,
                    "model": "",
                    "last_instruction": "",
                }
                self.workers.append(worker)
                created = True
            else:
                if session_id and not worker.get("session_id"):
                    worker["session_id"] = session_id
                if agent:
                    worker["agent"] = str(agent)
                if task and not worker.get("task"):
                    worker["task"] = str(task)[:4000]
                if status and status != "running":
                    worker["status"] = str(status)
                worker["updated"] = now()
            worker["elapsed"] = round((worker.get("ended") or now()) - worker["started"], 1)
            snap = dict(worker)
            self.cond.notify_all()
        if created:
            self.emit("worker", f"worker started: {title} ({snap['agent']})",
                      worker=snap, event="start")
            self._write_meta()
            self._ensure_monitor()
        if session_id and self.worker_model and self.mode == "opencode":
            self._maybe_apply_worker_model(snap["id"], session_id)
        return snap

    def _maybe_apply_worker_model(self, worker_id: str, session_id: str) -> None:
        """Apply the operator's sub-agent model to a child session (once)."""
        if not session_id or not self.worker_model or not _model_ref(self.worker_model):
            return
        with self.cond:
            worker = next((w for w in self.workers if w.get("id") == worker_id), None)
            if worker is None or worker.get("model_switched") or \
                    worker.get("model_switch") in ("pending", "done", "failed"):
                return
            worker["model_switch"] = "pending"
        threading.Thread(target=_switch_worker_model,
                         args=(self, worker_id, session_id), daemon=True,
                         name=f"vouch-model-{worker_id}").start()

    def update_worker(self, worker_id: str = "", session_id: str = "",
                      **fields) -> dict | None:
        """Update a worker; emits a worker event when the status changes."""
        status_changed = False
        with self.cond:
            worker = next((w for w in self.workers
                           if (worker_id and w.get("id") == worker_id) or
                           (session_id and w.get("session_id") == session_id)), None)
            if worker is None:
                return None
            if fields.get("status") and fields["status"] != worker.get("status"):
                status_changed = True
            if fields.get("status") and fields["status"] not in TERMINAL_WORKER:
                worker["ended"] = None
            for key, value in fields.items():
                if value is not None:
                    worker[key] = value
            worker["updated"] = now()
            if worker.get("status") in TERMINAL_WORKER and not worker.get("ended"):
                worker["ended"] = now()
            worker["elapsed"] = round((worker.get("ended") or now()) - worker["started"], 1)
            snap = dict(worker)
        if status_changed:
            text = f"worker {snap['status']}: {snap['title']}"
            if snap.get("error"):
                text += f" — {snap['error']}"
            self.emit("worker", text, worker=snap,
                      event="finish" if snap["status"] in TERMINAL_WORKER else "update")
            self._write_meta()
        return snap

    def refresh_workers(self, final: bool = False) -> list[dict]:
        """Refresh every unfinished worker from its OpenCode child session."""
        if not self.workers:
            return []
        with self._worker_lock:
            active = _active_session_ids()
            for worker in list(self.workers):
                if worker.get("status") in TERMINAL_WORKER:
                    continue
                changed = _worker_state(worker, active)
                if not changed:
                    continue
                old_status = worker.get("status")
                with self.cond:
                    worker.update(changed)
                    worker["updated"] = now()
                    if worker.get("status") in TERMINAL_WORKER and not worker.get("ended"):
                        worker["ended"] = now()
                    worker["elapsed"] = round((worker.get("ended") or now()) -
                                              worker["started"], 1)
                    snap = dict(worker)
                if changed.get("status") and changed["status"] != old_status:
                    text = f"worker {snap['status']}: {snap['title']}"
                    if snap.get("error"):
                        text += f" — {snap['error']}"
                    self.emit("worker", text, worker=snap,
                              event="finish" if snap["status"] in TERMINAL_WORKER else "update")
        self._write_meta()
        return [dict(w) for w in self.workers]

    def snapshot(self) -> dict:
        with self.cond:
            return {
                "id": self.id,
                "workspace": self.workspace,
                "mode": self.mode,
                "agent": self.agent,
                "model": self.model,
                "worker_model": self.worker_model,
                "title": self.title,
                "status": self.status,
                "phase": self.phase,
                "phase_index": self.phase_index,
                "phases": PHASES,
                "started": self.started,
                "ended": self.ended,
                "elapsed": round((self.ended or now()) - self.started, 1),
                "error": self.error,
                "stop_reason": self.stop_reason,
                "prompt_mode": self.prompt_mode,
                "session_id": self.session_id,
                "exit_code": self.exit_code,
                "events_count": len(self.events),
                "path_steps": list(self.path_steps),
                "artifacts": list(self.artifacts),
                "workers": [dict(w) for w in self.workers],
                "workers_active": sum(1 for w in self.workers
                                      if w.get("status") not in TERMINAL_WORKER),
                "usage": self._usage_snapshot(),
                "budget": dict(self.budget or {}),
                "budget_name": self.budget_name,
                "finished": self.finished,
                "demo": self.mode == "demo",
            }

    def finish(self, status: str, error: str = "") -> None:
        with self.cond:
            if self.finished:
                return
            self.status = status
            if error:
                self.error = error
            self.ended = now()
        # Capture the final child-session state before closing the event log.
        if self.mode == "opencode" and self.workers:
            try:
                self.refresh_workers(final=True)
            except Exception:
                pass
        if status in ("stopped", "error"):
            stopped: list[dict] = []
            with self.cond:
                for worker in self.workers:
                    if worker.get("status") in TERMINAL_WORKER:
                        continue
                    worker["status"] = "stopped" if status == "stopped" else "error"
                    if status == "error" and self.error and not worker.get("error"):
                        worker["error"] = self.error
                    worker["ended"] = now()
                    worker["elapsed"] = round((worker["ended"] or now()) -
                                              worker["started"], 1)
                    stopped.append(dict(worker))
            for snap in stopped:
                self.emit("worker", f"worker {snap['status']}: {snap['title']}",
                          worker=snap, event="finish")
        self.scan_artifacts()
        self.emit("run_end", self.error or status, status=status, exit_code=self.exit_code,
                  stop_reason=self.stop_reason,
                  elapsed=round((self.ended or now()) - self.started, 1))
        with self.cond:
            self.finished = True
            self.cond.notify_all()
        self._write_meta()
        try:
            with self._file_lock:
                self._log.close()
        except Exception:
            pass

    def scan_artifacts(self) -> None:
        ws = Path(self.workspace)
        since = self.started - 2
        found = []
        for sub in ("reports", "findings", "evidence", "notes"):
            base = ws / sub
            if not base.is_dir():
                continue
            try:
                for p in base.rglob("*"):
                    if not p.is_file() or p.name.startswith("."):
                        continue
                    try:
                        st = p.stat()
                    except OSError:
                        continue
                    if st.st_mtime >= since:
                        found.append({
                            "path": p.relative_to(ws).as_posix(),
                            "size": st.st_size,
                            "mtime": st.st_mtime,
                            "kind": sub,
                        })
            except OSError:
                continue
        found.sort(key=lambda x: x["mtime"], reverse=True)
        with self.cond:
            self.artifacts = found[:80]

    def _meta(self) -> dict:
        return {
            **self.snapshot(),
            "prompt": self.prompt[:4000],
            "auto": self.auto,
            "continue_session": self.continue_session,
            "events_path": self.events_path.name,
        }

    def _write_meta(self) -> None:
        try:
            self.meta_path.write_text(json.dumps(self._meta(), indent=2), encoding="utf-8")
        except Exception:
            pass


# ---- lifecycle ----------------------------------------------------------

def start_run(ws: Path, cfg: dict) -> Run:
    ws = Path(ws)
    if not ws.is_dir():
        raise ValueError("workspace not found")
    mode = cfg.get("mode") or "opencode"
    if mode not in ("opencode", "demo"):
        raise ValueError("mode must be opencode or demo")
    prompt = str(cfg.get("prompt") or "").strip()
    prompt_mode = "full" if str(cfg.get("prompt_mode") or "").strip().lower().startswith("full") else "digest"
    if mode == "opencode" and not prompt and prompt_mode == "full":
        raise ValueError("prompt required in full brief mode")
    cfg = dict(cfg)
    cfg["prompt_mode"] = prompt_mode
    run = Run(ws, cfg)
    with _RUNS_LOCK:
        _RUNS[run.id] = run
    t = threading.Thread(target=_execute, args=(run,), daemon=True,
                         name=f"vouch-run-{run.id}")
    t.start()
    return run


def _spend_budget(run: Run, tokens: int, turns: int) -> dict:
    if tokens <= 0 and turns <= 0:
        return dict(run.budget or {})
    try:
        con = db.connect_workspace(Path(run.workspace))
        with con:
            st = telemetry.spend(con, run.budget_name, tokens=tokens, turns=turns)
        con.close()
        if isinstance(st, dict):
            st["limit_tokens"] = run.budget_tokens
            st["limit_turns"] = run.budget_turns
            st["reserve_pct"] = run.reserve_pct
            return st
    except Exception:
        pass
    # Fallback when the DB is unavailable: keep the in-memory gauge honest.
    b = dict(run.budget or {})
    lt = int(b.get("limit_tokens") or run.budget_tokens or 0)
    lu = int(b.get("limit_turns") or run.budget_turns or 0)
    ut = int(b.get("used_tokens") or 0) + max(0, int(tokens))
    uu = int(b.get("used_turns") or 0) + max(0, int(turns))
    reserve = int(b.get("reserve_pct") if b.get("reserve_pct") is not None else run.reserve_pct)
    exceeded = (lt > 0 and ut >= lt) or (lu > 0 and uu >= lu)
    keep = 1.0 - reserve / 100.0
    wrap = not exceeded and ((lt > 0 and ut >= lt * keep) or (lu > 0 and uu >= lu * keep))
    state = "exceeded" if exceeded else ("wrap_up" if wrap else "ok")
    message = ("Budget exceeded: stop starting new work and write up results now." if exceeded
               else (f"Wrap-up reserve reached ({reserve}% held back): finish the current step, "
                     "do not open new lines of inquiry, and consolidate findings." if wrap else ""))
    b.update({"limit_tokens": lt, "limit_turns": lu, "used_tokens": ut,
              "used_turns": uu, "reserve_pct": reserve,
              "remaining_tokens": max(0, lt - ut) if lt > 0 else None,
              "remaining_turns": max(0, lu - uu) if lu > 0 else None,
              "state": state, "message": message})
    return b


def record_step_usage(run: Run, tokens=None, *, turns: int = 1) -> dict:
    """Accumulate one step's token usage and spend the run budget."""
    counts = _token_counts(tokens)
    with run.cond:
        for key in ("input", "output", "reasoning", "cache_read", "cache_write"):
            run.usage[key] = int(run.usage.get(key, 0)) + counts[key]
        run.usage["turns"] = int(run.usage.get("turns", 0)) + max(0, int(turns))
        run.usage["total"] = (int(run.usage["input"]) + int(run.usage["output"])
                              + int(run.usage["reasoning"]))
        usage_snap = run._usage_snapshot()
    spent = counts["total"]
    budget = _spend_budget(run, spent, max(0, int(turns)))
    with run.cond:
        run.budget = budget
    return {"usage": usage_snap, "budget": dict(budget), "counts": counts}


def _auto_steer(run: Run, text: str, stage: str, budget: dict) -> None:
    run.emit("budget_steer", f"auto-steer ({stage}): {text}", stage=stage,
             auto=True, budget=dict(budget), usage=run.snapshot()["usage"])
    if run.mode == "demo":
        run.emit("instruction", f"operator → lead (steer) [auto:{stage}]: {text}",
                 target="lead", delivery="steer", instruction=text,
                 auto=True, stage=stage, demo=True)
        run.emit("text", f"[demo] auto-steer ({stage}) delivered to lead: {text[:300]}")
        return
    sid = run.session_id
    if not sid:
        return
    try:
        opencode_api("POST", f"/api/session/{sid}/prompt",
                     body={"text": text, "delivery": "steer"}, timeout=20)
        run.emit("instruction", f"operator → lead (steer) [auto:{stage}]: {text}",
                 target="lead", delivery="steer", instruction=text,
                 auto=True, stage=stage, session_id=sid)
    except Exception as exc:
        run.emit("stderr", f"budget steer delivery failed: {exc}")


def _stop_for_budget(run: Run, reason: str) -> None:
    run.stop_reason = reason
    try:
        stop_run(run.id, reason=reason)
    except Exception as exc:
        run.emit("stderr", f"budget auto-stop failed: {exc}")
        try:
            run.finish("stopped")
        except Exception:
            pass


def _enforce_budget(run: Run) -> bool:
    """Two-stage steer (reserve, 95% finalize) + auto-stop at the hard cap."""
    if run.finished or run.stop_requested:
        return False
    with run.cond:
        b = dict(run.budget or {})
        flags = run._budget_steers
    lt = int(b.get("limit_tokens") or 0)
    ut = int(b.get("used_tokens") or 0)
    lu = int(b.get("limit_turns") or 0)
    uu = int(b.get("used_turns") or 0)
    reserve = int(b.get("reserve_pct") if b.get("reserve_pct") is not None
                  else run.reserve_pct)
    tok_ratio = ut / lt if lt > 0 else 0.0
    turn_ratio = uu / lu if lu > 0 else 0.0
    ratio = max(tok_ratio, turn_ratio)
    pct = round(ratio * 100.0, 1)
    tok_over = lt > 0 and ut >= lt
    turn_over = lu > 0 and uu >= lu
    if tok_over or turn_over:
        reason = "budget" if tok_over else "turns"
        if not flags.get("auto_stop"):
            flags["auto_stop"] = True
            run.emit("budget_steer",
                     f"Budget auto-stop ({reason}): {pct}% used — stopping the run now.",
                     stage="auto_stop", reason=reason, auto=True,
                     budget=b, usage=run.snapshot()["usage"])
            _stop_for_budget(run, reason)
        return True
    if lt <= 0 and lu <= 0:
        return False
    if ratio >= 0.95:
        if not flags.get("final"):
            flags["final"] = True
            flags["reserve"] = True
            msg = (f"Budget finalize now: {pct}% of the run budget is used (≥95%). "
                   "Make no new tool calls. Consolidate only verified evidence-bound findings "
                   "and write/refresh the report in reports/ immediately; the run auto-stops at 100%.")
            _auto_steer(run, msg, "final", b)
        return False
    reserve_threshold = (100.0 - reserve) / 100.0
    if reserve < 100 and ratio >= reserve_threshold and not flags.get("reserve"):
        flags["reserve"] = True
        msg = (f"Budget wrap-up: {pct}% of the run budget is used and the {reserve}% reserve is reached. "
               "Finish the current step, open no new lines of inquiry, verify/consolidate findings, "
               "and move to the report.")
        _auto_steer(run, msg, "reserve", b)
    return False


def _execute(run: Run) -> None:
    try:
        run.status = "running"
        run.emit("run_start", f"{'DEMO' if run.mode == 'demo' else 'OpenCode'} run started "
                              f"— agent {run.agent}" + (f" · model {run.model}" if run.model else "")
                 + (f" · sub-agent model {run.worker_model}" if run.worker_model else ""),
                 mode=run.mode, agent=run.agent, model=run.model,
                 worker_model=run.worker_model)
        if run.mode == "demo":
            _demo(run)
        else:
            _opencode(run)
    except Exception as exc:  # never leave a run stuck
        run.emit("error", f"runner error: {exc}")
        run.error = str(exc)
        run.finish("error", str(exc))


def _opencode(run: Run) -> None:
    cli = discover_cli()
    if not cli:
        run.emit("error", "OpenCode CLI not found. Set OPENCODE_CLI or install OpenCode.")
        run.exit_code = 127
        run.finish("error", "OpenCode CLI not found")
        return
    cmd = [cli, "run", "--agent", run.agent, "--format", "json", "--title", run.title]
    if run.model:
        cmd += ["--model", run.model]
    if run.auto:
        cmd += ["--auto"]
    if run.continue_session:
        cmd += ["--continue"]
    cmd.append(run.prompt)
    run.emit("stdout", f"$ {Path(cli).name} run --agent {run.agent}"
                       + (f" --model {run.model}" if run.model else "")
                       + (" --auto" if run.auto else "")
                       + (" --continue" if run.continue_session else "")
                       + " <prompt>", shell=True)
    flags = 0
    if os.name == "nt":
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.Popen(
            cmd, cwd=run.workspace, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", bufsize=1,
            creationflags=flags)
    except OSError as exc:
        run.emit("error", f"failed to start OpenCode: {exc}")
        run.exit_code = 127
        run.finish("error", str(exc))
        return
    run.proc = proc

    def pump_stderr() -> None:
        try:
            for line in proc.stderr:  # type: ignore[union-attr]
                line = line.rstrip("\r\n")
                if line.strip():
                    run.emit("stderr", line)
        except Exception:
            pass

    threading.Thread(target=pump_stderr, daemon=True).start()
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            _handle_line(run, line)
            if run.stop_requested:
                break
        proc.wait(timeout=30)
    except Exception as exc:
        run.emit("error", f"stream error: {exc}")
        run.error = str(exc)
        try:
            proc.kill()
        except Exception:
            pass
    run.exit_code = proc.returncode
    if run.stop_requested:
        run.emit("stop", "Run stopped by operator")
        run.finish("stopped")
    elif run.error:
        run.finish("error", run.error)
    elif proc.returncode == 0:
        run.finish("done")
    else:
        run.finish("error", f"OpenCode exited with code {proc.returncode}")


def _handle_line(run: Run, line: str) -> None:
    if line.startswith("\ufeff"):
        line = line.lstrip("\ufeff")
    try:
        ev = json.loads(line)
        if not isinstance(ev, dict):
            raise ValueError
    except Exception:
        run.emit("stdout", line)
        return
    typ = str(ev.get("type") or "")
    part = ev.get("part") if isinstance(ev.get("part"), dict) else {}
    sid = ev.get("sessionID") or part.get("sessionID")
    if sid:
        run.session_id = str(sid)
    if typ in ("step_start", "step-start", "start"):
        run.emit("step_start", "step started", raw_type=typ)
        return
    if typ in ("step_finish", "step-finish", "finish"):
        tokens = part.get("tokens") or ev.get("tokens")
        spent = record_step_usage(run, tokens, turns=1)
        run.emit("step_end", "step finished", tokens=tokens,
                 usage=spent["usage"], budget=spent["budget"], raw_type=typ)
        _enforce_budget(run)
        return
    if typ in ("text", "text-delta"):
        text = part.get("text") or ev.get("text") or ""
        if text:
            run.emit("text", text)
            _phase_from_text(run, text)
        return
    if typ in ("reasoning", "reasoning-delta"):
        text = part.get("text") or ev.get("text") or ""
        if text:
            run.emit("reasoning", text)
        return
    if typ in ("tool_use", "tool_call", "tool", "tool-start"):
        _handle_tool(run, ev, part)
        return
    if typ == "background_wait":
        jobs = ev.get("jobs") if isinstance(ev.get("jobs"), list) else []
        labels: list[str] = []
        for job in jobs:
            if not isinstance(job, dict):
                continue
            sid = str(job.get("id") or "")
            title = str(job.get("title") or "background job")
            labels.append(title)
            if sid.startswith("ses_"):
                run.add_worker(agent="", title=title, session_id=sid, status="running")
        run.emit("worker_wait", "waiting on " + (", ".join(labels) if labels else "background jobs"),
                 jobs=jobs)
        return
    if typ == "error":
        err = ev.get("error") if isinstance(ev.get("error"), dict) else {}
        msg = err.get("message") or err.get("type") or ev.get("message") or "unknown error"
        retry = err.get("retryAfterMs")
        suffix = f" (retry in ~{round(retry/60000)} min)" if isinstance(retry, (int, float)) else ""
        run.error = str(msg)
        run.emit("error", f"{msg}{suffix}", error_type=err.get("type", ""))
        return
    if typ in ("permission", "permission_request"):
        run.emit("permission", "permission requested by agent", raw_type=typ)
        return
    # Unknown event: keep a compact trace so nothing is silently dropped.
    compact = json.dumps(ev, ensure_ascii=False)
    run.emit("event", compact[:1500], raw_type=typ)


def _handle_tool(run: Run, ev: dict, part: dict) -> None:
    tool = str(part.get("tool") or part.get("name") or ev.get("tool") or "tool")
    state = part.get("state") if isinstance(part.get("state"), dict) else {}
    inp = state.get("input") or part.get("input") or ev.get("input") or {}
    if isinstance(inp, str):
        try:
            inp = json.loads(inp)
        except Exception:
            inp = {"raw": inp}
    if not isinstance(inp, dict):
        inp = {"value": inp}
    summary = _tool_summary(tool, inp)
    step = _path_step(tool, inp)
    if step:
        run.add_path_step(**step)
    run.emit("tool", summary, tool=tool, input=inp, step=step,
             tool_title=state.get("title") or part.get("title") or "")
    _phase_from_tool(run, tool, inp)
    info = _subagent_info(tool, inp, state)
    if info:
        followup = bool(info.pop("followup", False))
        snap = run.add_worker(**info)
        if followup:
            snap = run.update_worker(worker_id=snap["id"], status="running") or snap
            run.emit("worker_update", f"follow-up sent to {snap['id']}: {info['title']}",
                     worker=snap, event="followup")
            run._write_meta()


def _subagent_info(tool: str, inp: dict, state: dict) -> dict | None:
    """Extract child-session metadata from a subagent tool event."""
    if tool.lower() not in ("subagent", "task", "agent"):
        return None
    meta = state.get("metadata") if isinstance(state.get("metadata"), dict) else {}
    inner = meta.get("metadata") if isinstance(meta.get("metadata"), dict) else {}
    inp_sid = str(inp.get("sessionID") or inp.get("sessionId") or "")
    sid = str(inner.get("sessionID") or "") or inp_sid
    if not sid:
        m = re.search(r"ses_[A-Za-z0-9]+", str(state.get("output") or ""))
        if m:
            sid = m.group(0)
    title = str(inp.get("description") or inp.get("title") or "subagent task")[:300]
    return {
        "session_id": sid,
        "agent": str(inp.get("agent") or inp.get("subagent_type") or
                     inp.get("subagentType") or "security-helper"),
        "title": title,
        "task": str(inp.get("prompt") or "")[:4000],
        "followup": bool(inp_sid and inp_sid == sid),
    }


def _tool_summary(tool: str, inp: dict) -> str:
    for key in ("command", "cmd"):
        if inp.get(key):
            return f"{tool}: $ {str(inp[key])[:300]}"
    for key in ("filePath", "file_path", "path"):
        if inp.get(key):
            return f"{tool}: {inp[key]}"
    if inp.get("url"):
        return f"{tool}: {inp['url']}"
    if inp.get("pattern"):
        return f"{tool}: /{inp['pattern']}/"
    if inp.get("description"):
        return f"{tool}: {inp['description']}"
    if inp.get("todos"):
        return f"{tool}: update todo list"
    return f"{tool}: {json.dumps(inp, ensure_ascii=False)[:240]}"


def _path_step(tool: str, inp: dict) -> dict | None:
    t = tool.lower()
    if inp.get("command") or inp.get("cmd"):
        return {"kind": "shell", "label": str(inp.get("command") or inp.get("cmd"))[:300],
                "detail": "command", "tool": tool}
    if t in ("write", "edit", "patch", "multiedit"):
        p = inp.get("filePath") or inp.get("file_path") or inp.get("path") or ""
        return {"kind": "write", "label": f"write {p}", "detail": str(p), "tool": tool}
    if t in ("read", "view"):
        p = inp.get("filePath") or inp.get("file_path") or inp.get("path") or ""
        return {"kind": "read", "label": f"read {p}", "detail": str(p), "tool": tool}
    if t in ("grep", "glob", "search"):
        p = inp.get("pattern") or inp.get("path") or ""
        return {"kind": "read", "label": f"{tool} {p}", "detail": str(p), "tool": tool}
    if t in ("webfetch", "fetch", "http"):
        u = inp.get("url") or ""
        return {"kind": "http", "label": f"fetch {u}", "detail": str(u), "tool": tool}
    if t in ("task", "subagent", "agent"):
        d = inp.get("description") or inp.get("prompt") or "subagent"
        return {"kind": "agent", "label": f"dispatch: {str(d)[:200]}", "detail": "", "tool": tool}
    if t.startswith("todo"):
        return {"kind": "todo", "label": "update todo list", "detail": "", "tool": tool}
    return {"kind": "tool", "label": f"{tool}", "detail": "", "tool": tool}


def _phase_from_text(run: Run, text: str) -> None:
    low = text.lower()
    if "scope.md" in low or "authorization" in low and "scope" in low:
        run.set_phase("Scope")
    if "plan" in low and "workstream" in low:
        run.set_phase("Plan")
    if any(k in low for k in ("finding", "evidence", "verified", "confirmed")):
        run.set_phase("Validate")
    if "report" in low and ("writing" in low or "generated" in low or "report.md" in low):
        run.set_phase("Report")


def _phase_from_tool(run: Run, tool: str, inp: dict) -> None:
    t = tool.lower()
    command = str(inp.get("command") or inp.get("cmd") or "").lower()
    path = str(inp.get("filePath") or inp.get("file_path") or inp.get("path") or "").lower()
    if "scope.md" in path:
        run.set_phase("Scope")
    if t in ("task", "subagent", "agent"):
        run.set_phase("Plan")
    if any(k in command for k in ("subfinder", "amass", "asset", "httpx", "nmap", "whois")):
        run.set_phase("Recon")
    if any(k in command for k in ("curl", "http", "nuclei", "ffuf", "sqlmap", "replay", "boundary")):
        run.set_phase("Hunt")
    if "vouch finding" in command or "vouch evidence" in command:
        run.set_phase("Validate")
    if t in ("write", "edit") and ("reports/" in path or "report" in path):
        run.set_phase("Report")


def _worker_monitor(run: Run) -> None:
    """Background poll of child sessions while a run is alive."""
    while True:
        with run.cond:
            if run.finished:
                return
            pending = any(w.get("session_id") and w.get("status") not in TERMINAL_WORKER
                          for w in run.workers)
        if not pending:
            with run.cond:
                if run.finished:
                    return
                run.cond.wait(timeout=1.0)
            continue
        try:
            run.refresh_workers()
        except Exception:
            pass
        with run.cond:
            if run.finished:
                return
            run.cond.wait(timeout=2.5)


# ---- demo ---------------------------------------------------------------

def _demo(run: Run) -> None:
    script: list[tuple[float, str, str, dict]] = [
        (0.7, "text", "DEMO MODE — this walkthrough is simulated. No model calls and no "
                       "workspace files are written.", {}),
        (0.5, "text", "Reading scope.md and the vouch ledger for the engagement...", {}),
        (0.4, "tool", "read: scope.md", {"tool": "read", "input": {"filePath": "scope.md"}}),
        (0.6, "text", "Scope loaded: 3 in-scope assets, rules of engagement acknowledged. "
                       "Coverage is 1/3 tested, so the untested API is the priority.", {}),
        (0.6, "text", "Dispatching a security-helper worker for the orders endpoint; it runs in its own "
                       "child session and reports back when done.", {}),
        (0.5, "tool", "subagent: Probe /api/orders/42 for IDOR", {"tool": "subagent", "input": {
            "agent": "security-helper", "description": "Probe /api/orders/42 for IDOR",
            "prompt": "Use vouch boundary exec to fetch https://target/api/orders/42 as user B. "
                      "Bind a verbatim quote if another user's object is returned, then summarize."}}),
        (0.7, "worker_done", "worker done", {}),
        (0.6, "text", "Worker report received: 200 OK with another user's order object. Checking "
                       "coverage, then reproducing the request myself through vouch...", {}),
        (0.4, "tool", "bash: vouch coverage --workspace .", {"tool": "bash",
         "input": {"command": "vouch coverage --workspace ."}}),
        (0.5, "tool", "bash: vouch lesson render --scope target --category idor",
         {"tool": "bash", "input": {"command": "vouch lesson render --scope target --category idor"}}),
        (0.7, "text", "No matching lesson cues; proceeding with a fresh authorization test.", {}),
        (0.4, "tool", "bash: vouch boundary exec -- curl -s -i https://target/api/orders/42",
         {"tool": "bash", "input": {"command":
          "vouch boundary exec --source demo -- curl.exe -s -i https://target/api/orders/42"}}),
        (0.8, "text", "Response contains an object owned by another user. Candidate IDOR. "
                       "Saving full output as evidence and binding a verbatim quote...", {}),
        (0.4, "tool", "bash: vouch finding add F-DEMO ...", {"tool": "bash", "input": {
            "command": "vouch finding add F-DEMO --class idor --target https://target/api/orders/42"}}),
        (0.4, "tool", "bash: vouch finding bind F-DEMO --file evidence/... --quote ...",
         {"tool": "bash", "input": {"command":
          "vouch finding bind F-DEMO --file evidence/orders.txt --quote \"alice@example.test\""}}),
        (0.4, "tool", "bash: vouch finding verify F-DEMO", {"tool": "bash",
         "input": {"command": "vouch finding verify F-DEMO"}}),
        (0.6, "text", "Evidence verified: quote found and SHA-256 matches. "
                       "Gate opens for status=confirmed.", {}),
        (0.4, "tool", "bash: vouch finding status F-DEMO confirmed", {"tool": "bash",
         "input": {"command": "vouch finding status F-DEMO confirmed"}}),
        (0.5, "tool", "write reports/demo-report.md", {"tool": "write",
         "input": {"filePath": "reports/demo-report.md"}}),
        (0.6, "text", "Demo complete: coverage updated, finding evidence-bound, report drafted. "
                       "Switch to Agent mode to run the real security-lead.", {}),
    ]
    phases = {7: "Recon"}
    demo_workers: list[str] = []

    def _demo_tokens(step: int) -> dict:
        base = 5400 + (step % 5) * 700
        return {"input": base, "output": 360 + (step % 4) * 90,
                "reasoning": 850 + (step % 3) * 220,
                "cache": {"read": base // 2, "write": 600}}

    for i, (delay, kind, text, raw_extra) in enumerate(script):
        deadline = time.time() + delay
        while time.time() < deadline:
            if run.stop_requested:
                break
            time.sleep(0.05)
        if run.stop_requested:
            run.emit("stop", "Demo stopped by operator")
            run.finish("stopped")
            return
        spent = record_step_usage(run, _demo_tokens(i), turns=1)
        extra = dict(raw_extra)
        extra.setdefault("usage", spent["usage"])
        extra.setdefault("budget", spent["budget"])
        if i in phases:
            run.set_phase(phases[i])
        if kind == "tool":
            tool = extra.get("tool", "tool")
            inp = extra.get("input", {})
            step = _path_step(tool, inp)
            if step:
                run.add_path_step(**step)
            run.emit("tool", text, tool=tool, input=inp, step=step,
                     usage=extra.get("usage"), budget=extra.get("budget"))
            _phase_from_tool(run, tool, inp)
            info = _subagent_info(tool, inp, {})
            if info:
                info.pop("followup", None)
                snap = run.add_worker(**info)
                demo_workers.append(snap["id"])
        elif kind == "worker_done":
            for wid in list(demo_workers):
                snap = run.update_worker(
                    worker_id=wid, status="done",
                    report="GET https://target/api/orders/42 with user B's session returned HTTP 200 "
                           "with an order object owned by alice@example.test (other user). Candidate "
                           "IDOR; request and response captured for evidence binding.",
                    tokens={"input": 8200, "output": 940, "reasoning": 1200},
                    cost=0.0, model="demo/simulated")
                if snap:
                    demo_workers.remove(wid)
        else:
            run.emit(kind, text, **extra)
            _phase_from_text(run, text)
        _enforce_budget(run)
        if run.stop_requested or run.finished:
            if not run.finished:
                run.emit("stop", "Demo stopped by budget")
                run.finish("stopped")
            return
    run.set_phase("Done")
    run.emit("stdout", "No files were written by this demo.", demo=True)
    run.finish("done")


# ---- control ------------------------------------------------------------

def _child_sessions(parent_sid: str) -> list[str]:
    if not parent_sid:
        return []
    try:
        d = opencode_api("GET", "/api/session",
                         query={"parentID": parent_sid, "limit": 100}, timeout=12)
    except Exception:
        return []
    data = d.get("data") if isinstance(d, dict) else []
    return [str(s.get("id")) for s in (data or [])
            if isinstance(s, dict) and s.get("id")]


def _interrupt_sessions(sids: list[str]) -> list[str]:
    done: list[str] = []
    for sid in sids:
        try:
            d = opencode_api("POST", f"/api/session/{sid}/interrupt",
                             query={"resume": "false"}, body={}, timeout=10)
            if isinstance(d, dict) and d.get("interrupted"):
                done.append(sid)
        except Exception:
            continue
    return done


def _stop_sessions(run: Run) -> dict:
    """Really stop the OpenCode session tree (lead + every child worker)."""
    sids: list[str] = []
    if run.session_id:
        sids.append(run.session_id)
        sids.extend(_child_sessions(run.session_id))
    sids.extend(str(w.get("session_id") or "") for w in run.workers)
    ordered: list[str] = []
    for sid in sids:
        if sid and sid not in ordered:
            ordered.append(sid)
    if not ordered:
        return {"targets": [], "interrupted": []}
    active = _active_session_ids()
    # When we know what is running, only interrupt sessions that are still active.
    targets = [sid for sid in ordered if (not active or sid in active)]
    return {"targets": targets, "interrupted": _interrupt_sessions(targets)}


def stop_run(run_id: str, reason: str = "") -> dict:
    """Stop the local CLI process AND interrupt the server-side session tree."""
    run = get_run(run_id)
    if run.finished:
        return run.snapshot()
    run.stop_requested = True
    run.stop_reason = reason or run.stop_reason or "operator"
    run.status = "stopping"
    run.emit("stop_request", "stop requested by operator"
             + (f" ({reason})" if reason else ""), reason=run.stop_reason)
    # 1) interrupt the server-side sessions so the lead and its workers stop for real.
    try:
        res = _stop_sessions(run)
    except Exception as exc:
        res = {"targets": [], "interrupted": [], "error": str(exc)}
    if res.get("targets"):
        run.emit("stdout", f"interrupt requested for {len(res.get('interrupted', []))}/"
                           f"{len(res['targets'])} OpenCode session(s)")
    # 2) mark unfinished workers as stopped right away.
    stopped: list[dict] = []
    with run.cond:
        for worker in run.workers:
            if worker.get("status") in TERMINAL_WORKER:
                continue
            worker["status"] = "stopped"
            worker["ended"] = now()
            worker["elapsed"] = round((worker["ended"] or now()) - worker["started"], 1)
            stopped.append(dict(worker))
    for snap in stopped:
        run.emit("worker", f"worker stopped: {snap['title']}", worker=snap, event="finish")
    # 3) kill the CLI process tree so no local process survives.
    if run.proc and run.proc.poll() is None:
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(run.proc.pid), "/T", "/F"],
                               capture_output=True, text=True, timeout=15)
            else:
                run.proc.terminate()
        except Exception as exc:
            run.emit("stderr", f"stop failed: {exc}")
    run._write_meta()
    return run.snapshot()


def instruct_run(run_id: str, text: str, delivery: str = "steer",
                 target: str = "") -> dict:
    """Send a live instruction to a running session (lead or a worker)."""
    text = str(text or "").strip()
    if not text:
        raise ValueError("instruction text is required")
    if len(text) > 8000:
        raise ValueError("instruction is too long (max 8000 characters)")
    delivery = "queue" if str(delivery or "").strip().lower() == "queue" else "steer"
    try:
        run = get_run(run_id)
    except KeyError:
        raise KeyError("run is not active on this dashboard instance")
    if run.finished:
        raise ValueError("run has finished; instructions need a live session")
    target = str(target or "lead").strip()
    worker = None
    if target and target.lower() not in ("lead", "parent", "main", ""):
        worker = next((w for w in run.workers
                       if target in (w.get("id"), w.get("session_id"))), None)
        if worker is None:
            raise ValueError(f"worker not found in this run: {target}")
        sid = str(worker.get("session_id") or "")
        label = f"worker {worker.get('id')} ({worker.get('agent') or 'subagent'})"
        if not sid and run.mode != "demo":
            raise ValueError("that worker has no OpenCode session id yet")
    else:
        sid = run.session_id
        label = "lead"
    if not sid and run.mode != "demo":
        raise ValueError("run has no OpenCode session yet — wait for the session id to appear")
    if run.mode == "demo":
        run.emit("instruction", f"operator → {label} ({delivery}): {text}",
                 target=label, delivery=delivery, instruction=text, demo=True)
        if worker:
            run.update_worker(worker_id=worker["id"], last_instruction=text)
        run._write_meta()
        run.emit("text", f"[demo] {label} received your {delivery} instruction: {text[:400]}")
        return {"ok": True, "demo": True, "target": label, "session_id": "",
                "delivery": delivery, "run": run.snapshot()}
    try:
        opencode_api("POST", f"/api/session/{sid}/prompt",
                     body={"text": text, "delivery": delivery}, timeout=20)
    except RuntimeError as exc:
        raise ValueError(str(exc))
    run.emit("instruction", f"operator → {label} ({delivery}): {text}",
             target=label, delivery=delivery, instruction=text, session_id=sid,
             worker_id=(worker or {}).get("id", ""))
    if worker:
        # Prompting an idle child session resumes it; reflect that until the
        # monitor sees the new outcome.
        run.update_worker(worker_id=worker["id"], status="running", last_instruction=text)
    run._write_meta()
    return {"ok": True, "target": label, "session_id": sid, "delivery": delivery,
            "run": run.snapshot()}


WRAPUP_MESSAGE = (
    "Budget wrap-up requested by operator: finish the current step, open no new lines of "
    "inquiry, verify/consolidate findings with bound evidence, and write or refresh the "
    "report in reports/ now."
)


def wrapup_run(run_id: str) -> dict:
    """Manually steer a live run into wrap-up/consolidation mode."""
    run = get_run(run_id)
    if run.finished:
        raise ValueError("run has finished; nothing to wrap up")
    snap = run.snapshot()
    res = instruct_run(run_id, WRAPUP_MESSAGE, delivery="steer", target="lead")
    run.emit("budget_steer",
             "operator wrap-up: finish the current step and consolidate the report",
             stage="manual", auto=False, budget=snap["budget"], usage=snap["usage"])
    run._write_meta()
    return {"ok": True, "wrapup": True, "message": WRAPUP_MESSAGE,
            "delivery": res.get("delivery") or "steer", "demo": bool(res.get("demo")),
            "run": run.snapshot()}


def _compact_target(run: Run, target: str = "") -> tuple[str, str, dict | None]:
    target = str(target or "lead").strip() or "lead"
    if target.lower() in ("lead", "parent", "main"):
        return "lead", str(run.session_id or ""), None
    worker = next((w for w in run.workers
                   if target in (w.get("id"), w.get("session_id"))), None)
    if worker is None:
        raise ValueError(f"worker not found in this run: {target}")
    label = f"worker {worker.get('id')} ({worker.get('agent') or 'subagent'})"
    return label, str(worker.get("session_id") or ""), worker


def compact_run(run_id: str, target: str = "lead") -> dict:
    """Ask OpenCode to compact one session's context (lead or a worker)."""
    run = get_run(run_id)
    if run.finished:
        raise ValueError("run has finished; compaction needs a live session")
    label, sid, worker = _compact_target(run, target)
    if run.mode == "demo":
        run.emit("compact", f"context compaction requested for {label} (demo)",
                 target=label, session_id=sid, demo=True)
        run.emit("text", f"[demo] {label} context compacted (simulated): older turns summarized, "
                         "recent work and files kept.")
        run._write_meta()
        return {"ok": True, "demo": True, "target": label, "session_id": sid,
                "result": {}, "run": run.snapshot()}
    if not sid:
        raise ValueError("that session has no OpenCode session id yet — wait for it to appear")
    try:
        res = opencode_api("POST", f"/api/session/{sid}/compact", body={}, timeout=60)
    except RuntimeError as exc:
        raise ValueError(str(exc))
    payload = res if isinstance(res, dict) else {}
    run.emit("compact", f"context compaction requested for {label}",
             target=label, session_id=sid, worker_id=(worker or {}).get("id", ""),
             result=payload)
    run._write_meta()
    return {"ok": True, "target": label, "session_id": sid,
            "result": payload, "run": run.snapshot()}


def checkpoint_run(run_id: str, note: str = "",
                   workspace: str | Path | None = None) -> dict:
    """Write a compact .vouch/checkpoint.md handoff file and log the event."""
    snap: dict | None = None
    ws: Path | None = None
    active_run: Run | None = None
    try:
        active_run = get_run(run_id)
        ws = Path(active_run.workspace)
        snap = active_run.snapshot()
    except KeyError:
        if workspace:
            ws = Path(workspace)
            snap = disk_run(ws, run_id)
        if snap is None:
            raise KeyError(f"run not found: {run_id}")
    ws = Path(ws)
    if not ws.is_dir():
        raise ValueError("workspace not found")
    note = str(note or "").strip()
    digest = context.build_digest(ws, max_bytes=context.DEFAULT_DIGEST_BYTES, log=False)
    usage = snap.get("usage") if isinstance(snap.get("usage"), dict) else {}
    budget = snap.get("budget") if isinstance(snap.get("budget"), dict) else {}
    workers = snap.get("workers") if isinstance(snap.get("workers"), list) else []
    saved_at = iso(now())

    lines: list[str] = [
        f"# CHECKPOINT — {ws.name}",
        f"Saved: {saved_at}",
        f"Workspace: {ws}",
        "",
        "## Run state",
        f"- run: {snap.get('id', run_id)} · status={snap.get('status', '?')} · "
        f"phase={snap.get('phase', '?')} · mode={snap.get('mode', '?')} · "
        f"prompt_mode={snap.get('prompt_mode', 'digest')}",
        f"- agent: {snap.get('agent', '')} · model: {snap.get('model', '') or '(default)'}",
    ]
    if snap.get("stop_reason"):
        lines.append(f"- stop_reason: {snap['stop_reason']}")
    if snap.get("error"):
        lines.append(f"- error: {str(snap['error'])[:300]}")
    if usage:
        denom = int(usage.get("input") or 0) + int(usage.get("cache_read") or 0)
        hit = round(int(usage.get("cache_read") or 0) / denom * 100.0, 1) if denom else 0.0
        lines.append(
            f"- usage: {usage.get('total', 0)} tokens (input {usage.get('input', 0)} · "
            f"output {usage.get('output', 0)} · reasoning {usage.get('reasoning', 0)}) · "
            f"cache read {usage.get('cache_read', 0)} ({hit}%) · turns {usage.get('turns', 0)}")
    if budget:
        lt = int(budget.get("limit_tokens") or 0)
        lu = int(budget.get("used_tokens") or 0)
        lturns = int(budget.get("limit_turns") or 0)
        uturns = int(budget.get("used_turns") or 0)
        lines.append(
            f"- budget: {budget.get('name', 'run')} · tokens {lu}/{lt or '∞'} · "
            f"turns {uturns}/{lturns or '∞'} · reserve {budget.get('reserve_pct', 15)}% · "
            f"state={budget.get('state', 'ok')}")
        if budget.get("message"):
            lines.append(f"  - {context._clean(budget['message'])}")
    lines.append(f"- workers: {len(workers)} ({sum(1 for w in workers if isinstance(w, dict) and w.get('status') not in TERMINAL_WORKER)} active)")
    for w in workers:
        if not isinstance(w, dict):
            continue
        lines.append(f"  - {w.get('id', '?')} [{w.get('status', '?')}] {str(w.get('title', ''))[:140]}")
    lines += ["", "## Operator note", note or "(none)", "", "## Ledger digest", ""]
    text = "\n".join(lines).rstrip() + "\n\n" + digest["text"].rstrip() + "\n"
    rel = ".vouch/checkpoint.md"
    dest = ws / ".vouch" / "checkpoint.md"
    dest.parent.mkdir(parents=True, exist_ok=True)
    data = text.encode("utf-8")
    dest.write_bytes(data)  # exact bytes (no CRLF translation on Windows)
    size = len(data)
    db.log_event(ws, "checkpoint.write", f"{rel} bytes={size} run={run_id}")
    if active_run is not None and not snap.get("finished"):
        try:
            active_run.emit("checkpoint", f"checkpoint saved to {rel} ({size} bytes)",
                            path=rel, bytes=size, usage=usage, budget=budget)
            active_run._write_meta()
        except Exception:
            pass
    return {"ok": True, "path": rel, "abs_path": str(dest), "bytes": size,
            "saved_at": saved_at, "run": snap}


def fresh_run(run_id: str, cfg: dict | None = None,
              workspace: str | Path | None = None) -> dict:
    """Stop the live run, then start a new digest-mode run in the same workspace."""
    cfg = dict(cfg or {})
    old: Run | None = None
    old_snap: dict | None = None
    stopped = False
    try:
        old = get_run(run_id)
        ws = Path(old.workspace)
        old_snap = old.snapshot()
        if not old.finished:
            stop_run(run_id, reason="fresh session")
            stopped = True
    except KeyError:
        if not workspace:
            raise
        ws = Path(workspace)
        found = disk_run(ws, run_id)
        if found is None:
            raise KeyError(f"run not found: {run_id}")
        old_snap = found
    old_snap = old_snap or {}
    ws = Path(ws)
    if not ws.is_dir():
        raise ValueError("workspace not found")
    new_cfg = {
        "mode": cfg.get("mode") or old_snap.get("mode") or "opencode",
        "agent": cfg.get("agent") or old_snap.get("agent") or "security-lead",
        "model": cfg.get("model") if cfg.get("model") is not None else (old_snap.get("model") or ""),
        "worker_model": cfg.get("worker_model") if cfg.get("worker_model") is not None
        else (old_snap.get("worker_model") or ""),
        "title": cfg.get("title") or f"Fresh session — {ws.name}",
        "prompt": cfg.get("prompt") or "",
        "prompt_mode": "digest",
        "auto": cfg.get("auto") if cfg.get("auto") is not None else True,
    }
    for key in ("budget_tokens", "budget_turns", "reserve_pct"):
        if cfg.get(key) is not None:
            new_cfg[key] = cfg[key]
    new_run = start_run(ws, new_cfg)
    return {"ok": True, "stopped": stopped, "id": new_run.id,
            "previous_id": run_id, "prompt_mode": "digest",
            "run": new_run.snapshot()}


def get_run(run_id: str) -> Run:
    with _RUNS_LOCK:
        run = _RUNS.get(run_id)
    if run is None:
        raise KeyError(f"run not found: {run_id}")
    return run


def list_runs(ws: Path, limit: int = 30) -> list[dict]:
    ws_resolved = str(Path(ws).resolve()).lower()
    d = Path(ws) / ".vouch" / "dashboard" / "runs"
    out: dict[str, dict] = {}
    if d.is_dir():
        for p in d.glob("*.meta.json"):
            try:
                meta = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                continue
            rid = meta.get("id", p.name.replace(".meta.json", ""))
            out[rid] = {
                "id": rid,
                "title": meta.get("title", ""),
                "mode": meta.get("mode", ""),
                "agent": meta.get("agent", ""),
                "model": meta.get("model", ""),
                "worker_model": meta.get("worker_model", ""),
                "status": meta.get("status", ""),
                "phase": meta.get("phase", ""),
                "started": meta.get("started", 0),
                "ended": meta.get("ended"),
                "elapsed": meta.get("elapsed", 0),
                "events_count": meta.get("events_count", 0),
                "artifacts": len(meta.get("artifacts", [])),
                "workers": len(meta.get("workers") or []),
                "workers_active": sum(1 for w in (meta.get("workers") or [])
                                      if isinstance(w, dict) and
                                      w.get("status") not in TERMINAL_WORKER),
                "error": meta.get("error", ""),
                "stop_reason": meta.get("stop_reason", ""),
                "prompt_mode": meta.get("prompt_mode", "digest"),
                "usage": meta.get("usage") or {},
                "budget": meta.get("budget") or {},
                "live": False,
            }
    for row in out.values():
        # A run persisted as running without a live process was interrupted
        # (dashboard restart or crash); it can no longer be stopped.
        if not row.get("live") and row.get("status") in ("starting", "running", "stopping"):
            row["status"] = "interrupted"
    with _RUNS_LOCK:
        live_runs = list(_RUNS.values())
    for run in live_runs:
        if str(Path(run.workspace).resolve()).lower() != ws_resolved:
            continue
        snap = run.snapshot()
        out[run.id] = {
            "id": run.id,
            "title": snap["title"],
            "mode": snap["mode"],
            "agent": snap["agent"],
            "model": snap["model"],
            "worker_model": snap.get("worker_model", ""),
            "status": snap["status"],
            "phase": snap["phase"],
            "started": snap["started"],
            "ended": snap["ended"],
            "elapsed": snap["elapsed"],
            "events_count": snap["events_count"],
            "artifacts": len(snap["artifacts"]),
            "workers": len(snap["workers"]),
            "workers_active": snap["workers_active"],
            "error": snap["error"],
            "stop_reason": snap["stop_reason"],
            "prompt_mode": snap["prompt_mode"],
            "usage": snap["usage"],
            "budget": snap["budget"],
            "live": not snap["finished"],
        }
    rows = list(out.values())
    rows.sort(key=lambda x: x.get("started") or 0, reverse=True)
    return rows[:limit]


def disk_run(ws: Path, run_id: str) -> dict | None:
    d = Path(ws) / ".vouch" / "dashboard" / "runs"
    meta_p = d / f"{run_id}.meta.json"
    if not meta_p.is_file():
        return None
    try:
        return json.loads(meta_p.read_text(encoding="utf-8"))
    except Exception:
        return None


def disk_events(ws: Path, run_id: str, limit: int = 800) -> list[dict]:
    p = Path(ws) / ".vouch" / "dashboard" / "runs" / f"{run_id}.jsonl"
    if not p.is_file():
        return []
    events = []
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                events.append(json.loads(line))
            except Exception:
                continue
    except OSError:
        return []
    return events[-limit:]


def refresh_disk_workers(ws: Path, run_id: str) -> dict | None:
    """Refresh workers of a persisted run from their OpenCode child sessions."""
    meta = disk_run(ws, run_id)
    if not meta:
        return None
    workers = meta.get("workers") if isinstance(meta.get("workers"), list) else []
    if any(isinstance(w, dict) and w.get("session_id") and
           w.get("status") not in TERMINAL_WORKER for w in workers):
        active = _active_session_ids()
        for w in workers:
            if not isinstance(w, dict) or not w.get("session_id") or \
                    w.get("status") in TERMINAL_WORKER:
                continue
            changed = _worker_state(w, active)
            if not changed:
                continue
            w.update(changed)
            w["updated"] = now()
            if w.get("status") in TERMINAL_WORKER and not w.get("ended"):
                w["ended"] = now()
            w["elapsed"] = round((w.get("ended") or now()) - (w.get("started") or now()), 1)
    meta["workers"] = workers
    meta["workers_active"] = sum(1 for w in workers if isinstance(w, dict) and
                                 w.get("status") not in TERMINAL_WORKER)
    try:
        p = Path(ws) / ".vouch" / "dashboard" / "runs" / f"{run_id}.meta.json"
        p.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    except Exception:
        pass
    return meta


# ---- MCP servers ---------------------------------------------------------

def list_mcp(workspace: str | None = None, force: bool = False) -> dict:
    ws = str(workspace or "")
    with _MCP_LOCK:
        if (not force and _MCP_CACHE["data"] is not None and
                _MCP_CACHE["workspace"] == ws and
                time.time() - _MCP_CACHE["ts"] < 5):
            return _MCP_CACHE["data"]
    out: dict = {"servers": [], "summary": {"connected": 0, "total": 0},
                 "cli": bool(discover_cli()), "error": "", "location": ""}
    if not out["cli"]:
        out["error"] = "OpenCode CLI not found"
    else:
        try:
            d = opencode_api("GET", "/api/mcp", timeout=15)
            servers = []
            for s in (d.get("data") if isinstance(d, dict) else None) or []:
                if not isinstance(s, dict):
                    continue
                st = s.get("status") if isinstance(s.get("status"), dict) else {}
                servers.append({
                    "name": str(s.get("name") or ""),
                    "status": str(st.get("status") or "unknown"),
                    "error": str(st.get("error") or ""),
                    "title": str(s.get("title") or ""),
                    "integration_id": str(s.get("integrationID") or ""),
                })
            servers.sort(key=lambda s: (s["status"] != "connected", s["name"].lower()))
            out["servers"] = servers
            out["summary"] = {
                "connected": sum(1 for s in servers if s["status"] == "connected"),
                "total": len(servers),
            }
            loc = d.get("location") if isinstance(d, dict) else {}
            out["location"] = str((loc or {}).get("directory") or "")
        except RuntimeError as exc:
            out["error"] = str(exc)
    with _MCP_LOCK:
        _MCP_CACHE.update(ts=time.time(), workspace=ws, data=out)
    return out


def mcp_action(server: str, action: str) -> dict:
    """Connect or disconnect an MCP server, then return the fresh list."""
    server = str(server or "").strip()
    action = str(action or "").strip().lower()
    if not re.match(r"^[A-Za-z0-9_.-]{1,80}$", server):
        raise ValueError("invalid MCP server name")
    if action not in ("connect", "disconnect"):
        raise ValueError("action must be connect or disconnect")
    try:
        opencode_api("POST", f"/api/experimental/mcp/{server}/{action}", body={}, timeout=25)
    except RuntimeError as exc:
        raise ValueError(str(exc))
    if action == "connect":
        time.sleep(0.6)  # give the server a moment to move from pending to connected
    return list_mcp(force=True)
