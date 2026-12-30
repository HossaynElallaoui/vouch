"""Resumable, isolated pipeline runner for OSINT -> DAST -> Pentest workflows.

Each stage module runs in its own invocation with:
  * a pinned input snapshot (upstream release artifacts or an imported bundle)
  * immutable work units with digests: resume skips unchanged completed units
  * per-stage AI/token/call/wall budgets + rate-limit spacing + vouched usage
  * explicit pause states: paused (budget/time/max-units) and awaiting_human
  * promotion gates at the stage boundary (scope/program guard, evidence hash
    validation, dedupe, thresholds, human approval) -> immutable release
  * adapters: per-unit external commands (any tool), OpenCode agent stages
    (security-helper with the stage methodology skills), scope-seeded OSINT,
    VulnMCP intel lookups; usage can be reported back for budget accounting
  * methodology context (phase, skill ids, instructions, stop conditions) from
    the default bb-methodology template in every unit's input + environment
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from pathlib import Path

from vouch import artifacts, db, knowledge, stages

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DEFAULT_BUDGET = {"tokens": 0, "calls": 0, "wall_seconds": 0}
_RETRYABLE_UNITS = ("pending", "failed", "blocked")
_URL_RE = re.compile(r"https?://[^\s<>\"'`)\]]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_GATE_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(>=|<=|==|!=|>|<)\s*(.+?)\s*$")


# ---- small helpers -------------------------------------------------------

def pipeline_dir(ws: Path) -> Path:
    return Path(ws) / ".vouch" / "pipeline"


def pipeline_def_path(ws: Path) -> Path:
    return pipeline_dir(ws) / "pipeline.json"


_ACTIVE_RUNS: set[str] = set()
_ACTIVE_RUNS_LOCK = threading.Lock()
_ACTIVE_PROCS: dict[str, list] = {}
_ACTIVE_PROCS_LOCK = threading.Lock()


def _stop_marker_path(ws: Path, pipeline_run_id: str) -> Path:
    return pipeline_dir(ws) / "stop" / f"{pipeline_run_id}.flag"


def _stop_requested(ws: Path, pipeline_run_id: str | None) -> bool:
    prid = str(pipeline_run_id or "").strip()
    if not prid:
        return False
    return _stop_marker_path(Path(ws), prid).is_file()


def _clear_stop(ws: Path, pipeline_run_id: str | None) -> None:
    prid = str(pipeline_run_id or "").strip()
    if not prid:
        return
    try:
        _stop_marker_path(Path(ws), prid).unlink()
    except OSError:
        pass


def _register_proc(pipeline_run_id: str | None, proc) -> None:
    prid = str(pipeline_run_id or "").strip()
    if not prid:
        return
    with _ACTIVE_PROCS_LOCK:
        _ACTIVE_PROCS.setdefault(prid, []).append(proc)


def _unregister_proc(pipeline_run_id: str | None, proc) -> None:
    prid = str(pipeline_run_id or "").strip()
    if not prid:
        return
    with _ACTIVE_PROCS_LOCK:
        items = _ACTIVE_PROCS.get(prid) or []
        if proc in items:
            items.remove(proc)
        if not items:
            _ACTIVE_PROCS.pop(prid, None)


def _terminate_proc(proc) -> None:
    try:
        if proc.poll() is not None:
            return
    except Exception:
        return
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                           capture_output=True, timeout=10)
        else:
            proc.terminate()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _run_process(ws: Path, run: dict, cmd, *, cwd: str, env: dict,
                 timeout: float | None, shell: bool = False) -> dict:
    """Spawn an adapter subprocess, tracking it so `pipeline stop` can kill it."""
    prid = str(run.get("pipeline_run_id") or "")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    try:
        proc = subprocess.Popen(
            cmd, shell=shell, cwd=cwd, env=env, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
            creationflags=flags)
    except OSError as exc:
        return {"returncode": None, "stdout": "", "stderr": "", "timed_out": False,
                "stopped": False, "error": exc}
    _register_proc(prid, proc)
    out_chunks: list[str] = []
    err_chunks: list[str] = []

    def _drain(stream, bucket: list[str]) -> None:
        try:
            bucket.append(stream.read() or "")
        except Exception:
            pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()
    started = time.time()
    stopped = timed_out = False
    try:
        while proc.poll() is None:
            if _stop_requested(ws, prid):
                stopped = True
                _terminate_proc(proc)
                break
            if timeout and (time.time() - started) >= timeout:
                timed_out = True
                _terminate_proc(proc)
                break
            time.sleep(0.2)
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        t_out.join(timeout=3)
        t_err.join(timeout=3)
    finally:
        _unregister_proc(prid, proc)
        try:
            if proc.poll() is None:
                _terminate_proc(proc)
        except Exception:
            pass
    return {"returncode": proc.returncode, "stdout": "".join(out_chunks),
            "stderr": "".join(err_chunks), "timed_out": timed_out,
            "stopped": stopped, "error": None}


def _read_json_file(path: Path, what: str):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise db.VouchError(f"cannot read {what} ({path}): {exc}")
    except json.JSONDecodeError as exc:
        raise db.VouchError(f"invalid JSON in {what} ({path}): {exc}")


def _load_json_col(text: str, default):
    if not text:
        return default
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return default


def _deep_merge(base: dict, patch: dict | None) -> dict:
    out = json.loads(json.dumps(base or {}))
    for k, v in (patch or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def _sha_digest(obj) -> str:
    return "sha256:" + artifacts.sha256_hex(artifacts.canonical_json(obj).encode("utf-8"))


def _tail(text: str, n: int = 400) -> str:
    text = " ".join(str(text or "").split())
    return text[-n:]


def _discover_opencode_cli() -> str:
    """Locate the OpenCode CLI for agent-adapter stages."""
    candidates = [
        os.environ.get("VOUCH_OPENCODE_CLI"),
        os.environ.get("OPENCODE_CLI"),
        str(Path(os.environ.get("LOCALAPPDATA", "")) /
            "Programs/ai.opencode.desktop/resources/opencode-cli.exe"),
        str(Path(os.environ.get("APPDATA", "")) /
            "ai.opencode.desktop/cli/2.5.1-x64/opencode-cli.exe"),
        shutil.which("opencode-cli"),
        shutil.which("opencode"),
    ]
    for c in candidates:
        c = str(c or "").strip().strip('"')
        if c and Path(c).is_file():
            return c
    return ""


# ---- program/pipeline setup ---------------------------------------------

_LEGACY_DEFAULT_V1 = {
    "apiVersion": "pipeline/v1",
    "id": "default-web",
    "version": "1",
    "stages": [
        {"id": "osint", "module": "osint", "version": "1.0.0", "inputs": {}},
        {"id": "intel", "module": "intel", "version": "1.0.0",
         "inputs": {"sources": [{"from": "osint", "port": "assets"}]}},
        {"id": "dast", "module": "dast", "version": "1.0.0",
         "inputs": {"targets": [{"from": "osint", "port": "assets"}],
                    "knowledge": [{"from": "intel", "port": "intel"}]}},
        {"id": "pentest", "module": "pentest", "version": "1.0.0",
         "inputs": {"targets": [{"from": "osint", "port": "assets"}],
                    "leads": [{"from": "dast", "port": "leads"}],
                    "knowledge": [{"from": "intel", "port": "intel"}]}},
    ],
}


def _is_legacy_default_pipeline(ws: Path) -> bool:
    """True when the workspace still has the untouched v1 default-web template."""
    p = pipeline_def_path(ws)
    if not p.is_file():
        return False
    try:
        defn = _read_json_file(p, "pipeline definition")
    except db.VouchError:
        return False
    return isinstance(defn, dict) and defn == _LEGACY_DEFAULT_V1


def load_pipeline_def(ws: Path, registry: dict[str, dict] | None = None) -> dict:
    registry = registry if registry is not None else stages.load_registry(ws)
    p = pipeline_def_path(ws)
    if _is_legacy_default_pipeline(ws):
        defn = stages.default_pipeline()
        stages.validate_pipeline(defn, registry)
        p.write_text(json.dumps(defn, indent=2, ensure_ascii=False) + "\n",
                     encoding="utf-8")
        return defn
    defn = _read_json_file(p, "pipeline definition") if p.is_file() else stages.default_pipeline()
    stages.validate_pipeline(defn, registry)
    return defn


def save_pipeline_def(ws: Path, defn: dict) -> dict:
    registry = stages.load_registry(ws)
    validation = stages.validate_pipeline(defn, registry)
    pdir = pipeline_dir(ws)
    pdir.mkdir(parents=True, exist_ok=True)
    pipeline_def_path(ws).write_text(json.dumps(defn, indent=2, ensure_ascii=False) + "\n",
                                     encoding="utf-8")
    return {"ok": True, "validation": validation, "file": str(pipeline_def_path(ws))}


def _install_default_pipeline(ws: Path, reg: dict[str, dict]) -> dict:
    defn = stages.default_pipeline()
    stages.validate_pipeline(defn, reg)
    pfile = pipeline_def_path(ws)
    pfile.write_text(json.dumps(defn, indent=2, ensure_ascii=False) + "\n",
                     encoding="utf-8")
    return defn


def _template_dirs(ws: Path | None = None) -> list[Path]:
    dirs: list[Path] = []
    if ws is not None:
        dirs.append(pipeline_dir(ws) / "templates")
    env = os.environ.get("VOUCH_TEMPLATES_DIR") or ""
    for part in env.split(os.pathsep):
        if part.strip():
            dirs.append(Path(part.strip()).expanduser())
    return dirs


def _template_brief(tid: str, meta: dict, *, source: str, path: str = "",
                    builtin: bool = False) -> dict:
    defn = meta.get("definition") if isinstance(meta, dict) else {}
    defn = defn if isinstance(defn, dict) else {}
    stage_ids = [str(e.get("id") or "") for e in (defn.get("stages") or [])
                 if isinstance(e, dict)]
    meth = defn.get("methodology") if isinstance(defn.get("methodology"), dict) else {}
    return {
        "id": tid,
        "title": str(meta.get("title") or tid),
        "description": str(meta.get("description") or ""),
        "version": str(defn.get("version") or ""),
        "methodology": str(meth.get("name") or ""),
        "stages": stage_ids,
        "stage_count": len(stage_ids),
        "source": source,
        "path": path,
        "builtin": builtin,
    }


def list_templates(ws: Path | None = None) -> list[dict]:
    """Built-in pipeline templates plus `<ws>/.vouch/pipeline/templates/*.json`."""
    ws = Path(ws) if ws is not None else None
    out: list[dict] = []
    ids: set[str] = set()
    for tid, meta in sorted(stages.builtin_templates().items()):
        out.append(_template_brief(tid, meta, source="builtin", builtin=True))
        ids.add(tid)
    for d in _template_dirs(ws):
        if not d.is_dir():
            continue
        for fp in sorted(d.glob("*.json")):
            try:
                defn = json.loads(fp.read_text(encoding="utf-8-sig"))
            except (OSError, json.JSONDecodeError) as exc:
                out.append({
                    "id": fp.stem, "title": fp.stem, "description": "",
                    "version": "", "methodology": "", "stages": [],
                    "stage_count": 0, "source": "workspace", "path": str(fp),
                    "builtin": False, "error": str(exc),
                })
                continue
            if not isinstance(defn, dict):
                continue
            tid = str(defn.get("id") or fp.stem).strip() or fp.stem
            if tid in ids:
                tid = fp.stem
            if tid in ids:
                tid = f"{tid}-{len(out)}"
            ids.add(tid)
            meta = {
                "title": defn.get("title") or fp.stem,
                "description": defn.get("description") or "",
                "definition": defn,
            }
            out.append(_template_brief(tid, meta, source="workspace", path=str(fp)))
    return out


def resolve_template(ws: Path | None, template: str) -> tuple[dict, dict]:
    """Resolve a built-in template id, workspace template id/filename, or JSON path."""
    raw = str(template or "").strip()
    if not raw:
        raise db.VouchError("pipeline template id or path is required")
    builtins = stages.builtin_templates()
    if raw in builtins:
        return copy.deepcopy(builtins[raw]["definition"]), {
            "id": raw, "source": "builtin", "path": "", "builtin": True}
    p = Path(raw).expanduser()
    if p.is_file():
        return _read_json_file(p, "pipeline template"), {
            "id": p.stem, "source": "file", "path": str(p), "builtin": False}
    for d in _template_dirs(ws):
        if not d.is_dir():
            continue
        for fp in sorted(d.glob("*.json")):
            try:
                defn = json.loads(fp.read_text(encoding="utf-8-sig"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(defn, dict):
                continue
            if raw in (str(defn.get("id") or ""), fp.stem, fp.name):
                return defn, {"id": raw, "source": "workspace",
                              "path": str(fp), "builtin": False}
    available = ", ".join(t["id"] for t in list_templates(ws)) or "none"
    raise db.VouchError(
        f"unknown pipeline template: {raw!r} (available: {available})")


def install_template(ws: Path, template: str) -> dict:
    ws = Path(ws)
    defn, meta = resolve_template(ws, template)
    res = save_pipeline_def(ws, defn)
    return {"ok": True, "template": meta, **res}


def init_pipeline(ws: Path, *, name: str | None = None, profile: dict | None = None,
                  template: str | None = None, repin_scope: bool = False) -> dict:
    ws = Path(ws)
    con = db.connect_workspace(ws)
    try:
        prog = artifacts.init_program(con, ws, name=name, profile=profile,
                                      repin_scope=repin_scope)
        con.commit()
        pdir = pipeline_dir(ws)
        (pdir / "stages").mkdir(parents=True, exist_ok=True)
        reg = stages.load_registry(ws)
        pfile = pipeline_def_path(ws)
        upgraded = False
        if template:
            defn, _tmeta = resolve_template(ws, template)
            stages.validate_pipeline(defn, reg)
            pfile.write_text(json.dumps(defn, indent=2, ensure_ascii=False) + "\n",
                             encoding="utf-8")
        elif not pfile.is_file():
            _install_default_pipeline(ws, reg)
        elif _is_legacy_default_pipeline(ws):
            _install_default_pipeline(ws, reg)
            upgraded = True
        defn = load_pipeline_def(ws, reg)
        out = {
            "ok": True,
            "program": artifacts.get_program(con),
            "pipeline": defn,
            "pipeline_file": str(pfile),
            "stage_modules": sorted(reg),
            "upgraded_default": upgraded,
        }
    finally:
        con.close()
    return out


# ---- rows / summaries ----------------------------------------------------

def _get_pipeline_run(con, prid: str) -> dict:
    row = con.execute("SELECT * FROM pipeline_runs WHERE id=?", (str(prid),)).fetchone()
    if row is None:
        raise db.VouchError(f"pipeline run not found: {prid}")
    return {
        "id": row["id"],
        "pipeline_id": row["pipeline_id"],
        "pipeline_version": row["pipeline_version"],
        "definition": _load_json_col(row["definition_json"], {}),
        "program_id": row["program_id"],
        "scope_snapshot": row["scope_snapshot"],
        "status": row["status"],
        "current_stage": row["current_stage"],
        "stage_runs": _load_json_col(row["stage_runs_json"], {}),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _save_pipeline_run(con, prid: str, *, status: str | None = None,
                       current_stage: str | None = None,
                       stage_runs: dict | None = None) -> None:
    sets = ["updated_at=?"]
    vals: list = [db.now()]
    if status is not None:
        sets.append("status=?")
        vals.append(status)
    if current_stage is not None:
        sets.append("current_stage=?")
        vals.append(current_stage)
    if stage_runs is not None:
        sets.append("stage_runs_json=?")
        vals.append(artifacts.canonical_json(stage_runs))
    vals.append(prid)
    con.execute(f"UPDATE pipeline_runs SET {', '.join(sets)} WHERE id=?", vals)


def _get_stage_run(con, run_id: str) -> dict:
    row = con.execute("SELECT * FROM stage_runs WHERE id=?", (str(run_id),)).fetchone()
    if row is None:
        raise db.VouchError(f"stage run not found: {run_id}")
    return {
        "id": row["id"],
        "pipeline_run_id": row["pipeline_run_id"],
        "pipeline_id": row["pipeline_id"],
        "pipeline_version": row["pipeline_version"],
        "stage_id": row["stage_id"],
        "module_id": row["module_id"],
        "stage_version": row["stage_version"],
        "program_id": row["program_id"],
        "scope_snapshot": row["scope_snapshot"],
        "config": _load_json_col(row["config_json"], {}),
        "config_digest": row["config_digest"],
        "input_artifact_ids": _load_json_col(row["input_artifact_ids_json"], []),
        "input_release_ids": _load_json_col(row["input_release_ids_json"], []),
        "input_digest": row["input_digest"],
        "status": row["status"],
        "budget": _load_json_col(row["budget_json"], {}),
        "usage": _load_json_col(row["usage_json"], {}),
        "promotion": _load_json_col(row["promotion_json"], {}),
        "release_id": row["release_id"],
        "pause_reason": row["pause_reason"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _save_stage_run(con, run_id: str, *, status: str | None = None,
                    usage: dict | None = None, budget: dict | None = None,
                    promotion: dict | None = None, release_id: str | None = None,
                    pause_reason: str | None = None) -> None:
    sets = ["updated_at=?"]
    vals: list = [db.now()]
    for key, val in (("status", status), ("release_id", release_id),
                     ("pause_reason", pause_reason)):
        if val is not None:
            sets.append(f"{key}=?")
            vals.append(val)
    for key, val in (("usage", usage), ("budget", budget), ("promotion", promotion)):
        if val is not None:
            sets.append(f"{key}_json=?")
            vals.append(artifacts.canonical_json(val))
    vals.append(run_id)
    con.execute(f"UPDATE stage_runs SET {', '.join(sets)} WHERE id=?", vals)


def _unit_rows(con, run_id: str) -> list[dict]:
    rows = con.execute("SELECT * FROM stage_units WHERE run_id=? ORDER BY rowid", (run_id,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["input"] = _load_json_col(d.pop("input_json"), {})
        d["artifacts"] = _load_json_col(d.pop("artifacts_json"), [])
        out.append(d)
    return out


def _save_unit(con, run_id: str, unit_key: str, *, status: str | None = None,
               artifacts_list: list[str] | None = None, reason: str | None = None) -> None:
    sets = ["updated_at=?"]
    vals: list = [db.now()]
    if status is not None:
        sets.append("status=?")
        vals.append(status)
    if artifacts_list is not None:
        sets.append("artifacts_json=?")
        vals.append(artifacts.canonical_json(list(artifacts_list)))
    if reason is not None:
        sets.append("reason=?")
        vals.append(reason[:1000])
    vals += [run_id, unit_key]
    con.execute(f"UPDATE stage_units SET {', '.join(sets)} WHERE run_id=? AND unit_key=?", vals)


def _artifact_brief(env: dict) -> dict:
    return {
        "artifact_id": env["artifact_id"],
        "type": env["type"],
        "subtype": env.get("subtype", ""),
        "dedupe_key": env["dedupe_key"],
        "origin": env["origin"],
        "trust": env["trust"],
        "signal": env.get("signal") or {},
        "payload": env.get("payload") or {},
    }


def _redact_for_adapter(env: dict) -> dict:
    """Secret-sensitivity artifacts pass metadata/refs only, never payload."""
    out = dict(env)
    if env.get("sensitivity") == "secret":
        out["payload"] = {"redacted": True}
    return out


# ---- promotion policy ----------------------------------------------------

def _score(env: dict):
    sig = env.get("signal") or {}
    if isinstance(sig.get("score"), (int, float)):
        return float(sig["score"])
    payload = env.get("payload") or {}
    if isinstance(payload.get("confidence"), (int, float)):
        return float(payload["confidence"])
    return None


def _confidence(env: dict):
    sig = env.get("signal") or {}
    if isinstance(sig.get("confidence"), (int, float)):
        return float(sig["confidence"])
    payload = env.get("payload") or {}
    if isinstance(payload.get("confidence"), (int, float)):
        return float(payload["confidence"])
    return None


def _severity_rank(env: dict) -> int:
    payload = env.get("payload") or {}
    sig = env.get("signal") or {}
    for val in (payload.get("severity"), payload.get("impact"),
                sig.get("severity"), sig.get("impact")):
        if isinstance(val, str) and val.strip().lower() in SEVERITY_RANK:
            return SEVERITY_RANK[val.strip().lower()]
    return -1


def _compare(lhs: float, op: str, rhs: float) -> bool:
    if op == ">=":
        return lhs >= rhs
    if op == "<=":
        return lhs <= rhs
    if op == ">":
        return lhs > rhs
    if op == "<":
        return lhs < rhs
    if op == "==":
        return lhs == rhs
    if op == "!=":
        return lhs != rhs
    return False


def _gate_matches(cond: str, env: dict) -> bool:
    cond = str(cond or "").strip()
    if not cond:
        return False
    if cond == "always":
        return True
    m = _GATE_RE.match(cond)
    if not m:
        return False
    field, op, raw = m.group(1), m.group(2), m.group(3).strip()
    if field in ("impact", "severity"):
        rv = SEVERITY_RANK.get(raw.strip('"\'').lower())
        if rv is None:
            return False
        return _compare(_severity_rank(env), op, rv)
    if field in ("confidence", "signal", "score"):
        val = _confidence(env) if field == "confidence" else _score(env)
        if val is None:
            return False
        try:
            return _compare(float(val), op, float(raw))
        except ValueError:
            return False
    if field in ("trust", "origin"):
        lhs = str(env.get(field) or "")
        rhs = raw.strip('"\'')
        if op == "==":
            return lhs == rhs
        if op == "!=":
            return lhs != rhs
        return False
    return False


def _evidence_refs_valid(ws: Path, refs: list[dict]) -> bool:
    root = Path(ws).resolve()
    for ref in refs or []:
        if not isinstance(ref, dict):
            return False
        raw_path = str(ref.get("path") or "").strip()
        sha = str(ref.get("sha256") or "").strip().lower()
        if sha.startswith("sha256:"):
            sha = sha[7:]
        if not raw_path or not sha:
            return False
        p = Path(raw_path)
        if not p.is_absolute():
            p = Path(ws) / p
        try:
            resolved = p.resolve()
            resolved.relative_to(root)
        except (OSError, ValueError):
            return False
        if not resolved.is_file():
            return False
        try:
            actual = artifacts.sha256_hex(resolved.read_bytes())
        except OSError:
            return False
        if actual != sha:
            return False
    return True


def _eval_promotion_rule(ws: Path, env: dict, rule: dict) -> tuple[str, str]:
    """Return (promote|suppress|gate, reason)."""
    if rule.get("always"):
        return "promote", ""
    refs = env.get("evidence_refs") or []
    if rule.get("require_evidence_refs"):
        if not refs:
            return "suppress", "missing_evidence"
        if not _evidence_refs_valid(ws, refs):
            return "suppress", "invalid_evidence"
    req_trust = rule.get("require_trust")
    if req_trust and env.get("trust") not in req_trust:
        return "suppress", "untrusted"
    if rule.get("min_signal") is not None:
        sc = _score(env)
        if sc is None or sc < float(rule["min_signal"]):
            return "suppress", "below_threshold"
    if rule.get("min_confidence") is not None:
        sc = _confidence(env)
        if sc is None or sc < float(rule["min_confidence"]):
            return "suppress", "below_threshold"
    gates = rule.get("human_gate_when") or []
    if isinstance(gates, str):
        gates = [gates]
    for cond in gates:
        if _gate_matches(cond, env):
            return "gate", f"human_gate:{cond}"
    return "promote", ""


# ---- stage inputs / run creation -----------------------------------------

def _effective_budget(manifest: dict, config: dict, profile: dict,
                      overrides: dict | None = None) -> dict:
    mb = (manifest.get("ai") or {}).get("budget") or {}
    pb = (profile or {}).get("budget") or {}
    out = {
        "tokens": int(mb.get("tokens", pb.get("tokens", 0)) or 0),
        "calls": int(mb.get("calls", pb.get("calls", 0)) or 0),
        "wall_seconds": int(mb.get("wall_seconds", pb.get("wall_seconds", 0)) or 0),
    }
    cfg_b = config.get("budget") if isinstance(config.get("budget"), dict) else {}
    for k in ("tokens", "calls", "wall_seconds"):
        if k in cfg_b and cfg_b[k] is not None:
            out[k] = int(cfg_b[k] or 0)
    for k, val in (overrides or {}).items():
        if k in out and val is not None:
            out[k] = int(val or 0)
    return out


def _unit_candidates(manifest: dict, entry: dict, stage_inputs: dict[str, list[dict]],
                     standalone: bool = False) -> tuple[str, list[dict]]:
    ex = manifest.get("execution") or {}
    source = str(ex.get("unit_source") or "input_artifact")
    inputs_decl = manifest.get("inputs") or []
    accepts = set()
    for p in inputs_decl:
        accepts.update(p.get("accepts") or [])
    all_arts: list[dict] = []
    seen: set[str] = set()
    for port_items in stage_inputs.values():
        for a in port_items:
            if a["artifact_id"] not in seen:
                seen.add(a["artifact_id"])
                all_arts.append(a)
    if source == "scope":
        return source, all_arts
    if source == "asset":
        return source, [a for a in all_arts if a["type"] == "asset"]
    if source == "lead":
        return source, [a for a in all_arts if a["type"] == "lead"]
    if source == "observation":
        return source, [a for a in all_arts if a["type"] == "observation"]
    if source == "finding":
        return source, [a for a in all_arts if a["type"] == "finding"]
    return source, [a for a in all_arts if a["type"] in accepts]


def _create_stage_run(con, ws: Path, prog: dict, pipeline_run_id: str,
                      defn: dict, entry: dict, manifest: dict,
                      stage_inputs: dict[str, list[dict]], input_release_ids: list[str],
                      config: dict, budget: dict, standalone: bool) -> dict:
    stage_id = entry["id"]
    module_id = manifest["metadata"]["id"]
    version = str(manifest["metadata"]["version"])
    config_digest = _sha_digest(config)
    all_arts: list[dict] = []
    seen: set[str] = set()
    for items in stage_inputs.values():
        for a in items:
            if a["artifact_id"] not in seen:
                seen.add(a["artifact_id"])
                all_arts.append(a)
    all_arts.sort(key=lambda a: a["artifact_id"])
    input_ids = [a["artifact_id"] for a in all_arts]
    input_digest = _sha_digest([[a["artifact_id"], a["content_digest"]] for a in all_arts])
    run_id = "srun_" + secrets.token_hex(8)
    ts = db.now()
    usage = {"tokens": 0, "calls": 0, "turns": 0, "knowledge_calls": 0,
             "units_total": 0, "units_done": 0, "units_failed": 0,
             "units_blocked": 0, "units_skipped": 0}
    con.execute(
        "INSERT INTO stage_runs(id, pipeline_run_id, pipeline_id, pipeline_version, stage_id, "
        "module_id, stage_version, program_id, scope_snapshot, config_json, config_digest, "
        "input_artifact_ids_json, input_release_ids_json, input_digest, status, budget_json, "
        "usage_json, promotion_json, release_id, pause_reason, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (run_id, pipeline_run_id, defn.get("id", ""), str(defn.get("version") or ""),
         stage_id, module_id, version, prog["program_id"], prog["scope_snapshot"],
         artifacts.canonical_json(config), config_digest,
         artifacts.canonical_json(input_ids), artifacts.canonical_json(sorted(input_release_ids)),
         input_digest, "running", artifacts.canonical_json(budget),
         artifacts.canonical_json(usage), "{}", "", "", ts, ts))

    source, candidates = _unit_candidates(manifest, entry, stage_inputs, standalone)
    if source != "scope":
        for art in candidates:
            unit_key = f"{art['type']}:{art['artifact_id']}"
            unit_digest = _sha_digest({
                "stage_version": version,
                "config_digest": config_digest,
                "scope_snapshot": prog["scope_snapshot"],
                "program_id": prog["program_id"],
                "unit_key": unit_key,
                "unit_artifact_digest": art["content_digest"],
                "input_digest": input_digest,
            })
            con.execute(
                "INSERT INTO stage_units(run_id, unit_key, unit_digest, input_json, status, "
                "artifacts_json, reason, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (run_id, unit_key, unit_digest,
                 artifacts.canonical_json({"unit_artifact_id": art["artifact_id"]}),
                 "pending", "[]", "", ts, ts))
            usage["units_total"] += 1
    else:
        unit_key = "scope"
        unit_digest = _sha_digest({
            "stage_version": version,
            "config_digest": config_digest,
            "scope_snapshot": prog["scope_snapshot"],
            "program_id": prog["program_id"],
            "unit_key": unit_key,
            "input_digest": input_digest,
        })
        con.execute(
            "INSERT INTO stage_units(run_id, unit_key, unit_digest, input_json, status, "
            "artifacts_json, reason, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (run_id, unit_key, unit_digest, artifacts.canonical_json({"unit_artifact_id": None}),
             "pending", "[]", "", ts, ts))
        usage["units_total"] = 1
    _save_stage_run(con, run_id, usage=usage)
    con.execute(
        "INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
        (ts, "pipeline", "pipeline.stage_start",
         f"{run_id} stage={stage_id} module={module_id}@{version} units={usage['units_total']}"))
    con.commit()
    return _get_stage_run(con, run_id)


# ---- adapters ------------------------------------------------------------

def _extract_scope_assets(ws: Path) -> list[dict]:
    scope_file = Path(ws) / "scope.md"
    if not scope_file.is_file():
        return []
    text = scope_file.read_text(encoding="utf-8", errors="replace")
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value: str):
        value = value.strip().rstrip(".,;:)]}")
        if not value:
            return
        if kind == "domain":
            value = value.lower().rstrip(".")
        key = (kind, value if kind != "domain" else value.lower())
        if key in seen:
            return
        seen.add(key)
        found.append((kind, value))

    urls = _URL_RE.findall(text)
    for u in urls:
        add("endpoint", u)
    leftover = _URL_RE.sub(" ", text)
    for ip in _IP_RE.findall(leftover):
        add("ip", ip)
    leftover = _IP_RE.sub(" ", leftover)
    for dom in _DOMAIN_RE.findall(leftover):
        add("domain", dom)
    return [{"type": "asset", "subtype": kind,
             "payload": {"kind": kind, "value": value, "attributes": {},
                         "source": "scope.md"},
             "dedupe_key": f"asset:{kind}:{value.lower() if kind == 'domain' else value}",
             "origin": "observed", "trust": "observed",
             "signal": {"score": 0.6, "reason": "listed in scope.md"}}
            for kind, value in found]


def _parse_adapter_output(text: str) -> tuple[list, dict]:
    if not text.strip():
        return [], {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        items: list = []
        usage: dict = {}
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if isinstance(obj, dict) and obj.get("kind") == "usage":
                usage.update(obj.get("usage") or {})
            else:
                items.append(obj)
        return items, usage
    if isinstance(data, dict) and "artifacts" in data:
        arts = data.get("artifacts") or []
        usage = data.get("usage") or {}
        if not isinstance(arts, list):
            raise db.VouchError("adapter output artifacts must be a list")
        if not isinstance(usage, dict):
            raise db.VouchError("adapter output usage must be an object")
        return arts, usage
    if isinstance(data, list):
        return data, {}
    if isinstance(data, dict):
        return [data], {}
    raise db.VouchError("adapter output must be a JSON object/array")


def _emit_adapter_artifacts(con, ws: Path, run: dict, manifest: dict,
                            raw_items: list, unit_artifact_ids: list[str],
                            *, default_origin: str = "inferred",
                            default_trust: str = "inferred") -> list[str]:
    allowed = set(stages.emitted_types(manifest))
    out_ids: list[str] = []
    producer = {"stage_id": run["stage_id"], "stage_version": run["stage_version"],
                "run_id": run["id"]}
    for item in raw_items:
        if not isinstance(item, dict):
            raise db.VouchError("adapter artifact item must be an object")
        atype = str(item.get("type") or "").strip()
        if atype not in allowed:
            raise db.VouchError(
                f"adapter emitted type {atype!r}, not declared by stage outputs "
                f"({', '.join(sorted(allowed))})")
        payload = item.get("payload")
        if not isinstance(payload, dict):
            raise db.VouchError(f"adapter artifact {atype}: payload must be an object")
        lin = item.get("lineage") if isinstance(item.get("lineage"), dict) else {}
        input_ids = list(lin.get("input_artifact_ids") or [])
        input_ids = list(dict.fromkeys(unit_artifact_ids + [str(x) for x in input_ids]))
        env = artifacts.create_artifact(
            con, program_id=run["program_id"], scope_snapshot=run["scope_snapshot"],
            artifact_type=atype, subtype=str(item.get("subtype") or ""), payload=payload,
            producer=producer, dedupe_key=str(item.get("dedupe_key") or ""),
            origin=str(item.get("origin") or default_origin),
            trust=str(item.get("trust") or default_trust),
            lineage={"input_artifact_ids": input_ids},
            evidence_refs=item.get("evidence_refs") or [],
            signal=item.get("signal") if isinstance(item.get("signal"), dict) else {},
            sensitivity=str(item.get("sensitivity") or "internal"),
            supersedes=item.get("supersedes"))
        out_ids.append(env["artifact_id"])
    return out_ids


def _effective_methodology(manifest: dict, entry: dict,
                           pipeline_methodology: dict | None = None) -> dict:
    plan = pipeline_methodology if isinstance(pipeline_methodology, dict) else {}
    base = manifest.get("methodology") if isinstance(manifest.get("methodology"), dict) else {}
    meth = _deep_merge(base, {})
    if plan.get("name") and not meth.get("name"):
        meth["name"] = plan["name"]
    if plan.get("phases") and not meth.get("phases"):
        meth["phases"] = list(plan["phases"])
    ctx = str(plan.get("context") or "").strip()
    if ctx and not (meth.get("contexts") or []):
        meth["contexts"] = [ctx]
    override = entry.get("methodology") if isinstance(entry.get("methodology"), dict) else {}
    if override:
        meth = _deep_merge(meth, override)
    return meth


def _unit_input_payload(ws: Path, run: dict, manifest: dict, config: dict, prog: dict,
                        unit: dict, stage_inputs: list[dict], unit_artifact: dict | None,
                        budget: dict, usage: dict, active_cards: list[dict],
                        methodology: dict | None = None) -> dict:
    scope_file = Path(ws) / "scope.md"
    scope_text = ""
    if scope_file.is_file():
        scope_text = scope_file.read_text(encoding="utf-8", errors="replace")[:8000]
    meth = methodology if isinstance(methodology, dict) else {}
    return {
        "schema_version": 1,
        "stage": {
            "id": run["stage_id"],
            "module": run["module_id"],
            "version": run["stage_version"],
            "title": (manifest.get("metadata") or {}).get("title", ""),
        },
        "methodology": {
            "name": meth.get("name", ""),
            "phase": meth.get("phase", ""),
            "phases": meth.get("phases") or [],
            "skills": meth.get("skills") or [],
            "contexts": meth.get("contexts") or [],
            "instructions": meth.get("instructions", ""),
            "stop_conditions": meth.get("stop_conditions") or [],
            "skill_index": str(Path.home() / ".config" / "opencode" / "security" /
                               "skill-index.md"),
            "context_index": str(Path.home() / ".config" / "opencode" / "security" /
                                 "context-index.md"),
        },
        "run_id": run["id"],
        "unit_key": unit["unit_key"],
        "program": {
            "program_id": prog["program_id"],
            "name": prog.get("name", ""),
            "scope_snapshot": prog["scope_snapshot"],
            "profile": prog.get("profile") or {},
        },
        "config": config,
        "scope_path": str(scope_file),
        "scope": scope_text,
        "unit_artifact": _redact_for_adapter(unit_artifact) if unit_artifact else None,
        "artifacts": [_redact_for_adapter(a) for a in stage_inputs],
        "technique_cards": [
            {"id": c["id"], "category": c["category"], "title": c["title"],
             "body": c.get("body") or {}, "sources": c.get("sources") or []}
            for c in active_cards
        ],
        "budget": budget,
        "usage": usage,
    }


def _adapter_prepare(ws: Path, run: dict, manifest: dict, config: dict, prog: dict,
                     unit: dict, stage_inputs: list[dict], unit_artifact: dict | None,
                     budget: dict, usage: dict, active_cards: list[dict],
                     methodology: dict | None = None) -> tuple[dict | None, dict | None]:
    ex = manifest.get("execution") or {}
    timeout = float(config.get("timeout") or ex.get("time_cap_seconds") or 600.0)
    # respect remaining stage wall budget
    if budget.get("wall_seconds"):
        elapsed = float(usage.get("wall_seconds", 0) or 0)
        remain = float(budget["wall_seconds"]) - elapsed
        if remain <= 0:
            return None, {"status": "blocked", "reason": "time_cap", "artifacts": [], "usage": {}}
        timeout = min(timeout, max(1.0, remain))
    unit_dir = pipeline_dir(ws) / "runs" / run["id"] / \
        hashlib.sha1(unit["unit_key"].encode("utf-8")).hexdigest()[:16]
    unit_dir.mkdir(parents=True, exist_ok=True)
    input_path = unit_dir / "input.json"
    output_path = unit_dir / "output.json"
    config_path = unit_dir / "config.json"
    payload = _unit_input_payload(ws, run, manifest, config, prog, unit, stage_inputs,
                                  unit_artifact, budget, usage, active_cards, methodology)
    input_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    config_path.write_text(json.dumps(config, indent=2, ensure_ascii=False), encoding="utf-8")
    if output_path.exists():
        try:
            output_path.unlink()
        except OSError:
            pass
    meth = methodology if isinstance(methodology, dict) else {}
    env = os.environ.copy()
    env.update({
        "VOUCH_WORKSPACE": str(ws),
        "VOUCH_STAGE_ID": run["stage_id"],
        "VOUCH_STAGE_MODULE": run["module_id"],
        "VOUCH_STAGE_VERSION": run["stage_version"],
        "VOUCH_STAGE_RUN_ID": run["id"],
        "VOUCH_STAGE_UNIT_KEY": unit["unit_key"],
        "VOUCH_STAGE_INPUT": str(input_path),
        "VOUCH_STAGE_OUTPUT": str(output_path),
        "VOUCH_STAGE_CONFIG": str(config_path),
        "VOUCH_STAGE_WORKDIR": str(unit_dir),
        "VOUCH_STAGE_METHODOLOGY_PHASE": str(meth.get("phase") or ""),
        "VOUCH_STAGE_METHODOLOGY_SKILLS": ",".join(str(x) for x in (meth.get("skills") or [])),
        "VOUCH_STAGE_METHODOLOGY_CONTEXTS": ",".join(
            str(x) for x in (meth.get("contexts") or [])),
        "VOUCH_RATE_RPS": str(((prog.get("profile") or {}).get("rate_limit") or {}).get(
            "requests_per_second", 0)),
        "VOUCH_CONCURRENCY": str(((prog.get("profile") or {}).get("rate_limit") or {}).get(
            "concurrency", 1)),
        "VOUCH_BUDGET_TOKENS": str(budget.get("tokens", 0)),
        "VOUCH_BUDGET_CALLS": str(budget.get("calls", 0)),
        "VOUCH_BUDGET_WALL_SECONDS": str(budget.get("wall_seconds", 0)),
    })
    return {
        "unit_dir": unit_dir, "input_path": input_path, "output_path": output_path,
        "config_path": config_path, "env": env, "timeout": timeout,
    }, None


def _run_command_adapter(con, ws: Path, run: dict, manifest: dict, config: dict,
                         prog: dict, unit: dict, stage_inputs: list[dict],
                         unit_artifact: dict | None, budget: dict, usage: dict,
                         active_cards: list[dict], methodology: dict | None = None) -> dict:
    command = config.get("command")
    if not command:
        return {"status": "blocked", "reason": "no adapter command configured",
                "artifacts": [], "usage": {}}
    prepared, err = _adapter_prepare(ws, run, manifest, config, prog, unit, stage_inputs,
                                     unit_artifact, budget, usage, active_cards, methodology)
    if err:
        return err
    output_path = prepared["output_path"]
    cmd = command if isinstance(command, str) else [str(x) for x in command]
    shell = isinstance(command, str)
    cwd = config.get("cwd") or str(ws)
    r = _run_process(ws, run, cmd, cwd=cwd, env=prepared["env"],
                     timeout=prepared["timeout"], shell=shell)
    if r["error"] is not None:
        return {"status": "failed", "reason": f"adapter error: {r['error']}",
                "artifacts": [], "usage": {}}
    if r["stopped"]:
        return {"status": "stopped", "reason": "stopped by operator",
                "artifacts": [], "usage": {}}
    if r["timed_out"]:
        return {"status": "failed", "reason": f"adapter timeout after {prepared['timeout']}s",
                "artifacts": [], "usage": {}}
    if r["returncode"] != 0:
        return {"status": "failed",
                "reason": f"adapter exit {r['returncode']}: {_tail(r['stderr'])}",
                "artifacts": [], "usage": {}}
    if not output_path.is_file():
        return {"status": "failed", "reason": "adapter wrote no output file",
                "artifacts": [], "usage": {}}
    try:
        items, out_usage = _parse_adapter_output(
            output_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"status": "failed", "reason": f"invalid adapter output: {exc}",
                "artifacts": [], "usage": {}}
    unit_artifact_ids = [unit_artifact["artifact_id"]] if unit_artifact else []
    try:
        ids = _emit_adapter_artifacts(
            con, ws, run, manifest, items, unit_artifact_ids,
            default_origin=str(config.get("default_origin") or "inferred"),
            default_trust=str(config.get("default_trust") or "inferred"))
    except db.VouchError as exc:
        return {"status": "failed", "reason": f"artifact rejected: {exc}",
                "artifacts": [], "usage": out_usage}
    return {"status": "done", "reason": "", "artifacts": ids, "usage": out_usage}


def _parse_opencode_stream(stdout: str) -> dict:
    """Extract token usage/turns from `opencode-cli run --format json` output."""
    tokens = 0
    turns = 0
    last_error = ""
    for line in str(stdout or "").splitlines():
        line = line.strip().lstrip("\ufeff")
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict):
            continue
        typ = str(ev.get("type") or "")
        if typ == "error":
            err = ev.get("error") if isinstance(ev.get("error"), dict) else {}
            last_error = str(err.get("message") or err.get("type") or
                             ev.get("message") or "")
            continue
        if typ not in ("step_finish", "step-finish", "finish"):
            continue
        turns += 1
        part = ev.get("part") if isinstance(ev.get("part"), dict) else {}
        tok = part.get("tokens") if isinstance(part.get("tokens"), dict) else ev.get("tokens")
        if isinstance(tok, dict):
            for key in ("input", "output", "reasoning"):
                try:
                    tokens += max(0, int(tok.get(key) or 0))
                except (TypeError, ValueError):
                    pass
    out: dict = {"tokens": tokens, "turns": turns,
                 "calls": max(turns, 1) if (tokens or turns) else 0}
    if last_error:
        out["last_error"] = last_error
    return out


def _agent_prompt(run: dict, manifest: dict, config: dict, methodology: dict,
                  prepared: dict) -> str:
    meta = manifest.get("metadata") or {}
    meth = methodology if isinstance(methodology, dict) else {}
    skills = [str(s) for s in (meth.get("skills") or [])]
    contexts = [str(c) for c in (meth.get("contexts") or [])]
    allowed = ", ".join(stages.emitted_types(manifest)) or "none"
    lines = [
        f"You are executing one isolated vouch pipeline stage unit ({run['stage_id']}).",
        f"Stage: {run['stage_id']} — {meta.get('title', '')} "
        f"(module {run['module_id']}@{run['stage_version']})",
    ]
    if meth.get("name"):
        lines.append(f"Methodology: {meth['name']}")
    if meth.get("phase"):
        lines.append(f"Methodology phase: {meth['phase']}")
    if skills:
        lines.append(
            "Methodology skills (load at most 1-2 matching SKILL.md files from "
            "methodology.skill_index in the unit payload; follow their steps): "
            + ", ".join(skills))
    if contexts:
        lines.append(f"Engagement contexts: {', '.join(contexts)}")
    if meth.get("instructions"):
        lines.append(f"Stage instructions: {meth['instructions']}")
    stop = [str(x) for x in (meth.get("stop_conditions") or [])]
    if stop:
        lines.append("Stop conditions:\n" + "\n".join(f"- {x}" for x in stop))
    lines.append(
        f"Read the unit payload first: {prepared['input_path']}\n"
        "It contains the program profile, scope excerpt, unit artifact, wired upstream "
        "artifacts (secrets redacted), active technique cards, budget and usage.")
    lines.append(
        "Work only inside the pinned scope and this unit. Never touch out-of-scope assets, "
        "never paste secrets, and never fabricate evidence or findings. Run active commands "
        "through `vouch boundary exec` and save raw proof under `evidence/`. Set origin/trust "
        "honestly: observed only for artifacts backed by saved evidence_refs whose sha256 "
        "matches, derived for analysis over observed data, inferred for hypotheses.")
    lines.append(
        f"Write the adapter result JSON to {prepared['output_path']} — this file is mandatory. "
        "Schema: {\"artifacts\":[{\"type\":\"...\",\"subtype\":\"...\",\"payload\":{...},"
        "\"dedupe_key\":\"...\",\"origin\":\"observed|derived|inferred\","
        "\"trust\":\"observed|derived|inferred|human_confirmed\","
        "\"evidence_refs\":[{\"path\":\"evidence/...\",\"sha256\":\"<64 hex>\","
        "\"kind\":\"http\"}],\"signal\":{\"score\":0.0,\"reason\":\"...\"}}],"
        "\"usage\":{\"tokens\":0,\"calls\":0,\"turns\":0}}. "
        f"Allowed artifact types for this stage: {allowed}. "
        "Every evidence_ref path must exist in the workspace and match its sha256. "
        "If nothing is found, still write {\"artifacts\":[]} and say why. "
        "Do not ask questions; finish the unit within the stage budget.")
    extra = str(config.get("prompt_extra") or "").strip()
    if extra:
        lines.append("Extra operator instructions: " + extra[:2000])
    return "\n\n".join(lines)


def _run_agent_adapter(con, ws: Path, run: dict, manifest: dict, config: dict,
                       prog: dict, unit: dict, stage_inputs: list[dict],
                       unit_artifact: dict | None, budget: dict, usage: dict,
                       active_cards: list[dict], methodology: dict | None = None) -> dict:
    """Run one stage unit as an OpenCode agent (`opencode-cli run`) with methodology."""
    ex = manifest.get("execution") or {}
    cli_raw = config.get("cli")
    if isinstance(cli_raw, (list, tuple)) and cli_raw:
        base = [str(x) for x in cli_raw]
    else:
        cli = str(cli_raw or "").strip().strip('"') or _discover_opencode_cli()
        if not cli:
            return {"status": "blocked",
                    "reason": "OpenCode CLI not found (set OPENCODE_CLI or config.cli)",
                    "artifacts": [], "usage": {}}
        base = [cli]
    prepared, err = _adapter_prepare(ws, run, manifest, config, prog, unit, stage_inputs,
                                     unit_artifact, budget, usage, active_cards, methodology)
    if err:
        return err
    output_path = prepared["output_path"]
    agent = str(config.get("agent") or ex.get("agent") or "security-helper")
    prompt = _agent_prompt(run, manifest, config, methodology or {}, prepared)
    cmd = base + ["run", "--agent", agent, "--format", "json",
                  "--title", f"vouch-{run['stage_id']}"]
    model = str(config.get("model") or "").strip()
    if model:
        cmd += ["--model", model]
    auto = config.get("auto", True)
    if isinstance(auto, str):
        auto = auto.strip().lower() not in ("0", "false", "no", "off", "")
    if auto:
        cmd += ["--auto"]
    cmd.append(prompt)
    r = _run_process(ws, run, cmd, cwd=config.get("cwd") or str(ws),
                     env=prepared["env"], timeout=prepared["timeout"])
    if r["error"] is not None:
        return {"status": "failed", "reason": f"agent error: {r['error']}",
                "artifacts": [], "usage": {}}
    parsed = _parse_opencode_stream(r["stdout"])
    stream_usage = {k: parsed[k] for k in ("tokens", "calls", "turns") if parsed.get(k)}
    if r["stopped"]:
        return {"status": "stopped", "reason": "stopped by operator",
                "artifacts": [], "usage": stream_usage}
    if r["timed_out"]:
        return {"status": "failed",
                "reason": f"agent timeout after {prepared['timeout']}s",
                "artifacts": [], "usage": stream_usage}
    if r["returncode"] != 0:
        detail = parsed.get("last_error") or _tail(r["stderr"]) or _tail(r["stdout"])
        return {"status": "failed",
                "reason": f"agent exit {r['returncode']}: {detail}"[:400],
                "artifacts": [], "usage": stream_usage}
    if not output_path.is_file():
        return {"status": "failed", "reason": "agent wrote no output file",
                "artifacts": [], "usage": stream_usage}
    try:
        items, out_usage = _parse_adapter_output(
            output_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError, db.VouchError) as exc:
        return {"status": "failed", "reason": f"invalid agent output: {exc}"[:400],
                "artifacts": [], "usage": stream_usage}
    merged_usage = dict(stream_usage)
    if isinstance(out_usage, dict):
        for key in ("tokens", "calls", "turns", "knowledge_calls"):
            if out_usage.get(key) is None:
                continue
            try:
                val = int(out_usage.get(key) or 0)
            except (TypeError, ValueError):
                continue
            if val > int(merged_usage.get(key) or 0):
                merged_usage[key] = val
    if merged_usage.get("turns") and not merged_usage.get("calls"):
        merged_usage["calls"] = merged_usage["turns"]
    unit_artifact_ids = [unit_artifact["artifact_id"]] if unit_artifact else []
    try:
        ids = _emit_adapter_artifacts(
            con, ws, run, manifest, items, unit_artifact_ids,
            default_origin=str(config.get("default_origin") or "inferred"),
            default_trust=str(config.get("default_trust") or "inferred"))
    except db.VouchError as exc:
        return {"status": "failed", "reason": f"artifact rejected: {exc}"[:400],
                "artifacts": [], "usage": merged_usage}
    return {"status": "done", "reason": "", "artifacts": ids, "usage": merged_usage}


def _intel_query_params(env: dict) -> tuple[str, dict] | None:
    payload = env.get("payload") or {}
    atype = env.get("type")
    attrs = payload.get("attributes") if isinstance(payload.get("attributes"), dict) else {}
    cve = str(payload.get("cve") or attrs.get("cve") or "").strip()
    if cve:
        return "get_vulnerability", {"vulnerability_id": cve}
    cwe = str(payload.get("cwe") or attrs.get("cwe") or "").strip()
    if cwe:
        return "search_vulnerabilities", {"cwe": cwe, "per_page": 5}
    product = str(attrs.get("product") or payload.get("product") or "").strip()
    if product:
        params = {"product": product, "per_page": 5}
        ver = str(attrs.get("version") or payload.get("version") or "").strip()
        if ver:
            params["version"] = ver
        return "search_vulnerabilities", params
    if atype == "lead":
        cls = str(payload.get("class") or payload.get("cwe") or "").strip()
        if cls.upper().startswith("CWE-"):
            return "search_vulnerabilities", {"cwe": cls, "per_page": 5}
    return None


def _run_intel_adapter(con, ws: Path, run: dict, manifest: dict, config: dict,
                       prog: dict, unit: dict, unit_artifact: dict | None,
                       usage: dict) -> dict:
    if unit_artifact is None:
        return {"status": "blocked", "reason": "no input artifact to enrich",
                "artifacts": [], "usage": {}}
    q = _intel_query_params(unit_artifact)
    if q is None:
        return {"status": "blocked",
                "reason": "no generic intel key (product/cwe/cve); target identifiers are never sent",
                "artifacts": [], "usage": {}}
    ka = manifest.get("knowledge_access") or {}
    max_per_stage = int(((ka.get("queries") or {}).get("max_per_stage") or 0)) or 10**9
    if int(usage.get("knowledge_calls", 0)) >= max_per_stage:
        return {"status": "blocked", "reason": "knowledge query quota reached for stage",
                "artifacts": [], "usage": {}}
    tool, params = q
    allowed_tools = ka.get("tools") or list(knowledge.READ_ONLY_TOOLS)
    if tool not in allowed_tools:
        return {"status": "blocked", "reason": f"stage knowledge policy disallows {tool}",
                "artifacts": [], "usage": {}}
    try:
        res = knowledge.gateway_call(tool, params, con=con, profile=prog.get("profile"))
    except knowledge.KnowledgeUnavailable as exc:
        return {"status": "blocked", "reason": str(exc)[:400], "artifacts": [], "usage": {}}
    except db.VouchError as exc:
        return {"status": "failed", "reason": str(exc)[:400], "artifacts": [], "usage": {}}
    item = {
        "type": "intel",
        "subtype": tool,
        "payload": {
            "tool": tool,
            "query": res["params"],
            "result": res["result"],
            "result_digest": res["digest"],
            "citations": res.get("citations") or [],
            "cache_hit": res["cache_hit"],
            "advisory_only": True,
        },
        "dedupe_key": f"intel:{tool}:{res['digest'][7:23]}",
        "origin": "observed",
        "trust": "inferred",
        "sensitivity": "public",
        "signal": {"score": 0.4, "reason": "external vulnerability intel (advisory)"},
    }
    try:
        ids = _emit_adapter_artifacts(con, ws, run, manifest, [item],
                                      [unit_artifact["artifact_id"]])
    except db.VouchError as exc:
        return {"status": "failed", "reason": f"artifact rejected: {exc}",
                "artifacts": [], "usage": {"calls": 1, "knowledge_calls": 1}}
    return {"status": "done", "reason": "", "artifacts": ids,
            "usage": {"calls": 1, "knowledge_calls": 1}}


def _execute_unit(con, ws: Path, run: dict, manifest: dict, entry: dict,
                  config: dict, prog: dict, unit: dict, stage_inputs: list[dict],
                  unit_artifact: dict | None, budget: dict, usage: dict,
                  active_cards: list[dict], methodology: dict | None = None) -> dict:
    ex = manifest.get("execution") or {}
    adapter = str(ex.get("adapter") or "command")
    if config.get("command"):
        mode = "command"
    else:
        mode = adapter
    if mode == "command":
        return _run_command_adapter(con, ws, run, manifest, config, prog, unit,
                                    stage_inputs, unit_artifact, budget, usage, active_cards,
                                    methodology)
    if mode == "agent":
        return _run_agent_adapter(con, ws, run, manifest, config, prog, unit,
                                  stage_inputs, unit_artifact, budget, usage, active_cards,
                                  methodology)
    if mode == "scope_seed":
        items = _extract_scope_assets(ws)
        try:
            ids = _emit_adapter_artifacts(con, ws, run, manifest, items, [],
                                          default_origin="observed", default_trust="observed")
        except db.VouchError as exc:
            return {"status": "failed", "reason": f"artifact rejected: {exc}",
                    "artifacts": [], "usage": {}}
        return {"status": "done", "reason": "", "artifacts": ids, "usage": {}}
    if mode == "vuln_intel":
        return _run_intel_adapter(con, ws, run, manifest, config, prog, unit,
                                  unit_artifact, usage)
    return {"status": "blocked", "reason": f"unknown adapter {mode!r}",
            "artifacts": [], "usage": {}}


# ---- coverage / promotion / finalize -------------------------------------

def _coverage(con, run: dict, unit_key: str, status: str, reason: str,
              produced_ids: list[str], input_ids: list[str]) -> str:
    producer = {"stage_id": run["stage_id"], "stage_version": run["stage_version"],
                "run_id": run["id"]}
    env = artifacts.create_artifact(
        con, program_id=run["program_id"], scope_snapshot=run["scope_snapshot"],
        artifact_type="coverage", subtype=status,
        payload={"stage_id": run["stage_id"], "module_id": run["module_id"],
                 "run_id": run["id"], "unit_key": unit_key, "status": status,
                 "reason": reason[:500], "artifact_ids": produced_ids},
        producer=producer,
        dedupe_key=f"coverage:{run['stage_id']}:{run['id']}:{unit_key}",
        origin="derived", trust="derived",
        lineage={"input_artifact_ids": input_ids},
        signal={"score": 1.0, "reason": "coverage"}, sensitivity="internal")
    return env["artifact_id"]


def _run_artifacts(con, run_id: str, extra_ids: list[str]) -> list[dict]:
    by_id: dict[str, dict] = {}
    for r in con.execute("SELECT * FROM artifacts WHERE run_id=? ORDER BY created_at, rowid",
                         (run_id,)).fetchall():
        env = artifacts._row_to_envelope(r)
        by_id[env["artifact_id"]] = env
    for aid in extra_ids:
        if aid in by_id:
            continue
        try:
            by_id[aid] = artifacts.get_artifact(con, aid)
        except db.VouchError:
            pass
    return list(by_id.values())


def _finalize_stage(con, ws: Path, run: dict, manifest: dict, entry: dict,
                    prog: dict) -> dict:
    unit_rows = _unit_rows(con, run["id"])
    extra_ids: list[str] = []
    for u in unit_rows:
        extra_ids.extend(u.get("artifacts") or [])
    all_arts = _run_artifacts(con, run["id"], extra_ids)
    rules = manifest.get("promotion") or {}
    promoted: list[dict] = []
    suppressed: dict[str, int] = {}
    pending: list[str] = []
    now = db.now()
    for env in all_arts:
        rule = rules.get(env["type"]) or {}
        action, reason = _eval_promotion_rule(ws, env, rule)
        if action == "gate":
            row = con.execute(
                "SELECT * FROM pending_decisions WHERE run_id=? AND artifact_id=?",
                (run["id"], env["artifact_id"])).fetchone()
            if row is None:
                con.execute(
                    "INSERT INTO pending_decisions(run_id, artifact_id, reason, status, "
                    "created_at) VALUES (?,?,?,?,?)",
                    (run["id"], env["artifact_id"], reason, "pending", now))
                pending.append(env["artifact_id"])
            elif row["status"] == "pending":
                pending.append(env["artifact_id"])
            elif row["status"] == "approved":
                promoted.append(env)
            else:
                suppressed["human_rejected"] = suppressed.get("human_rejected", 0) + 1
        elif action == "suppress":
            suppressed[reason or "suppressed"] = suppressed.get(reason or "suppressed", 0) + 1
        else:
            promoted.append(env)
    if pending:
        promo = {"pending": sorted(pending), "suppressed": suppressed,
                 "promoted": [a["artifact_id"] for a in promoted]}
        _save_stage_run(con, run["id"], status="awaiting_human", usage=run["usage"],
                        promotion=promo,
                        pause_reason=f"human_gate: {len(pending)} artifact(s) need decision")
        con.commit()
        return _get_stage_run(con, run["id"])

    by_port: dict[str, list[dict]] = {}
    for p in manifest.get("outputs") or []:
        by_port.setdefault(str(p["port"]), [])
    for env in promoted:
        port = stages.output_port_for_type(manifest, env["type"]) or "other"
        by_port.setdefault(port, []).append(env)
    release = artifacts.create_release(
        con, program_id=run["program_id"], scope_snapshot=run["scope_snapshot"],
        pipeline_id=run["pipeline_id"], pipeline_version=run["pipeline_version"],
        stage_id=run["stage_id"], stage_version=run["stage_version"], run_id=run["id"],
        input_release_ids=run.get("input_release_ids") or [],
        config_digest=run["config_digest"], artifacts_by_port=by_port,
        suppressed=suppressed)
    gaps = any(u["status"] in ("failed", "blocked", "skipped") for u in unit_rows) or any(
        a["type"] == "coverage" and a.get("subtype") in ("failed", "blocked", "skipped")
        for a in all_arts)
    status = "completed_with_gaps" if gaps else "completed"
    promo = {"promoted": [a["artifact_id"] for a in promoted], "suppressed": suppressed,
             "pending": [], "release_id": release["release_id"]}
    _save_stage_run(con, run["id"], status=status, usage=run["usage"],
                    promotion=promo, release_id=release["release_id"], pause_reason="")
    con.execute(
        "INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
        (db.now(), "pipeline", "pipeline.stage_complete",
         f"{run['id']} stage={run['stage_id']} status={status} "
         f"release={release['release_id']} artifacts={len(promoted)}"))
    con.commit()
    return _get_stage_run(con, run["id"])


def _check_budget(run: dict, budget: dict, usage: dict, *, processed_now: int,
                  max_units: int | None) -> str:
    if budget.get("tokens") and int(usage.get("tokens", 0)) >= int(budget["tokens"]):
        return f"budget:tokens ({usage.get('tokens', 0)}/{budget['tokens']})"
    if budget.get("calls") and int(usage.get("calls", 0)) >= int(budget["calls"]):
        return f"budget:calls ({usage.get('calls', 0)}/{budget['calls']})"
    if budget.get("wall_seconds"):
        active = float(usage.get("wall_seconds", 0) or 0)
        if active >= float(budget["wall_seconds"]):
            return f"time_cap ({int(active)}s/{budget['wall_seconds']}s)"
    if max_units is not None and processed_now >= int(max_units):
        return f"max_units ({max_units})"
    return ""


def _execute_stage_run(con, ws: Path, run: dict, manifest: dict, entry: dict,
                       prog: dict, *, max_units: int | None = None,
                       budget_overrides: dict | None = None,
                       pipeline_methodology: dict | None = None) -> dict:
    budget = dict(run.get("budget") or DEFAULT_BUDGET)
    for k, val in (budget_overrides or {}).items():
        if k in budget and val is not None:
            budget[k] = int(val or 0)
    if budget != run.get("budget"):
        _save_stage_run(con, run["id"], budget=budget)
        con.commit()
        run = _get_stage_run(con, run["id"])
    config = run.get("config") or {}
    usage = dict(run.get("usage") or {})
    for key in ("tokens", "calls", "turns", "knowledge_calls",
                "units_done", "units_failed", "units_blocked", "units_skipped"):
        usage.setdefault(key, 0)
    usage.setdefault("wall_seconds", 0.0)
    ex = manifest.get("execution") or {}
    adapter = str(ex.get("adapter") or "command")

    # Build stage input artifact map once
    stage_inputs: list[dict] = []
    input_by_id: dict[str, dict] = {}
    for aid in run.get("input_artifact_ids") or []:
        try:
            env = artifacts.get_artifact(con, aid)
        except db.VouchError:
            continue
        stage_inputs.append(env)
        input_by_id[aid] = env

    # Active technique cards are reusable, target-agnostic context for adapters
    active_cards: list[dict] = []
    try:
        lib = db.connect_library()
        try:
            active_cards = knowledge.list_cards(lib, status="active")[:20]
        finally:
            lib.close()
    except Exception:
        active_cards = []

    unit_rows = _unit_rows(con, run["id"])
    if not unit_rows and not run.get("release_id"):
        # No work units could be materialized -> loud gap coverage, still release
        cov_id = _coverage(con, run, "*", "skipped",
                           f"no input units (unit_source={ex.get('unit_source')})",
                           [], run.get("input_artifact_ids") or [])
        usage["units_skipped"] = usage.get("units_skipped", 0) + 1
        _save_stage_run(con, run["id"], usage=usage)
        con.commit()
        run = _get_stage_run(con, run["id"])
        return _finalize_stage(con, ws, run, manifest, entry, prog)

    profile = prog.get("profile") or {}
    rps = float(((profile.get("rate_limit") or {}).get("requests_per_second") or 0))
    unit_delay = (1.0 / rps) if rps > 0 else 0.0
    methodology = _effective_methodology(manifest, entry, pipeline_methodology)

    to_run = [u for u in unit_rows if u["status"] in _RETRYABLE_UNITS]
    processed = 0
    pause_reason = ""
    stop_flag = False
    for unit in to_run:
        if _stop_requested(ws, run.get("pipeline_run_id")):
            pause_reason = "stopped by operator"
            stop_flag = True
            break
        pause_reason = _check_budget(run, budget, usage, processed_now=processed,
                                     max_units=max_units)
        if pause_reason:
            break
        if processed > 0 and unit_delay > 0:
            time.sleep(min(unit_delay, 30.0))
        unit_artifact = None
        uid = (unit.get("input") or {}).get("unit_artifact_id")
        if uid:
            unit_artifact = input_by_id.get(uid) or artifacts.get_artifact(con, uid)
        before = db.now()
        try:
            res = _execute_unit(con, ws, run, manifest, entry, config, prog, unit,
                                stage_inputs, unit_artifact, budget, usage, active_cards,
                                methodology)
        except db.VouchError as exc:
            res = {"status": "failed", "reason": str(exc)[:400],
                   "artifacts": [], "usage": {}}
        except Exception as exc:  # noqa: BLE001 - adapter isolation
            res = {"status": "failed", "reason": f"internal error: {exc}"[:400],
                   "artifacts": [], "usage": {}}
        unit_status = res.get("status") or "done"
        if unit_status == "stopped":
            # Operator stop: drop partial artifacts, keep the unit pending for resume.
            con.rollback()
            _save_stage_run(con, run["id"], status="stopped", usage=usage,
                            pause_reason="stopped by operator")
            con.commit()
            run = _get_stage_run(con, run["id"])
            con.execute(
                "INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                (db.now(), "pipeline", "pipeline.stopped",
                 f"{run['id']} reason=stopped by operator"))
            con.commit()
            return run
        produced = [str(x) for x in (res.get("artifacts") or [])]
        unit_input_ids = [unit_artifact["artifact_id"]] if unit_artifact else []
        cov_id = _coverage(con, run, unit["unit_key"], unit_status,
                           str(res.get("reason") or ""), produced, unit_input_ids)
        all_ids = produced + [cov_id]
        _save_unit(con, run["id"], unit["unit_key"], status=unit_status,
                   artifacts_list=all_ids, reason=str(res.get("reason") or ""))
        u = res.get("usage") or {}
        for key in ("tokens", "calls", "turns", "knowledge_calls"):
            try:
                usage[key] = int(usage.get(key, 0)) + int(u.get(key, 0) or 0)
            except (TypeError, ValueError):
                pass
        if unit_status == "done":
            usage["units_done"] = usage.get("units_done", 0) + 1
        elif unit_status == "blocked":
            usage["units_blocked"] = usage.get("units_blocked", 0) + 1
        else:
            usage["units_failed"] = usage.get("units_failed", 0) + 1
        usage["wall_seconds"] = round(
            float(usage.get("wall_seconds", 0) or 0) + (db.now() - before), 3)
        _save_stage_run(con, run["id"], usage=usage, status="running")
        con.execute(
            "INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
            (db.now(), "pipeline", "pipeline.unit",
             f"{run['id']} unit={unit['unit_key'][:80]} status={unit_status} "
             f"artifacts={len(produced)} ms={int((db.now() - before) * 1000)}"))
        con.commit()
        processed += 1
        if _stop_requested(ws, run.get("pipeline_run_id")):
            pause_reason = "stopped by operator"
            stop_flag = True
            break

    pending = con.execute(
        "SELECT COUNT(*) AS c FROM stage_units WHERE run_id=? AND status='pending'",
        (run["id"],)).fetchone()["c"]
    run = _get_stage_run(con, run["id"])
    if pending:
        stop_now = stop_flag or _stop_requested(ws, run.get("pipeline_run_id"))
        reason = "stopped by operator" if stop_now else (pause_reason or "paused")
        status = "stopped" if stop_now else "paused"
        _save_stage_run(con, run["id"], status=status, usage=usage, pause_reason=reason)
        con.commit()
        run = _get_stage_run(con, run["id"])
        action = "pipeline.stopped" if status == "stopped" else "pipeline.stage_paused"
        con.execute(
            "INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
            (db.now(), "pipeline", action,
             f"{run['id']} reason={reason} pending={pending}"))
        con.commit()
        return run
    run = _get_stage_run(con, run["id"])
    return _finalize_stage(con, ws, run, manifest, entry, prog)


# ---- pipeline orchestration ----------------------------------------------

def _manifest_for(entry: dict, registry: dict[str, dict]) -> dict:
    mid = str(entry.get("module") or "").strip()
    man = registry.get(mid)
    if man is None:
        raise db.VouchError(f"stage {entry.get('id')}: unknown module {mid!r}")
    want = str(entry.get("version") or "").strip()
    got = str((man.get("metadata") or {}).get("version") or "")
    if want and want != got:
        raise db.VouchError(
            f"stage {entry.get('id')}: module {mid} version {want} requested, registry has {got}")
    return man


def _resolve_stage_inputs(con, manifest: dict, entry: dict,
                          stage_state: dict, standalone: bool = False,
                          standalone_artifacts: list[dict] | None = None
                          ) -> tuple[dict[str, list[dict]], list[str]]:
    inputs: dict[str, list[dict]] = {}
    release_ids: set[str] = set()
    decls = manifest.get("inputs") or []
    for decl in decls:
        port = str(decl["port"])
        accepts = set(decl.get("accepts") or [])
        items: list[dict] = []
        seen: set[str] = set()
        if standalone:
            for art in standalone_artifacts or []:
                if art["type"] in accepts and art["artifact_id"] not in seen:
                    seen.add(art["artifact_id"])
                    items.append(art)
        else:
            for wire in stages.stage_wires(entry, port):
                state = stage_state.get(wire["from"]) or {}
                rel_id = state.get("release_id")
                if not rel_id:
                    continue
                release_ids.add(rel_id)
                for art in artifacts.release_artifacts(con, rel_id, wire["port"]):
                    if art["type"] in accepts and art["artifact_id"] not in seen:
                        seen.add(art["artifact_id"])
                        items.append(art)
        inputs[port] = sorted(items, key=lambda a: a["artifact_id"])
    return inputs, sorted(release_ids)


def _load_input_releases(con, ws: Path, specs: list[str]) -> tuple[list[str], list[dict]]:
    """Resolve --input-release values (release ids or exported bundle files)."""
    release_ids: list[str] = []
    all_artifacts: list[dict] = []
    for spec in specs:
        raw = str(spec).strip()
        if not raw:
            continue
        p = Path(raw).expanduser()
        if p.is_file():
            bundle = _read_json_file(p, "release bundle")
            rel = artifacts.import_release(con, ws, bundle, adopt=True)
            con.commit()
            rel_id = rel["release_id"]
        else:
            rel = artifacts.get_release(con, raw, include_artifacts=False)
            rel_id = rel["release_id"]
        release_ids.append(rel_id)
        for art in artifacts.release_artifacts(con, rel_id):
            all_artifacts.append(art)
    return release_ids, all_artifacts


def _stage_result_row(con, stage_id: str, state: dict | None) -> dict:
    out = {"stage_id": stage_id, "run_id": None, "status": "not_started",
           "release_id": "", "pause_reason": "", "usage": {}, "units": {}}
    if not state:
        return out
    out.update({"run_id": state.get("run_id"), "status": state.get("status"),
                "release_id": state.get("release_id", ""),
                "pause_reason": state.get("pause_reason", "")})
    rid = state.get("run_id")
    if rid:
        try:
            run = _get_stage_run(con, rid)
            out["usage"] = run.get("usage") or {}
            out["budget"] = run.get("budget") or {}
            out["promotion"] = run.get("promotion") or {}
            out["model"] = str((run.get("config") or {}).get("model") or "")
            out["pause_reason"] = run.get("pause_reason") or out["pause_reason"]
            rows = con.execute(
                "SELECT status, COUNT(*) AS c FROM stage_units WHERE run_id=? GROUP BY status",
                (rid,)).fetchall()
            out["units"] = {r["status"]: r["c"] for r in rows}
        except db.VouchError:
            pass
    return out


def pipeline_summary(con, pipeline_run_id: str | None = None) -> dict:
    if pipeline_run_id:
        prow = _get_pipeline_run(con, pipeline_run_id)
        stage_rows = []
        for entry in prow["definition"].get("stages") or []:
            stage_rows.append(_stage_result_row(
                con, entry["id"], (prow["stage_runs"] or {}).get(entry["id"])))
        pending = []
        for st in stage_rows:
            if st.get("run_id"):
                for r in con.execute(
                        "SELECT artifact_id, reason, status FROM pending_decisions "
                        "WHERE run_id=? ORDER BY id", (st["run_id"],)).fetchall():
                    pending.append({"stage": st["stage_id"], "run_id": st["run_id"],
                                    "artifact_id": r["artifact_id"],
                                    "reason": r["reason"], "status": r["status"]})
        return {
            "id": prow["id"],
            "pipeline_id": prow["pipeline_id"],
            "pipeline_version": prow["pipeline_version"],
            "program_id": prow["program_id"],
            "scope_snapshot": prow["scope_snapshot"],
            "status": prow["status"],
            "current_stage": prow["current_stage"],
            "created_at": prow["created_at"],
            "updated_at": prow["updated_at"],
            "stages": stage_rows,
            "pending_decisions": pending,
        }
    rows = con.execute(
        "SELECT * FROM pipeline_runs ORDER BY created_at DESC LIMIT 15").fetchall()
    runs = []
    for r in rows:
        prow = _get_pipeline_run(con, r["id"])
        runs.append({
            "id": prow["id"], "pipeline_id": prow["pipeline_id"], "status": prow["status"],
            "current_stage": prow["current_stage"], "created_at": prow["created_at"],
            "updated_at": prow["updated_at"],
            "stages": {sid: {"run_id": st.get("run_id"), "status": st.get("status"),
                             "release_id": st.get("release_id", "")}
                       for sid, st in (prow["stage_runs"] or {}).items()},
        })
    counts: dict[str, int] = {}
    for r in con.execute("SELECT type, COUNT(*) AS c FROM artifacts GROUP BY type").fetchall():
        counts[r["type"]] = r["c"]
    return {
        "program_id": db.get_meta(con, "program_id"),
        "pipeline_runs": runs,
        "releases": artifacts.list_releases(con, limit=15),
        "artifact_counts": counts,
    }


def _summary_output(con, prid: str) -> dict:
    return pipeline_summary(con, prid)


def _apply_model_override(eff_config: dict, model: str | None,
                          stage_models: dict | None, entry: dict) -> dict:
    out = dict(eff_config or {})
    if model and str(model).strip():
        out["model"] = str(model).strip()
    if isinstance(stage_models, dict):
        sm = stage_models.get(entry.get("id"))
        if sm in (None, ""):
            sm = stage_models.get(entry.get("module"))
        if sm not in (None, "") and str(sm).strip():
            out["model"] = str(sm).strip()
    return out


def run_pipeline(ws: Path, *, pipeline_id: str | None = None,
                 only_stage: str | None = None,
                 input_release_ids: list[str] | None = None,
                 config_override: dict | None = None,
                 max_units: int | None = None,
                 resume_pipeline_id: str | None = None,
                 budget_overrides: dict | None = None,
                 model: str | None = None,
                 stage_models: dict | None = None) -> dict:
    ws = Path(ws)
    con = db.connect_workspace(ws)
    active_prid = ""
    try:
        registry = stages.load_registry(ws)
        standalone = False
        standalone_artifacts: list[dict] = []
        standalone_release_ids: list[str] = []
        stage_state: dict = {}
        if resume_pipeline_id:
            prow = _get_pipeline_run(con, resume_pipeline_id)
            prid = prow["id"]
            defn = prow["definition"]
            stage_state = dict(prow["stage_runs"] or {})
            standalone = bool(defn.get("_standalone"))
            entries = list(defn.get("stages") or [])
            # validate program/scope still pinned; adopt check
            prog = artifacts.get_program(con)
            artifacts.check_scope(con, ws)
            # If nothing left, just report
        else:
            if only_stage:
                standalone = True
                ws_def = None
                try:
                    chk_reg = stages.load_registry(ws)
                    pfile = pipeline_def_path(ws)
                    if pfile.is_file():
                        ws_def = _read_json_file(pfile, "pipeline definition")
                except db.VouchError:
                    ws_def = None
                entry = None
                if isinstance(ws_def, dict):
                    for e in ws_def.get("stages") or []:
                        if e.get("id") == only_stage or e.get("module") == only_stage:
                            entry = json.loads(json.dumps(e))
                            entry["id"] = entry.get("id") or only_stage
                            entry["inputs"] = {}
                            break
                if entry is None:
                    if only_stage not in registry:
                        raise db.VouchError(
                            f"unknown stage {only_stage!r} (modules: {', '.join(sorted(registry))})")
                    man = registry[only_stage]
                    entry = {"id": only_stage, "module": only_stage,
                             "version": (man.get("metadata") or {}).get("version", ""),
                             "inputs": {}}
                entry["inputs"] = {}
                entries = [entry]
                defn = {"apiVersion": "pipeline/v1",
                        "id": f"standalone-{entry['id']}", "version": "1",
                        "stages": entries, "_standalone": True}
                # Import standalone input releases first (may adopt program in fresh ws)
                if input_release_ids:
                    standalone_release_ids, standalone_artifacts = _load_input_releases(
                        con, ws, input_release_ids)
                prog = artifacts.get_program(con)  # raises if uninitialized and no bundle
                artifacts.check_scope(con, ws)
                man0 = _manifest_for(entry, registry)
                required_ports = [p for p in (man0.get("inputs") or [])
                                  if bool(p.get("required", True))]
                if required_ports and not input_release_ids and not standalone_artifacts:
                    raise db.VouchError(
                        f"stage {entry['id']} requires input ports "
                        f"{', '.join(p['port'] for p in required_ports)}; "
                        "pass --input-release <release-id|bundle.json>")
            else:
                defn = load_pipeline_def(ws, registry)
                if pipeline_id and str(pipeline_id) != str(defn.get("id")):
                    raise db.VouchError(
                        f"pipeline {pipeline_id!r} is not the installed pipeline "
                        f"({defn.get('id')!r}); use `vouch pipeline define` to install it")
                stages.validate_pipeline(defn, registry)
                prog = artifacts.get_program(con)
                artifacts.check_scope(con, ws)
                entries = list(defn["stages"])
            prid = "prun_" + secrets.token_hex(8)
            ts = db.now()
            con.execute(
                "INSERT INTO pipeline_runs(id, pipeline_id, pipeline_version, definition_json, "
                "program_id, scope_snapshot, status, current_stage, stage_runs_json, "
                "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (prid, defn.get("id", ""), str(defn.get("version") or ""),
                 artifacts.canonical_json(defn), prog["program_id"], prog["scope_snapshot"],
                 "running", "", "{}", ts, ts))
            con.commit()

        active_prid = prid
        with _ACTIVE_RUNS_LOCK:
            _ACTIVE_RUNS.add(prid)
        if resume_pipeline_id:
            _clear_stop(ws, prid)
            _save_pipeline_run(con, prid, status="running")
            con.commit()
        entries = list(defn.get("stages") or [])
        for idx, entry in enumerate(entries):
            stage_id = entry["id"]
            state = stage_state.get(stage_id)
            if state and state.get("status") in ("completed", "completed_with_gaps"):
                continue
            if _stop_requested(ws, prid):
                _save_pipeline_run(con, prid, status="stopped", current_stage=stage_id,
                                   stage_runs=stage_state)
                con.commit()
                return {"ok": True, **_summary_output(con, prid)}
            manifest = _manifest_for(entry, registry)
            if state and state.get("run_id"):
                run = _get_stage_run(con, state["run_id"])
                if run["status"] in ("completed", "completed_with_gaps"):
                    stage_state[stage_id] = {"run_id": run["id"],
                                             "release_id": run["release_id"],
                                             "status": run["status"]}
                    continue
                if resume_pipeline_id and (model or stage_models or
                                           isinstance(config_override, dict)):
                    merged = run.get("config") or {}
                    if isinstance(config_override, dict):
                        ov = config_override.get(stage_id,
                                                 config_override.get(entry["module"]))
                        if isinstance(ov, dict):
                            merged = _deep_merge(merged, ov)
                    merged = _apply_model_override(merged, model, stage_models, entry)
                    if merged != (run.get("config") or {}):
                        con.execute(
                            "UPDATE stage_runs SET config_json=?, config_digest=?, "
                            "updated_at=? WHERE id=?",
                            (artifacts.canonical_json(merged), _sha_digest(merged),
                             db.now(), run["id"]))
                        con.commit()
                        run = _get_stage_run(con, run["id"])
                run = _execute_stage_run(con, ws, run, manifest, entry, prog,
                                         max_units=max_units,
                                         budget_overrides=budget_overrides,
                                         pipeline_methodology=defn.get("methodology")
                                         if isinstance(defn, dict) else None)
            else:
                if standalone:
                    stage_inputs, rel_ids = _resolve_stage_inputs(
                        con, manifest, entry, {}, standalone=True,
                        standalone_artifacts=standalone_artifacts)
                    rel_ids = list(dict.fromkeys(rel_ids + standalone_release_ids))
                else:
                    stage_inputs, rel_ids = _resolve_stage_inputs(
                        con, manifest, entry, stage_state, standalone=False)
                eff_config = _deep_merge((manifest.get("config") or {}).get("defaults") or {},
                                         entry.get("config") if isinstance(entry.get("config"), dict) else {})
                if isinstance(config_override, dict):
                    if standalone:
                        eff_config = _deep_merge(eff_config, config_override)
                    else:
                        ov = config_override.get(stage_id, config_override.get(entry["module"]))
                        if isinstance(ov, dict):
                            eff_config = _deep_merge(eff_config, ov)
                eff_config = _apply_model_override(eff_config, model, stage_models, entry)
                # CLI budget overrides apply to a new pipeline run only; on resume they
                # adjust the resume branch above, not fresh downstream stages.
                budget = _effective_budget(
                    manifest, eff_config, prog.get("profile") or {},
                    None if resume_pipeline_id else budget_overrides)
                run = _create_stage_run(con, ws, prog, prid, defn, entry, manifest,
                                        stage_inputs, rel_ids, eff_config, budget, standalone)
                run = _execute_stage_run(con, ws, run, manifest, entry, prog,
                                         max_units=max_units,
                                         budget_overrides=budget_overrides,
                                         pipeline_methodology=defn.get("methodology"))
            stage_state[stage_id] = {
                "run_id": run["id"], "release_id": run.get("release_id", ""),
                "status": run["status"], "pause_reason": run.get("pause_reason", ""),
            }
            con.commit()
            if run["status"] == "stopped":
                _save_pipeline_run(con, prid, status="stopped", current_stage=stage_id,
                                   stage_runs=stage_state)
                con.commit()
                return {"ok": True, **_summary_output(con, prid)}
            if run["status"] in ("paused", "awaiting_human"):
                _save_pipeline_run(con, prid, status=run["status"],
                                   current_stage=stage_id, stage_runs=stage_state)
                con.commit()
                return {"ok": True, **_summary_output(con, prid)}
            if run["status"] not in ("completed", "completed_with_gaps"):
                _save_pipeline_run(con, prid, status="failed",
                                   current_stage=stage_id, stage_runs=stage_state)
                con.commit()
                return {"ok": False, **_summary_output(con, prid)}
            _save_pipeline_run(con, prid, status="running", current_stage=stage_id,
                               stage_runs=stage_state)
            con.commit()
        _save_pipeline_run(con, prid, status="completed", stage_runs=stage_state)
        con.commit()
        return {"ok": True, **_summary_output(con, prid)}
    finally:
        if active_prid:
            with _ACTIVE_RUNS_LOCK:
                _ACTIVE_RUNS.discard(active_prid)
            _clear_stop(ws, active_prid)
        con.close()


def request_stop(ws: Path, pipeline_run_id: str) -> dict:
    """Request a running pipeline run to stop; kills active adapter subprocesses."""
    ws = Path(ws)
    prid = str(pipeline_run_id or "").strip()
    if not prid:
        raise db.VouchError("pipeline_run_id is required")
    con = db.connect_workspace(ws)
    try:
        prow = _get_pipeline_run(con, prid)
        prid = prow["id"]
        with _ACTIVE_RUNS_LOCK:
            active = prid in _ACTIVE_RUNS
        status = prow.get("status") or ""
        if active or status == "running":
            marker = _stop_marker_path(ws, prid)
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.write_text(str(db.now()), encoding="utf-8")
        with _ACTIVE_PROCS_LOCK:
            procs = list(_ACTIVE_PROCS.get(prid) or [])
        for proc in procs:
            _terminate_proc(proc)
        killed = len(procs)
        if not active and status in ("running", "paused", "awaiting_human"):
            now = db.now()
            with con:
                con.execute(
                    "UPDATE stage_runs SET status='stopped', pause_reason=?, updated_at=? "
                    "WHERE pipeline_run_id=? AND status IN ('running','paused','awaiting_human')",
                    ("stopped by operator", now, prid))
                new_state = {}
                for sid, st in (prow.get("stage_runs") or {}).items():
                    st = dict(st or {})
                    if st.get("status") in ("running", "paused", "awaiting_human"):
                        st["status"] = "stopped"
                        st["pause_reason"] = "stopped by operator"
                    new_state[sid] = st
                _save_pipeline_run(con, prid, status="stopped", stage_runs=new_state)
                con.execute(
                    "INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                    (now, "operator", "pipeline.stop_requested",
                     f"{prid} stopped by operator (inactive run reconciled)"))
            status = "stopped"
            prow = _get_pipeline_run(con, prid)
        return {
            "ok": True,
            "pipeline_run_id": prid,
            "requested": True,
            "active": active,
            "processes_signalled": killed,
            "status": status if active else prow.get("status", status),
        }
    finally:
        con.close()


def decide(ws: Path, run_id: str, artifact_id: str, decision: str,
           actor: str = "operator", note: str = "") -> dict:
    decision = str(decision or "").strip().lower()
    mapped = {"approve": "approved", "approved": "approved",
              "reject": "rejected", "rejected": "rejected"}.get(decision)
    if not mapped:
        raise db.VouchError("decision must be approve or reject")
    con = db.connect_workspace(ws)
    try:
        run = _get_stage_run(con, run_id)
        row = con.execute(
            "SELECT * FROM pending_decisions WHERE run_id=? AND artifact_id=?",
            (run_id, artifact_id)).fetchone()
        if row is None:
            raise db.VouchError(
                f"no pending promotion decision for artifact {artifact_id} in run {run_id}")
        with con:
            con.execute(
                "UPDATE pending_decisions SET status=?, actor=?, note=?, decided_at=? "
                "WHERE id=?",
                (mapped, actor or "operator", note or "", db.now(), row["id"]))
            db.event(con, "pipeline.decision",
                     f"run={run_id} artifact={artifact_id} decision={mapped} actor={actor or 'operator'}",
                     actor=actor or "operator")
        remaining = con.execute(
            "SELECT COUNT(*) AS c FROM pending_decisions WHERE run_id=? AND status='pending'",
            (run_id,)).fetchone()["c"]
        return {
            "ok": True,
            "run_id": run_id,
            "pipeline_run_id": run.get("pipeline_run_id", ""),
            "artifact_id": artifact_id,
            "decision": mapped,
            "pending_remaining": remaining,
            "next": (f"vouch --workspace {ws} pipeline resume {run.get('pipeline_run_id', '')}"
                     if run.get("pipeline_run_id") else ""),
        }
    finally:
        con.close()
