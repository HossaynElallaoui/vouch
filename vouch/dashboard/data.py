"""Data access for the dashboard: workspaces, reports, findings, evidence, tools."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from vouch import artifacts, db, knowledge, ledger, lessons, pipeline, stages, telemetry

VOUCH_ROOT = Path(__file__).resolve().parents[2]
VOUCH_ENTRY = VOUCH_ROOT / "vouch.py"


def _default_programs_root() -> Path:
    env = os.environ.get("VOUCH_PROGRAMS_DIR") or os.environ.get("SECURITY_ENGAGEMENTS_DIR")
    if env:
        return Path(env).expanduser()
    desktop = Path.home() / "Desktop" / "bug bounty programes"
    if desktop.is_dir():
        return desktop
    return Path.home() / "security-engagements"


# New programs are created here; every file of a program lives under this root.
SECURITY_ROOT = _default_programs_root()
# Previously used engagements folder: still listed (read/write) so older work
# stays reachable, but new programs always go to SECURITY_ROOT.
LEGACY_ROOT = Path.home() / "security-engagements"
MAX_PREVIEW = 512 * 1024


class ApiError(Exception):
    """Bad request (HTTP 400)."""


# ---- workspace discovery ------------------------------------------------

def _looks_like_workspace(p: Path) -> bool:
    if not p.is_dir() or p.name.startswith(".") or p.name == "_template":
        return False
    return any((p / n).exists() for n in ("scope.md", "findings", "reports", "evidence", ".vouch"))


def _count_files(p: Path, sub: str) -> int:
    d = p / sub
    if not d.is_dir():
        return 0
    try:
        return sum(1 for f in d.rglob("*") if f.is_file())
    except OSError:
        return 0


def _workspace_location(ws: Path) -> str:
    """Which root a workspace belongs to: programs (default), legacy or external."""
    try:
        resolved = ws.resolve()
    except OSError:
        resolved = ws
    for root, label in ((SECURITY_ROOT, "programs"), (LEGACY_ROOT, "legacy")):
        try:
            resolved.relative_to(root.resolve())
            return label
        except (ValueError, OSError):
            continue
    return "external"


def _latest_mtime(ws: Path) -> float:
    latest = 0.0
    try:
        for p in ws.rglob("*"):
            if not p.is_file():
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            if st.st_mtime > latest:
                latest = st.st_mtime
    except OSError:
        pass
    return latest


def workspace_summary(ws: Path) -> dict:
    ws = Path(ws)
    vouch_db = db.workspace_db_path(ws)
    findings_vouch = 0
    coverage = None
    if vouch_db.is_file():
        try:
            con = db.connect_workspace(ws)
            findings_vouch = con.execute("SELECT COUNT(*) AS c FROM findings").fetchone()["c"]
            cov = ledger.coverage(con)
            coverage = {"tested": cov["tested"], "total": cov["in_scope_total"],
                        "pct": cov["coverage_pct"]}
            con.close()
        except Exception:
            pass
    scope_file = ws / "scope.md"
    try:
        title = _first_heading(scope_file) if scope_file.is_file() else ws.name
    except Exception:
        title = ws.name
    return {
        "name": ws.name,
        "path": str(ws),
        "title": title or ws.name,
        "location": _workspace_location(ws),
        "initialized": vouch_db.is_file(),
        "scope": scope_file.is_file(),
        "reports": _count_files(ws, "reports"),
        "findings_md": _count_files(ws, "findings"),
        "findings_vouch": findings_vouch,
        "evidence": _count_files(ws, "evidence"),
        "notes": _count_files(ws, "notes"),
        "coverage": coverage,
        "last_activity": _latest_mtime(ws),
        "mtime": max((f.stat().st_mtime for f in [ws] if f.exists()), default=0),
    }


def _scan_root(root: Path, seen: set[str]) -> list[dict]:
    out: list[dict] = []
    if not root.is_dir():
        return out
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return out
    for p in entries:
        try:
            if not _looks_like_workspace(p):
                continue
            key = str(p.resolve()).lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(workspace_summary(p))
        except OSError:
            continue
    return out


def list_workspaces() -> list[dict]:
    seen: set[str] = set()
    out = _scan_root(SECURITY_ROOT, seen)
    try:
        legacy_same = LEGACY_ROOT.resolve() == SECURITY_ROOT.resolve()
    except OSError:
        legacy_same = True
    if not legacy_same:
        # A program already present in the primary programs folder wins over an
        # older same-named copy in the legacy folder (no duplicate cards).
        primary_names = {str(w.get("name") or "").lower() for w in out}
        legacy = [w for w in _scan_root(LEGACY_ROOT, seen)
                  if str(w.get("name") or "").lower() not in primary_names]
        out += legacy
    extra = os.environ.get("VOUCH_WORKSPACE")
    if extra:
        p = Path(extra).expanduser()
        if p.is_dir() and str(p.resolve()).lower() not in seen:
            seen.add(str(p.resolve()).lower())
            out.append(workspace_summary(p))
    return out


def resolve_workspace(spec: str | None) -> Path:
    raw = spec or os.environ.get("VOUCH_WORKSPACE")
    if not raw:
        raise ApiError("workspace required")
    p = Path(raw).expanduser()
    if not p.is_dir():
        raise ApiError(f"workspace not found: {p}")
    return p.resolve()


def safe_path(ws: Path, rel: str) -> Path:
    ws = Path(ws).resolve()
    raw = str(rel or "").strip().replace("\\", "/")
    if not raw:
        raise ApiError("path required")
    p = (ws / raw).resolve() if not Path(raw).is_absolute() else Path(raw).resolve()
    try:
        p.relative_to(ws)
    except ValueError:
        raise ApiError("path escapes the workspace")
    return p


# ---- files --------------------------------------------------------------

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_binary(data: bytes) -> bool:
    return b"\x00" in data[:4096]


def read_file(ws: Path, rel: str, quote: str | None = None) -> dict:
    p = safe_path(ws, rel)
    if not p.is_file():
        raise ApiError(f"file not found: {rel}")
    raw = p.read_bytes()
    truncated = len(raw) > MAX_PREVIEW
    view = raw[:MAX_PREVIEW]
    binary = _is_binary(view)
    text = "" if binary else view.decode("utf-8", errors="replace")
    decoded_view = None
    if quote:
        # gzip/deflate or HTTP-encoded evidence: fall back to vouch's decoder so
        # the bound quote is visible and highlightable in the preview.
        if binary or quote not in text:
            try:
                decoded = ledger.decode_evidence_bytes(raw)
            except Exception:
                decoded = ""
            if decoded and (quote in decoded or " ".join(quote.split()) in " ".join(decoded.split())):
                decoded_view = decoded[:MAX_PREVIEW]
                text = decoded_view
                binary = False
    match = None
    if quote and text:
        idx = text.find(quote)
        if idx < 0:
            norm_q = " ".join(quote.split())
            norm_t = " ".join(text.split())
            if norm_q and norm_q in norm_t:
                match = {"found": True, "normalized": True}
            else:
                match = {"found": False}
        else:
            match = {"found": True, "index": idx, "length": len(quote)}
    return {
        "path": p.relative_to(Path(ws).resolve()).as_posix(),
        "name": p.name,
        "size": len(raw),
        "sha256": _sha256(raw),
        "mtime": p.stat().st_mtime,
        "binary": binary,
        "truncated": truncated,
        "text": text,
        "quote": quote or "",
        "match": match,
        "suffix": p.suffix.lower(),
        "decoded": decoded_view is not None,
    }


def raw_file(ws: Path, rel: str) -> tuple[bytes, str]:
    p = safe_path(ws, rel)
    if not p.is_file():
        raise ApiError(f"file not found: {rel}")
    import mimetypes
    return p.read_bytes(), mimetypes.guess_type(p.name)[0] or "application/octet-stream"


# ---- reports / findings / evidence -------------------------------------

def _first_heading(path: Path) -> str:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for _ in range(20):
                line = fh.readline()
                if not line:
                    break
                if line.startswith("#"):
                    return line.lstrip("#").strip() or path.stem
    except OSError:
        pass
    return path.stem


def list_reports(ws: Path) -> list[dict]:
    d = ws / "reports"
    out = []
    if d.is_dir():
        for p in sorted(d.glob("*.md"), key=lambda x: x.stat().st_mtime, reverse=True):
            out.append({
                "kind": "report",
                "name": p.name,
                "path": p.relative_to(ws).as_posix(),
                "title": _first_heading(p),
                "size": p.stat().st_size,
                "mtime": p.stat().st_mtime,
                "template": "template" in p.name.lower(),
            })
    return out


def list_markdown_findings(ws: Path) -> list[dict]:
    d = ws / "findings"
    out = []
    if d.is_dir():
        for p in sorted(d.glob("*.md"), key=lambda x: x.stat().st_mtime, reverse=True):
            text = p.read_text(encoding="utf-8", errors="replace")[:4000]
            sev = re.search(r"\*\*Severity:\*\*\s*([A-Za-z]+)", text)
            status = re.search(r"\*\*Status:\*\*\s*([A-Za-z_-]+)", text)
            out.append({
                "kind": "finding-md",
                "id": p.stem,
                "name": p.name,
                "path": p.relative_to(ws).as_posix(),
                "title": _first_heading(p),
                "severity": (sev.group(1).lower() if sev else ""),
                "status": (status.group(1).lower() if status else ""),
                "size": p.stat().st_size,
                "mtime": p.stat().st_mtime,
            })
    return out


def list_vouch_findings(ws: Path) -> list[dict]:
    vouch_db = db.workspace_db_path(ws)
    if not vouch_db.is_file():
        return []
    try:
        con = db.connect_workspace(ws)
        rows = ledger.list_findings(con)
        out = []
        for r in rows:
            detail = ledger.finding_detail(con, r["id"])
            out.append({
                "kind": "finding",
                "id": detail["id"],
                "title": detail.get("title") or detail.get("summary") or detail["id"],
                "summary": detail.get("summary", ""),
                "vuln_class": detail.get("vuln_class", ""),
                "severity": detail.get("severity", ""),
                "status": detail.get("status", ""),
                "target": detail.get("target", ""),
                "impact": detail.get("impact", ""),
                "proof_strength": detail.get("proof_strength", "none"),
                "verified_quotes": detail.get("verified_quotes", 0),
                "evidence_count": detail.get("evidence_count", 0),
                "evidence": detail.get("evidence", []),
                "retests": detail.get("retests", []),
                "mtime": detail.get("updated_at", 0),
            })
        con.close()
        return out
    except Exception:
        return []


def list_evidence(ws: Path, limit: int = 400) -> list[dict]:
    d = ws / "evidence"
    out = []
    if d.is_dir():
        for p in d.rglob("*"):
            if not p.is_file():
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            out.append({
                "kind": "evidence",
                "name": p.name,
                "path": p.relative_to(ws).as_posix(),
                "size": st.st_size,
                "mtime": st.st_mtime,
                "suffix": p.suffix.lower(),
            })
    out.sort(key=lambda x: x["mtime"], reverse=True)
    return out[:limit]


def reports_payload(ws: Path) -> dict:
    return {
        "workspace": str(ws),
        "reports": list_reports(ws),
        "findings": list_vouch_findings(ws),
        "findings_md": list_markdown_findings(ws),
        "evidence": list_evidence(ws),
    }


# ---- summary ------------------------------------------------------------

def full_summary(ws: Path) -> dict:
    ws = Path(ws)
    base = workspace_summary(ws)
    out = {
        "workspace": str(ws),
        "name": ws.name,
        "files": base,
        "scope_markdown": None,
        "assets": [],
        "coverage": {"in_scope_total": 0, "tested": 0, "untested": 0, "coverage_pct": 0.0,
                     "untested_assets": [], "tested_assets": []},
        "findings": [],
        "nodes": [],
        "todos": [],
        "budgets": [],
        "lessons": {"mode": "off", "active": 0, "retired": 0, "candidate": 0},
        "prompt": {},
        "events": [],
        "initialized": db.workspace_db_path(ws).is_file(),
    }
    scope = ws / "scope.md"
    if scope.is_file():
        out["scope_markdown"] = scope.read_text(encoding="utf-8", errors="replace")[:8000]
    if out["initialized"]:
        try:
            con = db.connect_workspace(ws)
            cov = ledger.coverage(con)
            out["coverage"] = {
                "in_scope_total": cov["in_scope_total"],
                "tested": cov["tested"],
                "untested": cov["untested"],
                "coverage_pct": cov["coverage_pct"],
                "tested_assets": cov["tested_assets"],
                "untested_assets": cov["untested_assets"],
            }
            out["assets"] = [dict(r) for r in con.execute(
                "SELECT * FROM assets ORDER BY id").fetchall()]
            out["findings"] = ledger.list_findings(con)
            out["nodes"] = ledger.list_nodes(con)
            out["todos"] = telemetry.list_todos(con)
            out["budgets"] = telemetry.list_budgets(con)
            out["prompt"] = telemetry.prompt_stats(con)
            out["events"] = [dict(r) for r in con.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT 12").fetchall()]
            con.close()
        except Exception as exc:
            out["db_error"] = str(exc)
    try:
        lib = db.connect_library()
        mode = lessons.get_mode(lib)
        counts = {r["status"]: r["c"] for r in lib.execute(
            "SELECT status, COUNT(*) AS c FROM lessons GROUP BY status").fetchall()}
        out["lessons"] = {"mode": mode, "active": counts.get("active", 0),
                          "retired": counts.get("retired", 0),
                          "candidate": counts.get("candidate", 0)}
        out["lesson_items"] = [
            {"id": r["id"], "kind": r["kind"], "category": r["category"],
             "scope": r["scope"], "cue": r["cue"], "action": r["action"],
             "support": r["support"]}
            for r in lessons.list_lessons(lib, status="active")[:30]
        ]
        lib.close()
    except Exception:
        pass
    out["reports"] = list_reports(ws)
    out["findings_md"] = list_markdown_findings(ws)
    out["evidence_count"] = base["evidence"]
    return out


# ---- pipeline + knowledge payloads --------------------------------------

def _module_summary(man: dict) -> dict:
    meta = man.get("metadata") or {}
    ex = man.get("execution") or {}
    return {
        "id": meta.get("id", ""),
        "version": meta.get("version", ""),
        "title": meta.get("title", ""),
        "category": meta.get("category", ""),
        "inputs": man.get("inputs") or [],
        "outputs": man.get("outputs") or [],
        "adapter": ex.get("adapter", ""),
        "unit_source": ex.get("unit_source", ""),
        "budget": (man.get("ai") or {}).get("budget") or {},
        "ai_plane": (man.get("ai") or {}).get("plane", ""),
        "knowledge_access": man.get("knowledge_access") or {},
        "promotion": man.get("promotion") or {},
        "methodology": man.get("methodology") or {},
    }


def knowledge_payload(ws: Path, *, con=None) -> dict:
    ws = Path(ws)
    own_con = False
    if con is None:
        if db.workspace_db_path(ws).is_file():
            con = db.connect_workspace(ws)
            own_con = True
    cards: list[dict] = []
    counts = {"draft": 0, "active": 0, "retired": 0}
    cache_entries = 0
    active_text = ""
    try:
        lib = db.connect_library()
        try:
            cards = knowledge.list_cards(lib)
            for c in cards:
                st = c.get("status") or "draft"
                counts[st] = counts.get(st, 0) + 1
            row = lib.execute("SELECT COUNT(*) AS c FROM knowledge_cache").fetchone()
            cache_entries = int(row["c"]) if row else 0
            active_text = knowledge.render_cards(lib, max_chars=1200)
        finally:
            lib.close()
    except Exception:
        pass
    queries: list[dict] = []
    configured = bool(os.environ.get("VOUCH_VULNMCP_CMD"))
    profile = None
    if con is not None:
        try:
            profile = artifacts.get_program(con).get("profile")
            configured = bool(knowledge.resolve_command(None, profile))
        except Exception:
            profile = None
        try:
            queries = [dict(r) for r in con.execute(
                "SELECT * FROM knowledge_queries ORDER BY id DESC LIMIT 20").fetchall()]
            for q in queries:
                q["params"] = _safe_json(q.pop("params_json", "{}"), {})
                q["citations"] = _safe_json(q.pop("citations_json", "[]"), [])
        except Exception:
            queries = []
    if own_con and con is not None:
        con.close()
    return {
        "workspace": str(ws),
        "configured": configured,
        "env_var": "VOUCH_VULNMCP_CMD",
        "cards": cards,
        "counts": counts,
        "cache_entries": cache_entries,
        "active_text": active_text,
        "queries": queries,
    }


def _safe_json(text, default):
    try:
        return json.loads(text) if text else default
    except (TypeError, json.JSONDecodeError):
        return default


def pipeline_payload(ws: Path) -> dict:
    ws = Path(ws)
    initialized = db.workspace_db_path(ws).is_file()
    reg_error = ""
    try:
        registry = stages.load_registry(ws)
    except Exception as exc:
        reg_error = str(exc)
        registry = stages.builtin_registry()
    modules = [_module_summary(man) for _, man in sorted(registry.items())]
    pfile = pipeline.pipeline_def_path(ws)
    definition = None
    definition_error = ""
    validation = None
    try:
        if pfile.is_file():
            definition = pipeline.load_pipeline_def(ws, registry)
        else:
            definition = stages.default_pipeline()
        validation = stages.validate_pipeline(definition, registry)
    except Exception as exc:
        definition_error = str(exc)
    out = {
        "workspace": str(ws),
        "initialized": initialized,
        "scope_present": (ws / "scope.md").is_file(),
        "scope_snapshot": artifacts.scope_snapshot(ws),
        "program": None,
        "scope_drift": False,
        "pipeline_file": str(pfile),
        "pipeline": definition,
        "definition_error": definition_error,
        "validation": validation,
        "registry_error": reg_error,
        "stage_modules": modules,
        "templates": pipeline.list_templates(ws),
        "runs": [],
        "releases": [],
        "artifacts": [],
        "artifact_counts": {},
        "pending_decisions": [],
        "events": [],
        "knowledge": knowledge_payload(ws),
    }
    if not initialized:
        return out
    con = db.connect_workspace(ws)
    try:
        try:
            prog = artifacts.get_program(con)
            out["program"] = prog
            pinned = prog.get("scope_snapshot") or ""
            if pinned and (ws / "scope.md").is_file():
                out["scope_drift"] = artifacts.scope_snapshot(ws) != pinned
        except db.VouchError:
            out["program"] = None
        try:
            overview = pipeline.pipeline_summary(con)
            out["artifact_counts"] = overview.get("artifact_counts") or {}
            out["releases"] = overview.get("releases") or []
            runs = []
            for r in (overview.get("pipeline_runs") or [])[:10]:
                try:
                    detail = pipeline.pipeline_summary(con, r["id"])
                    runs.append(detail)
                    for pend in detail.get("pending_decisions") or []:
                        if pend.get("status") == "pending":
                            out["pending_decisions"].append({**pend,
                                                             "pipeline_run_id": detail["id"]})
                except db.VouchError:
                    runs.append(r)
            out["runs"] = runs
        except Exception as exc:
            out["pipeline_error"] = str(exc)
        try:
            out["artifacts"] = artifacts.recent_artifacts(con, limit=150)
        except Exception:
            out["artifacts"] = []
        try:
            out["events"] = [dict(r) for r in con.execute(
                "SELECT * FROM events WHERE action LIKE 'pipeline.%' OR action LIKE 'artifact.%' "
                "OR action LIKE 'knowledge.%' ORDER BY id DESC LIMIT 20").fetchall()]
        except Exception:
            out["events"] = []
    finally:
        con.close()
    out["knowledge"] = knowledge_payload(ws)
    return out


def _wrapped_call(fn) -> dict:
    try:
        data = fn()
        ok = data.get("ok", True) if isinstance(data, dict) else True
        return {"ok": bool(ok), "code": 0 if ok else 1, "data": data, "stderr": ""}
    except db.GateError as exc:
        return {"ok": False, "code": 2, "data": None, "stderr": f"REFUSED: {exc}"}
    except db.VouchError as exc:
        return {"ok": False, "code": 1, "data": None, "stderr": str(exc)}


def _parse_obj_arg(value, what: str) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            obj = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ApiError(f"{what} is not valid JSON: {exc}")
        if isinstance(obj, dict):
            return obj
        raise ApiError(f"{what} must be a JSON object")
    return {}


def _pipeline_tool(ws: Path, tool: str, args: dict):
    if tool == "pipeline.init":
        profile: dict = {}
        rl: dict = {}
        if args.get("rate_rps") not in (None, ""):
            rl["requests_per_second"] = float(args["rate_rps"])
        if args.get("concurrency") not in (None, ""):
            rl["concurrency"] = int(args["concurrency"])
        if rl:
            profile["rate_limit"] = rl
        budget = {}
        for key in ("tokens", "calls", "wall_seconds"):
            val = args.get(f"budget_{key}")
            if val not in (None, ""):
                budget[key] = int(val)
        if budget:
            profile["budget"] = budget
        return pipeline.init_pipeline(ws, name=(args.get("name") or None),
                                      profile=profile or None,
                                      template=(args.get("template") or None))
    if tool == "pipeline.scope_refresh":
        con = db.connect_workspace(ws)
        try:
            with con:
                res = artifacts.refresh_scope(con, ws)
            return {"ok": True, **res}
        finally:
            con.close()
    if tool == "pipeline.validate":
        reg = stages.load_registry(ws)
        if args.get("definition") is not None:
            defn = _parse_obj_arg(args.get("definition"), "definition")
        else:
            defn = pipeline.load_pipeline_def(ws, reg)
        return {"ok": True, "validation": stages.validate_pipeline(defn, reg)}
    if tool == "pipeline.define":
        defn = _parse_obj_arg(args.get("definition"), "definition")
        return pipeline.save_pipeline_def(ws, defn)
    if tool == "pipeline.templates":
        return {"ok": True, "templates": pipeline.list_templates(ws)}
    if tool == "pipeline.install_template":
        ident = str(args.get("template") or args.get("id") or "").strip()
        if not ident:
            raise ApiError("template is required")
        return pipeline.install_template(ws, ident)
    if tool == "pipeline.run":
        cfg = args.get("config")
        if isinstance(cfg, str) and cfg.strip():
            cfg = _parse_obj_arg(cfg, "config")
        elif cfg is not None and not isinstance(cfg, dict):
            cfg = None
        inputs = args.get("input_release")
        if isinstance(inputs, str):
            inputs = [x.strip() for x in inputs.splitlines() if x.strip()]
        elif not isinstance(inputs, list):
            inputs = []
        overrides = {}
        for key in ("tokens", "calls", "wall_seconds"):
            val = args.get(f"budget_{key}")
            if val not in (None, ""):
                overrides[key] = int(val)
        max_units = args.get("max_units")
        max_units = int(max_units) if max_units not in (None, "") else None
        stage_models = args.get("stage_models")
        if isinstance(stage_models, str) and stage_models.strip():
            stage_models = _parse_obj_arg(stage_models, "stage_models")
        elif not isinstance(stage_models, dict):
            stage_models = None
        return pipeline.run_pipeline(
            ws, pipeline_id=(args.get("pipeline") or None),
            only_stage=(args.get("stage") or None), input_release_ids=inputs,
            config_override=cfg if isinstance(cfg, dict) else None,
            max_units=max_units, budget_overrides=overrides or None,
            model=(args.get("model") or None), stage_models=stage_models)
    if tool == "pipeline.resume":
        prid = str(args.get("pipeline_run_id") or "").strip()
        if not prid:
            raise ApiError("pipeline_run_id is required")
        cfg = args.get("config")
        if isinstance(cfg, str) and cfg.strip():
            cfg = _parse_obj_arg(cfg, "config")
        elif not isinstance(cfg, dict):
            cfg = None
        overrides = {}
        for key in ("tokens", "calls", "wall_seconds"):
            val = args.get(f"budget_{key}")
            if val not in (None, ""):
                overrides[key] = int(val)
        max_units = args.get("max_units")
        max_units = int(max_units) if max_units not in (None, "") else None
        stage_models = args.get("stage_models")
        if isinstance(stage_models, str) and stage_models.strip():
            stage_models = _parse_obj_arg(stage_models, "stage_models")
        elif not isinstance(stage_models, dict):
            stage_models = None
        return pipeline.run_pipeline(
            ws, resume_pipeline_id=prid, max_units=max_units,
            config_override=cfg, budget_overrides=overrides or None,
            model=(args.get("model") or None), stage_models=stage_models)
    if tool == "pipeline.stop":
        prid = str(args.get("pipeline_run_id") or "").strip()
        if not prid:
            raise ApiError("pipeline_run_id is required")
        return pipeline.request_stop(ws, prid)
    if tool == "pipeline.decide":
        run_id = str(args.get("run_id") or "").strip()
        artifact_id = str(args.get("artifact_id") or "").strip()
        decision = str(args.get("decision") or "").strip()
        if not run_id or not artifact_id or decision not in ("approve", "reject"):
            raise ApiError("run_id, artifact_id and decision (approve|reject) are required")
        return pipeline.decide(ws, run_id, artifact_id, decision,
                               actor=str(args.get("actor") or "operator"),
                               note=str(args.get("note") or ""))
    if tool == "pipeline.release":
        rid = str(args.get("release_id") or "").strip()
        if not rid:
            raise ApiError("release_id is required")
        con = db.connect_workspace(ws)
        try:
            return artifacts.get_release(con, rid, include_artifacts=True)
        finally:
            con.close()
    if tool == "pipeline.artifact":
        aid = str(args.get("artifact_id") or "").strip()
        if not aid:
            raise ApiError("artifact_id is required")
        con = db.connect_workspace(ws)
        try:
            return artifacts.get_artifact(con, aid)
        finally:
            con.close()
    if tool == "pipeline.status":
        prid = str(args.get("pipeline_run_id") or "").strip() or None
        con = db.connect_workspace(ws)
        try:
            return pipeline.pipeline_summary(con, prid)
        finally:
            con.close()
    raise ApiError(f"unknown tool: {tool}")


def _knowledge_tool(ws: Path, tool: str, args: dict):
    if tool == "knowledge.query":
        name = str(args.get("tool") or "").strip()
        if not name:
            raise ApiError("tool name is required")
        params = args.get("params")
        if isinstance(params, str):
            params = _parse_obj_arg(params, "params")
        elif params is None:
            params = {}
        elif not isinstance(params, dict):
            raise ApiError("params must be an object or JSON string")
        con = db.connect_workspace(ws)
        try:
            return knowledge.gateway_call(name, params, con=con)
        finally:
            con.close()
    if tool == "knowledge.cards":
        lib = db.connect_library()
        try:
            cards = knowledge.list_cards(lib, status=(args.get("status") or None),
                                         category=(args.get("category") or None))
            return {"cards": cards}
        finally:
            lib.close()
    if tool == "knowledge.seed":
        cwe = str(args.get("cwe") or "").strip()
        if not cwe:
            raise ApiError("cwe is required (e.g. CWE-89)")
        limit = int(args.get("limit") or 3)
        lib = db.connect_library()
        con = db.connect_workspace(ws)
        try:
            return knowledge.seed_cards_from_intel(lib, cwe=cwe, limit=limit, con=con)
        finally:
            con.close()
            lib.close()
    if tool == "knowledge.card_add":
        title = str(args.get("title") or "").strip()
        if not title:
            raise ApiError("card title is required")
        body = args.get("body")
        if isinstance(body, str) and body.strip():
            try:
                parsed = json.loads(body)
                body = parsed if isinstance(parsed, (dict, str)) else {"notes": body}
            except json.JSONDecodeError:
                body = {"notes": body}
        sources = args.get("sources") or args.get("source") or []
        if isinstance(sources, str):
            sources = [x.strip() for x in sources.splitlines() if x.strip()]
        lib = db.connect_library()
        try:
            card = knowledge.add_card(lib, title=title,
                                      category=str(args.get("category") or "*"),
                                      body=body, sources=sources,
                                      status=str(args.get("status") or "draft"))
            return {"ok": True, "card": card}
        finally:
            lib.close()
    if tool == "knowledge.card_status":
        card_id = str(args.get("card_id") or "").strip()
        status = str(args.get("status") or "").strip().lower()
        if not card_id or status not in knowledge.CARD_STATUSES:
            raise ApiError("card_id and status (draft|active|retired) are required")
        lib = db.connect_library()
        try:
            card = knowledge.set_card_status(lib, card_id, status)
            return {"ok": True, "card": card}
        finally:
            lib.close()
    raise ApiError(f"unknown tool: {tool}")


# ---- vouch CLI bridge ---------------------------------------------------

def shell_argv(command: str) -> list[str]:
    """Platform shell for boundary.exec: PowerShell on Windows, sh on Kali/Linux."""
    if os.name == "nt":
        return ["powershell", "-NoProfile", "-Command", command]
    return ["sh", "-c", command]


def run_vouch(ws: Path, args: list[str], timeout: float = 180.0) -> dict:
    env = os.environ.copy()
    env["VOUCH_WORKSPACE"] = str(ws)
    cmd = [sys.executable, str(VOUCH_ENTRY), *args]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", cwd=str(VOUCH_ROOT), env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ApiError("vouch command timed out")
    stdout = (p.stdout or "").strip()
    stderr = (p.stderr or "").strip()
    data = stdout
    if stdout.startswith("{") or stdout.startswith("["):
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            pass
    return {"ok": p.returncode == 0, "code": p.returncode, "data": data, "stderr": stderr}


def tool_action(ws: Path, tool: str, args: dict) -> dict:
    tool = str(tool or "").strip()
    if tool == "init":
        return run_vouch(ws, ["init"])
    if tool == "asset.add":
        value = str(args.get("value") or "").strip()
        if not value:
            raise ApiError("asset value required")
        cmd = ["asset", "add", value, "--kind", args.get("kind") or "endpoint"]
        if args.get("out_of_scope"):
            cmd.append("--out-of-scope")
        return run_vouch(ws, cmd)
    if tool == "asset.import":
        text = str(args.get("text") or "")
        lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
        if not lines:
            raise ApiError("no assets in import text")
        tmp = ws / ".vouch" / f"asset-import-{int(time.time())}.txt"
        tmp.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            return run_vouch(ws, ["asset", "import", str(tmp), "--kind", args.get("kind") or "endpoint"])
        finally:
            try:
                tmp.unlink()
            except OSError:
                pass
    if tool == "finding.add":
        fid = str(args.get("id") or "").strip()
        if not fid:
            raise ApiError("finding id required")
        cmd = ["finding", "add", fid]
        mapping = (("class", "--class"), ("title", "--title"), ("summary", "--summary"),
                   ("impact", "--impact"), ("target", "--target"),
                   ("severity", "--severity"), ("asset", "--asset"))
        for key, flag in mapping:
            if args.get(key):
                cmd += [flag, str(args[key])]
        return run_vouch(ws, cmd)
    if tool == "finding.bind":
        fid = str(args.get("id") or "").strip()
        f = str(args.get("file") or "").strip()
        quote = str(args.get("quote") or "")
        if not fid or not f or not quote:
            raise ApiError("finding id, file and quote are required")
        return run_vouch(ws, ["finding", "bind", fid, "--file", f, "--quote", quote,
                              "--source", str(args.get("source") or "dashboard")])
    if tool == "finding.verify":
        return run_vouch(ws, ["finding", "verify", str(args.get("id") or "")])
    if tool == "finding.status":
        return run_vouch(ws, ["finding", "status", str(args.get("id") or ""),
                              str(args.get("status") or "")])
    if tool == "finding.retest":
        return run_vouch(ws, ["finding", "retest", str(args.get("id") or ""),
                              str(args.get("verdict") or ""), "--note",
                              str(args.get("note") or "")])
    if tool == "node.add":
        title = str(args.get("title") or "").strip()
        if not title:
            raise ApiError("node title required")
        cmd = ["node", "add", args.get("kind") or "fact", title]
        if args.get("asset"):
            cmd += ["--asset", str(args["asset"])]
        return run_vouch(ws, cmd)
    if tool == "todo.add":
        title = str(args.get("title") or "").strip()
        if not title:
            raise ApiError("todo title required")
        cmd = ["todo", "add", title]
        if args.get("after"):
            cmd += ["--after", str(args["after"])]
        return run_vouch(ws, cmd)
    if tool == "todo.status":
        action = {"active": "start", "done": "done", "dropped": "drop"}.get(
            str(args.get("status") or ""), "start")
        return run_vouch(ws, ["todo", action, str(args.get("id") or "")])
    if tool == "todo.sync":
        return run_vouch(ws, ["todo", "sync"])
    if tool == "budget.set":
        cmd = ["budget", "set", str(args.get("name") or "run"),
               "--tokens", str(int(args.get("tokens") or 0)),
               "--turns", str(int(args.get("turns") or 0)),
               "--reserve-pct", str(int(args.get("reserve_pct") or 15))]
        return run_vouch(ws, cmd)
    if tool == "budget.spend":
        cmd = ["budget", "spend", str(args.get("name") or "run"),
               "--tokens", str(int(args.get("tokens") or 0)),
               "--turns", str(int(args.get("turns") or 0))]
        return run_vouch(ws, cmd)
    if tool == "lesson.mode":
        return run_vouch(ws, ["lesson", "mode", str(args.get("mode") or "off")])
    if tool == "lesson.sync":
        return run_vouch(ws, ["lesson", "sync"])
    if tool == "boundary.exec":
        command = str(args.get("command") or "").strip()
        if not command:
            raise ApiError("command required")
        return run_vouch(ws, ["boundary", "exec", "--json", "--source",
                              str(args.get("source") or "dashboard"), "--",
                              *shell_argv(command)],
                         timeout=float(args.get("timeout") or 300))
    if tool.startswith("pipeline."):
        return _wrapped_call(lambda: _pipeline_tool(ws, tool, args))
    if tool.startswith("knowledge."):
        return _wrapped_call(lambda: _knowledge_tool(ws, tool, args))
    raise ApiError(f"unknown tool: {tool}")


# ---- report draft -------------------------------------------------------

def _md_cell(value) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", " ")


def draft_report(ws: Path) -> dict:
    con = None
    findings: list[dict] = []
    coverage = None
    assets: list[dict] = []
    if db.workspace_db_path(ws).is_file():
        con = db.connect_workspace(ws)
        findings = [ledger.finding_detail(con, r["id"]) for r in ledger.list_findings(con)]
        coverage = ledger.coverage(con)
        assets = [dict(r) for r in con.execute("SELECT * FROM assets ORDER BY id").fetchall()]
        con.close()
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    lines = [f"# {ws.name} — vouch draft report", "",
             f"- **Date:** {today}",
             f"- **Workspace:** `{ws}`",
             f"- **Generated by:** vouch dashboard (evidence-bound ledger)",
             ""]
    if coverage:
        lines += ["## Coverage", "",
                  f"- In-scope assets: **{coverage['in_scope_total']}**",
                  f"- Tested: **{coverage['tested']}** ({coverage['coverage_pct']}%)",
                  f"- Untested: **{coverage['untested']}**", ""]
        if coverage["untested_assets"]:
            lines += ["### Untested assets", ""]
            lines += [f"- `{a}`" for a in coverage["untested_assets"][:100]]
            lines.append("")
    lines += ["## Findings", ""]
    if not findings:
        lines += ["No vouch findings recorded.", ""]
    else:
        lines += ["| ID | Class | Severity | Status | Proof | Target |",
                  "|---|---|---|---|---|---|"]
        for f in findings:
            lines.append(
                f"| {_md_cell(f['id'])} | {_md_cell(f.get('vuln_class'))} | "
                f"{_md_cell(f.get('severity'))} | {_md_cell(f.get('status'))} | "
                f"{_md_cell(f.get('proof_strength'))} | {_md_cell(f.get('target'))} |")
        lines.append("")
        for f in findings:
            lines += [f"### {f['id']} — {f.get('title') or f.get('summary') or 'Finding'}", "",
                      f"- **Class:** {f.get('vuln_class') or '—'}",
                      f"- **Severity:** {f.get('severity') or '—'}",
                      f"- **Status:** {f.get('status')}",
                      f"- **Target:** `{f.get('target') or '—'}`",
                      f"- **Proof strength:** **{f.get('proof_strength')}**",
                      "", f"{f.get('summary') or ''}", ""]
            if f.get("impact"):
                lines += ["**Impact:** " + f["impact"], ""]
            for e in f.get("evidence", []):
                badge = "verified" if e.get("verified") else "UNVERIFIED"
                lines += [f"- Evidence `{e.get('file')}` ({badge}, sha256 `{str(e.get('sha256'))[:16]}…`)",
                          "", "```", str(e.get("quote") or "")[:2000], "```", ""]
            if f.get("retests"):
                lines += ["**Retests:** " + ", ".join(
                    f"{r['verdict']} ({r.get('note') or 'no note'})" for r in f["retests"]), ""]
    lines += ["## Assets", ""]
    if assets:
        lines += ["| Asset | Kind | In scope |", "|---|---|---|"]
        for a in assets[:300]:
            lines.append(f"| `{_md_cell(a['value'])}` | {_md_cell(a['kind'])} | "
                         f"{'yes' if a['in_scope'] else 'no'} |")
    else:
        lines.append("No assets registered.")
    lines += ["", "---", "",
              "_Draft generated from vouch data. Verify every claim and add narrative before submission._"]
    markdown = "\n".join(lines)
    filename = f"reports/{today}-{re.sub(r'[^A-Za-z0-9._-]+', '-', ws.name)}-vouch-draft.md"
    return {"filename": filename, "markdown": markdown}


def save_report(ws: Path, filename: str, markdown: str) -> dict:
    if not str(markdown or "").strip():
        raise ApiError("report markdown is empty")
    base = Path(filename or "reports/vouch-draft.md").name
    if not base.lower().endswith(".md"):
        base += ".md"
    reports = ws / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    target = reports / base
    n = 2
    while target.exists():
        target = reports / f"{Path(base).stem}-{n}.md"
        n += 1
    target.write_text(markdown, encoding="utf-8")
    db.log_event(ws, "report.save", f"saved {target.relative_to(ws).as_posix()}",
                 actor="operator")
    return {"path": target.relative_to(ws).as_posix(), "size": target.stat().st_size}
