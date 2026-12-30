"""Command-line interface for vouch."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vouch import (__version__, artifacts, boundary, context, db, knowledge, ledger,
                   lessons, pipeline, stages, telemetry)


# ---- output helpers -----------------------------------------------------

def _out(obj) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _parse_sections(items: list[str]) -> dict[str, int]:
    sections: dict[str, int] = {}
    for item in items:
        if "=" not in item:
            raise db.VouchError(f"section must be NAME=BYTES or NAME=@FILE, got {item!r}")
        name, val = item.split("=", 1)
        name = name.strip()
        val = val.strip()
        if not name:
            raise db.VouchError("section name must not be empty")
        if val.startswith("@"):
            p = Path(val[1:]).expanduser()
            if not p.is_file():
                raise db.VouchError(f"section file not found: {p}")
            n = len(p.read_bytes())
        else:
            try:
                n = int(val)
            except ValueError:
                n = len(val.encode("utf-8"))
        sections[name] = n
    return sections


def _split_dynamic(values: list[str]) -> set[str]:
    out: set[str] = set()
    for v in values or []:
        for part in str(v).split(","):
            part = part.strip()
            if part:
                out.add(part)
    return out


def _workspace(args, *, required: bool = True) -> Path:
    try:
        return db.resolve_workspace(getattr(args, "workspace", None))
    except db.VouchError:
        if required:
            raise
        return Path.cwd()


def _ws_open(args) -> tuple[Path, object]:
    ws = _workspace(args)
    con = db.connect_workspace(ws)
    return ws, con


# ---- workspace ----------------------------------------------------------

def cmd_init(args) -> int:
    ws = _workspace(args)
    con = db.connect_workspace(ws)
    db.set_meta(con, "workspace", str(ws))
    db.set_meta(con, "schema_version", "1")
    db.set_meta(con, "created_at", str(db.now()))
    with con:
        db.event(con, "workspace.init", f"workspace initialized at {ws}", actor="operator")
    con.close()
    (ws / "evidence" / "commands").mkdir(parents=True, exist_ok=True)
    _out({"ok": True, "workspace": str(ws), "db": str(db.workspace_db_path(ws))})
    return 0


def cmd_status(args) -> int:
    ws, con = _ws_open(args)
    lib = db.connect_library()
    graph = ledger.graph_overview(con)
    todo_rows = telemetry.list_todos(con)
    todo_counts: dict[str, int] = {}
    for t in todo_rows:
        todo_counts[t["status"]] = todo_counts.get(t["status"], 0) + 1
    _out({
        "version": __version__,
        "workspace": str(ws),
        "db": str(db.workspace_db_path(ws)),
        "graph": graph,
        "todos": {**todo_counts, "total": len(todo_rows)},
        "budgets": telemetry.list_budgets(con),
        "prompt_calls": con.execute("SELECT COUNT(*) AS c FROM prompt_events").fetchone()["c"],
        "lesson_mode": lessons.get_mode(lib),
        "library_db": str(db.library_db_path()),
    })
    con.close()
    lib.close()
    return 0


# ---- boundary -----------------------------------------------------------

def cmd_boundary_exec(args) -> int:
    ws = _workspace(args)
    cmd = list(args.cmd or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    res = boundary.capture_command(
        ws, cmd, timeout=args.timeout, source=args.source,
        max_output_bytes=args.max_output,
    )
    try:
        con = db.connect_workspace(ws)
        with con:
            db.event(con, "boundary.exec",
                     f"rc={res['return_code']} saved={res['rel_dir']} argv={' '.join(cmd)[:300]}")
        con.close()
    except Exception:
        pass
    if args.as_json:
        _out(res)
    else:
        print(res["wrapped"])
        print(f"[vouch] exit_code={res['return_code']} full_output={res['rel_dir']}",
              file=sys.stderr)
    if args.exit_code:
        return int(res["return_code"])
    return 0


def cmd_boundary_wrap(args) -> int:
    text = sys.stdin.read() if not args.file else Path(args.file).read_text(
        encoding="utf-8", errors="replace")
    source = args.source or (args.file or "stdin")
    sys.stdout.write(boundary.wrap_untrusted(text, source=source,
                                             max_bytes=args.max_bytes) + "\n")
    return 0


# ---- assets -------------------------------------------------------------

def cmd_asset_add(args) -> int:
    ws, con = _ws_open(args)
    with con:
        row = ledger.add_asset(con, args.value, kind=args.kind,
                               in_scope=not args.out_of_scope, note=args.note or "")
    con.close()
    _out(row)
    return 0


def cmd_asset_import(args) -> int:
    ws, con = _ws_open(args)
    p = Path(args.file).expanduser()
    if not p.is_file():
        raise db.VouchError(f"asset file not found: {p}")
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    with con:
        res = ledger.import_assets(con, lines, kind=args.kind, in_scope=not args.out_of_scope)
    con.close()
    _out(res)
    return 0


def cmd_asset_list(args) -> int:
    ws, con = _ws_open(args)
    rows = ledger.list_assets(con, status=args.status)
    con.close()
    _out(rows)
    return 0


# ---- exploration nodes --------------------------------------------------

def cmd_node_add(args) -> int:
    ws, con = _ws_open(args)
    with con:
        row = ledger.add_node(con, args.kind, args.title, body=args.body or "",
                              status=args.status or "open", origin=args.origin or "agent",
                              confidence=args.confidence or "", asset=args.asset)
        unlocked = telemetry.sync_todos(con) if row["kind"] == "fact" else {"unlocked": [], "count": 0}
    con.close()
    _out({"node": row, "todos_unlocked": unlocked["unlocked"]})
    return 0


def cmd_node_list(args) -> int:
    ws, con = _ws_open(args)
    rows = ledger.list_nodes(con, kind=args.kind)
    for r in rows:
        r["assets"] = [a["value"] for a in con.execute(
            "SELECT a.value FROM anchors an JOIN assets a ON a.id = an.asset_id "
            "WHERE an.target_kind='node' AND an.target_id=?", (r["id"],)).fetchall()]
    con.close()
    _out(rows)
    return 0


def cmd_node_status(args) -> int:
    ws, con = _ws_open(args)
    row = con.execute("SELECT * FROM nodes WHERE id=?", (args.node_id,)).fetchone()
    if row is None:
        raise db.VouchError(f"node not found: {args.node_id}")
    with con:
        con.execute("UPDATE nodes SET status=?, updated_at=? WHERE id=?",
                    (args.status, db.now(), args.node_id))
        db.event(con, "node.status", f"{args.node_id} {row['status']} -> {args.status}")
        unlocked = telemetry.sync_todos(con) if row["kind"] == "fact" else {"unlocked": []}
    updated = dict(con.execute("SELECT * FROM nodes WHERE id=?", (args.node_id,)).fetchone())
    con.close()
    _out({"node": updated, "todos_unlocked": unlocked["unlocked"]})
    return 0


def cmd_node_anchor(args) -> int:
    ws, con = _ws_open(args)
    if not con.execute("SELECT 1 FROM nodes WHERE id=?", (args.node_id,)).fetchone():
        raise db.VouchError(f"node not found: {args.node_id}")
    with con:
        asset_id = ledger.resolve_asset(con, args.asset)
        ledger.anchor(con, "node", args.node_id, asset_id)
        db.event(con, "node.anchor", f"{args.node_id} -> asset#{asset_id} ({args.asset})")
    con.close()
    _out({"node_id": args.node_id, "asset_id": asset_id, "asset": args.asset})
    return 0


# ---- findings -----------------------------------------------------------

def _sync_lessons(ws: Path, con) -> dict:
    try:
        lib = db.connect_library()
        with lib:
            res = lessons.sync_workspace(con, lib, str(ws))
        lib.close()
        return res
    except Exception as exc:  # lessons must never break the finding gate
        return {"error": str(exc)}


def cmd_finding_add(args) -> int:
    ws, con = _ws_open(args)
    with con:
        row = ledger.add_finding(
            con, args.finding_id, vuln_class=args.vuln_class or "", summary=args.summary or "",
            title=args.title or "", impact=args.impact or "", target=args.target or "",
            severity=args.severity or "", asset=args.asset)
    con.close()
    _out(row)
    return 0


def cmd_finding_update(args) -> int:
    ws, con = _ws_open(args)
    fields = {
        "vuln_class": args.vuln_class, "title": args.title, "summary": args.summary,
        "impact": args.impact, "target": args.target, "severity": args.severity,
        "asset": args.asset,
    }
    with con:
        row = ledger.update_finding(con, args.finding_id, **fields)
    con.close()
    _out(row)
    return 0


def cmd_finding_bind(args) -> int:
    ws, con = _ws_open(args)
    try:
        with con:
            row = ledger.bind_evidence(
                con, ws, args.finding_id, file=args.file, quote=args.quote,
                source=args.source or "file", request_id=args.request_id or "",
                note=args.note or "")
    finally:
        con.close()
    _out(row)
    return 0


def cmd_finding_verify(args) -> int:
    ws, con = _ws_open(args)
    with con:
        res = ledger.verify_finding(con, ws, args.finding_id)
    con.close()
    _out(res)
    return 0 if res["ok"] else 1


def cmd_finding_verify_all(args) -> int:
    ws, con = _ws_open(args)
    with con:
        res = ledger.verify_all_findings(con, ws)
    con.close()
    _out(res)
    return 0 if res["ok"] else 1


def cmd_finding_status(args) -> int:
    ws, con = _ws_open(args)
    with con:
        row = ledger.set_finding_status(con, ws, args.finding_id, args.status)
    sync = _sync_lessons(ws, con)
    con.close()
    _out({"finding": row, "lessons_sync": sync})
    return 0


def cmd_finding_retest(args) -> int:
    ws, con = _ws_open(args)
    with con:
        row = ledger.add_retest(con, ws, args.finding_id, args.verdict, note=args.note or "")
    sync = _sync_lessons(ws, con)
    con.close()
    _out({"retest": row, "lessons_sync": sync})
    return 0


def cmd_finding_list(args) -> int:
    ws, con = _ws_open(args)
    rows = ledger.list_findings(con, status=args.status)
    con.close()
    _out(rows)
    return 0


def cmd_finding_show(args) -> int:
    ws, con = _ws_open(args)
    row = ledger.finding_detail(con, args.finding_id)
    con.close()
    _out(row)
    return 0


# ---- context digest / worker brief -------------------------------------

def cmd_digest(args) -> int:
    ws = _workspace(args)
    res = context.build_digest(ws, max_bytes=args.max_bytes, log=True)
    if args.as_json:
        _out(res)
    else:
        print(res["text"], end="")
    return 0


def cmd_brief(args) -> int:
    ws = _workspace(args)
    res = context.build_brief(ws, args.asset, args.objective,
                              hypothesis=args.hypothesis or "",
                              stream=args.stream or "",
                              max_bytes=args.max_bytes, log=True)
    if args.as_json:
        _out(res)
    else:
        print(res["text"], end="")
    return 0


# ---- coverage / graph / status -----------------------------------------

def cmd_coverage(args) -> int:
    ws, con = _ws_open(args)
    cov = ledger.coverage(con)
    cov["tested_ids"] = sorted(cov.get("tested_ids", set()))
    con.close()
    _out(cov)
    return 0


def cmd_graph(args) -> int:
    ws, con = _ws_open(args)
    g = ledger.graph_overview(con)
    g["assets"] = [dict(r) for r in con.execute("SELECT * FROM assets ORDER BY id").fetchall()]
    g["nodes"] = ledger.list_nodes(con)
    g["todos"] = telemetry.list_todos(con)
    con.close()
    _out(g)
    return 0


# ---- todos --------------------------------------------------------------

def cmd_todo_add(args) -> int:
    ws, con = _ws_open(args)
    with con:
        row = telemetry.add_todo(con, args.title, after=args.after or "", parent_id=args.parent)
    con.close()
    _out(row)
    return 0


def cmd_todo_list(args) -> int:
    ws, con = _ws_open(args)
    rows = telemetry.list_todos(con, status=args.status)
    con.close()
    _out(rows)
    return 0


def _todo_status_cmd(args, status: str) -> int:
    ws, con = _ws_open(args)
    with con:
        row = telemetry.set_todo_status(con, args.todo_id, status)
    con.close()
    _out(row)
    return 0


def cmd_todo_sync(args) -> int:
    ws, con = _ws_open(args)
    with con:
        res = telemetry.sync_todos(con)
    con.close()
    _out(res)
    return 0


# ---- budgets ------------------------------------------------------------

def cmd_budget_set(args) -> int:
    ws, con = _ws_open(args)
    with con:
        row = telemetry.set_budget(con, args.name, limit_tokens=args.tokens,
                                   limit_turns=args.turns, reserve_pct=args.reserve_pct)
    con.close()
    _out(row)
    return 0


def cmd_budget_spend(args) -> int:
    ws, con = _ws_open(args)
    with con:
        row = telemetry.spend(con, args.name, tokens=args.tokens, turns=args.turns)
    con.close()
    _out(row)
    return 0


def cmd_budget_status(args) -> int:
    ws, con = _ws_open(args)
    if args.name:
        row = telemetry.budget_state(telemetry.get_budget_row(con, args.name))
    else:
        row = telemetry.list_budgets(con)
    con.close()
    _out(row)
    return 0


# ---- prompt telemetry ---------------------------------------------------

def cmd_prompt_log(args) -> int:
    ws, con = _ws_open(args)
    sections = _parse_sections(args.section)
    dynamic = _split_dynamic(args.dynamic)
    with con:
        row = telemetry.log_prompt(
            con, args.lane, sections, dynamic=dynamic,
            cache_read_tokens=args.cache_read, input_tokens=args.input_tokens,
            workspace=str(ws))
    con.close()
    _out(row)
    return 0


def cmd_prompt_stats(args) -> int:
    ws, con = _ws_open(args)
    res = telemetry.prompt_stats(con, lane=args.lane)
    con.close()
    _out(res)
    return 0


def cmd_prompt_list(args) -> int:
    ws, con = _ws_open(args)
    res = telemetry.list_prompts(con, lane=args.lane, limit=args.limit)
    con.close()
    _out(res)
    return 0


# ---- lessons ------------------------------------------------------------

def cmd_lesson_sync(args) -> int:
    ws, con = _ws_open(args)
    lib = db.connect_library()
    with lib:
        res = lessons.sync_workspace(con, lib, str(ws))
    lib.close()
    con.close()
    _out(res)
    return 0


def cmd_lesson_mode(args) -> int:
    lib = db.connect_library()
    if args.mode:
        with lib:
            mode = lessons.set_mode(lib, args.mode)
        lib.close()
        _out({"mode": mode})
    else:
        mode = lessons.get_mode(lib)
        lib.close()
        _out({"mode": mode})
    return 0


def cmd_lesson_list(args) -> int:
    lib = db.connect_library()
    rows = lessons.list_lessons(lib, status=None if args.all else args.status)
    lib.close()
    _out(rows)
    return 0


def cmd_lesson_render(args) -> int:
    ws = _workspace(args, required=False)
    lib = db.connect_library()
    with lib:
        res = lessons.render(lib, str(getattr(args, "workspace", None) or ws), scope=args.scope,
                             category=args.category, max_lessons=args.max,
                             max_chars=args.max_chars, nonce=args.nonce)
    lib.close()
    if args.json or not res.get("text"):
        _out(res)
    else:
        print(res["text"])
    return 0


def cmd_lesson_stats(args) -> int:
    lib = db.connect_library()
    res = lessons.stats(lib)
    lib.close()
    _out(res)
    return 0


# ---- trace search / events ---------------------------------------------

def cmd_log(args) -> int:
    ws, con = _ws_open(args)
    with con:
        db.event(con, args.action, args.detail or "", actor=args.actor or "agent")
        row = dict(con.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone())
    con.close()
    _out(row)
    return 0


def cmd_events(args) -> int:
    ws, con = _ws_open(args)
    limit = max(1, min(int(args.limit), 1000))
    rows = con.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    out = []
    for r in reversed(rows):
        d = dict(r)
        if args.action and args.action.lower() not in d["action"].lower():
            continue
        if args.grep:
            q = args.grep.lower()
            if q not in d["action"].lower() and q not in d["detail"].lower():
                continue
        out.append(d)
    con.close()
    _out(out)
    return 0


def cmd_search(args) -> int:
    ws, con = _ws_open(args)
    q = str(args.query or "").strip()
    if not q:
        raise db.VouchError("search query must not be empty")
    like = f"%{q}%"
    limit = max(1, min(int(args.limit), 200))
    hits: dict[str, list] = {}
    hits["assets"] = [dict(r) for r in con.execute(
        "SELECT * FROM assets WHERE value LIKE ? OR note LIKE ? ORDER BY id LIMIT ?",
        (like, like, limit)).fetchall()]
    hits["findings"] = [dict(r) for r in con.execute(
        "SELECT * FROM findings WHERE id LIKE ? OR title LIKE ? OR summary LIKE ? OR "
        "impact LIKE ? OR target LIKE ? OR vuln_class LIKE ? ORDER BY updated_at DESC LIMIT ?",
        (like, like, like, like, like, like, limit)).fetchall()]
    hits["nodes"] = [dict(r) for r in con.execute(
        "SELECT * FROM nodes WHERE id LIKE ? OR title LIKE ? OR body LIKE ? ORDER BY updated_at DESC LIMIT ?",
        (like, like, like, limit)).fetchall()]
    hits["todos"] = [dict(r) for r in con.execute(
        "SELECT * FROM todos WHERE title LIKE ? ORDER BY id LIMIT ?", (like, limit)).fetchall()]
    hits["events"] = [dict(r) for r in con.execute(
        "SELECT * FROM events WHERE action LIKE ? OR detail LIKE ? ORDER BY id DESC LIMIT ?",
        (like, like, limit)).fetchall()]
    try:
        lib = db.connect_library()
        hits["lessons"] = [dict(r) for r in lib.execute(
            "SELECT * FROM lessons WHERE cue LIKE ? OR action LIKE ? OR category LIKE ? "
            "ORDER BY id LIMIT ?", (like, like, like, limit)).fetchall()]
        lib.close()
    except Exception:
        hits["lessons"] = []
    con.close()
    _out({"query": q, "counts": {k: len(v) for k, v in hits.items()}, "hits": hits})
    return 0


# ---- dashboard ----------------------------------------------------------

def cmd_dashboard(args) -> int:
    from vouch.dashboard.server import serve
    return serve(host=args.host, port=args.port, open_browser=not args.no_open)


# ---- modular hunting pipeline ------------------------------------------

def _read_json_path(path: str, what: str):
    p = Path(path).expanduser()
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise db.VouchError(f"cannot read {what} ({p}): {exc}")
    except json.JSONDecodeError as exc:
        raise db.VouchError(f"invalid JSON in {what} ({p}): {exc}")


def _budget_overrides(args) -> dict:
    out = {}
    if getattr(args, "budget_tokens", None) is not None:
        out["tokens"] = args.budget_tokens
    if getattr(args, "budget_calls", None) is not None:
        out["calls"] = args.budget_calls
    if getattr(args, "wall_seconds", None) is not None:
        out["wall_seconds"] = args.wall_seconds
    return out


def _stage_model_overrides(values) -> dict:
    out = {}
    for item in values or []:
        text = str(item or "").strip()
        if not text:
            continue
        if "=" not in text:
            raise db.VouchError(f"--stage-model must be STAGE=MODEL, got {text!r}")
        stage_id, model = text.split("=", 1)
        stage_id, model = stage_id.strip(), model.strip()
        if not stage_id or not model:
            raise db.VouchError(f"--stage-model must be STAGE=MODEL, got {text!r}")
        out[stage_id] = model
    return out


def cmd_pipeline_init(args) -> int:
    ws = _workspace(args)
    profile: dict = {}
    rl: dict = {}
    if getattr(args, "rate_rps", None) is not None:
        rl["requests_per_second"] = args.rate_rps
    if getattr(args, "concurrency", None) is not None:
        rl["concurrency"] = args.concurrency
    if rl:
        profile["rate_limit"] = rl
    budget = _budget_overrides(args)
    if budget:
        profile["budget"] = budget
    res = pipeline.init_pipeline(ws, name=args.name, profile=profile or None,
                                 template=args.template,
                                 repin_scope=bool(getattr(args, "repin_scope", False)))
    _out(res)
    return 0


def cmd_pipeline_show(args) -> int:
    ws = _workspace(args)
    con = db.connect_workspace(ws)
    try:
        prog = artifacts.get_program(con)
        registry = stages.load_registry(ws)
        defn = pipeline.load_pipeline_def(ws, registry)
        modules = {}
        for mid, man in sorted(registry.items()):
            meta = man.get("metadata") or {}
            ex = man.get("execution") or {}
            modules[mid] = {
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
    finally:
        con.close()
    _out({
        "program": prog,
        "pipeline": defn,
        "pipeline_file": str(pipeline.pipeline_def_path(ws)),
        "stage_modules": modules,
    })
    return 0


def cmd_pipeline_validate(args) -> int:
    ws = _workspace(args)
    registry = stages.load_registry(ws)
    if args.file:
        defn = _read_json_path(args.file, "pipeline definition")
    else:
        p = pipeline.pipeline_def_path(ws)
        if p.is_file():
            defn = _read_json_path(str(p), "pipeline definition")
        else:
            defn = stages.default_pipeline()
    validation = stages.validate_pipeline(defn, registry)
    _out({"ok": True, "validation": validation})
    return 0


def cmd_pipeline_define(args) -> int:
    ws = _workspace(args)
    defn = _read_json_path(args.file, "pipeline definition")
    res = pipeline.save_pipeline_def(ws, defn)
    _out(res)
    return 0


def cmd_pipeline_scope_refresh(args) -> int:
    ws = _workspace(args)
    con = db.connect_workspace(ws)
    try:
        with con:
            res = artifacts.refresh_scope(con, ws)
    finally:
        con.close()
    _out({"ok": True, **res})
    return 0


def cmd_pipeline_stages(args) -> int:
    ws = _workspace(args, required=False)
    registry = stages.load_registry(ws)
    out = []
    for mid, man in sorted(registry.items()):
        meta = man.get("metadata") or {}
        out.append({
            "id": mid,
            "version": meta.get("version", ""),
            "title": meta.get("title", ""),
            "category": meta.get("category", ""),
            "inputs": [p.get("port") for p in (man.get("inputs") or [])],
            "outputs": [p.get("port") for p in (man.get("outputs") or [])],
            "adapter": (man.get("execution") or {}).get("adapter", ""),
            "unit_source": (man.get("execution") or {}).get("unit_source", ""),
        })
    _out({"stage_modules": out})
    return 0


def cmd_pipeline_templates(args) -> int:
    ws = _workspace(args, required=False)
    _out({"templates": pipeline.list_templates(ws)})
    return 0


def cmd_pipeline_run(args) -> int:
    ws = _workspace(args)
    cfg = None
    if args.config:
        cfg = _read_json_path(args.config, "pipeline run config")
    overrides = _budget_overrides(args)
    res = pipeline.run_pipeline(
        ws, pipeline_id=args.pipeline, only_stage=args.stage,
        input_release_ids=list(args.input_release or []),
        config_override=cfg if isinstance(cfg, dict) else None,
        max_units=args.max_units, budget_overrides=overrides or None,
        model=getattr(args, "model", None),
        stage_models=_stage_model_overrides(getattr(args, "stage_model", None)))
    _out(res)
    return 0 if res.get("ok") else 1


def cmd_pipeline_resume(args) -> int:
    ws = _workspace(args)
    cfg = None
    if getattr(args, "config", None):
        cfg = _read_json_path(args.config, "pipeline resume config")
    overrides = _budget_overrides(args)
    res = pipeline.run_pipeline(
        ws, resume_pipeline_id=args.pipeline_run_id,
        max_units=args.max_units, budget_overrides=overrides or None,
        config_override=cfg if isinstance(cfg, dict) else None,
        model=getattr(args, "model", None),
        stage_models=_stage_model_overrides(getattr(args, "stage_model", None)))
    _out(res)
    return 0 if res.get("ok") else 1


def cmd_pipeline_stop(args) -> int:
    ws = _workspace(args)
    res = pipeline.request_stop(ws, args.pipeline_run_id)
    _out(res)
    return 0


def cmd_pipeline_status(args) -> int:
    ws = _workspace(args)
    con = db.connect_workspace(ws)
    try:
        res = pipeline.pipeline_summary(con, args.pipeline_run_id)
    finally:
        con.close()
    _out(res)
    return 0


def cmd_pipeline_decide(args) -> int:
    ws = _workspace(args)
    res = pipeline.decide(ws, args.run_id, args.artifact_id, args.decision,
                          actor=args.actor, note=args.note)
    _out(res)
    return 0


def cmd_pipeline_release(args) -> int:
    ws = _workspace(args)
    con = db.connect_workspace(ws)
    try:
        if args.release_cmd == "list":
            _out({"releases": artifacts.list_releases(con, limit=args.limit)})
            return 0
        if args.release_cmd == "show":
            rel = artifacts.get_release(con, args.release_id, include_artifacts=True)
            _out(rel)
            return 0
        if args.release_cmd == "export":
            bundle = artifacts.export_release(con, args.release_id)
            if args.file:
                p = Path(args.file).expanduser()
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n",
                             encoding="utf-8")
                _out({"ok": True, "file": str(p), "release_id": args.release_id,
                      "artifacts": len(bundle["artifacts"])})
            else:
                _out(bundle)
            return 0
        if args.release_cmd == "import":
            bundle = _read_json_path(args.bundle, "release bundle")
            with con:
                rel = artifacts.import_release(con, ws, bundle, adopt=args.adopt)
            _out({"ok": True, **rel})
            return 0
    finally:
        con.close()
    raise db.VouchError(f"unknown release command: {args.release_cmd}")


def cmd_pipeline_artifact(args) -> int:
    ws = _workspace(args)
    con = db.connect_workspace(ws)
    try:
        if args.artifact_cmd == "list":
            arts = artifacts.list_artifacts(
                con, artifact_type=args.artifact_type, subtype=args.subtype,
                limit=args.limit, latest_only=args.latest)
            _out({"artifacts": arts})
            return 0
        if args.artifact_cmd == "show":
            _out(artifacts.get_artifact(con, args.artifact_id))
            return 0
    finally:
        con.close()
    raise db.VouchError(f"unknown artifact command: {args.artifact_cmd}")


# ---- VulnMCP knowledge gateway + technique cards -------------------------

def cmd_knowledge_query(args) -> int:
    ws = _workspace(args)
    con = db.connect_workspace(ws)
    try:
        if args.params_file:
            params = _read_json_path(args.params_file, "knowledge params")
        elif args.params:
            try:
                params = json.loads(args.params)
            except json.JSONDecodeError as exc:
                raise db.VouchError(f"--params must be valid JSON: {exc}")
        else:
            params = {}
        res = knowledge.gateway_call(args.tool, params if isinstance(params, dict) else {},
                                     con=con, command=args.command,
                                     ttl_seconds=args.ttl)
    finally:
        con.close()
    _out(res)
    return 0


def cmd_knowledge_cards(args) -> int:
    lib = db.connect_library()
    try:
        sub = args.cards_cmd
        if sub == "list":
            _out({"cards": knowledge.list_cards(lib, status=args.status,
                                                category=args.category)})
            return 0
        if sub == "add":
            body = {}
            if args.body_file:
                body = _read_json_path(args.body_file, "card body")
                if isinstance(body, str):
                    body = {"notes": body}
                elif not isinstance(body, dict):
                    raise db.VouchError("card body JSON must be an object or string")
            elif args.body:
                body = {"notes": args.body}
            sources = list(args.source or [])
            with lib:
                card = knowledge.add_card(lib, title=args.title, category=args.category,
                                          body=body, sources=sources,
                                          status=args.status or "draft")
            _out({"ok": True, "card": card})
            return 0
        if sub == "approve":
            with lib:
                card = knowledge.set_card_status(lib, args.card_id, "active")
            _out({"ok": True, "card": card})
            return 0
        if sub == "retire":
            with lib:
                card = knowledge.set_card_status(lib, args.card_id, "retired")
            _out({"ok": True, "card": card})
            return 0
        if sub == "render":
            text = knowledge.render_cards(lib, category=args.category,
                                          max_chars=args.max_chars)
            _out({"category": args.category or "*", "text": text})
            return 0
        if sub == "seed":
            con = None
            try:
                ws = _workspace(args)
                con = db.connect_workspace(ws)
            except db.VouchError:
                con = None
            try:
                res = knowledge.seed_cards_from_intel(
                    lib, cwe=args.cwe, limit=args.limit, con=con,
                    command=args.command, ttl_seconds=args.ttl)
            finally:
                if con is not None:
                    con.close()
            _out(res)
            return 0
    finally:
        lib.close()
    raise db.VouchError(f"unknown cards command: {args.cards_cmd}")


# ---- parser -------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--workspace", default=argparse.SUPPRESS,
                        help="workspace/engagement directory (or VOUCH_WORKSPACE)")

    p = argparse.ArgumentParser(
        prog="vouch", parents=[common],
        description="Deterministic evidence ledger and guardrails for OpenCode security agents.")
    p.add_argument("--version", action="version", version=f"vouch {__version__}")
    sub = p.add_subparsers(dest="command")

    def add(name: str, **kw):
        return sub.add_parser(name, parents=[common], **kw)

    # init / status
    sp = add("init", help="initialize a workspace database")
    sp.set_defaults(func=cmd_init)
    sp = add("status", help="workspace overview")
    sp.set_defaults(func=cmd_status)

    # boundary
    b = add("boundary", help="untrusted-output framing and evidence-preserving execution")
    bsub = b.add_subparsers(dest="boundary_cmd")
    sp = bsub.add_parser("exec", parents=[common],
                         help="run a command, save full output, print framed preview")
    sp.add_argument("--source", default="")
    sp.add_argument("--timeout", type=float, default=300.0)
    sp.add_argument("--max-output", type=int, default=boundary.DEFAULT_MAX_OUTPUT_BYTES)
    sp.add_argument("--json", action="store_true", dest="as_json")
    sp.add_argument("--exit-code", action="store_true",
                    help="exit with the captured command's return code")
    sp.add_argument("cmd", nargs=argparse.REMAINDER)
    sp.set_defaults(func=cmd_boundary_exec)
    sp = bsub.add_parser("wrap", parents=[common], help="frame stdin or a file as untrusted data")
    sp.add_argument("--file", default="")
    sp.add_argument("--source", default="")
    sp.add_argument("--max-bytes", type=int, default=None)
    sp.set_defaults(func=cmd_boundary_wrap)

    # asset
    a = add("asset", help="asset graph")
    asub = a.add_subparsers(dest="asset_cmd")
    sp = asub.add_parser("add", parents=[common])
    sp.add_argument("value")
    sp.add_argument("--kind", default="endpoint", choices=ledger.ASSET_KINDS)
    sp.add_argument("--out-of-scope", action="store_true")
    sp.add_argument("--note", default="")
    sp.set_defaults(func=cmd_asset_add)
    sp = asub.add_parser("import", parents=[common])
    sp.add_argument("file")
    sp.add_argument("--kind", default="endpoint", choices=ledger.ASSET_KINDS)
    sp.add_argument("--out-of-scope", action="store_true")
    sp.set_defaults(func=cmd_asset_import)
    sp = asub.add_parser("list", parents=[common])
    sp.add_argument("--status", choices=("tested", "untested"), default=None)
    sp.set_defaults(func=cmd_asset_list)

    # node
    n = add("node", help="exploration graph (goal -> intent -> fact)")
    nsub = n.add_subparsers(dest="node_cmd")
    sp = nsub.add_parser("add", parents=[common])
    sp.add_argument("kind", choices=ledger.NODE_KINDS)
    sp.add_argument("title")
    sp.add_argument("--body", default="")
    sp.add_argument("--status", default="open")
    sp.add_argument("--origin", default="agent")
    sp.add_argument("--confidence", default="")
    sp.add_argument("--asset", default=None)
    sp.set_defaults(func=cmd_node_add)
    sp = nsub.add_parser("list", parents=[common])
    sp.add_argument("--kind", choices=ledger.NODE_KINDS, default=None)
    sp.set_defaults(func=cmd_node_list)
    sp = nsub.add_parser("status", parents=[common])
    sp.add_argument("node_id")
    sp.add_argument("status")
    sp.set_defaults(func=cmd_node_status)
    sp = nsub.add_parser("anchor", parents=[common])
    sp.add_argument("node_id")
    sp.add_argument("asset")
    sp.set_defaults(func=cmd_node_anchor)

    # finding
    f = add("finding", help="evidence-bound findings")
    fsub = f.add_subparsers(dest="finding_cmd")
    sp = fsub.add_parser("add", parents=[common])
    sp.add_argument("finding_id")
    sp.add_argument("--class", dest="vuln_class", default="")
    sp.add_argument("--title", default="")
    sp.add_argument("--summary", default="")
    sp.add_argument("--impact", default="")
    sp.add_argument("--target", default="")
    sp.add_argument("--severity", default="")
    sp.add_argument("--asset", default=None)
    sp.set_defaults(func=cmd_finding_add)
    sp = fsub.add_parser("update", parents=[common])
    sp.add_argument("finding_id")
    sp.add_argument("--class", dest="vuln_class", default=None)
    sp.add_argument("--title", default=None)
    sp.add_argument("--summary", default=None)
    sp.add_argument("--impact", default=None)
    sp.add_argument("--target", default=None)
    sp.add_argument("--severity", default=None)
    sp.add_argument("--asset", default=None)
    sp.set_defaults(func=cmd_finding_update)
    sp = fsub.add_parser("bind", parents=[common],
                         help="bind a verbatim quote from an evidence file (checked)")
    sp.add_argument("finding_id")
    sp.add_argument("--file", required=True)
    sp.add_argument("--quote", required=True)
    sp.add_argument("--source", default="file")
    sp.add_argument("--request-id", default="")
    sp.add_argument("--note", default="")
    sp.set_defaults(func=cmd_finding_bind)
    sp = fsub.add_parser("verify", parents=[common], help="re-verify all evidence bindings")
    sp.add_argument("finding_id")
    sp.set_defaults(func=cmd_finding_verify)
    sp = fsub.add_parser("verify-all", parents=[common],
                         help="re-verify every finding's evidence bindings (finalize gate)")
    sp.set_defaults(func=cmd_finding_verify_all)
    sp = fsub.add_parser("status", parents=[common],
                         help="set status (confirmed/fixed require verified evidence)")
    sp.add_argument("finding_id")
    sp.add_argument("status")
    sp.set_defaults(func=cmd_finding_status)
    sp = fsub.add_parser("retest", parents=[common])
    sp.add_argument("finding_id")
    sp.add_argument("verdict", choices=ledger.RETEST_VERDICTS)
    sp.add_argument("--note", default="")
    sp.set_defaults(func=cmd_finding_retest)
    sp = fsub.add_parser("list", parents=[common])
    sp.add_argument("--status", default=None)
    sp.set_defaults(func=cmd_finding_list)
    sp = fsub.add_parser("show", parents=[common])
    sp.add_argument("finding_id")
    sp.set_defaults(func=cmd_finding_show)

    # context digest / worker brief
    sp = add("digest", help="bounded, deterministic context digest of the workspace ledger")
    sp.add_argument("--max-bytes", type=int, default=context.DEFAULT_DIGEST_BYTES)
    sp.add_argument("--json", action="store_true", dest="as_json")
    sp.set_defaults(func=cmd_digest)
    sp = add("brief", help="bounded worker brief: scope, asset state, skills, stop conditions, contract")
    sp.add_argument("--asset", required=True, help="asset reference (ledger id or value)")
    sp.add_argument("--objective", required=True, help="single concrete objective for the worker")
    sp.add_argument("--hypothesis", default="")
    sp.add_argument("--stream", default="")
    sp.add_argument("--max-bytes", type=int, default=context.DEFAULT_BRIEF_BYTES)
    sp.add_argument("--json", action="store_true", dest="as_json")
    sp.set_defaults(func=cmd_brief)

    # coverage / graph
    sp = add("coverage", help="asset coverage against the in-scope denominator")
    sp.set_defaults(func=cmd_coverage)
    sp = add("graph", help="full graph overview (assets, nodes, findings, todos)")
    sp.set_defaults(func=cmd_graph)

    # todo
    t = add("todo", help="durable todo chain unlocked by facts")
    tsub = t.add_subparsers(dest="todo_cmd")
    sp = tsub.add_parser("add", parents=[common])
    sp.add_argument("title")
    sp.add_argument("--after", default="", help="dependency: fact:<node> | finding:<id> | asset:<value>")
    sp.add_argument("--parent", type=int, default=None)
    sp.set_defaults(func=cmd_todo_add)
    sp = tsub.add_parser("list", parents=[common])
    sp.add_argument("--status", default=None)
    sp.set_defaults(func=cmd_todo_list)
    sp = tsub.add_parser("sync", parents=[common])
    sp.set_defaults(func=cmd_todo_sync)
    for name, status in (("start", "active"), ("done", "done"), ("drop", "dropped")):
        sp = tsub.add_parser(name, parents=[common])
        sp.add_argument("todo_id", type=int)
        sp.set_defaults(func=lambda a, s=status: _todo_status_cmd(a, s))

    # budget
    bu = add("budget", help="per-task token/turn budgets with wrap-up reserve")
    busub = bu.add_subparsers(dest="budget_cmd")
    sp = busub.add_parser("set", parents=[common])
    sp.add_argument("name")
    sp.add_argument("--tokens", type=int, default=0)
    sp.add_argument("--turns", type=int, default=0)
    sp.add_argument("--reserve-pct", type=int, default=15)
    sp.set_defaults(func=cmd_budget_set)
    sp = busub.add_parser("spend", parents=[common])
    sp.add_argument("name")
    sp.add_argument("--tokens", type=int, default=0)
    sp.add_argument("--turns", type=int, default=0)
    sp.set_defaults(func=cmd_budget_spend)
    sp = busub.add_parser("status", parents=[common])
    sp.add_argument("name", nargs="?", default=None)
    sp.set_defaults(func=cmd_budget_status)

    # prompt telemetry
    pr = add("prompt", help="context-composition telemetry")
    prsub = pr.add_subparsers(dest="prompt_cmd")
    sp = prsub.add_parser("log", parents=[common])
    sp.add_argument("--lane", required=True)
    sp.add_argument("--section", action="append", default=[], metavar="NAME=BYTES|@FILE")
    sp.add_argument("--dynamic", action="append", default=[],
                    help="comma-separated section names that are dynamic")
    sp.add_argument("--cache-read", type=int, default=0, dest="cache_read")
    sp.add_argument("--input-tokens", type=int, default=0, dest="input_tokens")
    sp.set_defaults(func=cmd_prompt_log)
    sp = prsub.add_parser("stats", parents=[common])
    sp.add_argument("--lane", default=None)
    sp.set_defaults(func=cmd_prompt_stats)
    sp = prsub.add_parser("list", parents=[common])
    sp.add_argument("--lane", default=None)
    sp.add_argument("--limit", type=int, default=20)
    sp.set_defaults(func=cmd_prompt_list)

    # lessons
    le = add("lesson", help="evidence-gated lessons loop (off|shadow|inject)")
    lesub = le.add_subparsers(dest="lesson_cmd")
    sp = lesub.add_parser("sync", parents=[common])
    sp.set_defaults(func=cmd_lesson_sync)
    sp = lesub.add_parser("mode", parents=[common])
    sp.add_argument("mode", nargs="?", choices=lessons.MODES, default=None)
    sp.set_defaults(func=cmd_lesson_mode)
    sp = lesub.add_parser("list", parents=[common])
    sp.add_argument("--status", default="active")
    sp.add_argument("--all", action="store_true")
    sp.set_defaults(func=cmd_lesson_list)
    sp = lesub.add_parser("render", parents=[common],
                          help="render lessons for injection (honors mode)")
    sp.add_argument("--scope", default=None)
    sp.add_argument("--category", default=None)
    sp.add_argument("--max", type=int, default=lessons.MAX_LESSONS)
    sp.add_argument("--max-chars", type=int, default=lessons.MAX_CHARS)
    sp.add_argument("--nonce", default=None)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_lesson_render)
    sp = lesub.add_parser("stats", parents=[common])
    sp.set_defaults(func=cmd_lesson_stats)

    # trace log / events / search
    sp = add("log", help="append a semantic trace event")
    sp.add_argument("action")
    sp.add_argument("--detail", default="")
    sp.add_argument("--actor", default="agent")
    sp.set_defaults(func=cmd_log)
    sp = add("events", help="read the event trace")
    sp.add_argument("--limit", type=int, default=50)
    sp.add_argument("--action", default=None)
    sp.add_argument("--grep", default=None)
    sp.set_defaults(func=cmd_events)
    sp = add("search", help="search assets, nodes, findings, todos, events, lessons")
    sp.add_argument("query")
    sp.add_argument("--limit", type=int, default=25)
    sp.set_defaults(func=cmd_search)

    # dashboard
    sp = add("dashboard", help="start the local web dashboard (control, reports, workspace)")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=8765)
    sp.add_argument("--no-open", action="store_true", help="do not open the browser")
    sp.set_defaults(func=cmd_dashboard)

    # modular hunting pipeline
    pi = add("pipeline", help="modular hunting pipeline: isolated stages, typed artifacts, releases")
    pisub = pi.add_subparsers(dest="pipeline_cmd")
    sp = pisub.add_parser("init", parents=[common],
                          help="pin program identity + scope snapshot and install pipeline.json")
    sp.add_argument("--name", default=None)
    sp.add_argument("--template", default=None,
                    help="template id (default-web|recon-web|assess-web or workspace template) or pipeline definition JSON to install")
    sp.add_argument("--rate-rps", type=float, default=None, dest="rate_rps")
    sp.add_argument("--concurrency", type=int, default=None)
    sp.add_argument("--budget-tokens", type=int, default=None, dest="budget_tokens")
    sp.add_argument("--budget-calls", type=int, default=None, dest="budget_calls")
    sp.add_argument("--wall-seconds", type=int, default=None, dest="wall_seconds")
    sp.add_argument("--repin-scope", action="store_true", dest="repin_scope")
    sp.set_defaults(func=cmd_pipeline_init)
    sp = pisub.add_parser("show", parents=[common],
                          help="show program profile, pipeline definition and stage modules")
    sp.set_defaults(func=cmd_pipeline_show)
    sp = pisub.add_parser("validate", parents=[common], help="validate pipeline wiring/types")
    sp.add_argument("--file", default=None)
    sp.set_defaults(func=cmd_pipeline_validate)
    sp = pisub.add_parser("define", parents=[common],
                          help="install a validated pipeline definition JSON")
    sp.add_argument("file")
    sp.set_defaults(func=cmd_pipeline_define)
    sp = pisub.add_parser("scope-refresh", parents=[common],
                          help="re-pin scope.md after an authorized scope change")
    sp.set_defaults(func=cmd_pipeline_scope_refresh)
    sp = pisub.add_parser("stages", parents=[common], help="list stage modules in the registry")
    sp.set_defaults(func=cmd_pipeline_stages)
    sp = pisub.add_parser("templates", parents=[common],
                          help="list built-in and workspace pipeline templates")
    sp.set_defaults(func=cmd_pipeline_templates)
    sp = pisub.add_parser("run", parents=[common],
                          help="run the pipeline (or one standalone --stage)")
    sp.add_argument("--pipeline", default=None)
    sp.add_argument("--stage", default=None,
                    help="run one stage standalone (instance id or module id)")
    sp.add_argument("--input-release", action="append", default=[], dest="input_release",
                    help="standalone input: release id or exported bundle file (repeatable)")
    sp.add_argument("--config", default=None,
                    help="JSON config override file (stage-id -> config, or stage config standalone)")
    sp.add_argument("--model", default=None,
                    help="model override for all agent-adapter stages (e.g. opencode/big-pickle)")
    sp.add_argument("--stage-model", action="append", default=[], dest="stage_model",
                    metavar="STAGE=MODEL", help="per-stage model override (repeatable)")
    sp.add_argument("--max-units", type=int, default=None, dest="max_units")
    sp.add_argument("--budget-tokens", type=int, default=None, dest="budget_tokens")
    sp.add_argument("--budget-calls", type=int, default=None, dest="budget_calls")
    sp.add_argument("--wall-seconds", type=int, default=None, dest="wall_seconds")
    sp.set_defaults(func=cmd_pipeline_run)
    sp = pisub.add_parser("resume", parents=[common], help="resume a paused/stopped pipeline run")
    sp.add_argument("pipeline_run_id")
    sp.add_argument("--config", default=None,
                    help="JSON config override file for paused stages")
    sp.add_argument("--model", default=None,
                    help="model override for remaining agent-adapter stages")
    sp.add_argument("--stage-model", action="append", default=[], dest="stage_model",
                    metavar="STAGE=MODEL", help="per-stage model override (repeatable)")
    sp.add_argument("--max-units", type=int, default=None, dest="max_units")
    sp.add_argument("--budget-tokens", type=int, default=None, dest="budget_tokens")
    sp.add_argument("--budget-calls", type=int, default=None, dest="budget_calls")
    sp.add_argument("--wall-seconds", type=int, default=None, dest="wall_seconds")
    sp.set_defaults(func=cmd_pipeline_resume)
    sp = pisub.add_parser("stop", parents=[common],
                          help="stop a running pipeline run (kills active adapter subprocesses)")
    sp.add_argument("pipeline_run_id")
    sp.set_defaults(func=cmd_pipeline_stop)
    sp = pisub.add_parser("status", parents=[common], help="pipeline run status / overview")
    sp.add_argument("pipeline_run_id", nargs="?", default=None)
    sp.set_defaults(func=cmd_pipeline_status)
    sp = pisub.add_parser("decide", parents=[common],
                          help="approve/reject a gated artifact promotion")
    sp.add_argument("run_id")
    sp.add_argument("artifact_id")
    sp.add_argument("decision", choices=("approve", "reject"))
    sp.add_argument("--actor", default="operator")
    sp.add_argument("--note", default="")
    sp.set_defaults(func=cmd_pipeline_decide)

    rel = pisub.add_parser("release", parents=[common], help="release snapshots / handoff bundles")
    relsub = rel.add_subparsers(dest="release_cmd")
    sp = relsub.add_parser("list", parents=[common])
    sp.add_argument("--limit", type=int, default=30)
    sp.set_defaults(func=cmd_pipeline_release)
    sp = relsub.add_parser("show", parents=[common])
    sp.add_argument("release_id")
    sp.set_defaults(func=cmd_pipeline_release)
    sp = relsub.add_parser("export", parents=[common])
    sp.add_argument("release_id")
    sp.add_argument("--file", default=None)
    sp.set_defaults(func=cmd_pipeline_release)
    sp = relsub.add_parser("import", parents=[common])
    sp.add_argument("bundle")
    sp.add_argument("--no-adopt", action="store_false", dest="adopt", default=True)
    sp.set_defaults(func=cmd_pipeline_release)

    art = pisub.add_parser("artifact", parents=[common], help="inspect typed artifacts")
    artsub = art.add_subparsers(dest="artifact_cmd")
    sp = artsub.add_parser("list", parents=[common])
    sp.add_argument("--type", dest="artifact_type", default=None)
    sp.add_argument("--subtype", default=None)
    sp.add_argument("--limit", type=int, default=200)
    sp.add_argument("--latest", action="store_true", help="latest active artifact per dedupe key")
    sp.set_defaults(func=cmd_pipeline_artifact)
    sp = artsub.add_parser("show", parents=[common])
    sp.add_argument("artifact_id")
    sp.set_defaults(func=cmd_pipeline_artifact)

    # VulnMCP knowledge gateway + technique cards
    kn = add("knowledge", help="read-only VulnMCP knowledge gateway + technique cards")
    knsub = kn.add_subparsers(dest="knowledge_cmd")
    sp = knsub.add_parser("query", parents=[common],
                          help="sanitized, cached read-only VulnMCP tool call")
    sp.add_argument("tool")
    sp.add_argument("--params", default=None, help="JSON object of tool parameters")
    sp.add_argument("--params-file", default=None, dest="params_file")
    sp.add_argument("--command", default=None, help="VulnMCP command (default VOUCH_VULNMCP_CMD)")
    sp.add_argument("--ttl", type=int, default=None)
    sp.set_defaults(func=cmd_knowledge_query)

    kc = knsub.add_parser("cards", parents=[common], help="technique cards (draft|active|retired)")
    kcsub = kc.add_subparsers(dest="cards_cmd")
    sp = kcsub.add_parser("list", parents=[common])
    sp.add_argument("--status", default=None)
    sp.add_argument("--category", default=None)
    sp.set_defaults(func=cmd_knowledge_cards)
    sp = kcsub.add_parser("add", parents=[common])
    sp.add_argument("title")
    sp.add_argument("--category", default="*")
    sp.add_argument("--body", default="")
    sp.add_argument("--body-file", default=None, dest="body_file")
    sp.add_argument("--source", action="append", default=[])
    sp.add_argument("--status", choices=knowledge.CARD_STATUSES, default="draft")
    sp.set_defaults(func=cmd_knowledge_cards)
    sp = kcsub.add_parser("approve", parents=[common])
    sp.add_argument("card_id")
    sp.set_defaults(func=cmd_knowledge_cards)
    sp = kcsub.add_parser("retire", parents=[common])
    sp.add_argument("card_id")
    sp.set_defaults(func=cmd_knowledge_cards)
    sp = kcsub.add_parser("render", parents=[common])
    sp.add_argument("--category", default=None)
    sp.add_argument("--max-chars", type=int, default=1800, dest="max_chars")
    sp.set_defaults(func=cmd_knowledge_cards)
    sp = kcsub.add_parser("seed", parents=[common],
                          help="draft technique cards from VulnMCP intel for a CWE")
    sp.add_argument("--cwe", required=True)
    sp.add_argument("--limit", type=int, default=3)
    sp.add_argument("--command", default=None)
    sp.add_argument("--ttl", type=int, default=None)
    sp.set_defaults(func=cmd_knowledge_cards)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:
        # Subcommand group without an action: print that group's help.
        grp = getattr(args, "command", None)
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction) and grp in action.choices:
                action.choices[grp].print_help()
                return 2
        parser.print_help()
        return 2
    try:
        return int(func(args) or 0)
    except db.GateError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    except db.VouchError as exc:
        print(f"vouch: {exc}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        return 0
