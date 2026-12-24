"""Context-composition telemetry and per-task budgets.

Every prompt an agent composes can be logged as a list of sections with byte
sizes.  Stable sections (system prompt, role card, skills, schema) form the
cacheable prefix; dynamic sections (state, mailbox, observations, timestamps)
break the cache if they come before the stable part.  Logging section sizes per
call makes that split observable without shipping prompt text anywhere.

Budgets track tokens/turns per named run (task, workstream, engagement phase)
and expose a wrap-up state once the remaining budget drops to the reserve, so
agents stop starting new work and move to reporting before they run out.
"""

from __future__ import annotations

import json
import sqlite3

from vouch import db


def _as_int(value, name: str) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise db.VouchError(f"{name} must be an integer, got {value!r}")
    if n < 0:
        raise db.VouchError(f"{name} must not be negative")
    return n


def log_prompt(con: sqlite3.Connection, lane: str, sections: dict[str, int], *,
               dynamic: set[str] | None = None, cache_read_tokens: int = 0,
               input_tokens: int = 0, workspace: str = "") -> dict:
    """Record one prompt composition. Sections named in `dynamic` are dynamic;
    the rest are treated as stable/cacheable prefix."""
    if not str(lane or "").strip():
        raise db.VouchError("--lane is required (e.g. security-helper, security-lead)")
    if not sections:
        raise db.VouchError("at least one --section name=bytes is required")
    clean: dict[str, int] = {}
    for name, size in sections.items():
        key = str(name).strip()
        if not key:
            raise db.VouchError("section name must not be empty")
        clean[key] = _as_int(size, f"section {key}")
    dyn = set(dynamic or ())
    unknown = dyn - set(clean)
    if unknown:
        raise db.VouchError(f"--dynamic names not in sections: {', '.join(sorted(unknown))}")
    total = sum(clean.values())
    stable = sum(v for k, v in clean.items() if k not in dyn)
    dynamic_bytes = total - stable
    est = max(1, total // 4) if total else 0
    ts = db.now()
    cur = con.execute(
        "INSERT INTO prompt_events(ts, lane, sections_json, total_bytes, stable_bytes, "
        "dynamic_bytes, est_tokens, workspace, cache_read_tokens, input_tokens) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (ts, lane.strip(), json.dumps(clean, sort_keys=True), total, stable, dynamic_bytes,
         est, workspace or "", _as_int(cache_read_tokens, "cache-read-tokens"),
         _as_int(input_tokens, "input-tokens")),
    )
    con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                (ts, "agent", "prompt.log",
                 f"lane={lane} total={total}B stable={stable}B dynamic={dynamic_bytes}B"))
    row = dict(con.execute("SELECT * FROM prompt_events WHERE id=?", (cur.lastrowid,)).fetchone())
    row["sections"] = clean
    row["stable_share_pct"] = round(stable / total * 100.0, 1) if total else 0.0
    row["dynamic_share_pct"] = round(dynamic_bytes / total * 100.0, 1) if total else 0.0
    return row


def prompt_stats(con: sqlite3.Connection, lane: str | None = None) -> dict:
    where = " WHERE lane=?" if lane else ""
    params: tuple = (lane,) if lane else ()
    agg = con.execute(
        "SELECT COUNT(*) AS calls, COALESCE(SUM(total_bytes),0) AS total_bytes, "
        "COALESCE(SUM(stable_bytes),0) AS stable_bytes, "
        "COALESCE(SUM(dynamic_bytes),0) AS dynamic_bytes, "
        "COALESCE(SUM(est_tokens),0) AS est_tokens, "
        "COALESCE(SUM(cache_read_tokens),0) AS cache_read_tokens, "
        "COALESCE(SUM(input_tokens),0) AS input_tokens "
        f"FROM prompt_events{where}", params).fetchone()
    out = dict(agg)
    total = out["total_bytes"] or 0
    out["lane"] = lane or "*"
    out["stable_share_pct"] = round(out["stable_bytes"] / total * 100.0, 1) if total else 0.0
    out["dynamic_share_pct"] = round(out["dynamic_bytes"] / total * 100.0, 1) if total else 0.0
    out["avg_bytes_per_call"] = round(total / out["calls"], 1) if out["calls"] else 0.0
    out["cache_read_ratio"] = (
        round(out["cache_read_tokens"] / out["input_tokens"], 3)
        if out["input_tokens"] else None)
    last = con.execute(
        f"SELECT * FROM prompt_events{where} ORDER BY id DESC LIMIT 1", params).fetchone()
    if last:
        d = dict(last)
        try:
            d["sections"] = json.loads(d.pop("sections_json"))
        except Exception:
            d["sections"] = {}
        out["latest"] = d
    else:
        out["latest"] = None
    if not lane:
        by_lane = {}
        for r in con.execute(
            "SELECT lane, COUNT(*) AS calls, SUM(total_bytes) AS total_bytes, "
            "SUM(stable_bytes) AS stable_bytes, SUM(dynamic_bytes) AS dynamic_bytes "
            "FROM prompt_events GROUP BY lane ORDER BY lane").fetchall():
            d = dict(r)
            t = d["total_bytes"] or 0
            d["stable_share_pct"] = round(d["stable_bytes"] / t * 100.0, 1) if t else 0.0
            by_lane[d.pop("lane")] = d
        out["by_lane"] = by_lane
    return out


def list_prompts(con: sqlite3.Connection, lane: str | None = None, limit: int = 20) -> list[dict]:
    limit = max(1, min(int(limit), 500))
    if lane:
        rows = con.execute(
            "SELECT * FROM prompt_events WHERE lane=? ORDER BY id DESC LIMIT ?",
            (lane, limit)).fetchall()
    else:
        rows = con.execute(
            "SELECT * FROM prompt_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    out = []
    for r in reversed(rows):
        d = dict(r)
        try:
            d["sections"] = json.loads(d.pop("sections_json"))
        except Exception:
            d["sections"] = {}
        t = d["total_bytes"] or 0
        d["stable_share_pct"] = round(d["stable_bytes"] / t * 100.0, 1) if t else 0.0
        out.append(d)
    return out


# ---- budgets ------------------------------------------------------------

DEFAULT_RUN_BUDGET_TOKENS = 300_000
DEFAULT_RUN_BUDGET_TURNS = 40
DEFAULT_RESERVE_PCT = 15


def set_budget(con: sqlite3.Connection, name: str, *, limit_tokens: int = 0,
               limit_turns: int = 0, reserve_pct: int = 15, reset: bool = False) -> dict:
    name = str(name or "").strip()
    if not name:
        raise db.VouchError("budget name must not be empty")
    limit_tokens = _as_int(limit_tokens, "limit-tokens")
    limit_turns = _as_int(limit_turns, "limit-turns")
    reserve_pct = _as_int(reserve_pct, "reserve-pct")
    if reserve_pct > 90:
        raise db.VouchError("--reserve-pct must be between 0 and 90")
    ts = db.now()
    reset_sql = ", used_tokens=0, used_turns=0" if reset else ""
    con.execute(
        "INSERT INTO budgets(name, limit_tokens, limit_turns, used_tokens, used_turns, "
        "reserve_pct, created_at, updated_at) VALUES (?,?,?,0,0,?,?,?) "
        "ON CONFLICT(name) DO UPDATE SET limit_tokens=excluded.limit_tokens, "
        "limit_turns=excluded.limit_turns, reserve_pct=excluded.reserve_pct, "
        f"updated_at=excluded.updated_at{reset_sql}",
        (name, limit_tokens, limit_turns, reserve_pct, ts, ts),
    )
    con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                (ts, "agent", "budget.set",
                 f"{name} tokens={limit_tokens} turns={limit_turns} reserve={reserve_pct}%"
                 + (" reset" if reset else "")))
    return budget_state(get_budget_row(con, name))


def reset_budget(con: sqlite3.Connection, name: str, *, limit_tokens: int = 0,
                 limit_turns: int = 0, reserve_pct: int = DEFAULT_RESERVE_PCT) -> dict:
    """Create (or overwrite + zero) a budget; used at the start of each run."""
    return set_budget(con, name, limit_tokens=limit_tokens, limit_turns=limit_turns,
                      reserve_pct=reserve_pct, reset=True)


def get_budget_row(con: sqlite3.Connection, name: str) -> sqlite3.Row:
    row = con.execute("SELECT * FROM budgets WHERE name=?", (name,)).fetchone()
    if row is None:
        raise db.VouchError(f"budget not found: {name} (use `vouch budget set {name} ...`)")
    return row


def budget_state(row: sqlite3.Row | dict) -> dict:
    r = dict(row)
    lt = r["limit_tokens"] or 0
    lu = r["used_tokens"] or 0
    nt = r["limit_turns"] or 0
    nu = r["used_turns"] or 0
    reserve = r["reserve_pct"] if r["reserve_pct"] is not None else 15
    keep = 1.0 - reserve / 100.0
    exceeded = (lt > 0 and lu >= lt) or (nt > 0 and nu >= nt)
    wrap_up = False
    if not exceeded:
        if lt > 0 and lu >= lt * keep:
            wrap_up = True
        if nt > 0 and nu >= nt * keep:
            wrap_up = True
    if exceeded:
        state = "exceeded"
        message = "Budget exceeded: stop starting new work and write up results now."
    elif wrap_up:
        state = "wrap_up"
        message = (f"Wrap-up reserve reached ({reserve}% held back): finish the current step, "
                   "do not open new lines of inquiry, and consolidate findings.")
    else:
        state = "ok"
        message = ""
    r["limit_tokens"] = lt
    r["limit_turns"] = nt
    r["used_tokens"] = lu
    r["used_turns"] = nu
    r["remaining_tokens"] = max(0, lt - lu) if lt > 0 else None
    r["remaining_turns"] = max(0, nt - nu) if nt > 0 else None
    r["state"] = state
    r["message"] = message
    return r


def spend(con: sqlite3.Connection, name: str, *, tokens: int = 0, turns: int = 0) -> dict:
    tokens = _as_int(tokens, "tokens")
    turns = _as_int(turns, "turns")
    if tokens == 0 and turns == 0:
        raise db.VouchError("provide --tokens and/or --turns")
    get_budget_row(con, name)
    ts = db.now()
    con.execute(
        "UPDATE budgets SET used_tokens=used_tokens+?, used_turns=used_turns+?, updated_at=? "
        "WHERE name=?", (tokens, turns, ts, name))
    st = budget_state(get_budget_row(con, name))
    con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                (ts, "agent", "budget.spend",
                 f"{name} +{tokens}tok +{turns}turn -> {st['state']}"))
    return st


def list_budgets(con: sqlite3.Connection) -> list[dict]:
    return [budget_state(r) for r in con.execute("SELECT * FROM budgets ORDER BY name").fetchall()]


# ---- todos --------------------------------------------------------------

def add_todo(con: sqlite3.Connection, title: str, *, after: str = "",
             parent_id: int | None = None) -> dict:
    title = str(title or "").strip()
    if not title:
        raise db.VouchError("todo title must not be empty")
    dep = str(after or "").strip()
    ts = db.now()
    status = "blocked" if dep else "ready"
    if parent_id is not None and not con.execute("SELECT 1 FROM todos WHERE id=?", (parent_id,)).fetchone():
        raise db.VouchError(f"parent todo not found: {parent_id}")
    cur = con.execute(
        "INSERT INTO todos(parent_id, title, status, after_dep, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?)", (parent_id, title, status, dep, ts, ts))
    con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                (ts, "agent", "todo.add", f"#{cur.lastrowid} [{status}] {title[:160]}"))
    return dict(con.execute("SELECT * FROM todos WHERE id=?", (cur.lastrowid,)).fetchone())


def _dep_satisfied(con: sqlite3.Connection, dep: str) -> bool:
    raw = str(dep or "").strip()
    if not raw or raw.lower() in ("none", "ready"):
        return True
    if ":" not in raw:
        if raw.upper().startswith("FA") or raw.upper().startswith("I") or raw.upper().startswith("G"):
            kind, ref = "fact", raw
        else:
            return False
    else:
        kind, ref = raw.split(":", 1)
        kind = kind.strip().lower()
        ref = ref.strip()
    if kind in ("fact", "node"):
        row = con.execute("SELECT kind, status FROM nodes WHERE id=?", (ref,)).fetchone()
        return bool(row and (kind == "node" or row["kind"] == "fact")
                    and str(row["status"]).lower() not in ("rejected", "refuted", "dropped"))
    if kind == "finding":
        row = con.execute("SELECT status FROM findings WHERE id=?", (ref,)).fetchone()
        return bool(row and row["status"] in ("confirmed", "fixed"))
    if kind == "asset":
        from vouch import ledger  # local import to avoid cycles
        aid = con.execute("SELECT id FROM assets WHERE value=? OR lower(value)=lower(?)",
                          (ref, ref)).fetchone()
        return bool(aid and int(aid["id"]) in ledger._tested_asset_ids(con))
    return False


def sync_todos(con: sqlite3.Connection) -> dict:
    unlocked: list[dict] = []
    rows = con.execute("SELECT * FROM todos WHERE status='blocked' ORDER BY id").fetchall()
    ts = db.now()
    for r in rows:
        if _dep_satisfied(con, r["after_dep"]):
            con.execute("UPDATE todos SET status='ready', updated_at=? WHERE id=?", (ts, r["id"]))
            d = dict(con.execute("SELECT * FROM todos WHERE id=?", (r["id"],)).fetchone())
            unlocked.append(d)
            con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                        (ts, "agent", "todo.unlock",
                         f"#{d['id']} unlocked by {d['after_dep']}: {d['title'][:120]}"))
    return {"unlocked": unlocked, "count": len(unlocked)}


def set_todo_status(con: sqlite3.Connection, todo_id: int, status: str) -> dict:
    allowed = ("blocked", "ready", "active", "done", "dropped")
    status = str(status or "").strip().lower()
    if status not in allowed:
        raise db.VouchError(f"todo status must be one of {', '.join(allowed)}")
    row = con.execute("SELECT * FROM todos WHERE id=?", (todo_id,)).fetchone()
    if row is None:
        raise db.VouchError(f"todo not found: {todo_id}")
    ts = db.now()
    con.execute("UPDATE todos SET status=?, updated_at=? WHERE id=?", (status, ts, todo_id))
    con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                (ts, "agent", "todo.status", f"#{todo_id} {row['status']} -> {status}"))
    return dict(con.execute("SELECT * FROM todos WHERE id=?", (todo_id,)).fetchone())


def list_todos(con: sqlite3.Connection, status: str | None = None) -> list[dict]:
    if status:
        rows = con.execute("SELECT * FROM todos WHERE status=? ORDER BY id", (status,)).fetchall()
    else:
        rows = con.execute("SELECT * FROM todos ORDER BY id").fetchall()
    return [dict(r) for r in rows]
