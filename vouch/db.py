"""SQLite storage for vouch.

Two databases:
  * workspace DB  <workspace>/.vouch/vouch.db   assets, nodes, findings, evidence,
                                                retests, prompt telemetry, budgets, events
  * library DB    ~/.vouch/library.db (or VOUCH_LIBRARY_DB)
                                                lessons, lesson evidence/usage, skill misses

Everything is stdlib + sqlite3 so the tool runs anywhere Python does.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path

DB_DIR = ".vouch"
DB_NAME = "vouch.db"

WORKSPACE_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL DEFAULT 'endpoint',
    value TEXT NOT NULL UNIQUE,
    in_scope INTEGER NOT NULL DEFAULT 1,
    note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    origin TEXT NOT NULL DEFAULT 'agent',
    confidence TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    asset_id INTEGER,
    vuln_class TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    impact TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'candidate',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    file TEXT NOT NULL,
    stored_path TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT '',
    quote TEXT NOT NULL DEFAULT '',
    verified INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'file',
    request_id TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    verified_at REAL
);

CREATE TABLE IF NOT EXISTS retests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS anchors (
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    asset_id INTEGER NOT NULL,
    created_at REAL NOT NULL,
    UNIQUE(target_kind, target_id, asset_id)
);

CREATE TABLE IF NOT EXISTS prompt_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    lane TEXT NOT NULL,
    sections_json TEXT NOT NULL,
    total_bytes INTEGER NOT NULL,
    stable_bytes INTEGER NOT NULL,
    dynamic_bytes INTEGER NOT NULL,
    est_tokens INTEGER NOT NULL,
    workspace TEXT NOT NULL DEFAULT '',
    cache_read_tokens INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS todos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    parent_id INTEGER,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ready',
    after_dep TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS budgets (
    name TEXT PRIMARY KEY,
    limit_tokens INTEGER NOT NULL DEFAULT 0,
    limit_turns INTEGER NOT NULL DEFAULT 0,
    used_tokens INTEGER NOT NULL DEFAULT 0,
    used_turns INTEGER NOT NULL DEFAULT 0,
    reserve_pct INTEGER NOT NULL DEFAULT 15,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    actor TEXT NOT NULL DEFAULT 'agent',
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);

-- ---- modular hunting pipeline (stage contract + artifact handoff) ----------

CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    content_digest TEXT NOT NULL,
    type TEXT NOT NULL,
    subtype TEXT NOT NULL DEFAULT '',
    program_id TEXT NOT NULL,
    scope_snapshot TEXT NOT NULL,
    producer_stage TEXT NOT NULL DEFAULT '',
    producer_version TEXT NOT NULL DEFAULT '',
    run_id TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    origin TEXT NOT NULL DEFAULT 'derived',
    trust TEXT NOT NULL DEFAULT 'derived',
    lineage_json TEXT NOT NULL DEFAULT '{}',
    evidence_json TEXT NOT NULL DEFAULT '[]',
    dedupe_key TEXT NOT NULL,
    signal_json TEXT NOT NULL DEFAULT '{}',
    sensitivity TEXT NOT NULL DEFAULT 'internal',
    supersedes TEXT,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_artifacts_dedupe ON artifacts(type, dedupe_key);
CREATE INDEX IF NOT EXISTS idx_artifacts_run ON artifacts(run_id);

CREATE TABLE IF NOT EXISTS releases (
    id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL,
    scope_snapshot TEXT NOT NULL,
    pipeline_id TEXT NOT NULL DEFAULT '',
    pipeline_version TEXT NOT NULL DEFAULT '',
    stage_id TEXT NOT NULL,
    stage_version TEXT NOT NULL,
    run_id TEXT NOT NULL,
    input_release_ids_json TEXT NOT NULL DEFAULT '[]',
    config_digest TEXT NOT NULL DEFAULT '',
    artifact_ids_json TEXT NOT NULL DEFAULT '[]',
    counts_json TEXT NOT NULL DEFAULT '{}',
    suppressed_json TEXT NOT NULL DEFAULT '{}',
    index_digest TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS release_artifacts (
    release_id TEXT NOT NULL,
    artifact_id TEXT NOT NULL,
    port TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (release_id, artifact_id)
);

CREATE INDEX IF NOT EXISTS idx_release_artifacts_release ON release_artifacts(release_id, port);

CREATE TABLE IF NOT EXISTS pipeline_runs (
    id TEXT PRIMARY KEY,
    pipeline_id TEXT NOT NULL,
    pipeline_version TEXT NOT NULL DEFAULT '',
    definition_json TEXT NOT NULL DEFAULT '{}',
    program_id TEXT NOT NULL,
    scope_snapshot TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'running',
    current_stage TEXT NOT NULL DEFAULT '',
    stage_runs_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS stage_runs (
    id TEXT PRIMARY KEY,
    pipeline_run_id TEXT NOT NULL DEFAULT '',
    pipeline_id TEXT NOT NULL DEFAULT '',
    pipeline_version TEXT NOT NULL DEFAULT '',
    stage_id TEXT NOT NULL,
    module_id TEXT NOT NULL DEFAULT '',
    stage_version TEXT NOT NULL,
    program_id TEXT NOT NULL,
    scope_snapshot TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    config_digest TEXT NOT NULL DEFAULT '',
    input_artifact_ids_json TEXT NOT NULL DEFAULT '[]',
    input_release_ids_json TEXT NOT NULL DEFAULT '[]',
    input_digest TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    budget_json TEXT NOT NULL DEFAULT '{}',
    usage_json TEXT NOT NULL DEFAULT '{}',
    promotion_json TEXT NOT NULL DEFAULT '{}',
    release_id TEXT NOT NULL DEFAULT '',
    pause_reason TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS stage_units (
    run_id TEXT NOT NULL,
    unit_key TEXT NOT NULL,
    unit_digest TEXT NOT NULL,
    input_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending',
    artifacts_json TEXT NOT NULL DEFAULT '[]',
    reason TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (run_id, unit_key)
);

CREATE TABLE IF NOT EXISTS pending_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    artifact_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    actor TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    decided_at REAL,
    UNIQUE (run_id, artifact_id)
);

CREATE TABLE IF NOT EXISTS knowledge_queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    tool TEXT NOT NULL,
    params_json TEXT NOT NULL DEFAULT '{}',
    cache_hit INTEGER NOT NULL DEFAULT 0,
    result_digest TEXT NOT NULL DEFAULT '',
    citations_json TEXT NOT NULL DEFAULT '[]'
);
"""

LIBRARY_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS lessons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL DEFAULT '*',
    category TEXT NOT NULL DEFAULT '*',
    kind TEXT NOT NULL,
    cue TEXT NOT NULL,
    action TEXT NOT NULL,
    dedupe_key TEXT NOT NULL UNIQUE,
    support INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'candidate',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS lesson_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    lesson_id INTEGER NOT NULL,
    source_kind TEXT NOT NULL,
    source_workspace TEXT NOT NULL DEFAULT '',
    source_id TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    withdrawn_at REAL,
    created_at REAL NOT NULL,
    UNIQUE (lesson_id, source_kind, source_workspace, source_id)
);

CREATE TABLE IF NOT EXISTS lesson_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    workspace TEXT NOT NULL,
    mode TEXT NOT NULL,
    lesson_id INTEGER NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS skill_misses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    agent TEXT NOT NULL DEFAULT '',
    keywords TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS knowledge_cache (
    cache_key TEXT PRIMARY KEY,
    tool TEXT NOT NULL,
    params_json TEXT NOT NULL DEFAULT '{}',
    result_json TEXT NOT NULL DEFAULT '{}',
    digest TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS technique_cards (
    id TEXT PRIMARY KEY,
    category TEXT NOT NULL DEFAULT '*',
    title TEXT NOT NULL,
    body_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'draft',
    sources_json TEXT NOT NULL DEFAULT '[]',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
"""


class VouchError(Exception):
    """User-facing error (exit code 1)."""


class GateError(VouchError):
    """A deterministic gate refused the operation (exit code 1)."""


def now() -> float:
    return time.time()


def resolve_workspace(spec: str | None) -> Path:
    raw = spec or os.environ.get("VOUCH_WORKSPACE")
    if not raw:
        raise VouchError("workspace required: pass --workspace <dir> or set VOUCH_WORKSPACE")
    return Path(raw).expanduser().resolve()


def workspace_db_path(workspace: Path) -> Path:
    return Path(workspace) / DB_DIR / DB_NAME


def library_db_path() -> Path:
    env = os.environ.get("VOUCH_LIBRARY_DB")
    if env:
        return Path(env).expanduser().resolve()
    return Path.home() / ".vouch" / "library.db"


def _open(path: Path, schema: str) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path), timeout=10.0)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=5000")
    con.executescript(schema)
    return con


def connect_workspace(workspace: Path) -> sqlite3.Connection:
    return _open(workspace_db_path(workspace), WORKSPACE_SCHEMA)


def connect_library() -> sqlite3.Connection:
    return _open(library_db_path(), LIBRARY_SCHEMA)


def event(con: sqlite3.Connection, action: str, detail: str = "", actor: str = "agent") -> None:
    con.execute(
        "INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
        (now(), actor, action, detail[:2000]),
    )


def log_event(workspace: Path, action: str, detail: str = "", actor: str = "agent") -> None:
    try:
        con = connect_workspace(workspace)
        with con:
            event(con, action, detail, actor)
        con.close()
    except Exception:
        pass


def get_meta(con: sqlite3.Connection, key: str, default: str = "") -> str:
    row = con.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_meta(con: sqlite3.Connection, key: str, value: str) -> None:
    con.execute(
        "INSERT INTO meta(key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, str(value)),
    )


def rows_to_dicts(rows) -> list[dict]:
    return [dict(r) for r in rows]


def jdump(obj) -> str:
    return json.dumps(obj, indent=2, default=str)
