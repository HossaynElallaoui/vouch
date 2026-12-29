"""Typed artifact contract, program isolation, and release snapshots.

The hunting pipeline is a dataflow of reusable stage modules wired by typed
ports.  Everything that crosses a stage boundary is an immutable, content-
digested artifact stored in the program's workspace ledger:

  * program isolation  - every artifact carries program_id + scope_snapshot;
                         every workspace has one pinned program identity
  * dedupe             - one active artifact per (type, dedupe_key); updates
                         use `supersedes`
  * lineage / evidence - artifacts point back to input artifacts and to
                         hashed evidence files (validated by promotion gates)
  * releases           - a completed stage run hands off an immutable release
                         snapshot (artifact index + digest) that downstream
                         stages pin; bundles can be exported/imported so a
                         stage can run standalone in a fresh workspace
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path

from vouch import db

SCHEMA_VERSION = 1

ARTIFACT_TYPES = (
    "asset", "observation", "lead", "finding", "coverage",
    "request", "decision", "intel", "technique_card",
)
ORIGINS = ("observed", "derived", "inferred", "human")
TRUSTS = ("observed", "derived", "inferred", "human_confirmed")
SENSITIVITIES = ("public", "internal", "secret")

DEFAULT_PROFILE = {
    "rate_limit": {"requests_per_second": 5, "concurrency": 2},
    "risk": "standard",
    "budget": {"tokens": 300000, "calls": 100, "wall_seconds": 3600},
    "knowledge": {"ttl_seconds": 86400},
}

_SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")


# ---- helpers -------------------------------------------------------------

def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _jsonable(obj, what: str):
    try:
        canonical_json(obj)
    except (TypeError, ValueError) as exc:
        raise db.VouchError(f"{what} must be JSON-serializable: {exc}")
    return obj


def _deep_merge(base: dict, patch: dict | None) -> dict:
    out = json.loads(json.dumps(base))
    for k, v in (patch or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


# ---- program identity, scope snapshot, profile ---------------------------

def scope_snapshot(workspace: Path) -> str:
    """Content hash of the workspace scope.md (pinned authorization boundary)."""
    p = Path(workspace) / "scope.md"
    data = p.read_bytes() if p.is_file() else b""
    return "sha256:" + sha256_hex(data)


def init_program(con, workspace: Path, *, name: str | None = None,
                 profile: dict | None = None, repin_scope: bool = False) -> dict:
    """Create/refresh the program identity for this workspace.

    Requires a non-empty scope.md unless the program already has a pinned
    scope snapshot (e.g. a workspace onboarded via a release bundle).
    """
    workspace = Path(workspace)
    scope_file = workspace / "scope.md"
    existing_pid = db.get_meta(con, "program_id")
    existing_scope = db.get_meta(con, "scope_snapshot")
    if not existing_pid or repin_scope or not existing_scope:
        if not scope_file.is_file() or not scope_file.read_text(
                encoding="utf-8", errors="replace").strip():
            raise db.VouchError(
                "scope.md is required and must be non-empty before pipeline init "
                f"(missing/empty in {workspace}) — record authorization/scope first")
    ts = db.now()
    if not existing_pid:
        existing_pid = "prog_" + secrets.token_hex(8)
        db.set_meta(con, "program_id", existing_pid)
        db.set_meta(con, "program_created_at", str(ts))
    if name is not None and str(name).strip():
        db.set_meta(con, "program_name", str(name).strip())
    elif not db.get_meta(con, "program_name"):
        db.set_meta(con, "program_name", workspace.name)

    stored_profile = {}
    raw = db.get_meta(con, "program_profile")
    if raw:
        try:
            stored_profile = json.loads(raw)
        except json.JSONDecodeError:
            stored_profile = {}
    merged = _deep_merge(DEFAULT_PROFILE, stored_profile)
    if profile:
        merged = _deep_merge(merged, profile)
    db.set_meta(con, "program_profile", canonical_json(merged))

    if repin_scope or not existing_scope:
        pinned = scope_snapshot(workspace)
        db.set_meta(con, "scope_snapshot", pinned)
        db.set_meta(con, "scope_pinned_at", str(ts))
    db.set_meta(con, "pipeline_schema", "1")
    db.event(con, "pipeline.program_init",
             f"program={existing_pid} scope={db.get_meta(con, 'scope_snapshot')[:19]}",
             actor="operator")
    return get_program(con)


def get_program(con) -> dict:
    pid = db.get_meta(con, "program_id")
    if not pid:
        raise db.VouchError("pipeline is not initialized for this workspace: "
                            "run `vouch pipeline init` first")
    raw = db.get_meta(con, "program_profile")
    try:
        profile = json.loads(raw) if raw else _deep_merge(DEFAULT_PROFILE, {})
    except json.JSONDecodeError:
        profile = _deep_merge(DEFAULT_PROFILE, {})
    return {
        "program_id": pid,
        "name": db.get_meta(con, "program_name", ""),
        "scope_snapshot": db.get_meta(con, "scope_snapshot"),
        "profile": profile,
    }


def update_profile(con, patch: dict) -> dict:
    prog = get_program(con)
    merged = _deep_merge(prog["profile"], patch or {})
    db.set_meta(con, "program_profile", canonical_json(merged))
    return get_program(con)


def check_scope(con, workspace: Path) -> str:
    """Refuse to run if scope.md changed since the program scope was pinned."""
    pinned = db.get_meta(con, "scope_snapshot")
    if not pinned:
        raise db.VouchError("no scope snapshot pinned: run `vouch pipeline init`")
    p = Path(workspace) / "scope.md"
    if p.is_file():
        current = scope_snapshot(workspace)
        if current != pinned:
            raise db.VouchError(
                "scope.md changed since the pipeline scope snapshot was pinned "
                "(authorization drift). Review the change, then run "
                "`vouch pipeline scope-refresh`.")
    return pinned


def refresh_scope(con, workspace: Path) -> dict:
    workspace = Path(workspace)
    scope_file = workspace / "scope.md"
    if not scope_file.is_file() or not scope_file.read_text(
            encoding="utf-8", errors="replace").strip():
        raise db.VouchError("scope.md is missing or empty; cannot refresh scope snapshot")
    pinned = scope_snapshot(workspace)
    old = db.get_meta(con, "scope_snapshot")
    db.set_meta(con, "scope_snapshot", pinned)
    db.set_meta(con, "scope_pinned_at", str(db.now()))
    db.event(con, "pipeline.scope_refresh", f"{old[:19]} -> {pinned[:19]}", actor="operator")
    return {"scope_snapshot": pinned, "previous": old}


# ---- artifact contract ---------------------------------------------------

def _norm_evidence_refs(refs) -> list[dict]:
    if refs is None:
        return []
    if not isinstance(refs, list):
        raise db.VouchError("evidence_refs must be a list")
    out: list[dict] = []
    for r in refs:
        if not isinstance(r, dict):
            raise db.VouchError("each evidence_ref must be an object with path + sha256")
        path = str(r.get("path") or "").strip()
        sha = str(r.get("sha256") or "").strip()
        if sha.startswith("sha256:"):
            sha = sha[7:]
        if not path:
            raise db.VouchError("evidence_ref path is required")
        if not _SHA_RE.match(sha):
            raise db.VouchError(f"evidence_ref sha256 must be 64 hex chars (path={path})")
        out.append({"path": path, "sha256": sha, "kind": str(r.get("kind") or "file")})
    return out


def _norm_lineage(lineage) -> dict:
    if lineage is None:
        return {"input_artifact_ids": [], "input_digest": ""}
    if not isinstance(lineage, dict):
        raise db.VouchError("lineage must be an object")
    ids = [str(x) for x in (lineage.get("input_artifact_ids") or []) if str(x).strip()]
    ids = sorted(dict.fromkeys(ids))
    digest = str(lineage.get("input_digest") or "")
    if ids and not digest:
        digest = "sha256:" + sha256_hex(canonical_json(ids).encode("utf-8"))
    return {"input_artifact_ids": ids, "input_digest": digest}


def _norm_signal(signal) -> dict:
    if signal is None:
        return {}
    if not isinstance(signal, dict):
        raise db.VouchError("signal must be an object")
    return _jsonable(signal, "signal")


def _content_digest(env: dict) -> str:
    core = {
        "schema_version": env.get("schema_version", SCHEMA_VERSION),
        "type": env["type"],
        "subtype": env.get("subtype", ""),
        "program_id": env["program_id"],
        "scope_snapshot": env["scope_snapshot"],
        "producer": env.get("producer") or {},
        "origin": env.get("origin", "derived"),
        "trust": env.get("trust", "derived"),
        "lineage": env.get("lineage") or {"input_artifact_ids": [], "input_digest": ""},
        "evidence_refs": env.get("evidence_refs") or [],
        "dedupe_key": env["dedupe_key"],
        "signal": env.get("signal") or {},
        "sensitivity": env.get("sensitivity", "internal"),
        "supersedes": env.get("supersedes"),
        "payload": env.get("payload") or {},
    }
    return "sha256:" + sha256_hex(canonical_json(core).encode("utf-8"))


def _row_to_envelope(row) -> dict:
    return {
        "schema_version": row["schema_version"],
        "artifact_id": row["id"],
        "content_digest": row["content_digest"],
        "type": row["type"],
        "subtype": row["subtype"],
        "program_id": row["program_id"],
        "scope_snapshot": row["scope_snapshot"],
        "producer": {
            "stage_id": row["producer_stage"],
            "stage_version": row["producer_version"],
            "run_id": row["run_id"],
        },
        "created_at": row["created_at"],
        "origin": row["origin"],
        "trust": row["trust"],
        "lineage": json.loads(row["lineage_json"] or "{}"),
        "evidence_refs": json.loads(row["evidence_json"] or "[]"),
        "dedupe_key": row["dedupe_key"],
        "signal": json.loads(row["signal_json"] or "{}"),
        "sensitivity": row["sensitivity"],
        "supersedes": row["supersedes"],
        "payload": json.loads(row["payload_json"] or "{}"),
    }


def create_artifact(con, *, program_id: str, scope_snapshot: str,
                    artifact_type: str, payload: dict, producer: dict,
                    dedupe_key: str = "", origin: str = "derived",
                    trust: str = "derived", subtype: str = "",
                    lineage: dict | None = None, evidence_refs=None,
                    signal: dict | None = None, sensitivity: str = "internal",
                    supersedes: str | None = None) -> dict:
    """Insert an immutable artifact; dedupe by (type, dedupe_key)."""
    artifact_type = str(artifact_type or "").strip()
    if artifact_type not in ARTIFACT_TYPES:
        raise db.VouchError(
            f"unknown artifact type {artifact_type!r} (allowed: {', '.join(ARTIFACT_TYPES)})")
    if origin not in ORIGINS:
        raise db.VouchError(f"origin must be one of {', '.join(ORIGINS)}")
    if trust not in TRUSTS:
        raise db.VouchError(f"trust must be one of {', '.join(TRUSTS)}")
    if sensitivity not in SENSITIVITIES:
        raise db.VouchError(f"sensitivity must be one of {', '.join(SENSITIVITIES)}")
    if not isinstance(payload, dict):
        raise db.VouchError("artifact payload must be an object")
    _jsonable(payload, "artifact payload")
    if not program_id or not scope_snapshot:
        raise db.VouchError("artifact requires program_id and scope_snapshot")
    pinned_pid = db.get_meta(con, "program_id")
    if pinned_pid and pinned_pid != program_id:
        raise db.GateError(
            f"cross-program artifact refused: workspace program={pinned_pid} artifact={program_id}")
    if not isinstance(producer, dict):
        raise db.VouchError("producer must be an object")
    producer = {
        "stage_id": str(producer.get("stage_id") or ""),
        "stage_version": str(producer.get("stage_version") or ""),
        "run_id": str(producer.get("run_id") or ""),
    }
    dedupe_key = str(dedupe_key or "").strip()
    if not dedupe_key:
        dedupe_key = f"{artifact_type}:{sha256_hex(canonical_json(payload).encode('utf-8'))[:16]}"
    lin = _norm_lineage(lineage)
    ev = _norm_evidence_refs(evidence_refs)
    sig = _norm_signal(signal)
    subtype = str(subtype or "").strip()
    supersedes = str(supersedes).strip() if supersedes else None

    existing_row = con.execute(
        "SELECT * FROM artifacts WHERE type=? AND dedupe_key=? "
        "ORDER BY created_at DESC, rowid DESC LIMIT 1",
        (artifact_type, dedupe_key)).fetchone()
    if existing_row is not None and not supersedes:
        env = _row_to_envelope(existing_row)
        env["duplicate"] = True
        return env
    if supersedes:
        old = con.execute("SELECT * FROM artifacts WHERE id=?", (supersedes,)).fetchone()
        if old is None:
            raise db.VouchError(f"cannot supersede unknown artifact: {supersedes}")
        if old["type"] != artifact_type:
            raise db.VouchError("superseded artifact type must match")

    env = {
        "schema_version": SCHEMA_VERSION,
        "type": artifact_type,
        "subtype": subtype,
        "program_id": program_id,
        "scope_snapshot": scope_snapshot,
        "producer": producer,
        "origin": origin,
        "trust": trust,
        "lineage": lin,
        "evidence_refs": ev,
        "dedupe_key": dedupe_key,
        "signal": sig,
        "sensitivity": sensitivity,
        "supersedes": supersedes,
        "payload": payload,
    }
    digest = _content_digest(env)
    artifact_id = "art_" + secrets.token_hex(8)
    ts = db.now()
    con.execute(
        "INSERT INTO artifacts(id, schema_version, content_digest, type, subtype, program_id, "
        "scope_snapshot, producer_stage, producer_version, run_id, created_at, origin, trust, "
        "lineage_json, evidence_json, dedupe_key, signal_json, sensitivity, supersedes, payload_json) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (artifact_id, SCHEMA_VERSION, digest, artifact_type, subtype, program_id, scope_snapshot,
         producer["stage_id"], producer["stage_version"], producer["run_id"], ts, origin, trust,
         canonical_json(lin), canonical_json(ev), dedupe_key, canonical_json(sig), sensitivity,
         supersedes, canonical_json(payload)))
    con.execute(
        "INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
        (ts, "pipeline", "artifact.add",
         f"{artifact_type}:{artifact_id} trust={trust} origin={origin} dedupe={dedupe_key[:80]}"))
    env_out = dict(env)
    env_out["artifact_id"] = artifact_id
    env_out["content_digest"] = digest
    env_out["created_at"] = ts
    env_out["duplicate"] = False
    return env_out


def get_artifact(con, artifact_id: str) -> dict:
    row = con.execute("SELECT * FROM artifacts WHERE id=?", (str(artifact_id),)).fetchone()
    if row is None:
        raise db.VouchError(f"artifact not found: {artifact_id}")
    return _row_to_envelope(row)


def recent_artifacts(con, limit: int = 100) -> list[dict]:
    rows = con.execute(
        "SELECT * FROM artifacts ORDER BY created_at DESC, rowid DESC LIMIT ?",
        (max(1, int(limit)),)).fetchall()
    return [_row_to_envelope(r) for r in rows]


def list_artifacts(con, *, artifact_type: str | None = None,
                   subtype: str | None = None, limit: int | None = None,
                   latest_only: bool = False) -> list[dict]:
    sql = "SELECT * FROM artifacts"
    where = []
    params: list = []
    if artifact_type:
        where.append("type=?")
        params.append(artifact_type)
    if subtype:
        where.append("subtype=?")
        params.append(subtype)
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY created_at, rowid"
    if limit is not None:
        sql += " LIMIT ?"
        params.append(max(1, int(limit)))
    rows = [_row_to_envelope(r) for r in con.execute(sql, params).fetchall()]
    if latest_only:
        active: dict[tuple[str, str], dict] = {}
        for env in rows:
            active[(env["type"], env["dedupe_key"])] = env
        rows = list(active.values())
    return rows


# ---- releases ------------------------------------------------------------

def _release_row_to_dict(row) -> dict:
    return {
        "release_id": row["id"],
        "program_id": row["program_id"],
        "scope_snapshot": row["scope_snapshot"],
        "pipeline_id": row["pipeline_id"],
        "pipeline_version": row["pipeline_version"],
        "stage": {
            "id": row["stage_id"],
            "version": row["stage_version"],
            "run_id": row["run_id"],
        },
        "input_release_ids": json.loads(row["input_release_ids_json"] or "[]"),
        "config_digest": row["config_digest"],
        "artifact_ids": json.loads(row["artifact_ids_json"] or "[]"),
        "counts": json.loads(row["counts_json"] or "{}"),
        "suppressed": json.loads(row["suppressed_json"] or "{}"),
        "index_digest": row["index_digest"],
        "created_at": row["created_at"],
    }


def _index_digest(entries: list[tuple[str, str, str]]) -> str:
    """entries: (port, artifact_id, content_digest) sorted for determinism."""
    ordered = sorted(entries)
    return "sha256:" + sha256_hex(canonical_json(ordered).encode("utf-8"))


def create_release(con, *, program_id: str, scope_snapshot: str,
                   pipeline_id: str, pipeline_version: str,
                   stage_id: str, stage_version: str, run_id: str,
                   input_release_ids: list[str], config_digest: str,
                   artifacts_by_port: dict[str, list[dict]],
                   suppressed: dict | None = None) -> dict:
    artifact_ids: list[str] = []
    entries: list[tuple[str, str, str]] = []
    by_type: dict[str, int] = {}
    by_port: dict[str, int] = {}
    seen: set[str] = set()
    for port in sorted(artifacts_by_port):
        items = artifacts_by_port[port] or []
        by_port[port] = len(items)
        for env in items:
            aid = env["artifact_id"]
            if aid in seen:
                continue
            seen.add(aid)
            artifact_ids.append(aid)
            entries.append((port, aid, env["content_digest"]))
            by_type[env["type"]] = by_type.get(env["type"], 0) + 1
    rel_id = "rel_" + secrets.token_hex(8)
    ts = db.now()
    idx_digest = _index_digest(entries)
    counts = {"total": len(artifact_ids), "by_type": by_type, "by_port": by_port}
    sup = {str(k): int(v) for k, v in (suppressed or {}).items() if int(v or 0) > 0}
    con.execute(
        "INSERT INTO releases(id, program_id, scope_snapshot, pipeline_id, pipeline_version, "
        "stage_id, stage_version, run_id, input_release_ids_json, config_digest, "
        "artifact_ids_json, counts_json, suppressed_json, index_digest, created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (rel_id, program_id, scope_snapshot, pipeline_id, pipeline_version, stage_id,
         stage_version, run_id, canonical_json(list(input_release_ids or [])), config_digest,
         canonical_json(artifact_ids), canonical_json(counts), canonical_json(sup),
         idx_digest, ts))
    for port, aid, _ in entries:
        con.execute(
            "INSERT OR IGNORE INTO release_artifacts(release_id, artifact_id, port) VALUES (?,?,?)",
            (rel_id, aid, port))
    con.execute(
        "INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
        (ts, "pipeline", "pipeline.release",
         f"{rel_id} stage={stage_id} run={run_id} artifacts={len(artifact_ids)}"))
    return get_release(con, rel_id, include_artifacts=True)


def get_release(con, release_id: str, *, include_artifacts: bool = False) -> dict:
    row = con.execute("SELECT * FROM releases WHERE id=?", (str(release_id),)).fetchone()
    if row is None:
        raise db.VouchError(f"release not found: {release_id}")
    rel = _release_row_to_dict(row)
    arts = con.execute(
        "SELECT ra.port AS port, a.* FROM release_artifacts ra "
        "JOIN artifacts a ON a.id = ra.artifact_id WHERE ra.release_id=? "
        "ORDER BY ra.port, a.id", (str(release_id),)).fetchall()
    ports = {r["id"]: r["port"] for r in arts}
    rel["ports"] = ports
    if include_artifacts:
        rel["artifacts"] = [_row_to_envelope(r) for r in arts]
    return rel


def release_artifacts(con, release_id: str, port: str | None = None) -> list[dict]:
    sql = ("SELECT ra.port AS port, a.* FROM release_artifacts ra "
           "JOIN artifacts a ON a.id = ra.artifact_id WHERE ra.release_id=?")
    params: list = [str(release_id)]
    if port is not None:
        sql += " AND ra.port=?"
        params.append(port)
    sql += " ORDER BY ra.port, a.id"
    return [_row_to_envelope(r) for r in con.execute(sql, params).fetchall()]


def list_releases(con, limit: int = 30) -> list[dict]:
    rows = con.execute(
        "SELECT * FROM releases ORDER BY created_at DESC LIMIT ?",
        (max(1, int(limit)),)).fetchall()
    return [_release_row_to_dict(r) for r in rows]


def export_release(con, release_id: str) -> dict:
    rel = get_release(con, release_id, include_artifacts=True)
    artifacts = rel.pop("artifacts", [])
    return {
        "schema_version": 1,
        "kind": "vouch.release",
        "exported_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "release": rel,
        "artifacts": artifacts,
    }


def _insert_imported_artifact(con, env: dict) -> bool:
    existing = con.execute("SELECT * FROM artifacts WHERE id=?", (env["artifact_id"],)).fetchone()
    if existing is not None:
        if existing["content_digest"] != env["content_digest"]:
            raise db.VouchError(
                f"artifact id collision with different digest: {env['artifact_id']}")
        return False
    producer = env.get("producer") or {}
    con.execute(
        "INSERT INTO artifacts(id, schema_version, content_digest, type, subtype, program_id, "
        "scope_snapshot, producer_stage, producer_version, run_id, created_at, origin, trust, "
        "lineage_json, evidence_json, dedupe_key, signal_json, sensitivity, supersedes, payload_json) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (env["artifact_id"], env.get("schema_version", SCHEMA_VERSION), env["content_digest"],
         env["type"], env.get("subtype", ""), env["program_id"], env["scope_snapshot"],
         producer.get("stage_id", ""), producer.get("stage_version", ""),
         producer.get("run_id", ""), float(env.get("created_at") or db.now()),
         env.get("origin", "derived"), env.get("trust", "derived"),
         canonical_json(env.get("lineage") or {}),
         canonical_json(env.get("evidence_refs") or []),
         env["dedupe_key"], canonical_json(env.get("signal") or {}),
         env.get("sensitivity", "internal"), env.get("supersedes"),
         canonical_json(env.get("payload") or {})))
    return True


def import_release(con, workspace: Path, bundle: dict, *, adopt: bool = True) -> dict:
    """Import an exported release bundle into this workspace.

    A fresh workspace adopts the bundle's program_id + scope snapshot (keeping
    the stage runnable standalone).  A workspace pinned to a different program
    refuses the import (cross-program isolation).
    """
    if not isinstance(bundle, dict) or bundle.get("kind") != "vouch.release":
        raise db.VouchError("not a vouch release bundle (kind must be 'vouch.release')")
    if int(bundle.get("schema_version") or 0) != 1:
        raise db.VouchError("unsupported release bundle schema_version")
    rel = bundle.get("release")
    artifacts = bundle.get("artifacts")
    if not isinstance(rel, dict) or not isinstance(artifacts, list):
        raise db.VouchError("release bundle missing release/artifacts")
    required = ("release_id", "program_id", "scope_snapshot", "stage", "config_digest",
                "artifact_ids", "index_digest")
    for key in required:
        if key not in rel:
            raise db.VouchError(f"release bundle missing field: {key}")
    pid = str(rel["program_id"])
    scope = str(rel["scope_snapshot"])
    ports = rel.get("ports") if isinstance(rel.get("ports"), dict) else {}
    rel_ids = {a.get("artifact_id") for a in artifacts if isinstance(a, dict)}
    for aid in rel.get("artifact_ids") or []:
        if aid not in rel_ids:
            raise db.VouchError(f"release bundle index references missing artifact: {aid}")

    # verify every artifact's content digest envelope
    entries: list[tuple[str, str, str]] = []
    for env in artifacts:
        if not isinstance(env, dict):
            raise db.VouchError("release bundle artifact must be an object")
        for key in ("artifact_id", "content_digest", "type", "dedupe_key",
                    "program_id", "scope_snapshot", "payload"):
            if key not in env:
                raise db.VouchError(f"artifact missing field: {key}")
        if env["program_id"] != pid or env["scope_snapshot"] != scope:
            raise db.VouchError(
                f"artifact {env['artifact_id']} does not match release program/scope")
        expect = _content_digest(env)
        if expect != env["content_digest"]:
            raise db.VouchError(
                f"artifact digest mismatch: {env['artifact_id']} "
                f"(bundle={env['content_digest'][:23]} computed={expect[:23]})")
        entries.append((str(ports.get(env["artifact_id"], "")), env["artifact_id"],
                        env["content_digest"]))
    expect_idx = _index_digest(entries)
    if expect_idx != rel["index_digest"]:
        raise db.VouchError(
            f"release index digest mismatch (bundle={rel['index_digest'][:23]} "
            f"computed={expect_idx[:23]})")

    pinned_pid = db.get_meta(con, "program_id")
    adopted = False
    if not pinned_pid:
        if not adopt:
            raise db.VouchError("workspace has no program; pass adopt=true to import")
        scope_file = Path(workspace) / "scope.md"
        if scope_file.is_file() and scope_file.read_text(
                encoding="utf-8", errors="replace").strip():
            if scope_snapshot(workspace) != scope:
                raise db.GateError(
                    "cannot adopt release: this workspace has a different scope.md than the "
                    "bundle scope_snapshot — use a fresh workspace without a conflicting scope")
        db.set_meta(con, "program_id", pid)
        db.set_meta(con, "scope_snapshot", scope)
        if not db.get_meta(con, "program_name"):
            db.set_meta(con, "program_name", Path(workspace).name)
        raw = db.get_meta(con, "program_profile")
        if not raw:
            db.set_meta(con, "program_profile", canonical_json(_deep_merge(DEFAULT_PROFILE, {})))
        adopted = True
    elif pinned_pid != pid:
        raise db.GateError(
            f"cross-program release refused: workspace program={pinned_pid} "
            f"bundle program={pid}")
    elif not db.get_meta(con, "scope_snapshot"):
        db.set_meta(con, "scope_snapshot", scope)

    imported = 0
    for env in artifacts:
        if _insert_imported_artifact(con, env):
            imported += 1
    existing_rel = con.execute("SELECT * FROM releases WHERE id=?", (rel["release_id"],)).fetchone()
    if existing_rel is None:
        con.execute(
            "INSERT INTO releases(id, program_id, scope_snapshot, pipeline_id, pipeline_version, "
            "stage_id, stage_version, run_id, input_release_ids_json, config_digest, "
            "artifact_ids_json, counts_json, suppressed_json, index_digest, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rel["release_id"], pid, scope, rel.get("pipeline_id", ""),
             rel.get("pipeline_version", ""), (rel.get("stage") or {}).get("id", ""),
             (rel.get("stage") or {}).get("version", ""),
             (rel.get("stage") or {}).get("run_id", ""),
             canonical_json(rel.get("input_release_ids") or []), rel["config_digest"],
             canonical_json(rel["artifact_ids"]), canonical_json(rel.get("counts") or {}),
             canonical_json(rel.get("suppressed") or {}), rel["index_digest"],
             float(rel.get("created_at") or db.now())))
    else:
        if existing_rel["index_digest"] != rel["index_digest"]:
            raise db.VouchError(f"release id collision: {rel['release_id']}")
    for env in artifacts:
        con.execute(
            "INSERT OR IGNORE INTO release_artifacts(release_id, artifact_id, port) VALUES (?,?,?)",
            (rel["release_id"], env["artifact_id"], str(ports.get(env["artifact_id"], ""))))
    ts = db.now()
    con.execute(
        "INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
        (ts, "pipeline", "pipeline.release_import",
         f"{rel['release_id']} artifacts={len(artifacts)} imported={imported} adopted={int(adopted)}"))
    out = get_release(con, rel["release_id"], include_artifacts=False)
    out["imported"] = imported
    out["adopted_program"] = adopted
    return out
