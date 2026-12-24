"""Evidence-gated lessons loop with shadow mode and disposition-aware retraction.

Lessons are extracted deterministically (no model call) when a finding closes
into a disposition: false_positive, duplicate, fixed, or confirmed.  Admission
requires a cue, an action, and at least one active evidence row pointing back at
the source finding.  When the source disposition reverses (e.g. a false
positive is later proven, or a fixed finding is reproduced) the old evidence row
is withdrawn and, if the lesson loses all support, the lesson is retired.

Modes (stored in the library DB):
  off     - nothing selected or injected
  shadow  - lessons selected and usage logged, but nothing is returned for
            injection (measure before trusting)
  inject  - lessons rendered into a bounded, nonce-framed block

Injection caps: max 8 lessons, 1800 characters.
"""

from __future__ import annotations

import hashlib
import sqlite3
from urllib.parse import urlparse

from vouch import boundary, db

MODES = ("off", "shadow", "inject")
MAX_LESSONS = 8
MAX_CHARS = 1800
_MODE_KEY = "lesson_mode"
_CLOSED_DISPOSITIONS = ("confirmed", "false_positive", "fixed", "duplicate")


def _norm(s: str) -> str:
    return " ".join(str(s or "").split())


def _dedupe_key(scope: str, category: str, kind: str, cue: str, action: str) -> str:
    raw = "|".join([scope.lower(), category.lower(), kind.lower(), _norm(cue).lower(), _norm(action).lower()])
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:20]


def get_mode(lib: sqlite3.Connection) -> str:
    mode = db.get_meta(lib, _MODE_KEY, "off").strip().lower()
    return mode if mode in MODES else "off"


def set_mode(lib: sqlite3.Connection, mode: str) -> str:
    mode = str(mode or "").strip().lower()
    if mode not in MODES:
        raise db.VouchError(f"lesson mode must be one of {', '.join(MODES)}")
    db.set_meta(lib, _MODE_KEY, mode)
    return mode


def _scope_for(finding: dict, asset_value: str = "") -> str:
    target = finding.get("target") or asset_value or ""
    if "://" in target:
        try:
            host = urlparse(target).hostname
            if host:
                return host.lower()
        except Exception:
            pass
    elif target and "/" not in target and " " not in target:
        return target.lower()
    return asset_value.lower() if asset_value else "*"


def _lesson_spec(finding: dict, asset_value: str, last_retest_note: str) -> dict | None:
    status = finding.get("status")
    if status not in _CLOSED_DISPOSITIONS:
        return None
    category = (finding.get("vuln_class") or "").strip() or "*"
    target = (finding.get("target") or asset_value or "the target").strip()
    scope = _scope_for(finding, asset_value)
    cue = f"{category} on {target}"
    note = _norm(last_retest_note)[:180]
    if status == "false_positive":
        kind = "avoid"
        action = (f"Before confirming {category} on {target}, reproduce it with a fresh request and "
                  "bind a verified verbatim response quote")
        if note:
            action += f"; prior review: {note}"
        source_kind = "finding_false_positive"
    elif status == "duplicate":
        kind = "dedupe"
        action = f"Check existing findings/reports for {category} on {target} before deep testing"
        if note:
            action += f"; note: {note}"
        source_kind = "finding_duplicate"
    elif status == "fixed":
        kind = "verify"
        action = (f"After remediation, retest {target} for {category} with the original verified "
                  "request and compare the response")
        if note:
            action += f"; note: {note}"
        source_kind = "finding_fixed"
    else:  # confirmed
        kind = "technique"
        summary = _norm(finding.get("summary") or finding.get("title") or "")[:200]
        action = f"Verified pattern on {target}: {summary}" if summary else (
            f"Confirmed {category} on {target} with bound evidence")
        source_kind = "finding_confirmed"
    action = _norm(action)
    if len(cue) < 6 or len(action) < 12:
        return None
    return {
        "scope": scope, "category": category, "kind": kind,
        "cue": cue[:300], "action": action[:600],
        "dedupe_key": _dedupe_key(scope, category, kind, cue, action),
        "source_kind": source_kind,
    }


def _upsert_lesson(lib: sqlite3.Connection, spec: dict) -> tuple[int, bool]:
    row = lib.execute("SELECT id FROM lessons WHERE dedupe_key=?", (spec["dedupe_key"],)).fetchone()
    ts = db.now()
    if row:
        lib.execute("UPDATE lessons SET updated_at=? WHERE id=?", (ts, row["id"]))
        return int(row["id"]), False
    # If an identical lesson existed and was retired, keep its dedupe key active again.
    cur = lib.execute(
        "INSERT INTO lessons(scope, category, kind, cue, action, dedupe_key, support, status, "
        "created_at, updated_at) VALUES (?,?,?,?,?,?,0,'candidate',?,?)",
        (spec["scope"], spec["category"], spec["kind"], spec["cue"], spec["action"],
         spec["dedupe_key"], ts, ts),
    )
    return int(cur.lastrowid), True


def _refresh_lesson(lib: sqlite3.Connection, lesson_id: int) -> dict:
    support = lib.execute(
        "SELECT COUNT(*) AS c FROM lesson_evidence WHERE lesson_id=? AND active=1",
        (lesson_id,)).fetchone()["c"]
    total = lib.execute(
        "SELECT COUNT(*) AS c FROM lesson_evidence WHERE lesson_id=?", (lesson_id,)).fetchone()["c"]
    if support > 0:
        status = "active"
    elif total > 0:
        status = "retired"
    else:
        status = "candidate"
    lib.execute("UPDATE lessons SET support=?, status=?, updated_at=? WHERE id=?",
                (support, status, db.now(), lesson_id))
    return {"id": lesson_id, "support": support, "status": status}


def sync_workspace(workspace_con: sqlite3.Connection, lib: sqlite3.Connection,
                   workspace: str) -> dict:
    """Reconcile the library lessons with the current dispositions in `workspace`."""
    workspace = str(workspace)
    ts = db.now()
    findings = [dict(r) for r in workspace_con.execute("SELECT * FROM findings").fetchall()]
    assets = {int(r["id"]): r["value"] for r in
              workspace_con.execute("SELECT id, value FROM assets").fetchall()}
    expected: dict[str, dict] = {}
    for f in findings:
        if f["status"] not in _CLOSED_DISPOSITIONS:
            continue
        last = workspace_con.execute(
            "SELECT note FROM retests WHERE finding_id=? ORDER BY id DESC LIMIT 1",
            (f["id"],)).fetchone()
        asset_value = assets.get(int(f["asset_id"]), "") if f.get("asset_id") else ""
        spec = _lesson_spec(f, asset_value or "", last["note"] if last else "")
        if spec:
            expected[f["id"]] = spec

    added_lessons = 0
    added_evidence = 0
    reactivated = 0
    withdrawn = []

    existing_rows = [dict(r) for r in lib.execute(
        "SELECT * FROM lesson_evidence WHERE source_workspace=? AND source_kind LIKE 'finding_%'",
        (workspace,)).fetchall()]
    active_by_source: dict[tuple[str, str], dict] = {}
    for r in existing_rows:
        if r["active"]:
            active_by_source[(r["source_kind"], r["source_id"])] = r

    # 1. Withdraw active evidence whose disposition no longer matches.
    for (source_kind, source_id), row in list(active_by_source.items()):
        spec = expected.get(source_id)
        if spec and spec["source_kind"] == source_kind:
            continue
        lib.execute("UPDATE lesson_evidence SET active=0, withdrawn_at=? WHERE id=?",
                    (ts, row["id"]))
        lib.execute("UPDATE lessons SET updated_at=? WHERE id=?", (ts, row["lesson_id"]))
        withdrawn.append({"lesson_id": row["lesson_id"], "source_kind": source_kind,
                          "source_id": source_id})

    # 2. Add / reactivate evidence for current dispositions.
    touched_lessons: set[int] = set()
    for finding_id, spec in expected.items():
        lesson_id, created = _upsert_lesson(lib, spec)
        if created:
            added_lessons += 1
        touched_lessons.add(lesson_id)
        row = lib.execute(
            "SELECT * FROM lesson_evidence WHERE lesson_id=? AND source_kind=? "
            "AND source_workspace=? AND source_id=?",
            (lesson_id, spec["source_kind"], workspace, finding_id)).fetchone()
        if row is None:
            lib.execute(
                "INSERT INTO lesson_evidence(lesson_id, source_kind, source_workspace, source_id, "
                "active, created_at) VALUES (?,?,?,?,1,?)",
                (lesson_id, spec["source_kind"], workspace, finding_id, ts))
            added_evidence += 1
        elif not row["active"]:
            lib.execute("UPDATE lesson_evidence SET active=1, withdrawn_at=NULL WHERE id=?",
                        (row["id"],))
            reactivated += 1

    # 3. Refresh every lesson touched by this sync.
    for row in lib.execute("SELECT DISTINCT lesson_id FROM lesson_evidence WHERE source_workspace=?",
                           (workspace,)).fetchall():
        touched_lessons.add(int(row["lesson_id"]))
    refreshed = []
    for lid in sorted(touched_lessons):
        refreshed.append(_refresh_lesson(lib, lid))

    if added_lessons or added_evidence or reactivated or withdrawn:
        workspace_con.execute(
            "INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
            (ts, "agent", "lesson.sync",
             f"lessons+{added_lessons} evidence+{added_evidence} reactivated={reactivated} "
             f"withdrawn={len(withdrawn)}"))
    return {
        "workspace": workspace,
        "lessons_added": added_lessons,
        "evidence_added": added_evidence,
        "evidence_reactivated": reactivated,
        "evidence_withdrawn": withdrawn,
        "refreshed": refreshed,
        "expected_sources": len(expected),
    }


def list_lessons(lib: sqlite3.Connection, status: str | None = None) -> list[dict]:
    if status:
        rows = lib.execute("SELECT * FROM lessons WHERE status=? ORDER BY support DESC, id",
                           (status,)).fetchall()
    else:
        rows = lib.execute("SELECT * FROM lessons ORDER BY support DESC, id").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["evidence"] = [dict(e) for e in lib.execute(
            "SELECT * FROM lesson_evidence WHERE lesson_id=? ORDER BY id", (r["id"],)).fetchall()]
        out.append(d)
    return out


def _matches(value: str, wanted: str | None) -> bool:
    if not wanted:
        return True
    return value == "*" or value.lower() == str(wanted).strip().lower()


def render(lib: sqlite3.Connection, workspace_name: str, *, scope: str | None = None,
           category: str | None = None, max_lessons: int = MAX_LESSONS,
           max_chars: int = MAX_CHARS, nonce: str | None = None) -> dict:
    mode = get_mode(lib)
    if mode == "off":
        return {"mode": "off", "text": "", "lesson_ids": [], "count": 0}
    cap_n = max(1, min(int(max_lessons), MAX_LESSONS))
    cap_c = max(100, min(int(max_chars), MAX_CHARS))
    rows = lib.execute(
        "SELECT * FROM lessons WHERE status='active' ORDER BY support DESC, updated_at DESC, id"
    ).fetchall()
    chosen: list[dict] = []
    for r in rows:
        if not _matches(r["category"], category):
            continue
        if not _matches(r["scope"], scope):
            continue
        chosen.append(dict(r))
        if len(chosen) >= cap_n:
            break
    header = "LESSONS FROM PRIOR CLOSED WORK (advisory; apply only when the cue matches):"
    lines = [header]
    used = len(header) + 1
    kept: list[dict] = []
    for r in chosen:
        line = f"- [{r['kind']}] {r['cue']}: {r['action']}"
        if used + len(line) + 1 > cap_c:
            continue
        lines.append(line)
        used += len(line) + 1
        kept.append(r)
    block = "\n".join(lines) if kept else ""
    ts = db.now()
    for r in kept:
        lib.execute(
            "INSERT INTO lesson_usage(ts, workspace, mode, lesson_id, scope, category) "
            "VALUES (?,?,?,?,?,?)",
            (ts, workspace_name, mode, r["id"], scope or "", category or ""))
    out: dict = {
        "mode": mode,
        "lesson_ids": [r["id"] for r in kept],
        "count": len(kept),
        "bytes": len(block.encode("utf-8")),
    }
    if mode == "inject" and block:
        out["text"] = boundary.wrap_untrusted(block, source="vouch-lessons", nonce=nonce)
    else:
        out["text"] = ""
    if mode == "shadow":
        out["shadow_candidates"] = len(kept)
    return out


def stats(lib: sqlite3.Connection) -> dict:
    out: dict = {"mode": get_mode(lib), "lessons": {}, "usage_by_mode": {}}
    for r in lib.execute("SELECT status, COUNT(*) AS c FROM lessons GROUP BY status").fetchall():
        out["lessons"][r["status"]] = r["c"]
    for r in lib.execute(
        "SELECT mode, COUNT(*) AS uses, COUNT(DISTINCT lesson_id) AS lessons "
        "FROM lesson_usage WHERE lesson_id > 0 GROUP BY mode").fetchall():
        out["usage_by_mode"][r["mode"]] = {"uses": r["uses"], "lessons": r["lessons"]}
    top = lib.execute(
        "SELECT l.id, l.kind, l.cue, COUNT(u.id) AS uses FROM lessons l "
        "JOIN lesson_usage u ON u.lesson_id = l.id "
        "GROUP BY l.id ORDER BY uses DESC, l.id LIMIT 10").fetchall()
    out["top_used"] = [dict(r) for r in top]
    out["evidence_rows"] = lib.execute(
        "SELECT COUNT(*) AS c FROM lesson_evidence WHERE active=1").fetchone()["c"]
    return out
