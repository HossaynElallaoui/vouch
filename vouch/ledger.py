"""Dual ledger: asset graph + exploration nodes + evidence-bound findings.

Core invariant: a finding can only become `confirmed` or `fixed` when at least one
evidence binding has passed a deterministic check - the evidence file exists, its
SHA-256 was recorded, and the claimed quote appears verbatim (whitespace-normalized)
in the stored response, including gzip/deflate-encoded HTTP bodies.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import sqlite3
import zlib
from pathlib import Path

from vouch import db

FINDING_STATUSES = (
    "candidate", "confirmed", "false_positive", "duplicate",
    "ignored", "risk_accepted", "fixed",
)
PROOF_STATUSES = ("confirmed", "fixed")
RETEST_VERDICTS = ("reproduced", "fixed", "inconclusive")
ASSET_KINDS = ("domain", "subdomain", "ip", "service", "app", "endpoint")
NODE_KINDS = ("goal", "intent", "fact")
NODE_PREFIX = {"goal": "G", "intent": "I", "fact": "FA"}
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,60}$")
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _norm_text(s: str) -> str:
    return " ".join(str(s or "").split())


# ---- assets -------------------------------------------------------------

def _norm_asset(value: str, kind: str) -> str:
    v = str(value or "").strip()
    if kind in ("domain", "subdomain"):
        v = v.lower().rstrip(".")
    return v


def _infer_asset_kind(value: str) -> str:
    v = value.strip()
    if "://" in v:
        return "endpoint"
    if _IP_RE.match(v):
        return "ip"
    return "domain"


def add_asset(con: sqlite3.Connection, value: str, kind: str = "endpoint",
              in_scope: bool = True, note: str = "") -> dict:
    if kind not in ASSET_KINDS:
        raise db.VouchError(f"asset kind must be one of {', '.join(ASSET_KINDS)}")
    v = _norm_asset(value, kind)
    if not v:
        raise db.VouchError("asset value must not be empty")
    ts = db.now()
    row = con.execute("SELECT * FROM assets WHERE value=?", (v,)).fetchone()
    if row is None:
        cur = con.execute(
            "INSERT INTO assets(kind, value, in_scope, note, created_at, updated_at) VALUES (?,?,?,?,?,?)",
            (kind, v, 1 if in_scope else 0, note or "", ts, ts),
        )
        asset_id = cur.lastrowid
    else:
        asset_id = row["id"]
        con.execute(
            "UPDATE assets SET kind=?, in_scope=?, note=CASE WHEN ?='' THEN note ELSE ? END, updated_at=? WHERE id=?",
            (kind, 1 if in_scope else 0, note or "", note or "", ts, asset_id),
        )
    con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                (ts, "agent", "asset.add", f"{kind}:{v}"))
    return dict(con.execute("SELECT * FROM assets WHERE id=?", (asset_id,)).fetchone())


def import_assets(con: sqlite3.Connection, lines: list[str], kind: str = "endpoint",
                  in_scope: bool = True) -> dict:
    added = 0
    skipped = 0
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            add_asset(con, line, kind=kind, in_scope=in_scope)
            added += 1
        except db.VouchError:
            skipped += 1
    return {"processed": added, "skipped": skipped}


def resolve_asset(con: sqlite3.Connection, ref: str | None) -> int | None:
    if not ref:
        return None
    raw = str(ref).strip()
    if not raw:
        return None
    if raw.isdigit():
        row = con.execute("SELECT id FROM assets WHERE id=?", (int(raw),)).fetchone()
        if row:
            return int(row["id"])
    row = con.execute("SELECT id FROM assets WHERE value=?", (raw,)).fetchone()
    if row is None:
        row = con.execute("SELECT id FROM assets WHERE lower(value)=lower(?)", (raw,)).fetchone()
    if row:
        return int(row["id"])
    # convenience: auto-register an unknown asset value
    kind = _infer_asset_kind(raw)
    return int(add_asset(con, raw, kind=kind)["id"])


def anchor(con: sqlite3.Connection, target_kind: str, target_id: str, asset_id: int) -> None:
    con.execute(
        "INSERT OR IGNORE INTO anchors(target_kind, target_id, asset_id, created_at) VALUES (?,?,?,?)",
        (target_kind, target_id, asset_id, db.now()),
    )


def list_assets(con: sqlite3.Connection, status: str | None = None) -> list[dict]:
    cov = coverage(con)
    tested = cov["tested_ids"]
    rows = [dict(r) for r in con.execute("SELECT * FROM assets ORDER BY id").fetchall()]
    for r in rows:
        r["tested"] = r["id"] in tested
    if status == "tested":
        rows = [r for r in rows if r["tested"]]
    elif status == "untested":
        rows = [r for r in rows if not r["tested"] and r["in_scope"]]
    return rows


# ---- exploration nodes --------------------------------------------------

def add_node(con: sqlite3.Connection, kind: str, title: str, body: str = "",
             status: str = "open", origin: str = "agent", confidence: str = "",
             asset: str | None = None) -> dict:
    kind = (kind or "").lower()
    if kind not in NODE_KINDS:
        raise db.VouchError(f"node kind must be one of {', '.join(NODE_KINDS)}")
    if not str(title or "").strip():
        raise db.VouchError("node title must not be empty")
    prefix = NODE_PREFIX[kind]
    n = con.execute("SELECT COUNT(*) AS c FROM nodes WHERE kind=?", (kind,)).fetchone()["c"] + 1
    node_id = f"{prefix}{n}"
    while con.execute("SELECT 1 FROM nodes WHERE id=?", (node_id,)).fetchone():
        n += 1
        node_id = f"{prefix}{n}"
    ts = db.now()
    con.execute(
        "INSERT INTO nodes(id, kind, title, body, status, origin, confidence, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (node_id, kind, title.strip(), body or "", status or "open", origin or "agent",
         confidence or "", ts, ts),
    )
    asset_id = resolve_asset(con, asset)
    if asset_id is not None:
        anchor(con, "node", node_id, asset_id)
    con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                (ts, origin or "agent", f"node.add.{kind}", f"{node_id}: {title[:200]}"))
    return dict(con.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone())


def list_nodes(con: sqlite3.Connection, kind: str | None = None) -> list[dict]:
    if kind:
        rows = con.execute("SELECT * FROM nodes WHERE kind=? ORDER BY created_at", (kind,)).fetchall()
    else:
        rows = con.execute("SELECT * FROM nodes ORDER BY created_at").fetchall()
    return [dict(r) for r in rows]


# ---- findings -----------------------------------------------------------

def _check_id(finding_id: str) -> str:
    fid = str(finding_id or "").strip()
    if not _ID_RE.match(fid) or ".." in fid:
        raise db.VouchError(
            "finding id must match [A-Za-z0-9][A-Za-z0-9._-]{0,60} (no path separators)")
    return fid


def get_finding(con: sqlite3.Connection, finding_id: str) -> sqlite3.Row:
    row = con.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    if row is None:
        raise db.VouchError(f"finding not found: {finding_id}")
    return row


def add_finding(con: sqlite3.Connection, finding_id: str, *, vuln_class: str = "",
                summary: str = "", title: str = "", impact: str = "",
                target: str = "", severity: str = "", asset: str | None = None) -> dict:
    fid = _check_id(finding_id)
    if con.execute("SELECT 1 FROM findings WHERE id=?", (fid,)).fetchone():
        raise db.VouchError(f"finding already exists: {fid} (use `finding update` or `finding status`)")
    ts = db.now()
    asset_id = resolve_asset(con, asset or target or None)
    con.execute(
        "INSERT INTO findings(id, asset_id, vuln_class, title, summary, impact, target, severity, status, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (fid, asset_id, vuln_class or "", title or "", summary or "", impact or "",
         target or (asset if asset and "://" in asset else ""), severity or "", "candidate", ts, ts),
    )
    if asset_id is not None:
        anchor(con, "finding", fid, asset_id)
    con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                (ts, "agent", "finding.add", f"{fid}: {vuln_class} {summary[:160]}"))
    return dict(get_finding(con, fid))


def update_finding(con: sqlite3.Connection, finding_id: str, **fields) -> dict:
    get_finding(con, finding_id)
    allowed = ("vuln_class", "title", "summary", "impact", "target", "severity", "asset")
    sets: list[str] = []
    vals: list = []
    if fields.get("asset"):
        asset_id = resolve_asset(con, fields["asset"])
        if asset_id is not None:
            anchor(con, "finding", finding_id, asset_id)
            sets.append("asset_id=?")
            vals.append(asset_id)
    for key in allowed[:-1]:
        if fields.get(key) is not None:
            sets.append(f"{key}=?")
            vals.append(fields[key])
    if sets:
        sets.append("updated_at=?")
        vals.append(db.now())
        vals.append(finding_id)
        con.execute(f"UPDATE findings SET {', '.join(sets)} WHERE id=?", vals)
        con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                    (db.now(), "agent", "finding.update", f"{finding_id}: {', '.join(sets)}"))
    return dict(get_finding(con, finding_id))


# ---- evidence decoding + binding ---------------------------------------

def _try_decode_compressed(data: bytes) -> str | None:
    if not data:
        return None
    if data[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(data).decode("utf-8", errors="replace")
        except Exception:
            pass
    for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
        try:
            return zlib.decompress(data, wbits).decode("utf-8", errors="replace")
        except Exception:
            continue
    return None


def decode_evidence_bytes(raw: bytes) -> str:
    """All plausible text views of an evidence file joined together.

    Covers plain text, gzip/deflate-compressed whole files, and raw HTTP
    responses whose body is gzip/deflate encoded (Content-Encoding header).
    """
    views: list[str] = []

    def add(text: str | None) -> None:
        if text and text not in views:
            views.append(text)

    add(raw.decode("utf-8", errors="replace"))
    add(_try_decode_compressed(raw))
    for sep in (b"\r\n\r\n", b"\n\n"):
        if sep in raw:
            head, body = raw.split(sep, 1)
            low = head.lower()
            if b"content-encoding" in low or body[:2] == b"\x1f\x8b":
                add(_try_decode_compressed(body))
            if b"transfer-encoding: chunked" in low:
                # de-chunk a simple chunked body
                try:
                    out = bytearray()
                    pos = 0
                    while pos < len(body):
                        nl = body.find(b"\r\n", pos)
                        if nl < 0:
                            break
                        size = int(body[pos:nl].split(b";", 1)[0].strip() or b"0", 16)
                        if size == 0:
                            break
                        chunk = body[nl + 2: nl + 2 + size]
                        out.extend(chunk)
                        pos = nl + 2 + size + 2
                    add(_try_decode_compressed(bytes(out)) or bytes(out).decode("utf-8", errors="replace"))
                except Exception:
                    pass
    return "\n\n".join(views)


def resolve_evidence_file(workspace: Path, file: str) -> Path:
    p = Path(str(file)).expanduser()
    if not p.is_absolute():
        p = Path(workspace) / p
    p = p.resolve()
    if not p.is_file():
        raise db.VouchError(f"evidence file not found: {file}")
    return p


def bind_evidence(con: sqlite3.Connection, workspace: Path, finding_id: str, *,
                  file: str, quote: str, source: str = "file",
                  request_id: str = "", note: str = "") -> dict:
    get_finding(con, finding_id)
    if not str(quote or "").strip():
        raise db.VouchError("--quote must not be empty (verbatim evidence substring required)")
    path = resolve_evidence_file(workspace, file)
    raw = path.read_bytes()
    sha = _sha256(raw)
    text = decode_evidence_bytes(raw)
    nq = _norm_text(quote)
    found = bool(nq) and nq in _norm_text(text)
    try:
        rel = path.relative_to(Path(workspace).resolve()).as_posix()
    except ValueError:
        rel = str(path)
    ts = db.now()
    reason = "" if found else "quote not found in evidence file (checked raw + decompressed views)"
    cur = con.execute(
        "INSERT INTO evidence(finding_id, file, stored_path, sha256, quote, verified, reason, source, request_id, note, created_at, verified_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (finding_id, rel, str(path), sha, quote, 1 if found else 0, reason, source or "file",
         request_id or "", note or "", ts, ts if found else None),
    )
    eid = cur.lastrowid
    con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                (ts, "agent", "evidence.bind",
                 f"{finding_id} evidence#{eid} file={rel} verified={int(found)} sha256={sha[:16]}"))
    row = dict(con.execute("SELECT * FROM evidence WHERE id=?", (eid,)).fetchone())
    row["ok"] = found
    return row


def proof_strength(con: sqlite3.Connection, finding_id: str) -> tuple[str, int, int]:
    rows = con.execute("SELECT verified FROM evidence WHERE finding_id=?", (finding_id,)).fetchall()
    total = len(rows)
    verified = sum(1 for r in rows if r["verified"])
    if total == 0:
        return "none", 0, 0
    return ("verified" if verified > 0 else "unverified"), verified, total


def verify_finding(con: sqlite3.Connection, workspace: Path, finding_id: str) -> dict:
    """Re-check every evidence binding of a finding against disk."""
    finding = get_finding(con, finding_id)
    rows = [dict(r) for r in con.execute(
        "SELECT * FROM evidence WHERE finding_id=? ORDER BY id", (finding_id,)).fetchall()]
    issues: list[str] = []
    out_rows: list[dict] = []
    ts = db.now()
    any_verified = False
    for row in rows:
        stored = row.get("stored_path") or ""
        candidates = [Path(stored)] if stored else []
        p = Path(row["file"])
        if not p.is_absolute():
            p = Path(workspace) / p
        candidates.append(p)
        target = next((c for c in candidates if c.is_file()), None)
        verified = 0
        reason = ""
        sha = ""
        if target is None:
            reason = "evidence file missing"
            issues.append(f"evidence#{row['id']}: file missing ({row['file']})")
        else:
            raw = target.read_bytes()
            sha = _sha256(raw)
            if row.get("sha256") and sha != row["sha256"]:
                reason = "evidence file changed since binding (sha256 mismatch)"
                issues.append(f"evidence#{row['id']}: sha256 mismatch")
            else:
                text = decode_evidence_bytes(raw)
                if _norm_text(row["quote"]) and _norm_text(row["quote"]) in _norm_text(text):
                    verified = 1
                else:
                    reason = "quote not found in evidence file"
                    issues.append(f"evidence#{row['id']}: quote no longer present")
        if verified:
            any_verified = True
        # Never overwrite a recorded hash on mismatch: the bound digest is the
        # baseline, so a changed file stays flagged until the original returns.
        con.execute(
            "UPDATE evidence SET verified=?, reason=?, verified_at=?, "
            "sha256=CASE WHEN sha256='' THEN ? ELSE sha256 END WHERE id=?",
            (verified, reason, ts if verified else None, sha, row["id"]),
        )
        row.update({"verified": verified, "reason": reason, "sha256": row.get("sha256") or sha})
        out_rows.append(row)
    strength = "none" if not rows else ("verified" if any_verified else "unverified")
    con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                (ts, "agent", "evidence.verify", f"{finding_id} strength={strength} issues={len(issues)}"))
    return {
        "finding_id": finding_id,
        "status": finding["status"],
        "proof_strength": strength,
        "verified_count": sum(1 for r in out_rows if r["verified"]),
        "total": len(out_rows),
        "ok": any_verified,
        "issues": issues,
        "evidence": out_rows,
    }


def verify_all_findings(con: sqlite3.Connection, workspace: Path, *,
                        log_event: bool = True) -> dict:
    """Re-verify every finding's evidence bindings against disk in one pass.

    Returns per-finding ok/verified_count/issues; `ok` is True only when every
    finding that has evidence still has at least one verified binding.
    Set `log_event=False` for read-side callers (digest builds) to avoid
    flooding the event trace.
    """
    ids = [r["finding_id"] for r in con.execute(
        "SELECT DISTINCT finding_id FROM evidence ORDER BY finding_id").fetchall()]
    results = []
    for fid in ids:
        res = verify_finding(con, workspace, fid)
        results.append({
            "finding_id": fid,
            "status": res["status"],
            "ok": res["ok"],
            "verified_count": res["verified_count"],
            "total": res["total"],
            "issues": res["issues"],
        })
    ok = bool(results) and all(r["ok"] for r in results)
    if log_event:
        con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                    (db.now(), "agent", "evidence.verify_all",
                     f"findings={len(results)} ok={int(ok)} "
                     f"issues={sum(len(r['issues']) for r in results)}"))
    return {"ok": ok, "findings": len(results), "results": results}


def set_finding_status(con: sqlite3.Connection, workspace: Path, finding_id: str,
                       status: str) -> dict:
    status = (status or "").strip().lower()
    if status not in FINDING_STATUSES:
        raise db.VouchError(f"status must be one of {', '.join(FINDING_STATUSES)}")
    get_finding(con, finding_id)
    if status in PROOF_STATUSES:
        check = verify_finding(con, workspace, finding_id)
        if not check["ok"]:
            raise db.GateError(
                f"cannot mark {finding_id} '{status}' without at least one verified evidence quote "
                f"(proof_strength={check['proof_strength']}). Bind evidence first: "
                f"vouch finding bind {finding_id} --workspace <ws> --file <path> --quote \"<verbatim substring>\"")
    ts = db.now()
    con.execute("UPDATE findings SET status=?, updated_at=? WHERE id=?", (status, ts, finding_id))
    con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                (ts, "agent", "finding.status", f"{finding_id} -> {status}"))
    return dict(get_finding(con, finding_id))


def add_retest(con: sqlite3.Connection, workspace: Path, finding_id: str, verdict: str,
               note: str = "") -> dict:
    verdict = (verdict or "").strip().lower()
    if verdict not in RETEST_VERDICTS:
        raise db.VouchError(f"verdict must be one of {', '.join(RETEST_VERDICTS)}")
    finding = get_finding(con, finding_id)
    promotes = verdict == "fixed" or (verdict == "reproduced" and finding["status"] == "fixed")
    if promotes:
        check = verify_finding(con, workspace, finding_id)
        if not check["ok"]:
            target = "fixed" if verdict == "fixed" else "confirmed"
            raise db.GateError(
                f"cannot record retest verdict '{verdict}' that moves {finding_id} to "
                f"'{target}' without a verified evidence quote (proof_strength="
                f"{check['proof_strength']}). Re-bind the live evidence first.")
    ts = db.now()
    cur = con.execute(
        "INSERT INTO retests(finding_id, verdict, note, created_at) VALUES (?,?,?,?)",
        (finding_id, verdict, note or "", ts),
    )
    rid = cur.lastrowid
    if verdict == "fixed":
        con.execute("UPDATE findings SET status='fixed', updated_at=? WHERE id=?", (ts, finding_id))
    elif verdict == "reproduced" and finding["status"] == "fixed":
        con.execute("UPDATE findings SET status='confirmed', updated_at=? WHERE id=?", (ts, finding_id))
    con.execute("INSERT INTO events(ts, actor, action, detail) VALUES (?,?,?,?)",
                (ts, "agent", "finding.retest", f"{finding_id} retest#{rid}: {verdict}"))
    row = dict(con.execute("SELECT * FROM retests WHERE id=?", (rid,)).fetchone())
    row["finding_status"] = get_finding(con, finding_id)["status"]
    return row


def list_findings(con: sqlite3.Connection, status: str | None = None) -> list[dict]:
    if status:
        rows = con.execute("SELECT * FROM findings WHERE status=? ORDER BY updated_at DESC", (status,)).fetchall()
    else:
        rows = con.execute("SELECT * FROM findings ORDER BY updated_at DESC").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        strength, vc, total = proof_strength(con, d["id"])
        d["proof_strength"] = strength
        d["verified_quotes"] = vc
        d["evidence_count"] = total
        out.append(d)
    return out


def finding_detail(con: sqlite3.Connection, finding_id: str) -> dict:
    f = dict(get_finding(con, finding_id))
    strength, vc, total = proof_strength(con, finding_id)
    f["proof_strength"] = strength
    f["verified_quotes"] = vc
    f["evidence_count"] = total
    f["evidence"] = [dict(r) for r in con.execute(
        "SELECT * FROM evidence WHERE finding_id=? ORDER BY id", (finding_id,)).fetchall()]
    f["retests"] = [dict(r) for r in con.execute(
        "SELECT * FROM retests WHERE finding_id=? ORDER BY id", (finding_id,)).fetchall()]
    return f


# ---- graph overview + coverage -----------------------------------------

def _tested_asset_ids(con: sqlite3.Connection) -> set[int]:
    rows = con.execute(
        """
        SELECT DISTINCT asset_id FROM anchors WHERE target_kind='finding'
        UNION
        SELECT a.asset_id FROM anchors a JOIN nodes n ON n.id = a.target_id
         WHERE a.target_kind='node'
           AND (n.kind='fact' OR (n.kind='intent' AND lower(n.status) IN ('done','completed','tested','closed')))
        """
    ).fetchall()
    return {int(r["asset_id"]) for r in rows}


def coverage(con: sqlite3.Connection) -> dict:
    tested_ids = _tested_asset_ids(con)
    in_scope = [dict(r) for r in con.execute("SELECT * FROM assets WHERE in_scope=1 ORDER BY id").fetchall()]
    out_scope = con.execute("SELECT COUNT(*) AS c FROM assets WHERE in_scope=0").fetchone()["c"]
    tested = [a for a in in_scope if a["id"] in tested_ids]
    untested = [a for a in in_scope if a["id"] not in tested_ids]
    total = len(in_scope)
    pct = round((len(tested) / total * 100.0), 1) if total else 0.0
    return {
        "in_scope_total": total,
        "tested": len(tested),
        "untested": len(untested),
        "coverage_pct": pct,
        "out_of_scope_assets": out_scope,
        "tested_ids": tested_ids,
        "tested_assets": [a["value"] for a in tested],
        "untested_assets": [a["value"] for a in untested],
    }


def graph_overview(con: sqlite3.Connection) -> dict:
    nodes = {r["kind"]: r["c"] for r in con.execute(
        "SELECT kind, COUNT(*) AS c FROM nodes GROUP BY kind").fetchall()}
    findings = {r["status"]: r["c"] for r in con.execute(
        "SELECT status, COUNT(*) AS c FROM findings GROUP BY status").fetchall()}
    cov = coverage(con)
    cov.pop("tested_ids", None)
    return {
        "assets_in_scope": cov["in_scope_total"],
        "assets_tested": cov["tested"],
        "assets_untested": cov["untested"],
        "coverage_pct": cov["coverage_pct"],
        "nodes": nodes,
        "findings_by_status": findings,
        "evidence_rows": con.execute("SELECT COUNT(*) AS c FROM evidence").fetchone()["c"],
        "verified_evidence_rows": con.execute(
            "SELECT COUNT(*) AS c FROM evidence WHERE verified=1").fetchone()["c"],
        "retests": con.execute("SELECT COUNT(*) AS c FROM retests").fetchone()["c"],
    }


def list_events(con: sqlite3.Connection, limit: int = 50) -> list[dict]:
    rows = con.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in reversed(rows)]
