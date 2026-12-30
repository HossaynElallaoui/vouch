"""Read-only knowledge gateway for VulnMCP + target-agnostic technique cards.

Every external intel lookup goes through this policy layer:
  * tool allowlist (read-only VulnMCP tools; write actions like create_sighting
    are refused)
  * outbound query sanitization (program identifiers, URLs, IPs and local paths
    are stripped so target context never leaks to the external service)
  * target-agnostic global cache in the library DB keyed by (tool, params_digest)
  * workspace audit rows + ledger events for each lookup
  * MCP stdio transport (JSON-RPC 2.0), normalized results

Technique cards are versioned, human-approved knowledge artifacts (library DB,
status draft|active|retired) used to learn and reuse techniques across programs.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import secrets
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from vouch import db
from vouch.artifacts import canonical_json, sha256_hex

READ_ONLY_TOOLS = (
    "classify_severity",
    "classify_cwe",
    "classify_attack_techniques",
    "get_recent_vulnerabilities_by_cwe",
    "get_vulnerability",
    "search_vulnerabilities",
    "search_sightings",
    "search_comments",
    "search_bundles",
    "get_most_sighted_vulnerabilities",
    "list_kev_entries",
    "guess_cpes",
    "list_gna_entries",
    "get_gna_entry",
    "search_gna",
    "list_gcve_references",
    "search_cna_partners",
    "get_cna_partner",
)
WRITE_TOOLS = ("create_sighting",)

DEFAULT_TTL_SECONDS = 86400
DEFAULT_TIMEOUT_SECONDS = 45.0

_FORBIDDEN_KEY_TOKENS = {
    "program", "workspace", "target", "targets", "host", "hostname", "url", "urls",
    "evidence", "token", "secret", "cookie", "auth", "authorization", "password",
    "credential", "credentials", "path", "file", "files", "dir", "directory",
    "filename", "filepath",
}
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_WIN_USER_RE = re.compile(r"[A-Za-z]:\\Users\\[^\s\\\"']+", re.IGNORECASE)
_NIX_HOME_RE = re.compile(r"/(?:home|Users)/[^\s/\"']+")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_MAX_STR = 2000


class KnowledgeUnavailable(db.VouchError):
    """No VulnMCP command configured or the MCP server could not be reached."""


# ---- sanitization ---------------------------------------------------------

def _sanitize_value(value):
    if isinstance(value, dict):
        return {str(k): _sanitize_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_value(v) for v in value]
    if isinstance(value, str):
        out = _URL_RE.sub("[url]", value)
        out = _WIN_USER_RE.sub("[path]", out)
        out = _NIX_HOME_RE.sub("[path]", out)
        out = _IP_RE.sub("[ip]", out)
        out = _EMAIL_RE.sub("[email]", out)
        return out[:_MAX_STR]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:_MAX_STR]


def sanitize_params(params) -> tuple[dict, list[str]]:
    """Strip program-identifying keys and scrub identifiers from values."""
    if params is None:
        return {}, []
    if not isinstance(params, dict):
        raise db.VouchError("knowledge params must be an object")
    clean: dict = {}
    redacted: list[str] = []
    for key, value in params.items():
        k = str(key)
        tokens = [t for t in re.split(r"[^a-z0-9]+", k.lower()) if t]
        if any(t in _FORBIDDEN_KEY_TOKENS for t in tokens):
            redacted.append(k)
            continue
        clean[k] = _sanitize_value(value)
    return clean, sorted(redacted)


# ---- MCP stdio transport --------------------------------------------------

class _LineReader:
    def __init__(self, stream):
        self._q: queue.Queue = queue.Queue()
        self._t = threading.Thread(target=self._run, args=(stream,), daemon=True)
        self._t.start()

    def _run(self, stream) -> None:
        try:
            for line in iter(stream.readline, ""):
                self._q.put(line)
        except Exception:
            pass
        finally:
            self._q.put(None)

    def read(self, timeout: float) -> str:
        deadline = time.time() + timeout
        while True:
            remain = deadline - time.time()
            if remain <= 0:
                raise TimeoutError("timed out waiting for MCP response")
            line = self._q.get(timeout=remain)
            if line is None:
                raise EOFError("MCP server closed stdout")
            line = line.strip()
            if line:
                return line


def _read_response(reader: _LineReader, want_id: int, timeout: float) -> dict:
    deadline = time.time() + timeout
    while True:
        remain = deadline - time.time()
        if remain <= 0:
            raise TimeoutError(f"timed out waiting for MCP response id={want_id}")
        line = reader.read(remain)
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("id") == want_id:
            return obj


def _normalize_mcp_result(result) -> object:
    if not isinstance(result, dict):
        return result
    if result.get("isError"):
        texts = []
        for item in result.get("content") or []:
            if isinstance(item, dict) and item.get("type") == "text":
                texts.append(str(item.get("text") or ""))
        raise db.VouchError("VulnMCP tool error: " + (" ".join(texts).strip()[:500] or "unknown"))
    if result.get("structuredContent") not in (None, {}, []):
        return result["structuredContent"]
    content = result.get("content")
    if isinstance(content, list):
        parsed: list = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                text = str(item.get("text") or "")
                try:
                    parsed.append(json.loads(text))
                except json.JSONDecodeError:
                    parsed.append(text)
            elif isinstance(item, dict):
                parsed.append(item)
        if len(parsed) == 1:
            return parsed[0]
        return parsed
    return result


def call_mcp_stdio(command, tool: str, arguments: dict,
                   timeout: float = DEFAULT_TIMEOUT_SECONDS):
    """Call one VulnMCP tool over stdio JSON-RPC 2.0 (initialize + tools/call)."""
    if isinstance(command, str):
        cmd = command
        use_shell = True
    elif isinstance(command, (list, tuple)):
        cmd = [os.path.expanduser(str(x)) for x in command]
        use_shell = False
    else:
        raise KnowledgeUnavailable("VulnMCP command must be a string or list")
    errfile = tempfile.TemporaryFile()
    proc = None
    try:
        proc = subprocess.Popen(
            cmd, shell=use_shell, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=errfile, text=True, encoding="utf-8", errors="replace", bufsize=1)
    except OSError as exc:
        errfile.close()
        raise KnowledgeUnavailable(f"cannot start VulnMCP command: {exc}")

    reader = _LineReader(proc.stdout)

    def send(obj) -> None:
        assert proc.stdin is not None
        proc.stdin.write(json.dumps(obj) + "\n")
        proc.stdin.flush()

    def stderr_text() -> str:
        try:
            errfile.seek(0)
            raw = errfile.read(2000)
            return raw.decode("utf-8", errors="replace").strip() if isinstance(raw, bytes) else str(raw)
        except Exception:
            return ""

    try:
        send({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "vouch", "version": "0.1.0"},
            },
        })
        init = _read_response(reader, 1, timeout)
        if "error" in init:
            raise KnowledgeUnavailable(f"VulnMCP initialize failed: {init['error']}")
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        })
        resp = _read_response(reader, 2, timeout)
        if "error" in resp:
            raise db.VouchError(f"VulnMCP tool {tool} error: {resp['error']}")
        return _normalize_mcp_result(resp.get("result") or {})
    except (TimeoutError, EOFError) as exc:
        detail = stderr_text()
        raise KnowledgeUnavailable(
            f"VulnMCP transport error: {exc}" + (f" ({detail[:300]})" if detail else ""))
    finally:
        try:
            if proc is not None and proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        if proc is not None:
            try:
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
        try:
            errfile.close()
        except Exception:
            pass


# ---- gateway --------------------------------------------------------------

def resolve_command(command=None, profile: dict | None = None) -> str | list | None:
    if command:
        return command
    env = os.environ.get("VOUCH_VULNMCP_CMD")
    if env and env.strip():
        return env.strip()
    if profile and isinstance(profile.get("knowledge"), dict):
        cfg = profile["knowledge"].get("command")
        if cfg:
            return cfg
    return None


def _cache_key(tool: str, sanitized: dict) -> str:
    return sha256_hex(canonical_json({"tool": tool, "params": sanitized}).encode("utf-8"))


def gateway_call(tool: str, params: dict | None = None, *,
                 con=None, lib=None, command=None, profile: dict | None = None,
                 ttl_seconds: int | None = None,
                 timeout: float = DEFAULT_TIMEOUT_SECONDS) -> dict:
    """Policy-checked, sanitized, cached VulnMCP tool call."""
    tool = str(tool or "").strip()
    if tool in WRITE_TOOLS or tool not in READ_ONLY_TOOLS:
        raise db.GateError(
            f"knowledge tool {tool!r} is not in the read-only allowlist "
            f"(automated stages may only call read-only VulnMCP tools)")
    sanitized, redacted = sanitize_params(params or {})
    if ttl_seconds is None:
        env_ttl = os.environ.get("VOUCH_KNOWLEDGE_TTL")
        try:
            ttl = int(env_ttl) if env_ttl else DEFAULT_TTL_SECONDS
        except ValueError:
            ttl = DEFAULT_TTL_SECONDS
        if profile and isinstance(profile.get("knowledge"), dict):
            try:
                ttl = int(profile["knowledge"].get("ttl_seconds", ttl))
            except (TypeError, ValueError):
                pass
    else:
        ttl = int(ttl_seconds)
    ttl = max(1, ttl)
    key = _cache_key(tool, sanitized)
    own_lib = lib is None
    if own_lib:
        lib = db.connect_library()
    try:
        row = lib.execute(
            "SELECT * FROM knowledge_cache WHERE cache_key=?", (key,)).fetchone()
        now = db.now()
        if row is not None and row["expires_at"] > now:
            result = json.loads(row["result_json"] or "null")
            digest = row["digest"]
            cache_hit = True
        else:
            cmd = resolve_command(command, profile)
            if not cmd:
                raise KnowledgeUnavailable(
                    "VulnMCP not configured: set VOUCH_VULNMCP_CMD (e.g. the "
                    "`poetry run vulnmcp` command) or profile.knowledge.command")
            result = call_mcp_stdio(cmd, tool, sanitized, timeout=timeout)
            digest = "sha256:" + sha256_hex(canonical_json(result).encode("utf-8"))
            with lib:
                lib.execute(
                    "INSERT OR REPLACE INTO knowledge_cache(cache_key, tool, params_json, "
                    "result_json, digest, created_at, expires_at) VALUES (?,?,?,?,?,?,?)",
                    (key, tool, canonical_json(sanitized), canonical_json(result), digest,
                     now, now + ttl))
            cache_hit = False
    finally:
        if own_lib:
            lib.close()

    citations = collect_urls(result)
    if con is not None:
        with con:
            con.execute(
                "INSERT INTO knowledge_queries(ts, tool, params_json, cache_hit, result_digest, "
                "citations_json) VALUES (?,?,?,?,?,?)",
                (db.now(), tool, canonical_json(sanitized), 1 if cache_hit else 0, digest,
                 canonical_json(citations)))
            db.event(con, "knowledge.query",
                     f"tool={tool} cache_hit={int(cache_hit)} redacted={','.join(redacted) or '-'}")
    return {
        "ok": True,
        "tool": tool,
        "params": sanitized,
        "redacted_keys": redacted,
        "cache_hit": cache_hit,
        "digest": digest,
        "result": result,
        "citations": citations,
    }


def collect_urls(obj, limit: int = 20) -> list[str]:
    found: list[str] = []

    def walk(x):
        if len(found) >= limit:
            return
        if isinstance(x, str):
            if _URL_RE.search(x) and x not in found and len(x) < 500:
                found.append(x)
        elif isinstance(x, dict):
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(obj)
    return found


# ---- technique cards (library DB) ----------------------------------------

CARD_STATUSES = ("draft", "active", "retired")


def _card_dict(row) -> dict:
    return {
        "id": row["id"],
        "category": row["category"],
        "title": row["title"],
        "body": json.loads(row["body_json"] or "{}"),
        "status": row["status"],
        "sources": json.loads(row["sources_json"] or "[]"),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def add_card(lib, *, title: str, category: str = "*", body=None,
             sources=None, status: str = "draft") -> dict:
    title = str(title or "").strip()
    if not title:
        raise db.VouchError("technique card title is required")
    status = str(status or "draft").strip().lower()
    if status not in CARD_STATUSES:
        raise db.VouchError(f"card status must be one of {', '.join(CARD_STATUSES)}")
    if isinstance(body, str):
        body = {"notes": body}
    elif body is None:
        body = {}
    if not isinstance(body, dict):
        raise db.VouchError("card body must be an object or text")
    if sources is None:
        sources = []
    elif isinstance(sources, str):
        sources = [sources]
    if not isinstance(sources, list):
        raise db.VouchError("card sources must be a list")
    card_id = "card_" + secrets.token_hex(6)
    ts = db.now()
    lib.execute(
        "INSERT INTO technique_cards(id, category, title, body_json, status, sources_json, "
        "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
        (card_id, str(category or "*").strip() or "*", title, canonical_json(body),
         status, canonical_json(sources), ts, ts))
    lib.commit()
    row = lib.execute("SELECT * FROM technique_cards WHERE id=?", (card_id,)).fetchone()
    return _card_dict(row)


def list_cards(lib, *, status: str | None = None, category: str | None = None) -> list[dict]:
    sql = "SELECT * FROM technique_cards"
    where = []
    params: list = []
    if status:
        where.append("status=?")
        params.append(status)
    if category:
        where.append("(category=? OR category='*')")
        params.append(category)
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY created_at, rowid"
    return [_card_dict(r) for r in lib.execute(sql, params).fetchall()]


def get_card(lib, card_id: str) -> dict:
    row = lib.execute("SELECT * FROM technique_cards WHERE id=?", (str(card_id),)).fetchone()
    if row is None:
        raise db.VouchError(f"technique card not found: {card_id}")
    return _card_dict(row)


def set_card_status(lib, card_id: str, status: str) -> dict:
    status = str(status or "").strip().lower()
    if status not in CARD_STATUSES:
        raise db.VouchError(f"card status must be one of {', '.join(CARD_STATUSES)}")
    get_card(lib, card_id)
    lib.execute("UPDATE technique_cards SET status=?, updated_at=? WHERE id=?",
                (status, db.now(), str(card_id)))
    lib.commit()
    return get_card(lib, card_id)


def render_cards(lib, *, category: str | None = None, max_chars: int = 1800) -> str:
    cards = list_cards(lib, status="active", category=category)
    lines: list[str] = []
    for c in cards:
        notes = ""
        body = c.get("body") or {}
        if isinstance(body, dict):
            notes = str(body.get("notes") or body.get("summary") or "").strip()
        src = ""
        if c.get("sources"):
            src = f" [src: {c['sources'][0]}]" if isinstance(c["sources"][0], str) \
                else " [cited]"
        line = f"- [{c['category']}] {c['title']}" + (f": {notes}" if notes else "") + src
        lines.append(line)
    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[:max_chars - 1].rstrip() + "…"
    return text


def _extract_records(result) -> list:
    if isinstance(result, list):
        return result
    if isinstance(result, dict):
        if any(k in result for k in ("id", "cve", "vulnerability_id")):
            return [result]
        for key in ("vulnerabilities", "data", "results", "items", "records", "hits"):
            val = result.get(key)
            if isinstance(val, list):
                return val
            if isinstance(val, dict):
                return _extract_records(val)
    return []


def seed_cards_from_intel(lib, *, cwe: str, limit: int = 3, con=None,
                          command=None, profile: dict | None = None,
                          ttl_seconds: int | None = None) -> dict:
    """Draft technique cards from recent VulnMCP records for a CWE (human approves)."""
    cwe = str(cwe or "").strip()
    if not cwe:
        raise db.VouchError("--cwe is required (e.g. CWE-89)")
    limit = max(1, min(int(limit or 3), 20))
    res = gateway_call("search_vulnerabilities", {"cwe": cwe, "per_page": limit},
                       con=con, lib=lib, command=command, profile=profile,
                       ttl_seconds=ttl_seconds)
    records = _extract_records(res["result"])[:limit]
    existing = list_cards(lib)
    seen_ids = {str((c.get("body") or {}).get("record_id") or "") for c in existing
                if isinstance(c.get("body"), dict) and c.get("category") == cwe}
    created: list[dict] = []
    skipped = 0
    for rec in records:
        if isinstance(rec, dict):
            vid = str(rec.get("cve") or rec.get("id") or rec.get("vulnerability_id") or "").strip()
            title_txt = str(rec.get("title") or rec.get("summary") or
                            rec.get("description") or "").strip()
            urls = collect_urls(rec)
            sources = list(dict.fromkeys(urls))
            if rec.get("source"):
                sources.append(str(rec["source"]))
            sources = list(dict.fromkeys(sources))
            body = {
                "record_id": vid,
                "record": rec,
                "notes": ("draft from VulnMCP intel — distill the technique, "
                          "test ideas and caveats, then approve"),
            }
            title = f"{cwe} {vid}" + (f": {title_txt[:80]}" if title_txt else "")
        else:
            vid = ""
            sources = collect_urls(rec)
            body = {"record": rec, "notes": "draft from VulnMCP intel — review before use"}
            title = f"{cwe} intel note"
        dedupe_id = vid or sha256_hex(canonical_json(rec).encode("utf-8"))[:12]
        if vid and vid in seen_ids:
            skipped += 1
            continue
        card = add_card(lib, title=title, category=cwe, body={**body, "record_id": dedupe_id},
                        sources=sources, status="draft")
        created.append(card)
        seen_ids.add(dedupe_id)
    return {
        "ok": True,
        "cwe": cwe,
        "created": created,
        "skipped": skipped,
        "records": len(records),
        "cache_hit": res["cache_hit"],
        "params": res["params"],
    }
