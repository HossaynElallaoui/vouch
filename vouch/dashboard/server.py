"""Local HTTP server for the vouch dashboard (stdlib only)."""

from __future__ import annotations

import json
import mimetypes
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from vouch import hostinfo
from vouch.dashboard import data, runner

STATIC = Path(__file__).resolve().parent / "static"
VERSION = "0.1.0"
_MODELS_CACHE: dict = {"ts": 0.0, "items": []}
_AGENTS_CACHE: dict = {"ts": 0.0, "items": []}
_CACHE_TTL = 300


def health_payload() -> dict:
    """Health facts: roots, CLI, python and the host platform the tools run on."""
    legacy = ""
    try:
        if data.LEGACY_ROOT.resolve() != data.SECURITY_ROOT.resolve():
            legacy = str(data.LEGACY_ROOT)
    except OSError:
        pass
    return {
        "ok": True, "version": VERSION,
        "opencode_cli": runner.discover_cli(),
        "security_root": str(data.SECURITY_ROOT),
        "programs_root": str(data.SECURITY_ROOT),
        "legacy_root": legacy,
        "vouch_root": str(data.VOUCH_ROOT),
        "python": sys.version.split()[0],
        "host": hostinfo.host_info(),
    }


def _open_browser(url: str) -> None:
    """Open the dashboard URL in the local GUI browser (webbrowser/xdg-open)."""
    try:
        if webbrowser.open(url):
            return
    except Exception:
        pass
    if os.name != "nt":
        for opener in ("xdg-open", "gio", "open"):
            if not shutil.which(opener):
                continue
            try:
                subprocess.Popen(
                    [opener, url], stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, start_new_session=True)
                return
            except OSError:
                continue


def _models() -> list[str]:
    if time.time() - _MODELS_CACHE["ts"] < _CACHE_TTL and _MODELS_CACHE["items"]:
        return _MODELS_CACHE["items"]
    cli = runner.discover_cli()
    items: list[str] = []
    if cli:
        try:
            p = subprocess.run([cli, "models"], capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=25)
            for line in p.stdout.splitlines():
                line = line.strip()
                if line and "/" in line and " " not in line:
                    items.append(line)
        except Exception:
            pass
    if not items:
        items = ["opencode/deepseek-v4.1-flash-free", "opencode/big-pickle"]
    _MODELS_CACHE.update(ts=time.time(), items=items)
    return items


def _agents() -> list[dict]:
    if time.time() - _AGENTS_CACHE["ts"] < _CACHE_TTL and _AGENTS_CACHE["items"]:
        return _AGENTS_CACHE["items"]
    out: list[dict] = [
        {"name": "security-lead", "description": "Engagement lead: plans and dispatches workers",
         "mode": "primary"},
        {"name": "security-helper", "description": "Hands-on security specialist", "mode": "subagent"},
        {"name": "build", "description": "Default coding agent", "mode": "primary"},
    ]
    d = Path.home() / ".config" / "opencode" / "agents"
    if d.is_dir():
        for p in d.glob("*.md"):
            try:
                text = p.read_text(encoding="utf-8", errors="replace")[:1200]
            except OSError:
                continue
            m = re.search(r"^description:\s*(.+)$", text, re.MULTILINE)
            mode = re.search(r"^mode:\s*(\w+)", text, re.MULTILINE)
            name = p.stem
            if not any(a["name"] == name for a in out):
                out.append({"name": name, "description": (m.group(1).strip() if m else ""),
                            "mode": mode.group(1) if mode else ""})
    out.sort(key=lambda a: (a["name"] != "security-lead", a["name"]))
    _AGENTS_CACHE.update(ts=time.time(), items=out)
    return out


class Handler(BaseHTTPRequestHandler):
    server_version = f"vouch-dashboard/{VERSION}"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quieter console
        if args and str(args[0]).startswith(("4", "5")):
            sys.stderr.write("[dashboard] " + fmt % args + "\n")

    # -- helpers ---------------------------------------------------------
    def _json(self, obj, status: int = 200) -> None:
        raw = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _error(self, message: str, status: int = 400) -> None:
        self._json({"error": message}, status)

    def _query(self) -> dict:
        return {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            raise data.ApiError("invalid JSON body")
        if not isinstance(obj, dict):
            raise data.ApiError("JSON body must be an object")
        return obj

    def _static(self, name: str) -> None:
        if name in ("", "/"):
            name = "index.html"
        p = (STATIC / name.lstrip("/")).resolve()
        try:
            p.relative_to(STATIC)
        except ValueError:
            self._error("not found", 404)
            return
        if not p.is_file():
            self._error("not found", 404)
            return
        raw = p.read_bytes()
        ctype = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text/")
                                                  or ctype.endswith("javascript") else ""))
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(raw)

    # -- routes ----------------------------------------------------------
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path == "/" or path == "/index.html":
                return self._static("index.html")
            if path.startswith("/static/"):
                return self._static(path[len("/static/"):])
            if path == "/favicon.ico":
                return self._static("favicon.svg")
            if path == "/api/health":
                return self._json(health_payload())
            if path == "/api/mcp":
                q = self._query()
                ws = q.get("workspace") or None
                force = str(q.get("refresh", "")).lower() in ("1", "true", "yes")
                return self._json(runner.list_mcp(ws, force=force))
            if path == "/api/workspaces":
                return self._json({"workspaces": data.list_workspaces()})
            if path == "/api/summary":
                ws = data.resolve_workspace(self._query().get("workspace"))
                return self._json(data.full_summary(ws))
            if path == "/api/pipeline":
                ws = data.resolve_workspace(self._query().get("workspace"))
                return self._json(data.pipeline_payload(ws))
            if path == "/api/knowledge":
                ws = data.resolve_workspace(self._query().get("workspace"))
                return self._json(data.knowledge_payload(ws))
            if path == "/api/reports":
                ws = data.resolve_workspace(self._query().get("workspace"))
                return self._json(data.reports_payload(ws))
            if path == "/api/file":
                q = self._query()
                ws = data.resolve_workspace(q.get("workspace"))
                return self._json(data.read_file(ws, q.get("path", ""), q.get("quote")))
            if path == "/api/raw":
                q = self._query()
                ws = data.resolve_workspace(q.get("workspace"))
                raw, ctype = data.raw_file(ws, q.get("path", ""))
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)
                return
            if path == "/api/models":
                return self._json({"models": _models()})
            if path == "/api/agents":
                return self._json({"agents": _agents()})
            if path == "/api/runs":
                ws = data.resolve_workspace(self._query().get("workspace"))
                return self._json({"runs": runner.list_runs(ws)})
            m = re.match(r"^/api/run/([A-Za-z0-9_.-]+)$", path)
            if m:
                rid = m.group(1)
                try:
                    return self._json({"run": runner.get_run(rid).snapshot(), "live": True})
                except KeyError:
                    ws = data.resolve_workspace(self._query().get("workspace"))
                    meta = runner.disk_run(ws, rid)
                    if meta is None:
                        return self._error("run not found", 404)
                    return self._json({"run": meta, "live": False})
            m = re.match(r"^/api/run/([A-Za-z0-9_.-]+)/workers$", path)
            if m:
                rid = m.group(1)
                q = self._query()
                try:
                    run = runner.get_run(rid)
                    workers = run.refresh_workers()
                    return self._json({"workers": workers, "live": True,
                                       "workers_active": sum(1 for w in workers if w.get("status") not in runner.TERMINAL_WORKER)})
                except KeyError:
                    ws = data.resolve_workspace(q.get("workspace"))
                    meta = runner.refresh_disk_workers(ws, rid)
                    if meta is None:
                        return self._error("run not found", 404)
                    return self._json({"workers": meta.get("workers") or [], "live": False,
                                       "workers_active": meta.get("workers_active", 0)})
            m = re.match(r"^/api/run/([A-Za-z0-9_.-]+)/events$", path)
            if m:
                rid = m.group(1)
                q = self._query()
                limit = int(q.get("limit") or 800)
                try:
                    evs = runner.get_run(rid).events[-limit:]
                except KeyError:
                    ws = data.resolve_workspace(q.get("workspace"))
                    evs = runner.disk_events(ws, rid, limit)
                return self._json({"events": evs})
            m = re.match(r"^/api/run/([A-Za-z0-9_.-]+)/stream$", path)
            if m:
                rid = m.group(1)
                after = int(self._query().get("after") or 0)
                try:
                    run = runner.get_run(rid)
                except KeyError:
                    return self._json({"error": "run not found in memory; load events instead"},
                                      404)
                return self._stream(run, after)
            return self._error("not found", 404)
        except data.ApiError as exc:
            return self._error(str(exc), 400)
        except (BrokenPipeError, ConnectionError):
            return
        except Exception as exc:
            traceback.print_exc()
            try:
                return self._error(f"internal error: {exc}", 500)
            except OSError:
                return

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            body = self._body()
            if path == "/api/run/start":
                ws = data.resolve_workspace(body.get("workspace"))
                run = runner.start_run(ws, body)
                return self._json({"run": run.snapshot()})
            m = re.match(r"^/api/run/([A-Za-z0-9_.-]+)/stop$", path)
            if m:
                try:
                    return self._json({"run": runner.stop_run(m.group(1))})
                except KeyError:
                    return self._error("run is not active on this dashboard instance", 404)
            m = re.match(r"^/api/run/([A-Za-z0-9_.-]+)/instruct$", path)
            if m:
                try:
                    res = runner.instruct_run(
                        m.group(1), body.get("text", ""),
                        delivery=body.get("delivery", "steer"),
                        target=body.get("target", "lead"))
                    return self._json(res)
                except KeyError:
                    return self._error("run is not active on this dashboard instance", 404)
                except ValueError as exc:
                    return self._error(str(exc), 400)
            m = re.match(r"^/api/run/([A-Za-z0-9_.-]+)/wrapup$", path)
            if m:
                try:
                    return self._json(runner.wrapup_run(m.group(1)))
                except KeyError:
                    return self._error("run is not active on this dashboard instance", 404)
                except ValueError as exc:
                    return self._error(str(exc), 400)
            m = re.match(r"^/api/run/([A-Za-z0-9_.-]+)/compact$", path)
            if m:
                try:
                    return self._json(runner.compact_run(
                        m.group(1), target=body.get("target", "lead")))
                except KeyError:
                    return self._error("run is not active on this dashboard instance", 404)
                except ValueError as exc:
                    return self._error(str(exc), 400)
            m = re.match(r"^/api/run/([A-Za-z0-9_.-]+)/checkpoint$", path)
            if m:
                try:
                    ws_arg = None
                    if body.get("workspace"):
                        ws_arg = data.resolve_workspace(body.get("workspace"))
                    return self._json(runner.checkpoint_run(
                        m.group(1), note=body.get("note", ""), workspace=ws_arg))
                except KeyError:
                    return self._error("run not found on this dashboard instance or workspace", 404)
                except ValueError as exc:
                    return self._error(str(exc), 400)
            m = re.match(r"^/api/run/([A-Za-z0-9_.-]+)/fresh$", path)
            if m:
                try:
                    ws_arg = None
                    if body.get("workspace"):
                        ws_arg = data.resolve_workspace(body.get("workspace"))
                    return self._json(runner.fresh_run(
                        m.group(1), cfg=body, workspace=ws_arg))
                except KeyError:
                    return self._error("run not found on this dashboard instance or workspace", 404)
                except ValueError as exc:
                    return self._error(str(exc), 400)
            if path == "/api/mcp/action":
                try:
                    res = runner.mcp_action(body.get("server", ""), body.get("action", ""))
                    return self._json(res)
                except ValueError as exc:
                    return self._error(str(exc), 400)
            if path == "/api/tool":
                ws = data.resolve_workspace(body.get("workspace"))
                res = data.tool_action(ws, body.get("tool", ""), body.get("args") or {})
                return self._json(res)
            if path == "/api/report/draft":
                ws = data.resolve_workspace(body.get("workspace"))
                return self._json(data.draft_report(ws))
            if path == "/api/report/save":
                ws = data.resolve_workspace(body.get("workspace"))
                return self._json(data.save_report(ws, body.get("filename", ""),
                                                   body.get("markdown", "")))
            if path == "/api/workspace/create":
                name = str(body.get("name") or "").strip()
                if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,59}$", name):
                    raise data.ApiError("name must be 1-60 chars: letters, digits, dot, dash, underscore")
                scope = body.get("scope") if body.get("scope") in ("engagement", "site") else "engagement"
                if os.name == "nt" and shutil.which("powershell"):
                    script = Path.home() / ".config" / "opencode" / "security" / "new-engagement.ps1"
                    if not script.is_file():
                        raise data.ApiError(f"engagement script not found: {script}")
                    p = subprocess.run(
                        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                         "-File", str(script), "-Name", name, "-Scope", scope,
                         "-Root", str(data.SECURITY_ROOT)],
                        capture_output=True, text=True, encoding="utf-8", errors="replace",
                        timeout=90)
                    if p.returncode != 0:
                        raise data.ApiError((p.stderr or p.stdout or "create failed").strip()[:500])
                    ws = data.SECURITY_ROOT / name
                    return self._json({"workspace": data.workspace_summary(ws),
                                       "output": (p.stdout or "").strip()})
                # Kali/Linux: scaffold the program natively (no PowerShell here).
                ws, output = _create_workspace_native(name, scope)
                return self._json({"workspace": data.workspace_summary(ws),
                                   "output": output})
            return self._error("not found", 404)
        except data.ApiError as exc:
            return self._error(str(exc), 400)
        except ValueError as exc:
            return self._error(str(exc), 400)
        except (BrokenPipeError, ConnectionError):
            return
        except Exception as exc:
            traceback.print_exc()
            try:
                return self._error(f"internal error: {exc}", 500)
            except OSError:
                return

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Allow", "GET, POST, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    # -- SSE -------------------------------------------------------------
    def _stream(self, run, after: int) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        last = max(0, after)
        try:
            while True:
                with run.cond:
                    while len(run.events) <= last and not run.finished:
                        run.cond.wait(timeout=5)
                    events = run.events[last:]
                    finished = run.finished
                if events:
                    for ev in events:
                        chunk = f"id: {ev['seq']}\ndata: {json.dumps(ev, ensure_ascii=False)}\n\n"
                        self.wfile.write(chunk.encode("utf-8"))
                    self.wfile.flush()
                    last = events[-1]["seq"]
                elif not finished:
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                if finished and not events:
                    payload = json.dumps(run.snapshot(), ensure_ascii=False, default=str)
                    self.wfile.write(f"event: end\ndata: {payload}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    break
        except (BrokenPipeError, ConnectionError, OSError):
            return


def _create_workspace_native(name: str, scope: str) -> tuple[Path, str]:
    """Scaffold a program on POSIX (Kali/Linux) where new-engagement.ps1 cannot run.

    Copies the programs-folder `_template` when present ({{NAME}}/{{DATE}}
    substitution, scope-site.md swap), otherwise creates a minimal layout.
    """
    ws = data.SECURITY_ROOT / name
    if ws.exists():
        raise data.ApiError(f"program already exists: {ws}")
    template = data.SECURITY_ROOT / "_template"
    if not template.is_dir():
        template = data.LEGACY_ROOT / "_template"
    ws.mkdir(parents=True)
    if template.is_dir():
        shutil.copytree(template, ws, dirs_exist_ok=True)
        if scope == "site" and (ws / "scope-site.md").is_file():
            shutil.copyfile(ws / "scope-site.md", ws / "scope.md")
        if (ws / "scope-site.md").is_file():
            try:
                (ws / "scope-site.md").unlink()
            except OSError:
                pass
        date = time.strftime("%Y-%m-%d")
        for f in ws.rglob("*"):
            if not f.is_file():
                continue
            try:
                text = f.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            if "{{NAME}}" in text or "{{DATE}}" in text:
                try:
                    f.write_text(text.replace("{{NAME}}", name).replace("{{DATE}}", date),
                                 encoding="utf-8")
                except OSError:
                    pass
    else:
        (ws / "scope.md").write_text(
            f"# {name}\n\nIn scope:\n\n<!-- TODO: record authorized in-scope "
            "hosts/URLs here before running the pipeline. -->\n", encoding="utf-8")
        for sub in ("findings", "reports", "notes", "evidence"):
            (ws / sub).mkdir(exist_ok=True)
    r = data.run_vouch(ws, ["init"], timeout=60)
    if not r.get("ok"):
        raise data.ApiError(f"vouch init failed for {name}: "
                            f"{str(r.get('stderr') or r.get('code'))[:300]}")
    return ws, f"Created program natively: {ws}\nInitialized vouch ledger: {ws / '.vouch'}"


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True) -> int:
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    url = f"http://{host}:{port}/"
    hi = hostinfo.host_info()
    print(f"vouch dashboard {VERSION}")
    print(f"  url:        {url}")
    print(f"  host:       {hi['distro'] or hi['system']} "
          f"({hi['system']} {hi['release']}, python {hi['python']}, local)")
    print(f"  programs:   {data.SECURITY_ROOT}")
    print(f"  opencode:   {runner.discover_cli() or 'NOT FOUND (set OPENCODE_CLI)'}")
    print("  stop:       Ctrl+C")
    if open_browser:
        # Browsers reject 0.0.0.0 in some setups; open loopback instead.
        open_host = "127.0.0.1" if host in ("0.0.0.0", "::", "[::]") else host
        browser_url = f"http://{open_host}:{port}/"
        threading.Timer(0.8, lambda: _open_browser(browser_url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down...")
    finally:
        httpd.server_close()
    return 0
