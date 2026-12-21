#!/usr/bin/env python3
"""End-to-end smoke of a BLANK install using only the public CLI + HTTP/MCP surface and synthetic data.

Runs entirely in a temp dir on a free loopback port with a scrubbed environment; touches nothing else.
Nothing is pre-seeded: every record is written through the API exactly as a client would. Prints one JSON
receipt and exits 0 on PASS, 1 on FAIL.

    python3 -I scripts/smoke_quickstart.py [--keep DIR]
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SERVER = str(Path(__file__).resolve().parent.parent / "singlestate" / "server.py")
ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"}
checks: list[dict] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    checks.append({"check": name, "ok": bool(ok), **({"detail": detail} if detail and not ok else {})})


def cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", SERVER, *args], capture_output=True, text=True, env=ENV, timeout=60)


def call(port: int, method: str, path: str, token: str | None = None, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Host": f"127.0.0.1:{port}", "Accept": "application/json", **(headers or {})}
    if token:
        h["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    if data:
        h["Content-Type"] = "application/json"
    conn.request(method, path, body=data, headers=h)
    r = conn.getresponse()
    raw = r.read()
    conn.close()
    return r.status, (json.loads(raw) if raw else None)


def tool(port: int, token: str, name: str, args: dict):
    s, b = call(port, "POST", "/mcp", token, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                              "params": {"name": name, "arguments": args}})
    return b["result"]["structuredContent"], b["result"]["isError"]


def wait_port(port: int) -> None:
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("server did not start")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", help="use (and keep) this directory instead of a temp dir")
    args = ap.parse_args()
    tmp = tempfile.TemporaryDirectory() if not args.keep else None
    root = Path(args.keep or tmp.name) / "install"
    started = time.monotonic()
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    proc = None

    def start():
        nonlocal proc
        proc = subprocess.Popen([sys.executable, "-I", SERVER, "serve", "--config", str(root / "config.json")],
                                env=ENV, stderr=subprocess.DEVNULL)
        wait_port(port)

    def stop():
        proc.terminate(); proc.wait(timeout=10)

    try:
        r = cli("init", "--dir", str(root), "--scope", "bakery-demo", "--port", str(port))
        check("init exit=0", r.returncode == 0, r.stderr)
        token = r.stdout.strip()
        r = cli("mint-token", "--config", str(root / "config.json"), "--runtime", "viewer", "--profile", "reader")
        viewer = r.stdout.strip()
        check("second scoped (reader) token minted", r.returncode == 0 and viewer.startswith("ss_"))
        start()

        check("no token -> 401", call(port, "GET", "/v1/health")[0] == 401)
        check("bad Host -> 421", call(port, "GET", "/v1/health", token, headers={"Host": "evil.test"})[0] == 421)
        st, health = call(port, "GET", "/v1/health", token)
        check("health 200 and ledger empty", st == 200 and health["database"]["event_count"] == 0)
        st, init = call(port, "POST", "/mcp", token, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                                       "params": {"protocolVersion": "2025-06-18"}})
        check("MCP initialize names singlestate", init["result"]["serverInfo"]["name"] == "singlestate")
        st, tl = call(port, "POST", "/mcp", token, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {t["name"] for t in tl["result"]["tools"]}
        check("agent token sees write+read tools", {"memory_log_event", "memory_search", "memory_correct_event"} <= names)
        st, tl = call(port, "POST", "/mcp", viewer, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        vnames = {t["name"] for t in tl["result"]["tools"]}
        check("reader token sees no write tools", "memory_log_event" not in vnames and "memory_search" in vnames)

        first, err = tool(port, token, "memory_log_event", {
            "project_scope": "bakery-demo", "event_type": "decision.sourdough",
            "summary": "Sourdough loaves are baked at 230C for 38 minutes",
            "correlation_id": "decision:sourdough-bake"})
        check("write accepted", not err and first["event"]["event_id"])
        head = first["event"]["event_id"]
        _, err = tool(port, token, "memory_log_event", {"project_scope": "not-registered", "event_type": "note.x", "summary": "x"})
        check("unregistered scope write denied", err)
        _, err = tool(port, viewer, "memory_log_event", {"project_scope": "bakery-demo", "event_type": "note.x", "summary": "x"})
        check("reader write denied", err)

        found, _ = tool(port, token, "memory_search", {"q": "sourdough bake temperature", "project_scope": "bakery-demo"})
        check("search finds the decision", found["count"] == 1 and found["match_mode"] in ("all_terms", "any_term"))
        miss, _ = tool(port, token, "memory_search", {"q": "zzzqqq", "project_scope": "bakery-demo"})
        check("honest empty search", miss["count"] == 0 and miss["match_mode"] == "none")

        fixed, err = tool(port, token, "memory_correct_event", {
            "event_id": head, "summary": "Sourdough loaves are baked at 220C for 40 minutes"})
        check("correction accepted", not err)
        stale, err = tool(port, token, "memory_correct_event", {"event_id": head, "summary": "stale writer"})
        check("stale correction -> 409 CONFLICT", err and stale["status"] == 409)
        cur, _ = tool(port, token, "memory_get_current_state", {"project_scope": "bakery-demo"})
        check("current state = corrected text only",
              [c["summary"] for c in cur["current"]] == ["Sourdough loaves are baked at 220C for 40 minutes"]
              and [c["state"] for c in cur["superseded"]] == ["SUPERSEDED"])

        stop()
        start()
        cur2, _ = tool(port, token, "memory_get_current_state", {"project_scope": "bakery-demo"})
        check("state persists across restart", cur2["current"] == cur["current"] and cur2["current_count"] == 1)

        r = cli("revoke", "--config", str(root / "config.json"), "--runtime", "viewer")
        stop(); start()
        check("revoked token rejected after restart", call(port, "GET", "/v1/health", viewer)[0] == 401)
        check("other token still valid", call(port, "GET", "/v1/health", token)[0] == 200)
        stop()
    except Exception as exc:  # noqa: BLE001
        check("unexpected exception", False, repr(exc))
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
    ok = all(c["ok"] for c in checks)
    print(json.dumps({"result": "PASS" if ok else "FAIL", "seconds": round(time.monotonic() - started, 2),
                      "checks": checks}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
