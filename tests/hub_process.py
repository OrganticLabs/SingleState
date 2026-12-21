"""Test harness: run ``server.py serve`` as a real daemon subprocess with throwaway state.

Shared by the failure-suite tests so the scenarios exercise the exact process an operator would run (separate interpreter, real
sockets, real SIGKILL), never an in-process server thread. Touches no live service or state.

Standard library only.
"""

from __future__ import annotations

import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "singlestate"))

from auth import mint_token  # noqa: E402

# Synthetic runtimes shared by the whole suite (two share the "assistant" identity with different permissions).
TEST_ROLES: dict[str, dict[str, str]] = {
    "gateway-a": {"agent_id": "assistant", "runtime_id": "assistant-gateway", "profile": "gateway"},
    "remote-a": {"agent_id": "assistant", "runtime_id": "assistant-remote", "profile": "agent-no-export"},
    "agent-a": {"agent_id": "agent-a", "runtime_id": "agent-a-rt", "profile": "agent"},
    "agent-b": {"agent_id": "agent-b", "runtime_id": "agent-b-rt", "profile": "agent"},
    "agent-c": {"agent_id": "agent-c", "runtime_id": "agent-c-rt", "profile": "agent"},
}
RUNTIMES = tuple(TEST_ROLES)
TEST_SCOPES = ["ops", "research", "company", "team", "project-alpha"]


def mint_test_tokens(tokens_file: str | os.PathLike[str]) -> dict[str, str]:
    Path(tokens_file).write_text(json.dumps({"scope_registry": TEST_SCOPES, "runtimes": {}}))
    os.chmod(tokens_file, 0o600)
    return {r: mint_token(tokens_file, r, **spec) for r, spec in TEST_ROLES.items()}
SOUL_TEXT = "---\nagent_id: assistant\nversion: 1\n---\n# Assistant\n\n## Identity\nSynthetic fixture agent.\n"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def synthetic_event(**overrides: Any) -> dict[str, Any]:
    key = overrides.pop("key", None) or uuid.uuid4().hex
    ev = {
        "occurred_at": "2026-10-29T14:02:00Z",
        "capture_mode": "agent_explicit",
        "channel": "chat",
        "event_type": "calendar.scheduled",
        "importance": "operational",
        "epistemic_status": "VERIFIED_CURRENT",
        "execution_status": "verified_complete",
        "project_scope": "project-alpha",
        "summary": "Meeting with Dana scheduled Friday 2pm",
        "source_system": "gcal",
        "source_ref": f"gcal:evt_{key[:12]}",
        "correlation_id": f"cal:evt_{key[:12]}",
        "idempotency_key": f"suite:{key}",
    }
    ev.update(overrides)
    return ev


class HubProcess:
    """One hub daemon subprocess plus its private state directory."""

    def __init__(self, state_dir: str | os.PathLike[str] | None = None, extra_config: dict[str, Any] | None = None,
                 env: dict[str, str] | None = None, log_requests: bool = False):
        self._owned_tmp = None
        if state_dir is None:
            self._owned_tmp = tempfile.TemporaryDirectory(prefix="ss_test_")
            state_dir = self._owned_tmp.name
        self.dir = Path(state_dir)
        (self.dir / "souls").mkdir(exist_ok=True)
        (self.dir / "souls" / "ASSISTANT_SOUL.md").write_text(SOUL_TEXT, encoding="utf-8")
        (self.dir / "POLICY.md").write_text("# Policy (fixture)\n", encoding="utf-8")
        (self.dir / "approver_directory.json").write_text(json.dumps({"principals": {"approver": {
            "aliases": ["Example Approver", "Approver"],
            "identities": {"tracker": ["900001"], "messenger": ["00000000-0000-4000-8000-00000000a001"]}}}}))
        self.port = free_port()
        self.cfg: dict[str, Any] = {
            "host": "127.0.0.1", "port": self.port,
            "db_path": str(self.dir / "singlestate.db"),
            "tokens_file": str(self.dir / "tokens.json"),
            "approver_directory": str(self.dir / "approver_directory.json"),
            "policy_path": str(self.dir / "POLICY.md"),
            "souls_dir": str(self.dir / "souls"),
            "backup_receipt_path": str(self.dir / "backup_receipt.json"),
            "security_log_path": str(self.dir / "security_events.jsonl"),
            "log_requests": log_requests,
            **(extra_config or {}),
        }
        self.cfg_path = self.dir / "config.json"
        self.cfg_path.write_text(json.dumps(self.cfg, indent=2))
        self.tokens = mint_test_tokens(self.cfg["tokens_file"])
        self.env = {**os.environ, **(env or {})}
        self.stderr_path = self.dir / "hub_stderr.log"
        self.proc: subprocess.Popen | None = None

    # ------------------------------------------------------------ lifecycle

    def start(self, timeout: float = 30.0) -> "HubProcess":
        stderr = self.stderr_path.open("ab")
        self.proc = subprocess.Popen([sys.executable, str(HERE.parent / "singlestate" / "server.py"), "serve", "--config", str(self.cfg_path)],
                                     stdout=subprocess.DEVNULL, stderr=stderr, env=self.env)
        stderr.close()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"hub exited with {self.proc.returncode}: {self.stderr_path.read_text()[-2000:]}")
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.1).close()
                return self
            except OSError:
                time.sleep(0.05)
        self.kill()
        tail = self.stderr_path.read_text(errors="replace")[-2000:] if self.stderr_path.exists() else ""
        raise RuntimeError(f"hub did not start listening within {timeout}s (port={self.port}): {tail}")

    @property
    def pid(self) -> int:
        assert self.proc is not None
        return self.proc.pid

    def kill9(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait(10)

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.kill9()

    kill = kill9

    def close(self) -> None:
        self.stop()
        if self._owned_tmp is not None:
            self._owned_tmp.cleanup()

    def __enter__(self) -> "HubProcess":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------- requests

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def req(self, method: str, path: str, runtime: str | None = None, body: Any = None,
            headers: dict[str, str] | None = None, token: str | None = None,
            timeout: float = 15.0) -> tuple[int, Any]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        h = {"Host": f"127.0.0.1:{self.port}"}
        if runtime:
            h["Authorization"] = f"Bearer {self.tokens[runtime]}"
        if token is not None:
            h["Authorization"] = token
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        try:
            conn.request(method, path, body=data, headers=h)
            resp = conn.getresponse()
            raw = resp.read()
        finally:
            conn.close()
        return resp.status, (json.loads(raw) if raw else None)

    def post(self, runtime: str = "agent-a", timeout: float = 15.0, **fields: Any) -> tuple[int, Any]:
        return self.req("POST", "/v1/events", runtime, synthetic_event(**fields), timeout=timeout)

    def mcp(self, runtime: str, method: str, params: Any = None, msg_id: int = 1) -> tuple[int, Any]:
        msg = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            msg["params"] = params
        return self.req("POST", "/mcp", runtime, msg, {"Accept": "application/json, text/event-stream"})

    def security_log(self) -> list[dict[str, Any]]:
        p = Path(self.cfg["security_log_path"])
        return [json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []
