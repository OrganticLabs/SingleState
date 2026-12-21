"""Blank-install bootstrap, bind policy, credential lifecycle and no-path-leak controls (real subprocesses)."""

from __future__ import annotations

import http.client
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVER = str(HERE.parent / "singlestate" / "server.py")
CLEAN_ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"}


def run(*args, env=None, cwd=None):
    return subprocess.run([sys.executable, "-I", SERVER, *args], capture_output=True, text=True,
                          env=env if env is not None else CLEAN_ENV, cwd=cwd, timeout=60)


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http_json(port, method, path, token=None, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Host": f"127.0.0.1:{port}", **(headers or {})}
    if token:
        h["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    conn.request(method, path, body=data, headers=h)
    r = conn.getresponse()
    raw = r.read()
    conn.close()
    return r.status, (json.loads(raw) if raw else None)


def mcp_call(port, token, name, args):
    status, body = http_json(port, "POST", "/mcp", token, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                           "params": {"name": name, "arguments": args}},
                             {"Accept": "application/json"})
    assert status == 200, body
    return body["result"]


class BlankInstallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "install"
        self.proc = None

    def tearDown(self):
        if self.proc:
            self.proc.terminate()
            self.proc.wait(timeout=10)
            self.proc.stderr.close()

    def init(self, *extra):
        r = run("init", "--dir", str(self.root), *extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def serve(self, port, env=None):
        if self.proc:
            self.proc.stderr.close()
        cfg = json.loads((self.root / "config.json").read_text())
        cfg["port"] = port
        (self.root / "config.json").write_text(json.dumps(cfg))
        self.proc = subprocess.Popen([sys.executable, "-I", SERVER, "serve", "--config", str(self.root / "config.json")],
                                     env=env or CLEAN_ENV, stderr=subprocess.PIPE, text=True)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.1)
        self.fail("server did not start: " + (self.proc.stderr.read() if self.proc.poll() else ""))

    def test_init_creates_private_state_and_hash_only_token(self):
        token = self.init()
        self.assertTrue(token.startswith("ss_"))
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
        tokens_file = self.root / "state" / "tokens.json"
        self.assertEqual(stat.S_IMODE(tokens_file.stat().st_mode), 0o600)
        self.assertNotIn(token, tokens_file.read_text())
        data = json.loads(tokens_file.read_text())
        self.assertEqual(data["scope_registry"], ["shared"])
        self.assertEqual(list(data["runtimes"]), ["agent-a"])
        self.assertNotIn("events:attribute_other_actor", data["runtimes"]["agent-a"]["permissions"])
        # ledger is empty: nothing hand-seeded
        import sqlite3
        db = sqlite3.connect(self.root / "data" / "singlestate.db")
        self.assertEqual(db.execute("select count(*) from events").fetchone()[0], 0)
        db.close()

    def test_init_refuses_to_overwrite(self):
        self.init()
        r = run("init", "--dir", str(self.root))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("refusing to overwrite", r.stderr)

    def test_fresh_install_serves_scoped_token_and_persists_across_restart(self):
        token = self.init("--scope", "demo")
        port = free_port()
        self.serve(port)
        self.assertEqual(http_json(port, "GET", "/v1/health")[0], 401)
        status, health = http_json(port, "GET", "/v1/health", token)
        self.assertEqual(status, 200)
        self.assertEqual(health["database"]["event_count"], 0)
        ev = {"summary": "Pricing: Pro plan is $29/mo", "event_type": "decision.pricing", "project_scope": "demo"}
        result = mcp_call(port, token, "memory_log_event", ev)
        self.assertFalse(result["isError"], result)
        result = mcp_call(port, token, "memory_log_event", {**ev, "project_scope": "other"})
        self.assertTrue(result["isError"])
        self.assertEqual(result["structuredContent"]["status"], 403)
        self.proc.terminate()
        self.proc.wait(timeout=10)
        self.serve(port)
        status, body = http_json(port, "GET", "/v1/current-state?project_scope=demo", token)
        self.assertEqual(status, 200)
        self.assertEqual([c["summary"] for c in body["current"]], ["Pricing: Pro plan is $29/mo"])

    def test_responses_never_echo_server_paths(self):
        token = self.init()
        port = free_port()
        self.serve(port)
        _, health = http_json(port, "GET", "/v1/health", token)
        self.assertNotIn(self.tmp.name, json.dumps(health))
        _, packet = http_json(port, "GET", "/v1/startup-packet", token)
        self.assertNotIn(self.tmp.name, json.dumps(packet))
        _, soul = http_json(port, "GET", "/v1/souls/agent-a", token)
        self.assertNotIn(self.tmp.name, json.dumps(soul))

    def test_identity_headers_are_rejected_on_v1_and_mcp(self):
        token = self.init()
        port = free_port()
        self.serve(port)
        for path, method, body in (("/v1/health", "GET", None), ("/mcp", "POST", {"jsonrpc": "2.0", "id": 1, "method": "ping"})):
            for hdr in ("X-Actor-Id", "X-Forwarded-User", "X-SingleState-Principal"):
                status, resp = http_json(port, method, path, token, body, {hdr: "someone-else"})
                self.assertEqual((status, resp["error"]["code"]), (400, "INVALID_HEADER"), (path, hdr))

    def test_revoke_takes_effect_on_restart(self):
        token = self.init()
        r = run("mint-token", "--config", str(self.root / "config.json"), "--runtime", "agent-b", "--profile", "reader")
        self.assertEqual(r.returncode, 0, r.stderr)
        reader = r.stdout.strip()
        port = free_port()
        self.serve(port)
        self.assertEqual(http_json(port, "GET", "/v1/health", reader)[0], 200)
        # least privilege: the reader profile cannot write
        result = mcp_call(port, reader, "memory_log_event",
                          {"summary": "x", "event_type": "note.x", "project_scope": "shared"})
        self.assertTrue(result["isError"])
        self.assertEqual(result["structuredContent"]["status"], 403)
        self.proc.terminate()
        self.proc.wait(timeout=10)
        r = run("revoke", "--config", str(self.root / "config.json"), "--runtime", "agent-b")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.serve(port)
        self.assertEqual(http_json(port, "GET", "/v1/health", reader)[0], 401)
        self.assertEqual(http_json(port, "GET", "/v1/health", token)[0], 200)

    def test_server_refuses_to_start_with_group_readable_tokens(self):
        self.init()
        os.chmod(self.root / "state" / "tokens.json", 0o640)
        r = run("serve", "--config", str(self.root / "config.json"))
        self.assertNotEqual(r.returncode, 0)

    def test_non_loopback_bind_fails_closed_without_opt_in_and_host_allowlist(self):
        self.init()
        cfg_path = self.root / "config.json"
        cfg = json.loads(cfg_path.read_text())
        for extra in ({}, {"allow_non_loopback": True}, {"allowed_hosts": ["x.example"]}):
            cfg_path.write_text(json.dumps({**cfg, "host": "0.0.0.0", **extra}))
            r = run("serve", "--config", str(cfg_path))
            self.assertNotEqual(r.returncode, 0, extra)
            self.assertIn("refusing to bind", r.stderr)

    def test_env_only_configuration_without_config_file(self):
        self.init()
        env = {**CLEAN_ENV, "SINGLESTATE_DATA_DIR": str(self.root / "data"), "SINGLESTATE_STATE_DIR": str(self.root / "state"),
               "SINGLESTATE_SOULS_DIR": str(self.root / "souls")}
        r = run("mint-token", "--runtime", "agent-c", env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run("mint-token", "--runtime", "agent-c", env=CLEAN_ENV, cwd=self.tmp.name)
        self.assertNotEqual(r.returncode, 0)  # no config and no env: fail closed

    def test_new_token_stores_nothing_and_matches_hash(self):
        r = run("new-token", cwd=self.tmp.name)
        lines = dict(l.split(": ", 1) if ": " in l else l.split(":  ", 1) for l in r.stdout.strip().splitlines())
        import hashlib
        tok = lines["token"].strip()
        self.assertEqual(hashlib.sha256(tok.encode()).hexdigest(), lines["sha256"].strip())
        self.assertEqual(os.listdir(self.tmp.name), [])


ENTRY = str(HERE.parent / "deploy" / "container_entrypoint.py")


class ContainerEntrypointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        self.env = {**CLEAN_ENV, "SINGLESTATE_DATA_DIR": str(d / "data"), "SINGLESTATE_STATE_DIR": str(d / "state"),
                    "SINGLESTATE_SOULS_DIR": str(d / "souls"), "SINGLESTATE_ALLOWED_HOSTS": "svc.example.test",
                    "SINGLESTATE_HOST": "127.0.0.1", "SINGLESTATE_PORT": str(free_port())}
        self.proc = None

    def tearDown(self):
        if self.proc:
            self.proc.terminate()
            self.proc.wait(timeout=10)
            self.proc.stderr.close()

    def test_fails_closed_without_hosts_or_credentials(self):
        for drop, text in (("SINGLESTATE_ALLOWED_HOSTS", "SINGLESTATE_ALLOWED_HOSTS is required"),
                           (None, "no valid SINGLESTATE_BOOTSTRAP_TOKEN_SHA256")):
            env = {k: v for k, v in self.env.items() if k != drop}
            r = subprocess.run([sys.executable, "-I", ENTRY], capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn(text, r.stderr)
        env = {**self.env, "SINGLESTATE_BOOTSTRAP_TOKEN_SHA256": "nothex"}
        r = subprocess.run([sys.executable, "-I", ENTRY], capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(r.returncode, 2)
        self.assertFalse((Path(self.tmp.name) / "state" / "tokens.json").exists())

    def test_boots_from_hash_only_and_enforces_public_host_allowlist(self):
        gen = run("new-token", cwd=self.tmp.name)
        fields = dict(line.split(":", 1) for line in gen.stdout.strip().splitlines())
        token, digest = fields["token"].strip(), fields["sha256"].strip()
        env = {**self.env, "SINGLESTATE_BOOTSTRAP_TOKEN_SHA256": digest}
        port = int(env["SINGLESTATE_PORT"])
        self.proc = subprocess.Popen([sys.executable, "-I", ENTRY], env=env, stderr=subprocess.PIPE, text=True)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        status, _ = http_json(port, "GET", "/v1/health", token, headers={"Host": "svc.example.test"})
        self.assertEqual(status, 200)
        status, _ = http_json(port, "GET", "/v1/health", token, headers={"Host": "evil.example.test"})
        self.assertEqual(status, 421)
        self.assertNotIn(token, (Path(self.tmp.name) / "state" / "tokens.json").read_text())


if __name__ == "__main__":
    unittest.main()
