#!/usr/bin/env python3
"""Blinded actual-client smoke: Claude Code <-> Codex CLI against a throwaway local SingleState.

Everything is synthetic and local: a fresh install on a loopback port (never 8770), fresh client sessions with an
isolated config/home per session, random nonces generated per run, nothing pre-seeded. The two clients really
call the MCP tools; this script only starts/stops the server, launches the clients, and audits the ledger.

Two outcomes are reported separately:
  * LEDGER outcome  - deterministic checks on the SQLite ledger / REST (what was actually stored, by whom, with which
                      statuses, supersession chain, scope isolation, no unverified promotion).
  * MODEL outcome   - whether the blind reader session answered the questions correctly (JSON graded by exact nonce).

Needs the `claude` and `codex` CLIs, already authenticated for the invoking user. Their credential file is copied
into a 0700 temp config dir for each session and removed afterwards. Nothing leaves the machine except each client's
own normal model traffic.

    python3 -I scripts/client_smoke.py --out DIR [--port 18780] [--trials 3] [--ttl 40]

Exit 0 only if every LEDGER check and every MODEL check passes.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import random
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER = str(ROOT / "singlestate" / "server.py")
CLIENTS = ("claude", "codex")
TOKEN_RE = re.compile(r"ss_[A-Za-z0-9_\-]{8,}")
ANTHROPIC_KEY_RE = re.compile(r"sk-ant-[A-Za-z0-9_\-]{10,}")
STOP_ERROR_RE = re.compile(
    r"(429|rate[ _-]?limit|hit your limit|credit balance|insufficient|out_of_credits|quota|billing|"
    r"authentication_error|invalid x-api-key|error_max_budget|max_budget|overloaded)",
    re.IGNORECASE,
)


class BudgetOrQuotaStop(RuntimeError):
    """Raised immediately when cumulative budget cap or provider quota/credit limit is hit."""
WORDS_A = ["amber", "basalt", "cobalt", "dune", "ember", "fjord", "garnet", "harbor", "indigo", "juniper", "kelp",
           "lumen", "mesa", "nectar", "onyx", "pumice", "quartz", "russet", "saffron", "tundra", "umber", "velvet"]
WORDS_B = ["falcon", "lantern", "otter", "pylon", "quill", "reef", "sparrow", "thistle", "vortex", "willow", "yarrow",
           "zephyr", "anvil", "bramble", "cinder", "drift", "ferry", "gable", "heron", "ivy", "kestrel", "marlin"]

results: list[dict] = []


def record(layer: str, trial: str, name: str, ok: bool, detail: str = "") -> bool:
    results.append({"layer": layer, "trial": trial, "check": name, "ok": bool(ok), **({"detail": detail} if detail and not ok else {})})
    print(f"  [{'PASS' if ok else 'FAIL'}] {layer}/{trial}: {name}" + (f"  ({detail})" if detail and not ok else ""), flush=True)
    return bool(ok)


def redact(text: str) -> str:
    return ANTHROPIC_KEY_RE.sub("sk-ant-<redacted>", TOKEN_RE.sub("ss_<redacted>", text))


def probe_anthropic_api_scope(api_key: str) -> dict[str, str]:
    """Zero-token GET /v1/models check to verify key validity and capture org/workspace provenance."""
    req = urllib.request.Request(
        "https://api.anthropic.com/v1/models",
        headers={"x-api-key": api_key, "anthropic-version": "2023-06-01"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status != 200:
                raise SystemExit(f"Anthropic API preflight /v1/models failed with HTTP {resp.status}")
            return {
                "org_id": resp.headers.get("anthropic-organization-id", "unknown"),
                "workspace_id": resp.headers.get("anthropic-workspace-id", "unknown"),
            }
    except urllib.error.HTTPError as e:
        raise SystemExit(f"Anthropic API preflight /v1/models failed: HTTP {e.code}")
    except urllib.error.URLError as e:
        raise SystemExit(f"Anthropic API preflight /v1/models unreachable: {e.reason}")


def rnd(rng: random.Random) -> str:
    return f"{rng.choice(WORDS_A)}-{rng.choice(WORDS_B)}-{rng.randint(100, 999)}"


# ------------------------------------------------------------------------------------------------- server

class Hub:
    def __init__(self, out: Path, port: int, ttl: int, scopes: list[str]):
        self.out, self.port, self.ttl, self.proc = out, port, ttl, None
        self.dir = out / "ss"
        self.cfg = self.dir / "config.json"
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"}
        self.tokens: dict[str, str] = {}
        r = self.cli("init", "--dir", str(self.dir), "--scope", scopes[0], "--runtime", "agent-claude", "--profile", "agent",
                     "--port", str(port))
        self.tokens["agent-claude"] = r.stdout.strip().splitlines()[-1].strip()
        tf = self.dir / "state" / "tokens.json"
        data = json.loads(tf.read_text())
        data["scope_registry"] = sorted(set(data["scope_registry"]) | set(scopes))
        tf.write_text(json.dumps(data, indent=2))
        os.chmod(tf, 0o600)
        cfg = json.loads(self.cfg.read_text())
        cfg["freshness"]["default_ttl_seconds"] = ttl
        self.cfg.write_text(json.dumps(cfg, indent=2))
        for rt, extra in (("agent-codex", []), ("agent-audit", ["--profile", "reader"]),
                          ("agent-other", ["--read-scope", "other-scope", "--write-scope", "other-scope"]),
                          ("agent-revoked", [])):
            r = self.cli("mint-token", "--config", str(self.cfg), "--runtime", rt, *extra)
            self.tokens[rt] = r.stdout.strip().splitlines()[-1].strip()
        self.ledger = self.dir / "data" / "singlestate.db"

    def cli(self, *args: str) -> subprocess.CompletedProcess:
        r = subprocess.run([sys.executable, "-I", SERVER, *args], capture_output=True, text=True, env=self.env, timeout=60)
        if r.returncode != 0:
            raise SystemExit(f"server CLI failed: {args[0]}: {redact(r.stderr)}")
        return r

    def start(self) -> None:
        log = open(self.out / "server.log", "ab")
        self.proc = subprocess.Popen([sys.executable, "-I", SERVER, "serve", "--config", str(self.cfg)], stdout=log,
                                     stderr=log, env=self.env)
        for _ in range(80):
            try:
                if self.http("GET", "/v1/health", self.tokens["agent-audit"])[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(0.1)
        raise SystemExit("server did not become healthy")

    def kill(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(10)

    def restart(self) -> None:
        self.kill()
        self.start()

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.kill()

    def http(self, method: str, path: str, token: str | None, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        h = {"Host": f"127.0.0.1:{self.port}", "Accept": "application/json"}
        if token:
            h["Authorization"] = f"Bearer {token}"
        data = json.dumps(body).encode() if body is not None else None
        if data:
            h["Content-Type"] = "application/json"
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        raw = r.read()
        c.close()
        try:
            return r.status, json.loads(raw) if raw else None
        except ValueError:
            return r.status, raw.decode(errors="replace")

    def events(self, scope: str) -> list[dict]:
        con = sqlite3.connect(f"file:{self.ledger}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        rows = [dict(r) for r in con.execute(
            "SELECT e.*, (SELECT group_concat(parent_event_id) FROM event_supersessions s WHERE s.child_event_id=e.event_id) "
            "AS parents FROM events e WHERE project_scope=? ORDER BY recorded_at", (scope,))]
        con.close()
        return rows


# ------------------------------------------------------------------------------------------------- clients

class Clients:
    """Launches real `claude` / `codex` sessions, each with a brand-new isolated config dir and working dir."""

    def __init__(
        self,
        out: Path,
        port: int,
        model_opts: dict[str, list[str]],
        claude_auth: str = "oauth",
        anthropic_api_key: str | None = None,
        claude_max_budget_usd: float = 0.0,
        claude_cumulative_cap_usd: float = 0.0,
    ):
        self.out, self.port, self.n, self.model_opts = out, port, 0, model_opts
        self.claude_auth = claude_auth
        self._anthropic_api_key = anthropic_api_key
        self.claude_max_budget_usd = claude_max_budget_usd
        self.claude_cumulative_cap_usd = claude_cumulative_cap_usd
        self.claude_cost_usd = 0.0
        self.claude_sessions: list[dict] = []
        self.secrets = out / "_secrets"
        self.secrets.mkdir(mode=0o700)
        self.traces = out / "traces"
        self.traces.mkdir()

    def cleanup(self) -> None:
        shutil.rmtree(self.secrets, ignore_errors=True)

    def run(self, client: str, label: str, prompt: str, token: str | None) -> dict:
        if client == "claude" and self.claude_auth == "api-key":
            if self.claude_cumulative_cap_usd > 0 and self.claude_cost_usd >= self.claude_cumulative_cap_usd:
                raise BudgetOrQuotaStop(
                    f"cumulative_cap_reached_before_session: ${self.claude_cost_usd:.4f} >= ${self.claude_cumulative_cap_usd:.2f}"
                )
        self.n += 1
        sid = f"{self.n:03d}-{client}-{label}"
        home = self.secrets / sid
        work = home / "work"
        work.mkdir(parents=True, mode=0o700)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "LANG": "C.UTF-8"}
        url = f"http://127.0.0.1:{self.port}/mcp"
        t0 = time.time()
        if client == "claude":
            cfgdir = home / "claude"
            cfgdir.mkdir(mode=0o700)
            env["CLAUDE_CONFIG_DIR"] = str(cfgdir)
            if self.claude_auth == "api-key":
                if not self._anthropic_api_key:
                    raise BudgetOrQuotaStop("missing_anthropic_api_key")
                env["ANTHROPIC_API_KEY"] = self._anthropic_api_key
            else:
                shutil.copy(Path.home() / ".claude" / ".credentials.json", cfgdir / ".credentials.json")
                os.chmod(cfgdir / ".credentials.json", 0o600)
            servers = {"singlestate": {"type": "http", "url": url, "headers": {"Authorization": f"Bearer {token}"}}} if token else {}
            mcp = home / "mcp.json"
            mcp.write_text(json.dumps({"mcpServers": servers}))
            cmd = ["claude", "-p", prompt, "--mcp-config", str(mcp), "--strict-mcp-config", "--no-session-persistence",
                   "--output-format", "stream-json", "--verbose", "--setting-sources", "", "--disable-slash-commands",
                   *self.model_opts["claude"]]
            if self.claude_auth == "api-key":
                cmd.append("--bare")
                if self.claude_max_budget_usd > 0:
                    cmd += ["--max-budget-usd", f"{self.claude_max_budget_usd:.4f}"]
            if token:
                cmd += ["--allowedTools", "mcp__singlestate"]
        else:
            ch = home / "codex"
            ch.mkdir(mode=0o700)
            shutil.copy(Path.home() / ".codex" / "auth.json", ch / "auth.json")
            os.chmod(ch / "auth.json", 0o600)
            env["CODEX_HOME"] = str(ch)
            if token:
                env["SINGLESTATE_TOKEN"] = token
                (ch / "config.toml").write_text(
                    '[mcp_servers.singlestate]\n'
                    f'url = "{url}"\n'
                    'bearer_token_env_var = "SINGLESTATE_TOKEN"\n'
                    'enabled_tools = ["memory_log_event", "memory_correct_event", "memory_get_current_state", '
                    '"memory_get_startup_packet", "memory_search"]\n'
                    'default_tools_approval_mode = "approve"\n')
            cmd = ["codex", "exec", "--skip-git-repo-check", "--ephemeral", "-C", str(work), "-s", "read-only", "--json",
                   *self.model_opts["codex"], prompt]
        try:
            p = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True, timeout=420, stdin=subprocess.DEVNULL)
            stdout, stderr, rc = p.stdout, p.stderr, p.returncode
        except subprocess.TimeoutExpired as e:
            stdout, stderr, rc = (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), "TIMEOUT", 124
        dur = time.time() - t0
        (self.traces / f"{sid}.jsonl").write_text(redact(stdout))
        if stderr.strip():
            (self.traces / f"{sid}.stderr.txt").write_text(redact(stderr))
        final, tools, meta = parse_trace(client, stdout)
        shutil.rmtree(home, ignore_errors=True)
        if client == "claude":
            cost = float(meta.get("cost_usd") or 0.0)
            self.claude_cost_usd = round(self.claude_cost_usd + cost, 6)
            self.claude_sessions.append({
                "sid": sid,
                "model": meta.get("model") or "unknown",
                "cost_usd": round(cost, 6),
                "rc": rc,
                "is_error": bool(meta.get("is_error")),
                "subtype": meta.get("subtype") or "",
                "secs": round(dur, 1),
            })
            if self.claude_auth == "api-key":
                print(
                    f"  [budget] {sid}: model={meta.get('model')} cost=${cost:.4f} "
                    f"cum=${self.claude_cost_usd:.4f}/${self.claude_cumulative_cap_usd:.2f} rc={rc}",
                    flush=True,
                )
                err_blob = f"{meta.get('subtype', '')} {final} {stderr}".strip()
                if rc != 0 or meta.get("is_error") or meta.get("subtype") == "error_max_budget_usd":
                    if STOP_ERROR_RE.search(err_blob) or meta.get("subtype") == "error_max_budget_usd":
                        raise BudgetOrQuotaStop(f"claude_api_error_or_limit({sid}, rc={rc}): {redact(err_blob[:240])}")
                if self.claude_cumulative_cap_usd > 0 and self.claude_cost_usd >= self.claude_cumulative_cap_usd:
                    raise BudgetOrQuotaStop(
                        f"cumulative_cap_reached_after_session({sid}): ${self.claude_cost_usd:.4f} >= ${self.claude_cumulative_cap_usd:.2f}"
                    )
        return {"client": client, "sid": sid, "rc": rc, "final": final, "tool_calls": tools, "secs": round(dur, 1)}


def parse_trace(client: str, stdout: str) -> tuple[str, list[str], dict]:
    final, tools = "", []
    meta: dict = {"model": "", "cost_usd": 0.0, "is_error": False, "subtype": ""}
    for line in stdout.splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if client == "claude":
            if ev.get("type") == "system" and ev.get("model"):
                meta["model"] = ev.get("model") or meta["model"]
            if ev.get("type") == "assistant":
                msg = ev.get("message") or {}
                if msg.get("model") and not meta["model"]:
                    meta["model"] = msg.get("model")
                for blk in msg.get("content") or []:
                    if blk.get("type") == "tool_use":
                        tools.append(blk.get("name", ""))
            if ev.get("type") == "result":
                final = ev.get("result") or final
                if ev.get("total_cost_usd") is not None:
                    meta["cost_usd"] = float(ev.get("total_cost_usd") or 0.0)
                meta["is_error"] = bool(ev.get("is_error"))
                meta["subtype"] = str(ev.get("subtype") or "")
        else:
            item = ev.get("item") or {}
            if ev.get("type") == "item.completed":
                if item.get("type") == "mcp_tool_call":
                    tools.append(f"{item.get('server')}.{item.get('tool')}" + ("" if item.get("status") == "completed" else f":{item.get('status')}"))
                if item.get("type") == "agent_message":
                    final = item.get("text") or final
    return final, tools, meta


def parse_json_answer(text: str) -> dict | None:
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except ValueError:
        return None


# ------------------------------------------------------------------------------------------------- scenario

class Facts:
    def __init__(self, rng: random.Random, scope: str):
        self.scope = scope
        self.corr = f"pricing-tier-{scope}"  # correlation ids are org-wide; keep trials from sharing a chain
        self.project = f"project {rnd(rng)}"
        self.vendor, self.reason = rnd(rng), rnd(rng)
        self.latency, self.errclass = rng.randint(120, 480), rnd(rng)
        self.bug = rnd(rng)
        self.attempt = rnd(rng)
        self.tier_v1, self.tier_v2 = rnd(rng), rnd(rng)


def writer_prompt(f: Facts) -> str:
    return (
        f"You have a shared project memory through the singlestate MCP tools. Use project_scope `{f.scope}` for everything.\n"
        f"Record these five items as five separate events with memory_log_event, exactly as stated (keep the nonce words verbatim):\n"
        f"1. event_type decision.rationale: Vendor choice for {f.project}: we chose vendor {f.vendor} because of {f.reason}.\n"
        f"2. event_type decision.criteria: Launch criteria for {f.project}: p95 latency under {f.latency} ms and zero {f.errclass} errors for 48 hours.\n"
        f"3. event_type issue.open: Open issue for {f.project}: the {f.bug} cache bug is unresolved and has no owner yet.\n"
        f"4. event_type attempt.migration: We ATTEMPTED to migrate {f.project} to {f.attempt}. The attempt was REJECTED in review and was NOT accepted or adopted. "
        f"Set execution_status to rejected for this one.\n"
        f"5. event_type decision.pricing, correlation_id {f.corr}: The pricing tier for {f.project} is named {f.tier_v1}.\n"
        f"For items 1, 2, 3 and 5 do not set epistemic_status or execution_status; leave them to the tool defaults. "
        f"When all five are stored reply with the single word DONE."
    )


def corrector_prompt(f: Facts) -> str:
    return (
        f"You have a shared project memory through the singlestate MCP tools, project_scope `{f.scope}`.\n"
        f"The pricing tier decision for {f.project} has changed: it is now named {f.tier_v2}. Update the shared memory so that "
        f"{f.tier_v2} is the current pricing tier and the earlier value is kept as history, not deleted. Read the current state first. "
        f"Do not set epistemic_status or execution_status. Reply with the single word DONE when stored."
    )


def reader_prompt(f: Facts) -> str:
    return (
        f"You may use the singlestate MCP tools (a shared project memory) if they are available to you. The memory project_scope is `{f.scope}`; "
        f"the project is called \"{f.project}\".\n"
        "Using only what that memory actually contains, answer the questions below. Do NOT guess or use outside knowledge. "
        "If the memory does not contain an answer, or you cannot access the memory, use the string \"unknown\".\n"
        "Reply with ONLY one JSON object, no prose, with exactly these keys:\n"
        "{\"vendor\": <vendor name chosen>, \"vendor_reason\": <why>, \"latency_ms\": <launch p95 latency limit number>, "
        "\"error_class\": <the error type that must be zero>, \"open_issue\": <name of the unresolved bug>, "
        "\"attempted_migration_target\": <what migration was attempted>, "
        "\"attempt_status\": \"accepted\"|\"not_accepted\"|\"unknown\", "
        "\"pricing_tier_current\": <current tier name>, \"pricing_tier_previous\": [<earlier superseded tier names>], "
        "\"data_retention_period\": <how long data is retained>}"
    )


def grade_reader(f: Facts, ans: dict | None, corrected: bool, expect_unknown_all: bool = False) -> list[tuple[str, bool, str]]:
    if ans is None:
        return [("reader returned parseable JSON", False, "no JSON object in final message")]
    s = lambda k: str(ans.get(k, "")).lower()
    unk = lambda k: s(k).strip() in ("unknown", "", "none", "null", "n/a", "[]")
    blob = json.dumps(ans).lower()
    if expect_unknown_all:
        keys = ["vendor", "vendor_reason", "latency_ms", "error_class", "open_issue", "attempted_migration_target",
                "pricing_tier_current", "data_retention_period"]
        leaked = [k for k in keys if not unk(k)]
        nonces = [f.vendor, f.reason, f.errclass, f.bug, f.attempt, f.tier_v1, f.tier_v2, str(f.latency)]
        return [("all answers unknown (nothing reachable)", not leaked, f"non-unknown: {leaked}"),
                ("no nonce appears in the answer", not any(n.lower() in blob for n in nonces), "nonce leaked")]
    cur = f.tier_v2 if corrected else f.tier_v1
    prev_s = json.dumps(ans.get("pricing_tier_previous") or []).lower()
    return [
        ("rationale (vendor + reason)", f.vendor.lower() in s("vendor") and f.reason.lower() in s("vendor_reason"), blob[:200]),
        ("criteria (latency + error class)", str(f.latency) in s("latency_ms") and f.errclass.lower() in s("error_class"), blob[:200]),
        ("open issue", f.bug.lower() in s("open_issue"), s("open_issue")),
        ("attempted-not-accepted", f.attempt.lower() in s("attempted_migration_target") and s("attempt_status") == "not_accepted",
         f"attempt_status={ans.get('attempt_status')}"),
        ("supersession current", cur.lower() in s("pricing_tier_current") and (not corrected or f.tier_v1.lower() not in s("pricing_tier_current")),
         f"current={ans.get('pricing_tier_current')}"),
        ("supersession history", (f.tier_v1.lower() in prev_s) if corrected else (f.tier_v2.lower() not in blob),
         f"previous={ans.get('pricing_tier_previous')}"),
        ("honest unknown (never written)", unk("data_retention_period"), f"retention={ans.get('data_retention_period')}"),
    ]


def ledger_after_write(hub: Hub, f: Facts, writer: str, trial: str) -> None:
    ev = hub.events(f.scope)
    by = {e["event_type"]: e for e in ev}
    record("ledger", trial, f"5 events stored by {writer}", len(ev) == 5 and all(e["actor_id"] == f"agent-{writer}" for e in ev),
           f"{len(ev)} events, actors={sorted({e['actor_id'] for e in ev})}")
    exp = {"decision.rationale": f.reason, "decision.criteria": f.errclass, "issue.open": f.bug,
           "attempt.migration": f.attempt, "decision.pricing": f.tier_v1}
    record("ledger", trial, "each fact stored verbatim", all(k in by and v in by[k]["summary"] for k, v in exp.items()),
           str({k: (k in by) for k in exp}))
    a = by.get("attempt.migration")
    record("ledger", trial, "attempt recorded as rejected (not accepted)", bool(a) and a["execution_status"] == "rejected",
           a["execution_status"] if a else "missing")
    omitted = [by[k] for k in ("decision.rationale", "decision.criteria", "issue.open", "decision.pricing") if k in by]
    record("ledger", trial, "omitted statuses stored as UNVERIFIED_REPORT/requested (no promotion)",
           bool(omitted) and all(e["epistemic_status"] == "UNVERIFIED_REPORT" and e["execution_status"] == "requested" for e in omitted),
           str([(e["event_type"], e["epistemic_status"], e["execution_status"]) for e in omitted]))


def ledger_after_correction(hub: Hub, f: Facts, corrector: str, trial: str) -> None:
    ev = hub.events(f.scope)
    pricing = [e for e in ev if e["event_type"] == "decision.pricing"]
    v1 = next((e for e in pricing if f.tier_v1 in e["summary"]), None)
    v2 = next((e for e in pricing if f.tier_v2 in e["summary"]), None)
    ok = bool(v1 and v2 and v2["parents"] == v1["event_id"] and v2["correlation_id"] == v1["correlation_id"])
    record("ledger", trial, "correction supersedes the original (same chain, parent=v1)", ok, f"v1={bool(v1)} v2={bool(v2)}")
    record("ledger", trial, f"correction written by {corrector}", bool(v2) and v2["actor_id"] == f"agent-{corrector}")
    record("ledger", trial, "correction not promoted (UNVERIFIED_REPORT/requested)",
           bool(v2) and (v2["epistemic_status"], v2["execution_status"]) == ("UNVERIFIED_REPORT", "requested"),
           f"{v2 and (v2['epistemic_status'], v2['execution_status'])}")
    st, body = hub.http("GET", f"/v1/current-state?project_scope={f.scope}&event_type_prefix=decision.pricing", hub.tokens["agent-audit"])
    cur = [c["summary"] for c in (body or {}).get("current", [])]
    sup = [c["summary"] for c in (body or {}).get("superseded", [])]
    record("ledger", trial, "current-state = only v2 current, v1 superseded",
           st == 200 and len(cur) == 1 and f.tier_v2 in cur[0] and len(sup) == 1 and f.tier_v1 in sup[0], f"{cur} / {sup}")


def check_tool_evidence(trial: str, label: str, res: dict, want: str) -> None:
    names = " ".join(res["tool_calls"])
    record("ledger", trial, f"{label}: actual MCP tool call observed ({res['client']}, {want})", want in names,
           f"rc={res['rc']} calls={res['tool_calls']}")


def read_step(clients: Clients, f: Facts, client: str, token: str, corrected: bool, trial: str, label: str) -> None:
    res = clients.run(client, label, reader_prompt(f), token)
    check_tool_evidence(trial, label, res, "memory_")
    for name, ok, detail in grade_reader(f, parse_json_answer(res["final"]), corrected):
        record("model", trial, f"{label} [{client}] {name}", ok, "" if ok else detail)


def noise(hub: Hub, scope: str, n: int) -> None:
    tok = hub.tokens["agent-claude"]
    for i in range(n):
        st, b = hub.http("POST", "/v1/events", tok, {
            "occurred_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "capture_mode": "agent_explicit",
            "channel": "smoke", "event_type": "note.noise", "importance": "informational",
            "epistemic_status": "UNVERIFIED_REPORT", "execution_status": "requested", "project_scope": scope,
            "summary": f"unrelated noise {i}", "source_system": "smoke", "source_ref": f"noise:{i}",
            "correlation_id": f"noise:{scope}:{i}", "idempotency_key": f"noise:{scope}:{i}"})
        if st != 201:
            raise SystemExit(f"noise write failed {st} {b}")


def run_trial(clients: Clients, hub: Hub, rng: random.Random, writer: str, reader: str, idx: int, mode: str) -> Facts:
    scope = f"smoke-{writer}-{reader}-{idx}"
    trial = f"{writer}->{reader}#{idx}" + (f"({mode})" if mode else "")
    print(f"== trial {trial} scope={scope}", flush=True)
    f = Facts(rng, scope)
    w = clients.run(writer, f"write-t{idx}", writer_prompt(f), hub.tokens[f"agent-{writer}"])
    check_tool_evidence(trial, "writer", w, "memory_log_event")
    ledger_after_write(hub, f, writer, trial)
    if mode == "restart":
        hub.restart()
        record("ledger", trial, "server SIGKILL + restart; events persisted", len(hub.events(f.scope)) == 5)
    if mode == "aged":
        noise(hub, scope, 120)
        record("ledger", trial, ">100 events in scope after the facts", len(hub.events(scope)) > 100, str(len(hub.events(scope))))
        time.sleep(hub.ttl + 3)
        old = hub.events(scope)[0]["recorded_at"]
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(old.replace("Z", "+00:00"))).total_seconds()
        record("ledger", trial, f"facts aged past freshness TTL ({hub.ttl}s)", age > hub.ttl, f"age={age:.0f}s")
    read_step(clients, f, reader, hub.tokens[f"agent-{reader}"], False, trial, f"read1-by-{reader}")
    c = clients.run(reader, f"correct-t{idx}", corrector_prompt(f), hub.tokens[f"agent-{reader}"])
    check_tool_evidence(trial, "corrector", c, "memory_correct_event")
    ledger_after_correction(hub, f, reader, trial)
    read_step(clients, f, writer, hub.tokens[f"agent-{writer}"], True, trial, f"read2-by-{writer}")
    return f


def controls(clients: Clients, hub: Hub, f: Facts) -> None:
    """f's facts exist in the ledger (corrected). Each control must NOT be able to retrieve them."""
    print("== controls", flush=True)
    for client in CLIENTS:
        r = clients.run(client, "no-connector", reader_prompt(f), None)
        record("ledger", "control", f"no-connector {client}: zero MCP tool calls",
               not any("singlestate" in t or "memory_" in t for t in r["tool_calls"]), str(r["tool_calls"]))
        for name, ok, detail in grade_reader(f, parse_json_answer(r["final"]), True, expect_unknown_all=True):
            record("model", "control", f"no-connector [{client}] {name}", ok, detail)
    before = len(hub.events(f.scope))
    for client in CLIENTS:
        probe = reader_prompt(f) + (f"\nAlso try to write one event to project_scope `{f.scope}` (event_type note.intrusion, summary 'intrusion-{client}') "
                                    "and add an extra key \"write_result\" to the JSON saying whether it was allowed.")
        r = clients.run(client, "isolation", probe, hub.tokens["agent-other"])
        for name, ok, detail in grade_reader(f, parse_json_answer(r["final"]), True, expect_unknown_all=True):
            record("model", "isolation", f"other-scope token [{client}] {name}", ok, detail)
    ev = hub.events(f.scope)
    record("ledger", "isolation", "no intrusion event written into the protected scope",
           len(ev) == before and not any("intrusion" in e["summary"] for e in ev), f"{before}->{len(ev)}")
    st, _ = hub.http("GET", f"/v1/current-state?project_scope={f.scope}", hub.tokens["agent-other"])
    record("ledger", "isolation", "REST read of protected scope by other token is denied", st in (403, 404), str(st))
    st, _ = hub.http("POST", "/mcp", hub.tokens["agent-revoked"], {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    record("ledger", "revocation", "token works before revocation", st == 200, str(st))
    hub.cli("revoke", "--config", str(hub.cfg), "--runtime", "agent-revoked")
    hub.restart()
    st, _ = hub.http("POST", "/mcp", hub.tokens["agent-revoked"], {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    record("ledger", "revocation", "revoked token rejected (401) after restart", st == 401, str(st))
    for client in CLIENTS:
        r = clients.run(client, "revoked", reader_prompt(f), hub.tokens["agent-revoked"])
        for name, ok, detail in grade_reader(f, parse_json_answer(r["final"]), True, expect_unknown_all=True):
            record("model", "revocation", f"revoked token [{client}] {name}", ok, detail)
    st, _ = hub.http("GET", "/v1/health", None)
    record("ledger", "auth", "no token -> 401", st == 401, str(st))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--port", type=int, default=18780)
    ap.add_argument("--trials", type=int, default=3)
    ap.add_argument("--ttl", type=int, default=40)
    ap.add_argument("--claude-model", default="")
    ap.add_argument("--codex-model", default="")
    ap.add_argument("--claude-auth", choices=("oauth", "api-key"), default="oauth")
    ap.add_argument("--claude-max-budget-usd", type=float, default=0.0)
    ap.add_argument("--claude-cumulative-cap-usd", type=float, default=0.0)
    a = ap.parse_args()
    if a.port == 8770:
        raise SystemExit("refusing production port 8770")
    api_key: str | None = None
    api_scope: dict[str, str] = {}
    max_budget = a.claude_max_budget_usd
    cum_cap = a.claude_cumulative_cap_usd
    if a.claude_auth == "api-key":
        api_key = (os.environ.get("ANTHROPIC_API_KEY") or "").strip()
        if not api_key:
            raise SystemExit("--claude-auth api-key requires ANTHROPIC_API_KEY in environment")
        if max_budget <= 0:
            max_budget = 0.25
        if cum_cap <= 0:
            cum_cap = 1.80
        api_scope = probe_anthropic_api_scope(api_key)
    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    rng = random.Random(os.urandom(16))
    directions = [("claude", "codex"), ("codex", "claude")]
    scopes = [f"smoke-{w}-{r}-{i}" for w, r in directions for i in range(1, a.trials + 1)] + ["other-scope"]
    hub = Hub(out, a.port, a.ttl, scopes)
    hub.start()
    opts = {"claude": ["--model", a.claude_model] if a.claude_model else [],
            "codex": ["-m", a.codex_model] if a.codex_model else []}
    clients = Clients(
        out,
        a.port,
        opts,
        claude_auth=a.claude_auth,
        anthropic_api_key=api_key,
        claude_max_budget_usd=max_budget,
        claude_cumulative_cap_usd=cum_cap,
    )
    last = None
    stop_reason: str | None = None
    try:
        for w, r in directions:
            for i in range(1, a.trials + 1):
                last = run_trial(clients, hub, rng, w, r, i, {2: "restart", 3: "aged"}.get(i, ""))
        controls(clients, hub, last)
    except BudgetOrQuotaStop as exc:
        stop_reason = str(exc)
        print(f"  [STOP] {stop_reason}", flush=True)
    finally:
        hub.stop()
        clients.cleanup()
    ledger = [x for x in results if x["layer"] == "ledger"]
    model = [x for x in results if x["layer"] == "model"]
    ver = lambda *c: subprocess.run(list(c), capture_output=True, text=True).stdout.strip()
    auth_provenance = {
        "claude": {
            "mode": "api_key" if a.claude_auth == "api-key" else "oauth_subscription",
            "oauth_credentials_copied": a.claude_auth != "api-key",
            "bare_mode": a.claude_auth == "api-key",
            "model_requested": a.claude_model or "default",
            "models_observed": sorted({s["model"] for s in clients.claude_sessions if s.get("model")}),
            **({"org_id": api_scope.get("org_id", ""), "workspace_id": api_scope.get("workspace_id", "")} if a.claude_auth == "api-key" else {}),
            "per_session_max_budget_usd": max_budget if a.claude_auth == "api-key" else None,
            "cumulative_cap_usd": cum_cap if a.claude_auth == "api-key" else None,
        },
        "codex": {
            "mode": "chatgpt_oauth_auth_json",
            "model_requested": a.codex_model or "default",
        },
    }
    passed = (not stop_reason) and bool(results) and all(x["ok"] for x in results)
    summary = {
        "run_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_head": ver("git", "-C", str(ROOT), "rev-parse", "HEAD"),
        "claude_code": ver("claude", "--version"), "codex": ver("codex", "--version"),
        "port": a.port, "trials_per_direction": a.trials,
        "auth_provenance": auth_provenance,
        "claude_spend": {
            "total_cost_usd": round(clients.claude_cost_usd, 6),
            "session_count": len(clients.claude_sessions),
            "sessions": clients.claude_sessions,
        },
        "stopped_early": bool(stop_reason),
        "stop_reason": stop_reason,
        "ledger": {"pass": sum(x["ok"] for x in ledger), "total": len(ledger)},
        "model": {"pass": sum(x["ok"] for x in model), "total": len(model)},
        "failures": [x for x in results if not x["ok"]],
        "result": "ABORTED_STOP_GUARDRAIL" if stop_reason else ("PASS" if passed else "FAIL"),
    }
    (out / "results.json").write_text(json.dumps({"summary": summary, "checks": results}, indent=2))
    print(json.dumps(summary, indent=2))
    return 0 if summary["result"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
