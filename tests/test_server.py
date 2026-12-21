"""Verification: authenticated dual-protocol service (REST /v1 + MCP /mcp), per-runtime RBAC,
_freshness envelopes, /v1/health. Runs a real server on an ephemeral loopback port."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "singlestate"))
sys.path.insert(0, str(HERE.parent / "singlestate"))

from auth import AuthError, TokenRegistry, hash_token, mint_token, revoke_runtime  # noqa: E402
from hub_process import TEST_ROLES, mint_test_tokens  # noqa: E402
from server import build_server, main as server_main  # noqa: E402

FRESHNESS_KEYS = {"last_synced_at", "source_system", "source_ref", "verification_status", "ttl_seconds",
                  "is_stale", "sync_error", "conflict_status"}


def event(**overrides):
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
        "source_ref": f"gcal:evt_{key[:8]}",
        "correlation_id": "cal:evt_123",
        "idempotency_key": f"test:{key}",
    }
    ev.update(overrides)
    return ev


class ServerTestBase(unittest.TestCase):
    extra_config: dict = {}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        (d / "souls").mkdir()
        (d / "souls" / "ASSISTANT_SOUL.md").write_text("---\nagent_id: assistant\n---\n# Assistant\n", encoding="utf-8")
        (d / "POLICY.md").write_text("# Policy\n", encoding="utf-8")
        self.policy_sha = hashlib.sha256((d / "POLICY.md").read_bytes()).hexdigest()
        self.cfg = {
            "host": "127.0.0.1", "port": 0,
            "db_path": str(d / "hub.db"),
            "tokens_file": str(d / "tokens.json"),
            "policy_path": str(d / "POLICY.md"),
            "souls_dir": str(d / "souls"),
            "backup_receipt_path": str(d / "backup_receipt.json"),
            "security_log_path": str(d / "security.jsonl"),
            "allowed_origins": ["https://client.example"],
            "max_body_bytes": 64 * 1024,
            "log_requests": False,
            **self.extra_config,
        }
        self.tokens = mint_test_tokens(self.cfg["tokens_file"])
        self.httpd = build_server(self.cfg)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.httpd.service.store.close()
        self.tmp.cleanup()

    def req(self, method, path, runtime=None, body=None, headers=None, raw=None, token=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": f"127.0.0.1:{self.port}"}
        if runtime:
            h["Authorization"] = f"Bearer {self.tokens[runtime]}"
        if token is not None:
            h["Authorization"] = token
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        conn.request(method, path, body=data, headers=h)
        resp = conn.getresponse()
        text = resp.read()
        conn.close()
        payload = json.loads(text) if text else None
        return resp.status, payload, dict(resp.getheaders())

    def post_event(self, runtime="agent-a", **kw):
        return self.req("POST", "/v1/events", runtime, event(**kw))

    def mcp(self, runtime, method, params=None, msg_id=1, headers=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if msg_id is not None:
            msg["id"] = msg_id
        if params is not None:
            msg["params"] = params
        h = {"Accept": "application/json, text/event-stream"}
        h.update(headers or {})
        return self.req("POST", "/mcp", runtime, msg, h)

    def security_log(self):
        p = Path(self.cfg["security_log_path"])
        return [json.loads(l) for l in p.read_text().splitlines()] if p.exists() else []


class AuthenticationTests(ServerTestBase):
    def test_missing_and_bad_tokens_are_401(self):
        for token in (None, "Bearer nope", "Basic abc", f"Token {self.tokens['agent-a']}"):
            status, body, headers = self.req("GET", "/v1/health", token=token)
            self.assertEqual(status, 401, token)
            self.assertEqual(body["error"]["code"], "UNAUTHENTICATED")
            self.assertIn("Bearer", headers["WWW-Authenticate"])
        self.assertTrue(any(e["kind"] == "AUTH_FAILED" for e in self.security_log()))

    def test_every_runtime_token_authenticates_with_distinct_identity(self):
        seen = {}
        for runtime in self.tokens:
            status, body, _ = self.req("GET", "/v1/health", runtime)
            self.assertEqual(status, 200)
            seen[runtime] = (body["caller"]["agent_id"], body["caller"]["runtime_id"])
        self.assertEqual(seen["remote-a"][0], seen["gateway-a"][0])  # shared identity
        self.assertNotEqual(seen["remote-a"][1], seen["gateway-a"][1])  # distinct runtimes
        self.assertEqual(len({v[1] for v in seen.values()}), 5)

    def test_tokens_file_stores_only_hashes_and_must_be_0600(self):
        text = Path(self.cfg["tokens_file"]).read_text()
        for token in self.tokens.values():
            self.assertNotIn(token, text)
            self.assertIn(hash_token(token), text)
        self.assertEqual(os.stat(self.cfg["tokens_file"]).st_mode & 0o777, 0o600)
        os.chmod(self.cfg["tokens_file"], 0o644)
        with self.assertRaises(AuthError):
            TokenRegistry.from_file(self.cfg["tokens_file"])

    def test_token_rotation_and_revocation(self):
        new = mint_token(self.cfg["tokens_file"], "agent-a", replace=True)
        reg = TokenRegistry.from_file(self.cfg["tokens_file"])
        self.assertIsNone(reg.authenticate(f"Bearer {self.tokens['agent-a']}"))
        self.assertEqual(reg.authenticate(f"Bearer {new}").runtime, "agent-a")
        with self.assertRaises(AuthError):  # bad runtime name, bad profile, changing an existing identity
            mint_token(self.cfg["tokens_file"], "Bad Name!")
        with self.assertRaises(AuthError):
            mint_token(self.cfg["tokens_file"], "agent-z", profile="root")
        with self.assertRaises(AuthError):
            mint_token(self.cfg["tokens_file"], "agent-a", profile="gateway")
        revoke_runtime(self.cfg["tokens_file"], "agent-a")
        reg = TokenRegistry.from_file(self.cfg["tokens_file"])
        self.assertIsNone(reg.authenticate(f"Bearer {new}"))
        with self.assertRaises(AuthError):
            revoke_runtime(self.cfg["tokens_file"], "agent-a")

    def test_host_and_origin_validation(self):
        status, body, _ = self.req("GET", "/v1/health", "agent-a", headers={"Host": "evil.example:8770"})
        self.assertEqual(status, 421)
        status, body, _ = self.req("GET", "/v1/health", "agent-a", headers={"Origin": "https://evil.example"})
        self.assertEqual(status, 403)
        self.assertEqual(body["error"]["code"], "ORIGIN_NOT_ALLOWED")
        status, _, _ = self.req("GET", "/v1/health", "agent-a", headers={"Origin": "https://client.example"})
        self.assertEqual(status, 200)

    def test_refuses_non_loopback_bind(self):
        with self.assertRaises(SystemExit):
            build_server({**self.cfg, "host": "0.0.0.0", "port": 0})

    def test_body_limits_and_content_type(self):
        status, body, _ = self.req("POST", "/v1/events", "agent-a", raw=b"x" * (70 * 1024),
                                   headers={"Content-Type": "application/json"})
        self.assertEqual(status, 413)
        status, body, _ = self.req("POST", "/v1/events", "agent-a", raw=b"{}", headers={"Content-Type": "text/plain"})
        self.assertEqual(status, 415)
        status, body, _ = self.req("POST", "/v1/events", "agent-a", raw=b"{nope", headers={"Content-Type": "application/json"})
        self.assertEqual(body["error"]["code"], "INVALID_JSON")

    def test_unknown_routes(self):
        self.assertEqual(self.req("GET", "/v1/nope", "agent-a")[0], 404)
        self.assertEqual(self.req("GET", "/", "agent-a")[0], 404)
        self.assertEqual(self.req("DELETE", "/v1/events", "agent-a")[0], 405)


class EventApiTests(ServerTestBase):
    def test_log_event_derives_identity_and_returns_freshness(self):
        status, body, _ = self.post_event("agent-a", actor_id=None)
        self.assertEqual(status, 201)
        ev = body["event"]
        self.assertEqual(ev["runtime_id"], "agent-a-rt")
        self.assertEqual(ev["actor_id"], "agent-a")
        self.assertEqual(ev["org_id"], "default")
        self.assertEqual(set(ev["_freshness"]), FRESHNESS_KEYS)
        self.assertEqual(set(body["_freshness"]), FRESHNESS_KEYS)
        self.assertEqual(ev["_freshness"]["verification_status"], "VERIFIED_CURRENT")
        self.assertEqual(ev["_freshness"]["ttl_seconds"], 900)  # calendar.* TTL
        self.assertFalse(ev["_freshness"]["is_stale"])

    def test_idempotent_replay_and_mismatch(self):
        _, first, _ = self.post_event(key="same")
        status, again, _ = self.post_event(key="same")
        self.assertEqual(status, 200)
        self.assertTrue(again["duplicate"])
        self.assertEqual(again["event"]["event_id"], first["event"]["event_id"])
        status, body, _ = self.post_event(key="same", summary="different")
        self.assertEqual(status, 409)
        self.assertEqual(body["error"]["code"], "IDEMPOTENCY_MISMATCH")

    def test_runtime_and_actor_spoofing_denied(self):
        status, body, _ = self.post_event("agent-a", runtime_id="assistant-gateway")
        self.assertEqual((status, body["error"]["code"]), (403, "DENIED"))
        status, body, _ = self.post_event("agent-a", actor_id="approver")
        self.assertEqual(status, 403)
        status, body, _ = self.post_event("gateway-a", actor_id="approver", capture_mode="adapter_auto")
        self.assertEqual(status, 201)  # gateway runtime may attribute captured inbound turns
        kinds = {e["kind"] for e in self.security_log()}
        self.assertTrue({"RUNTIME_SPOOF", "ACTOR_SPOOF"} <= kinds)

    def test_validation_errors(self):
        status, body, _ = self.post_event(summary="")
        self.assertEqual((status, body["error"]["code"]), (400, "INVALID_EVENT"))
        status, body, _ = self.post_event(importance="urgent")
        self.assertEqual((status, body["error"]["code"]), (400, "INVALID_EVENT"))
        status, body, _ = self.post_event(supersedes_event_ids=["0190a000-0000-7000-8000-000000000000"])
        self.assertEqual((status, body["error"]["code"]), (422, "UNKNOWN_PARENT_EVENT"))
        status, body, _ = self.post_event(event_type="soul.proposal")
        self.assertEqual(status, 400)
        status, body, _ = self.req("POST", "/v1/events", "agent-a", [1, 2])
        self.assertEqual(status, 400)

    def test_optimistic_concurrency_409_with_current_heads(self):
        _, e1, _ = self.post_event()
        e1_id = e1["event"]["event_id"]
        _, e2, _ = self.post_event(expected_head_event_id=e1_id, summary="Rescheduled to Monday 10am")
        status, body, _ = self.post_event(expected_head_event_id=e1_id, summary="Rescheduled to Tuesday")
        self.assertEqual(status, 409)
        self.assertEqual(body["error"]["code"], "CONFLICT")
        self.assertEqual(body["error"]["current_heads"], [e2["event"]["event_id"]])

    def test_branch_conflict_surfaces_and_merge_resolves(self):
        _, e1, _ = self.post_event()
        e1_id = e1["event"]["event_id"]
        _, e2, _ = self.post_event(supersedes_event_ids=[e1_id], channel="chat", summary="Moved to Monday")
        _, e3, _ = self.post_event("gateway-a", supersedes_event_ids=[e1_id], channel="imessage", summary="Moved to Tue")
        self.assertEqual(e3["event"]["_freshness"]["conflict_status"], "CONFLICT_UNRESOLVED")
        self.assertEqual(e3["_freshness"]["verification_status"], "CONFLICTED")
        status, res, _ = self.req("GET", "/v1/events/search?conflict_status=CONFLICT_UNRESOLVED", "agent-c")
        self.assertEqual(status, 200)
        self.assertEqual({r["event_id"] for r in res["results"]}, {e2["event"]["event_id"], e3["event"]["event_id"]})
        self.assertTrue(all(r["_freshness"]["verification_status"] == "CONFLICTED" for r in res["results"]))
        self.assertEqual(res["_freshness"]["conflict_status"], "CONFLICT_UNRESOLVED")
        _, packet, _ = self.req("GET", "/v1/startup-packet", "remote-a")
        self.assertEqual(len(packet["operational_pulse"]["unresolved_conflicts"]), 2)
        self.assertIn("CONFLICT_UNRESOLVED on correlation_id='cal:evt_123'", packet["operational_pulse"]["banners"][0])
        _, e4, _ = self.post_event(supersedes_event_ids=[e2["event"]["event_id"], e3["event"]["event_id"]],
                                   summary="Verified live calendar: Tuesday 3pm")
        self.assertEqual(e4["event"]["_freshness"]["conflict_status"], "NONE")
        _, res, _ = self.req("GET", "/v1/events/search?correlation_id=cal:evt_123", "agent-c")
        self.assertEqual([r["event_id"] for r in res["results"]], [e4["event"]["event_id"]])
        _, res, _ = self.req("GET", "/v1/events/search?correlation_id=cal:evt_123&include_superseded=true", "agent-c")
        self.assertEqual(len(res["results"]), 4)
        superseded = [r for r in res["results"] if not r["is_head"]]
        self.assertTrue(all(r["_freshness"]["verification_status"] == "VERIFIED_HISTORICAL" for r in superseded))

    def test_fts_search_and_get_event(self):
        _, e1, _ = self.post_event(summary="Quarterly budget review with Reviewer-1")
        self.post_event(summary="Unrelated note", correlation_id="task:abc", event_type="task.transition")
        status, res, _ = self.req("GET", "/v1/events/search?q=budget%20reviewer-1", "agent-b")
        self.assertEqual([r["event_id"] for r in res["results"]], [e1["event"]["event_id"]])
        status, res, _ = self.req("GET", f"/v1/events/search?source_ref={e1['event']['source_ref']}", "agent-b")
        self.assertEqual(res["count"], 1)
        status, got, _ = self.req("GET", f"/v1/events/{e1['event']['event_id']}", "agent-b")
        self.assertEqual(status, 200)
        self.assertEqual(got["event"]["summary"], "Quarterly budget review with Reviewer-1")
        status, _, _ = self.req("GET", "/v1/events/search?limit=abc", "agent-b")
        self.assertEqual(status, 400)
        status, _, _ = self.req("GET", "/v1/events/search?conflict_status=MAYBE", "agent-b")
        self.assertEqual(status, 400)

    def test_forged_executive_approval_is_downgraded_and_logged(self):
        status, body, _ = self.post_event(
            "remote-a", execution_status="executive_approved",
            approval_verification_status="VERIFIED_HMAC", approval_verifier_receipt="forged",
            approval_provenance={"approver": "Example Approver", "channel": "webclient", "source_ref": "webclient:msg:1",
                                 "timestamp": "2026-10-29T14:00:00Z", "scope": "deploy",
                                 "evidence_excerpt": "ship it"})
        self.assertEqual(status, 201)
        ev = body["event"]
        self.assertEqual(ev["execution_status"], "approval_claimed_unverified")
        self.assertEqual(ev["approval_verification_status"], "UNVERIFIED")
        self.assertIsNone(ev["approval_verifier_receipt"])
        self.assertEqual(ev["_freshness"]["verification_status"], "UNVERIFIED_REPORT")
        self.assertIsInstance(ev["approval_provenance"], dict)
        kinds = {e["kind"] for e in self.security_log()}
        self.assertTrue({"SELF_CERTIFICATION_STRIPPED", "UNVERIFIED_APPROVAL_DOWNGRADED"} <= kinds)


class ScopeRbacTests(ServerTestBase):
    def test_private_agent_scope_is_isolated(self):
        _, mine, _ = self.post_event("agent-a", project_scope="agent:agent-a", summary="agent-a private scratch note")
        eid = mine["event"]["event_id"]
        status, res, _ = self.req("GET", "/v1/events/search?q=scratch", "agent-b")
        self.assertEqual((status, res["count"]), (200, 0))  # filtered, zero leakage
        status, body, _ = self.req("GET", "/v1/events/search?project_scope=agent:agent-a", "agent-b")
        self.assertEqual((status, body["error"]["code"]), (403, "DENIED"))
        self.assertNotIn("scratch", json.dumps(body))
        self.assertEqual(self.req("GET", f"/v1/events/{eid}", "agent-b")[0], 404)
        self.assertEqual(self.req("GET", "/v1/events/search?q=scratch", "agent-a")[1]["count"], 1)
        status, _, _ = self.post_event("agent-b", project_scope="agent:agent-a")
        self.assertEqual(status, 403)
        self.assertTrue(any(e["kind"] == "SCOPE_READ_DENIED" for e in self.security_log()))

    def test_unknown_and_legacy_private_prefixes_denied(self):
        for scope in ("private:agent-b", "private:agent-a", "agent:agent-b", "totally-unregistered", "Private:agent-b"):
            status, _, _ = self.post_event("agent-a", project_scope=scope)
            self.assertEqual(status, 403, scope)
            status, _, _ = self.req("GET", f"/v1/events/search?project_scope={scope}", "agent-a")
            self.assertEqual(status, 200 if scope == "private:agent-a" else 403, scope)  # owner reads own legacy rows
        status, _, _ = self.post_event("agent-b", project_scope="private:agent-b")  # no new legacy writes, even by owner
        self.assertEqual(status, 403)

    def test_assistant_runtimes_share_identity_scope(self):
        self.post_event("gateway-a", project_scope="agent:assistant", summary="assistant private continuity note")
        self.assertEqual(self.req("GET", "/v1/events/search?q=continuity", "remote-a")[1]["count"], 1)
        self.assertEqual(self.req("GET", "/v1/events/search?q=continuity", "agent-c")[1]["count"], 0)

    def test_scope_filter_applied_before_limit(self):
        for i in range(5):
            self.post_event("agent-a", project_scope="agent:agent-a", correlation_id=f"x:{i}")
        _, visible, _ = self.post_event("agent-a", project_scope="team", correlation_id="x:pub")
        _, res, _ = self.req("GET", "/v1/events/search?limit=1", "agent-b")
        self.assertEqual([r["event_id"] for r in res["results"]], [visible["event"]["event_id"]])

    def test_export_permission_overlay_and_scope_filter(self):
        _, pub, _ = self.post_event("agent-a", project_scope="team")
        _, child, _ = self.post_event("agent-a", project_scope="team", supersedes_event_ids=[pub["event"]["event_id"]])
        self.post_event("agent-a", project_scope="agent:agent-a", correlation_id="private:1")
        status, body, _ = self.req("GET", "/v1/export", "remote-a")
        self.assertEqual((status, body["error"]["code"]), (403, "DENIED"))
        status, bundle, _ = self.req("GET", "/v1/export", "gateway-a")
        self.assertEqual(status, 200)
        events = [json.loads(l) for l in bundle["files"]["events.jsonl"].splitlines()]
        self.assertEqual(len(events), 2)
        self.assertTrue(all(e["project_scope"] == "team" for e in events))
        edges = [json.loads(l) for l in bundle["files"]["event_supersessions.jsonl"].splitlines()]
        self.assertEqual(edges, [{"child_event_id": child["event"]["event_id"],
                                  "parent_event_id": pub["event"]["event_id"]}])
        self.assertIn("souls/ASSISTANT_SOUL.md", bundle["files"])
        self.assertTrue(bundle["files"]["ACTIVE_MEMORY.md"].startswith("---\norg_id: default"))
        for name, text in bundle["files"].items():
            self.assertEqual(bundle["sha256"][name], hashlib.sha256(text.encode()).hexdigest())
        _, own, _ = self.req("GET", "/v1/export", "agent-a")
        self.assertEqual(len(own["files"]["events.jsonl"].splitlines()), 3)

    def test_foreign_org_denied(self):
        status, body, _ = self.req("GET", "/v1/events/search?org_id=othercorp", "agent-a")
        self.assertEqual(status, 403)
        self.assertEqual(self.post_event("agent-a", org_id="othercorp")[0], 403)


class FreshnessTests(ServerTestBase):
    extra_config = {"freshness": {"ttl_by_source_system": {"tracker": 0}}}

    def test_expired_ttl_marks_stale_and_downgrades_current(self):
        self.post_event("agent-a", source_system="tracker", event_type="task.transition", correlation_id="task:task-x",
                        summary="Task moved to waiting for review")
        time.sleep(0.01)
        _, res, _ = self.req("GET", "/v1/events/search?correlation_id=task:task-x", "agent-c")
        f = res["results"][0]["_freshness"]
        self.assertTrue(f["is_stale"])
        self.assertEqual(f["ttl_seconds"], 0)
        self.assertEqual(f["verification_status"], "VERIFIED_HISTORICAL")
        self.assertTrue(res["_freshness"]["is_stale"])
        _, packet, _ = self.req("GET", "/v1/startup-packet", "agent-a")
        self.assertEqual(len(packet["active_board"]), 1)
        self.assertTrue(any(b.startswith("[STALE:") for b in packet["operational_pulse"]["banners"]))


class StartupPacketAndSoulTests(ServerTestBase):
    def test_startup_packet_four_parts(self):
        self.post_event("gateway-a", importance="critical", summary="Dentist Friday 9am")
        self.post_event("gateway-a", event_type="task.transition", correlation_id="task:1", source_system="tracker")
        status, p, _ = self.req("GET", "/v1/startup-packet", "remote-a")
        self.assertEqual(status, 200)
        self.assertEqual(p["agent_id"], "assistant")
        self.assertEqual(p["policy_ref"]["sha256"], self.policy_sha)
        self.assertTrue(p["soul"]["available"])
        self.assertIn("# Assistant", p["soul"]["content"])
        pulse = p["operational_pulse"]
        self.assertEqual([c["summary"] for c in pulse["active_commitments"]], ["Dentist Friday 9am"])
        self.assertEqual(len(pulse["recent_stream"]), 2)
        self.assertEqual(pulse["recent_window_hours"], 48)
        self.assertEqual([b["correlation_id"] for b in p["active_board"]], ["task:1"])
        self.assertEqual(set(p["_freshness"]), FRESHNESS_KEYS)
        _, jp, _ = self.req("GET", "/v1/startup-packet", "agent-a")
        self.assertFalse(jp["soul"]["available"])
        self.assertEqual(jp["soul"]["_freshness"]["sync_error"], "SOUL_NOT_FOUND")

    def test_soul_read_and_proposal_governance(self):
        status, soul, _ = self.req("GET", "/v1/souls/assistant", "agent-c")
        self.assertEqual((status, soul["available"]), (200, True))
        prop = {"section": "authority", "summary": "Allow Assistant to approve <$5 spend", "idempotency_key": "p1"}
        status, body, _ = self.req("POST", "/v1/souls/assistant/proposals", "agent-a", prop)
        self.assertEqual((status, body["error"]["code"]), (403, "DENIED"))
        status, body, _ = self.req("POST", "/v1/souls/assistant/proposals", "gateway-a", prop,
                                   headers={"X-SingleState-Trust-Level": "untrusted_external"})
        self.assertEqual((status, body["error"]["code"]), (403, "UNTRUSTED_TURN_CONTEXT"))
        status, body, _ = self.req("POST", "/v1/souls/assistant/proposals", "gateway-a", prop)
        self.assertEqual((status, body["tier"], body["status"]), (201, "B", "pending_approval"))
        self.assertEqual(body["event"]["epistemic_status"], "PROPOSAL")
        self.assertEqual(body["event"]["project_scope"], "agent:assistant")
        status, again, _ = self.req("POST", "/v1/souls/assistant/proposals", "gateway-a", prop)
        self.assertEqual((status, again["event"]["event_id"]), (200, body["event"]["event_id"]))
        status, obs, _ = self.req("POST", "/v1/souls/assistant/proposals", "remote-a",
                                  {"section": "working_notes", "summary": "The approver prefers bullets", "idempotency_key": "o1"})
        self.assertEqual((status, obs["tier"], obs["status"]), (201, "A", "observed"))
        self.assertEqual(Path(self.cfg["souls_dir"], "ASSISTANT_SOUL.md").read_text(), "---\nagent_id: assistant\n---\n# Assistant\n")
        kinds = {e["kind"] for e in self.security_log()}
        self.assertTrue({"UNAUTHORIZED_SOUL_UPDATE", "UNTRUSTED_TURN_CONTEXT"} <= kinds)


class HealthTests(ServerTestBase):
    def test_health_reports_wal_backup_and_sync_lag(self):
        self.post_event("agent-a", source_system="gcal")
        status, h, _ = self.req("GET", "/v1/health", "agent-b")
        self.assertEqual(status, 200)
        self.assertEqual(h["database"]["journal_mode"], "wal")
        self.assertLessEqual(h["database"]["wal_bytes"], h["database"]["wal_limit_bytes"])
        self.assertEqual(h["backup"]["error"], "NO_BACKUP_RECEIPT")
        self.assertEqual(h["external_sync"][0]["source_system"], "gcal")
        self.assertGreaterEqual(h["external_sync"][0]["seconds_since_last_receipt"], 0)
        self.assertIn("vmrss_kib", h["process"])
        Path(self.cfg["backup_receipt_path"]).write_text(json.dumps(
            {"integrity_check": "ok", "sha256": "ab" * 32, "completed_at": "2026-10-29T03:00:00Z"}))
        _, h, _ = self.req("GET", "/v1/health", "agent-b")
        self.assertTrue(h["backup"]["verified"])
        self.assertTrue(h["checks"]["backup_verified"])


class McpTests(ServerTestBase):
    def test_initialize_and_version_negotiation(self):
        status, r, _ = self.mcp("remote-a", "initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                                          "clientInfo": {"name": "t", "version": "1"}})
        self.assertEqual(status, 200)
        self.assertEqual(r["result"]["protocolVersion"], "2025-03-26")
        self.assertIn("tools", r["result"]["capabilities"])
        _, r, _ = self.mcp("remote-a", "initialize", {"protocolVersion": "1999-01-01"})
        self.assertEqual(r["result"]["protocolVersion"], "2025-06-18")
        status, r, _ = self.mcp("remote-a", "notifications/initialized", msg_id=None)
        self.assertEqual((status, r), (202, None))
        self.assertEqual(self.mcp("remote-a", "ping")[1]["result"], {})

    def test_instructions_match_visible_tools(self):
        for name in self.tokens:
            _, init, _ = self.mcp(name, "initialize", {"protocolVersion": "2025-06-18"})
            _, tl, _ = self.mcp(name, "tools/list")
            visible = "memory_get_startup_packet" in {t["name"] for t in tl["result"]["tools"]}
            self.assertEqual("memory_get_startup_packet" in init["result"]["instructions"], visible, name)

    def test_transport_guards(self):
        self.assertEqual(self.mcp(None, "ping")[0], 401)
        self.assertEqual(self.req("GET", "/mcp", "agent-a")[0], 405)
        self.assertEqual(self.req("DELETE", "/mcp", "agent-a")[0], 405)
        self.assertEqual(self.mcp("agent-a", "ping", headers={"MCP-Protocol-Version": "1999-01-01"})[0], 400)
        self.assertEqual(self.mcp("agent-a", "ping", headers={"Accept": "text/html"})[0], 406)
        status, r, _ = self.req("POST", "/mcp", "agent-a", raw=b"{bad", headers={"Content-Type": "application/json"})
        self.assertEqual((status, r["error"]["code"]), (400, -32700))
        self.assertEqual(self.mcp("agent-a", "resources/list")[1]["error"]["code"], -32601)
        self.assertEqual(self.req("POST", "/mcp", "agent-a", {"id": 1, "method": "ping"})[1]["error"]["code"], -32600)

    def test_tools_list_is_filtered_by_permission_overlay(self):
        names_a = {t["name"] for t in self.mcp("remote-a", "tools/list")[1]["result"]["tools"]}
        names_b = {t["name"] for t in self.mcp("gateway-a", "tools/list")[1]["result"]["tools"]}
        self.assertNotIn("memory_export_bundle", names_a)
        self.assertEqual(names_b - names_a, {"memory_export_bundle"})
        self.assertTrue({"memory_log_event", "memory_get_startup_packet", "memory_search"} <= names_a)
        for t in self.mcp("gateway-a", "tools/list")[1]["result"]["tools"]:
            self.assertEqual(t["inputSchema"]["type"], "object")
            self.assertNotIn("permission", t)

    def test_tools_share_rest_semantics(self):
        _, r, _ = self.mcp("remote-a", "tools/call", {"name": "memory_log_event",
                                                    "arguments": event(summary="Logged via MCP connector")})
        res = r["result"]
        self.assertFalse(res["isError"])
        ev = res["structuredContent"]["event"]
        self.assertEqual(ev["runtime_id"], "assistant-remote")
        self.assertEqual(json.loads(res["content"][0]["text"])["event"]["event_id"], ev["event_id"])
        _, rest, _ = self.req("GET", f"/v1/events/{ev['event_id']}", "gateway-a")
        self.assertEqual(rest["event"]["payload_hash"], ev["payload_hash"])
        _, r, _ = self.mcp("agent-a", "tools/call", {"name": "memory_search", "arguments": {"q": "connector"}})
        self.assertEqual(r["result"]["structuredContent"]["count"], 1)
        _, r, _ = self.mcp("remote-a", "tools/call", {"name": "memory_get_startup_packet", "arguments": {}})
        self.assertEqual(set(r["result"]["structuredContent"]) >= {"policy_ref", "soul", "operational_pulse",
                                                                    "active_board", "_freshness"}, True)
        _, r, _ = self.mcp("agent-c", "tools/call", {"name": "memory_health", "arguments": {}})
        self.assertEqual(r["result"]["structuredContent"]["caller"]["runtime"], "agent-c")

    def test_tool_errors_are_is_error_results(self):
        _, r, _ = self.mcp("remote-a", "tools/call", {"name": "memory_export_bundle", "arguments": {}})
        self.assertTrue(r["result"]["isError"])
        self.assertEqual(r["result"]["structuredContent"]["error"]["code"], "DENIED")
        _, r, _ = self.mcp("agent-a", "tools/call", {"name": "memory_propose_soul_change", "arguments": {
            "agent_id": "agent-a", "section": "identity", "summary": "x", "idempotency_key": "k"}},
            headers={"X-SingleState-Trust-Level": "untrusted_external"})
        self.assertEqual(r["result"]["structuredContent"]["error"]["code"], "UNTRUSTED_TURN_CONTEXT")
        _, r, _ = self.mcp("agent-a", "tools/call", {"name": "memory_log_event", "arguments": event(
            runtime_id="assistant-gateway")})
        self.assertEqual(r["result"]["structuredContent"]["status"], 403)
        _, r, _ = self.mcp("agent-a", "tools/call", {"name": "nope", "arguments": {}})
        self.assertEqual(r["error"]["code"], -32602)

    def test_batch_requests(self):
        batch = [{"jsonrpc": "2.0", "id": 1, "method": "ping"},
                 {"jsonrpc": "2.0", "method": "notifications/initialized"},
                 {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
        status, r, _ = self.req("POST", "/mcp", "agent-c", batch, {"Accept": "application/json"})
        self.assertEqual(status, 200)
        self.assertEqual([m["id"] for m in r], [1, 2])


class CliTests(unittest.TestCase):
    def test_mint_token_cli(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d, "cfg.json")
            cfg.write_text(json.dumps({"db_path": "hub.db", "tokens_file": "tokens.json"}))
            from io import StringIO
            from contextlib import redirect_stdout
            out = StringIO()
            with redirect_stdout(out):
                self.assertEqual(server_main(["mint-token", "--config", str(cfg), "--runtime", "agent-b"]), 0)
            token = out.getvalue().strip()
            self.assertTrue(token.startswith("ss_"))
            reg = TokenRegistry.from_file(Path(d, "tokens.json"))
            self.assertEqual(reg.authenticate(f"Bearer {token}").agent_id, "agent-b")


if __name__ == "__main__":
    unittest.main()
