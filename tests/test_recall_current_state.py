"""Relaxed/bounded FTS recall, project-scoped current state and the MCP write/correct contract."""

from __future__ import annotations

import sys
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "singlestate"))
sys.path.insert(0, str(HERE.parent / "singlestate"))

import store as store_mod  # noqa: E402
from test_server import ServerTestBase, event  # noqa: E402

SCOPE = "project-alpha"


def _call(t, runtime, name, args):
    _, body, _ = t.mcp(runtime, "tools/call", {"name": name, "arguments": args})
    return body["result"]["structuredContent"], body["result"]["isError"]


class RelaxedRecallTests(ServerTestBase):
    def _seed(self, **kw):
        s, b, _ = self.post_event(**kw)
        self.assertEqual(s, 201, b)
        return b["event"]

    def search(self, q, runtime="agent-a", extra=""):
        s, b, _ = self.req("GET", f"/v1/events/search?q={urllib.parse.quote(q)}{extra}", runtime)
        self.assertEqual(s, 200, b)
        return b

    def test_natural_multi_term_and_or_queries(self):
        self._seed(summary="Pricing: Pro plan is $29/mo", correlation_id="d:price", event_type="decision.pricing")
        self._seed(summary="Tagline: Built for teams that ship before lunch", correlation_id="d:tag",
                   event_type="decision.tagline")
        r = self.search("pricing OR tagline OR rate limit")
        self.assertEqual({x["correlation_id"] for x in r["results"]}, {"d:price", "d:tag"})
        self.assertEqual(r["match_mode"], "any_term")
        r = self.search("tagline OR Pro OR price")
        self.assertEqual(r["count"], 2)
        r = self.search("what is the Pro plan price")  # natural language: relaxed, ranked
        self.assertEqual(r["results"][0]["correlation_id"], "d:price")
        self.assertEqual(r["match_mode"], "any_term")
        r = self.search("Pro plan")
        self.assertEqual(r["match_mode"], "all_terms")

    def test_substring_fallback_and_honest_zero(self):
        self._seed(summary="rate-limit is 120req/min", correlation_id="d:rl")
        r = self.search("120req/min")
        self.assertEqual(r["count"], 1)
        self.assertIn(r["match_mode"], ("all_terms", "any_term", "substring"))
        r = self.search("ate-lim")  # partial token: deterministic exact-substring fallback
        self.assertEqual((r["count"], r["match_mode"]), (1, "substring"))
        r = self.search("zzz qqq")
        self.assertEqual((r["count"], r["match_mode"], r["results"]), (0, "none", []))

    def test_aged_events_and_over_100_events_are_found(self):
        old = (datetime.now(timezone.utc) - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        with mock.patch.object(store_mod, "utc_now", return_value=old):
            self._seed(summary="Launch codename is Kestrel", correlation_id="d:aged")
        for i in range(130):
            self._seed(summary=f"filler note number {i}", correlation_id=f"f:{i}", event_type="note.filler")
        sp = self.req("GET", f"/v1/startup-packet?project_scope={SCOPE}", "agent-a")[1]
        recent_ids = {e["correlation_id"] for e in sp["operational_pulse"]["recent_stream"]}
        self.assertNotIn("d:aged", recent_ids)  # outside 48h / 100 stream
        r = self.search("codename Kestrel launch")
        self.assertEqual([x["correlation_id"] for x in r["results"]], ["d:aged"])

    def test_query_bounds_and_injection(self):
        self._seed(summary="alpha beta")
        for q in ('" OR *', "NEAR(alpha", "summary:alpha OR 1=1", "*", "a " * 1500):
            s, b, _ = self.req("GET", "/v1/events/search?q=" + urllib.parse.quote(q), "agent-a")
            self.assertEqual(s, 200, q)
        s, b, _ = self.req("GET", "/v1/events/search?q=alpha&limit=999999", "agent-a")
        self.assertEqual(s, 200)
        big, err = _call(self, "agent-a", "memory_search", {"q": "alpha " + "x" * 20000})
        self.assertFalse(err)
        self.assertEqual(big["match_mode"], "any_term")  # bounded to the first 256 chars, still answers
        _, err = _call(self, "agent-a", "memory_search", {"q": 123})
        self.assertTrue(err)

    def test_relaxed_search_never_crosses_scope(self):
        s, b, _ = self.post_event(runtime="remote-a", summary="secret roadmap pricing", project_scope="agent:assistant")
        self.assertEqual(s, 201, b)
        s, b, _ = self.req("GET", "/v1/events/search?q=secret%20roadmap%20pricing", "agent-a")
        self.assertEqual(b["count"], 0)
        s, b, _ = self.req("GET", "/v1/events/search?q=secret%20roadmap%20pricing", "remote-a")
        self.assertEqual(b["count"], 1)
        s, b, _ = self.req("GET", "/v1/events/search?q=secret&project_scope=agent:assistant", "agent-a")
        self.assertEqual(s, 403)


class CurrentStateTests(ServerTestBase):
    def _seed(self, **kw):
        s, b, _ = self.post_event(**kw)
        self.assertEqual(s, 201, b)
        return b["event"]

    def state(self, runtime="agent-a", qs=f"project_scope={SCOPE}"):
        return self.req("GET", f"/v1/current-state?{qs}", runtime)

    def test_current_vs_superseded_independent_of_window(self):
        old = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        with mock.patch.object(store_mod, "utc_now", return_value=old):
            v1 = self._seed(summary="Price $29", correlation_id="d:p", event_type="decision.pricing")
            self._seed(summary="Tagline T", correlation_id="d:t", event_type="decision.tagline")
        v2 = self._seed(summary="Price $39", correlation_id="d:p", event_type="decision.pricing",
                        expected_head_event_id=v1["event_id"])
        for i in range(150):
            self._seed(summary=f"noise {i}", correlation_id=f"n:{i}", event_type="note.noise")
        s, b, _ = self.state(qs=f"project_scope={SCOPE}&event_type_prefix=decision.")
        self.assertEqual(s, 200)
        cur = {c["correlation_id"]: c for c in b["current"]}
        self.assertEqual(set(cur), {"d:p", "d:t"})
        self.assertEqual(cur["d:p"]["summary"], "Price $39")
        self.assertEqual(cur["d:p"]["state"], "CURRENT")
        self.assertEqual(cur["d:p"]["supersedes_event_ids"], [v1["event_id"]])
        self.assertEqual([x["summary"] for x in b["superseded"]], ["Price $29"])
        self.assertEqual(b["superseded"][0]["state"], "SUPERSEDED")
        self.assertEqual(b["superseded"][0]["superseded_by_event_ids"], [v2["event_id"]])
        self.assertEqual(self.state(qs=f"project_scope={SCOPE}&include_superseded=false")[1]["superseded"], [])

    def test_no_leakage_and_scope_rules(self):
        self._seed(summary="x", correlation_id="d:x")
        s, b, _ = self.state()
        blob = str(b)
        for forbidden in ("policy_ref", "soul", "default", "approval_", "runtime_id", "org_id", "SOUL_NOT_FOUND"):
            self.assertNotIn(forbidden, blob.replace("default-", ""), forbidden)
        self.assertEqual(self.state(qs="")[0], 400)  # scope required
        self.assertEqual(self.state(qs="project_scope=agent:assistant")[0], 403)
        self.assertEqual(self.state(runtime="agent-b", qs=f"project_scope={SCOPE}&limit=abc")[0], 400)
        self.assertEqual(self.req("GET", f"/v1/current-state?project_scope={SCOPE}")[0], 401)


class McpContractTests(ServerTestBase):
    def test_schema_documents_enum_and_minimal_required(self):
        _, body, _ = self.mcp("agent-a", "tools/list")
        tools = {t["name"]: t for t in body["result"]["tools"]}
        schema = tools["memory_log_event"]["inputSchema"]
        self.assertEqual(set(schema["required"]), {"project_scope", "summary", "event_type"})
        self.assertEqual(set(schema["properties"]["execution_status"]["enum"]), set(store_mod.EXECUTION_STATUSES))
        self.assertIn("memory_correct_event", tools)
        self.assertIn("memory_get_current_state", tools)

    def test_minimal_write_defaults_and_idempotent_retry(self):
        args = {"project_scope": SCOPE, "summary": "Rate limit is 120 req/min", "event_type": "decision.limits"}
        a, err = _call(self, "agent-a", "memory_log_event", args)
        self.assertFalse(err, a)
        self.assertEqual(a["event"]["execution_status"], "requested")
        self.assertEqual(a["event"]["epistemic_status"], "UNVERIFIED_REPORT")
        b, _ = _call(self, "agent-a", "memory_log_event", args)
        self.assertTrue(b["duplicate"])
        self.assertEqual(a["event"]["event_id"], b["event"]["event_id"])

    def test_invalid_enum_is_clear_400_and_approval_not_relaxed(self):
        args = {"project_scope": SCOPE, "summary": "s", "event_type": "decision.x", "execution_status": "approved"}
        p, err = _call(self, "agent-a", "memory_log_event", args)
        self.assertTrue(err)
        self.assertEqual(p["error"]["code"], "INVALID_EVENT")
        self.assertIn("accepted", p["error"]["allowed"])
        args["execution_status"] = "executive_approved"
        p, err = _call(self, "agent-a", "memory_log_event", args)
        self.assertFalse(err)
        self.assertNotEqual(p["event"]["execution_status"], "executive_approved")  # still downgraded/unverified
        # unauthenticated / wrong-scope writes still refused
        s, _, _ = self.req("POST", "/mcp", None, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                  "params": {"name": "memory_log_event", "arguments": args}})
        self.assertEqual(s, 401)
        p, err = _call(self, "agent-a", "memory_log_event", {**args, "execution_status": "accepted",
                                                          "project_scope": "agent:assistant"})
        self.assertTrue(err)
        self.assertEqual(p["status"], 403)

    def test_correction_contract(self):
        w, _ = _call(self, "agent-a", "memory_log_event", {"project_scope": SCOPE, "summary": "Price $29",
                                                         "event_type": "decision.pricing",
                                                         "epistemic_status": "VERIFIED_CURRENT"})
        head = w["event"]["event_id"]
        c, err = _call(self, "agent-b", "memory_correct_event", {"event_id": head, "summary": "Price $39"})
        self.assertFalse(err, c)
        self.assertEqual(c["event"]["correlation_id"], w["event"]["correlation_id"])
        self.assertEqual(c["event"]["expected_head_event_id"], head)
        self.assertEqual(c["event"]["actor_id"], "agent-b")
        # stale correction against the old head -> conflict with current_heads
        s, err = _call(self, "agent-a", "memory_correct_event", {"event_id": head, "summary": "Price $49"})
        self.assertTrue(err)
        self.assertEqual((s["error"]["code"], s["status"]), ("CONFLICT", 409))
        self.assertEqual(s["error"]["current_heads"], [c["event"]["event_id"]])
        # retry of the identical correction is idempotent
        c2, err = _call(self, "agent-b", "memory_correct_event", {"event_id": head, "summary": "Price $39"})
        self.assertFalse(err)
        self.assertTrue(c2["duplicate"])
        # missing/unknown/hidden inputs
        for bad in ({"summary": "x"}, {"event_id": head}, {"event_id": "nope", "summary": "x"},
                    {"event_id": head, "summary": "x", "project_scope": "agent:assistant"},
                    {"event_id": head, "summary": "x", "correlation_id": "other"}):
            p, err = _call(self, "agent-a", "memory_correct_event", bad)
            self.assertTrue(err, bad)
        st, _ = _call(self, "agent-a", "memory_get_current_state", {"project_scope": SCOPE})
        self.assertEqual([x["summary"] for x in st["current"]], ["Price $39"])
        self.assertEqual([x["summary"] for x in st["superseded"]], ["Price $29"])


class TrustDefaultTests(ServerTestBase):
    """Omitted statuses never promote: nothing becomes VERIFIED or accepted unless the caller says so."""

    def test_omitted_correction_is_unverified_and_requested(self):
        w, _ = _call(self, "agent-a", "memory_log_event", {"project_scope": SCOPE, "summary": "Price $29",
                                                         "event_type": "decision.pricing",
                                                         "epistemic_status": "VERIFIED_CURRENT",
                                                         "execution_status": "accepted"})
        c, err = _call(self, "agent-b", "memory_correct_event",
                       {"event_id": w["event"]["event_id"], "summary": "Price $39"})
        self.assertFalse(err, c)
        self.assertEqual(c["event"]["epistemic_status"], "UNVERIFIED_REPORT")
        self.assertEqual(c["event"]["execution_status"], "requested")
        st, _ = _call(self, "agent-a", "memory_get_current_state", {"project_scope": SCOPE})
        head = st["current"][0]
        self.assertEqual(head["summary"], "Price $39")
        self.assertEqual(head["epistemic_status"], "UNVERIFIED_REPORT")

    def test_explicit_statuses_are_honoured_and_validated(self):
        w, _ = _call(self, "agent-a", "memory_log_event", {"project_scope": SCOPE, "summary": "A",
                                                         "event_type": "decision.x", "execution_status": "accepted"})
        self.assertEqual(w["event"]["execution_status"], "accepted")
        c, err = _call(self, "agent-a", "memory_correct_event",
                       {"event_id": w["event"]["event_id"], "summary": "B", "execution_status": "accepted",
                        "epistemic_status": "VERIFIED_CURRENT"})
        self.assertFalse(err, c)
        self.assertEqual((c["event"]["execution_status"], c["event"]["epistemic_status"]),
                         ("accepted", "VERIFIED_CURRENT"))
        for field in ("execution_status", "epistemic_status"):
            p, err = _call(self, "agent-a", "memory_correct_event",
                           {"event_id": c["event"]["event_id"], "summary": "C", field: "bogus"})
            self.assertTrue(err)
            self.assertEqual(p["error"]["code"], "INVALID_EVENT")

    def test_schema_documents_defaults(self):
        _, body, _ = self.mcp("agent-a", "tools/list")
        tools = {t["name"]: t for t in body["result"]["tools"]}
        self.assertIn("requested", tools["memory_log_event"]["description"])
        self.assertNotIn("execution_status=accepted", tools["memory_log_event"]["description"])
        props = tools["memory_correct_event"]["inputSchema"]["properties"]
        self.assertIn("UNVERIFIED_REPORT", props["epistemic_status"]["description"])
        self.assertIn("requested", props["execution_status"]["description"])

    def test_prior_stored_accepted_events_unchanged_and_rest_path_untouched(self):
        # Pre-existing accepted/verified events (explicit, as stored before the change) read back as-is.
        w, _ = _call(self, "agent-a", "memory_log_event", {"project_scope": SCOPE, "summary": "Legacy",
                                                         "event_type": "decision.legacy",
                                                         "epistemic_status": "VERIFIED_CURRENT",
                                                         "execution_status": "accepted"})
        st, _ = _call(self, "agent-a", "memory_get_current_state", {"project_scope": SCOPE})
        ev = st["current"][0]
        self.assertEqual(ev["execution_status"], "accepted")
        self.assertEqual(ev["epistemic_status"], "VERIFIED_CURRENT")
        # REST POST /v1/events keeps whatever the caller sent (no MCP defaulting involved).
        _, e, _ = self.post_event("agent-a", project_scope=SCOPE, execution_status="accepted")
        self.assertEqual(e["event"]["execution_status"], "accepted")


if __name__ == "__main__":
    unittest.main()
