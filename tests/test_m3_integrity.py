"""M3 tests: fail-closed quick_check, stopword-aware search & ranking, advisory-only related heads."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "singlestate"))

import store as store_mod  # noqa: E402
from test_server import ServerTestBase  # noqa: E402


class QuickCheckIntegrityTests(unittest.TestCase):
    def test_valid_db_passes_quick_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "ok.db"
            with store_mod.MemoryStore(db) as st:
                ok, details = st.quick_check()
                self.assertTrue(ok)
                self.assertEqual(details, ["ok"])

    def test_corrupted_db_fails_closed_on_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "corrupt.db"
            db.write_bytes(b"not a valid sqlite database header" * 200)
            with self.assertRaises(store_mod.DatabaseIntegrityError):
                store_mod.MemoryStore(db)

    def test_midfile_corruption_fails_closed_on_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "midcorrupt.db"
            with store_mod.MemoryStore(db) as st:
                st.append_event({
                    "occurred_at": "2026-12-19T12:00:00Z",
                    "actor_id": "agent-a",
                    "runtime_id": "agent-a",
                    "capture_mode": "agent_explicit",
                    "channel": "cli",
                    "event_type": "note.seed",
                    "importance": "operational",
                    "epistemic_status": "UNVERIFIED_REPORT",
                    "execution_status": "requested",
                    "project_scope": "shared",
                    "summary": "Seed event for integrity corruption test " + ("x" * 400),
                    "source_system": "test",
                    "source_ref": "seed:1",
                    "correlation_id": "c:seed",
                    "idempotency_key": "idem:seed",
                })
                st.checkpoint("TRUNCATE")
            raw = bytearray(db.read_bytes())
            self.assertGreater(len(raw), 4096)
            # Corrupt interior B-tree page bytes past the SQLite file header.
            for idx in range(4096, min(len(raw), 8192)):
                raw[idx] ^= 0xFF
            db.write_bytes(bytes(raw))
            with self.assertRaises(store_mod.DatabaseIntegrityError):
                store_mod.MemoryStore(db)


class SearchStopwordAndRankingTests(ServerTestBase):
    def _seed(self, **kw):
        s, b, _ = self.post_event(**kw)
        self.assertEqual(s, 201, b)
        return b["event"]

    def test_stopword_aware_any_term_avoids_stopword_noise(self):
        self._seed(summary="The weather is sunny with clear skies", correlation_id="n:weather")
        self._seed(summary="Payment webhook timeout is 15 seconds", correlation_id="d:timeout")
        s, b, _ = self.req("GET", "/v1/events/search?q=" + urllib.parse.quote("what is the payment timeout"), "agent-a")
        self.assertEqual(s, 200, b)
        self.assertEqual(b["match_mode"], "any_term")
        self.assertEqual([r["correlation_id"] for r in b["results"]], ["d:timeout"])

    def test_all_stopword_query_does_not_crash(self):
        self._seed(summary="This is what we decided", correlation_id="d:stop")
        s, b, _ = self.req("GET", "/v1/events/search?q=" + urllib.parse.quote("what is this"), "agent-a")
        self.assertEqual(s, 200, b)
        self.assertGreaterEqual(b["count"], 1)

    def test_verified_and_head_win_ranking_ties(self):
        self._seed(summary="Retry backoff policy", correlation_id="d:unv", epistemic_status="UNVERIFIED_REPORT")
        self._seed(summary="Retry backoff policy", correlation_id="d:ver", epistemic_status="VERIFIED_CURRENT")
        s, b, _ = self.req("GET", "/v1/events/search?q=" + urllib.parse.quote("Retry backoff policy"), "agent-a")
        self.assertEqual(s, 200, b)
        self.assertEqual(b["results"][0]["correlation_id"], "d:ver")

        v1 = self._seed(summary="Circuit breaker threshold", correlation_id="d:cb", epistemic_status="VERIFIED_CURRENT")
        v2 = self._seed(summary="Circuit breaker threshold", correlation_id="d:cb", epistemic_status="VERIFIED_CURRENT",
                        expected_head_event_id=v1["event_id"])
        s, b, _ = self.req("GET", "/v1/events/search?q=" + urllib.parse.quote("Circuit breaker threshold") + "&include_superseded=true",
                           "agent-a")
        self.assertEqual(s, 200, b)
        self.assertEqual(b["results"][0]["event_id"], v2["event_id"])
        self.assertTrue(b["results"][0]["is_head"])


class AdvisoryRelatedHeadsTests(ServerTestBase):
    def _post(self, **kw):
        s, b, _ = self.post_event(**kw)
        self.assertEqual(s, 201, b)
        return b

    def test_advisory_hint_without_silent_supersession(self):
        first = self._post(
            summary="API rate limit is 120 requests per minute",
            correlation_id="d:rate-v1",
            event_type="decision.limits",
        )
        second = self._post(
            summary="API rate limit is 240 requests per minute",
            correlation_id="d:rate-v2",
            event_type="decision.limits",
        )
        hints = second["possible_related_heads"]
        self.assertEqual(len(hints), 1)
        self.assertEqual(hints[0]["event_id"], first["event"]["event_id"])
        self.assertEqual(hints[0]["advisory"], "advisory_only_no_auto_supersession")
        # Strictly advisory: ZERO supersession edges created; both remain active heads.
        st = self.httpd.service.store
        self.assertEqual(st.supersession_edges("default", [first["event"]["event_id"], second["event"]["event_id"]]), [])
        self.assertEqual(st.current_heads("d:rate-v1"), [first["event"]["event_id"]])
        self.assertEqual(st.current_heads("d:rate-v2"), [second["event"]["event_id"]])

    def test_staging_and_prod_lookalikes_stay_distinct(self):
        self._post(
            summary="API rate limit is 120 requests per minute in prod",
            correlation_id="d:rate-prod",
            event_type="decision.limits",
        )
        staging = self._post(
            summary="API rate limit is 120 requests per minute in staging",
            correlation_id="d:rate-staging",
            event_type="decision.limits",
        )
        self.assertEqual(staging["possible_related_heads"], [])

    def test_advisory_hints_never_cross_private_scopes(self):
        self._post(
            runtime="remote-a",
            project_scope="agent:assistant",
            summary="API rate limit is 120 requests per minute",
            correlation_id="d:priv-rate",
            event_type="decision.limits",
        )
        shared = self._post(
            runtime="agent-a",
            summary="API rate limit is 240 requests per minute",
            correlation_id="d:shared-rate",
            event_type="decision.limits",
        )
        self.assertEqual(shared["possible_related_heads"], [])

    def test_explicit_supersession_and_duplicate_skip_hints(self):
        first = self._post(
            summary="Deployment window starts Friday morning",
            correlation_id="d:window-1",
            event_type="decision.deploy",
        )
        self._post(
            summary="Deployment window starts Friday afternoon",
            correlation_id="d:window-2",
            event_type="decision.deploy",
        )
        corr = self._post(
            summary="Deployment window moved to Monday morning",
            correlation_id="d:window-1",
            event_type="decision.deploy",
            expected_head_event_id=first["event"]["event_id"],
        )
        self.assertEqual(corr["possible_related_heads"], [])


if __name__ == "__main__":
    unittest.main()
