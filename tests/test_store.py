"""Verification: schema, pragmas, append-only, DAG supersession, OCC, FTS5, WAL bounds."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import threading
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "singlestate"))
sys.path.insert(0, str(HERE.parent / "singlestate"))

from store import (  # noqa: E402
    WAL_SIZE_LIMIT_BYTES,
    ConcurrencyConflict,
    EventValidationError,
    IdempotencyMismatch,
    MemoryStore,
    UnknownParentEvent,
    uuid7,
)

_seq = 0


def make_event(correlation_id: str = "cal:evt_123", **overrides):
    global _seq
    _seq += 1
    event = {
        "occurred_at": f"2026-10-29T14:{_seq % 60:02d}:00Z",
        "actor_id": "assistant",
        "runtime_id": "assistant-gateway",
        "capture_mode": "adapter_auto",
        "channel": "chat",
        "event_type": "calendar.rescheduled",
        "importance": "operational",
        "epistemic_status": "VERIFIED_HISTORICAL",
        "execution_status": "verified_complete",
        "project_scope": "project-alpha",
        "summary": f"Meeting update number {_seq}",
        "source_system": "gcal",
        "source_ref": f"gcal:evt_123:rev{_seq}",
        "correlation_id": correlation_id,
        "idempotency_key": f"idem-{_seq}-{uuid.uuid4().hex}",
    }
    event.update(overrides)
    return event


class StoreTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "singlestate.db"
        self.store = MemoryStore(self.db)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def append(self, **kw):
        supersedes = kw.pop("supersedes", None)
        expected = kw.pop("expected", None)
        return self.store.append_event(make_event(**kw), supersedes, expected)["event"]["event_id"]


class TestSchemaAndPragmas(StoreTestCase):
    def test_events_columns_strict(self):
        conn = sqlite3.connect(self.db)
        cols = [r[1] for r in conn.execute("PRAGMA table_info(events)")]
        self.assertEqual(len(cols), 23)
        self.assertEqual(cols[:2], ["event_id", "org_id"])
        strict = {r[1]: r[5] for r in conn.execute("PRAGMA table_list") if r[1] in ("events", "event_supersessions")}
        self.assertEqual(strict, {"events": 1, "event_supersessions": 1})
        idx = {r[1] for r in conn.execute("PRAGMA index_list(events)")}
        self.assertTrue({"idx_events_org_correlation", "idx_events_org_scope"} <= idx)
        conn.close()

    def test_bounded_pragmas(self):
        s = self.store
        self.assertEqual(s.pragma("journal_mode"), "wal")
        self.assertEqual(s.pragma("synchronous"), 1)  # NORMAL
        self.assertEqual(s.pragma("busy_timeout"), 5000)
        self.assertEqual(s.pragma("wal_autocheckpoint"), 1000)
        self.assertEqual(s.pragma("journal_size_limit"), WAL_SIZE_LIMIT_BYTES)
        self.assertEqual(s.pragma("cache_size"), -4096)
        self.assertEqual(s.pragma("temp_store"), 1)  # FILE
        self.assertEqual(s.pragma("foreign_keys"), 1)

    def test_reopen_is_idempotent(self):
        eid = self.append()
        self.store.close()
        self.store = MemoryStore(self.db)
        self.assertIsNotNone(self.store.get_event(eid))

    def test_strict_rejects_wrong_type(self):
        conn = sqlite3.connect(self.db)
        row = dict(self.store.get_event(self.append()))
        row.update(event_id="x", idempotency_key="y", summary=b"\x00blob")
        cols = ", ".join(row)
        with self.assertRaises(sqlite3.IntegrityError):
            conn.execute(f"INSERT INTO events ({cols}) VALUES ({', '.join('?' * len(row))})", list(row.values()))
        conn.close()

    def test_uuid7_format(self):
        a, b = uuid7(), uuid7()
        self.assertEqual(uuid.UUID(a).version, 7)
        self.assertEqual(uuid.UUID(a).variant, uuid.RFC_4122)
        self.assertNotEqual(a, b)


class TestAppendOnlyAndApprovalGate(StoreTestCase):
    def test_events_cannot_be_updated_or_deleted(self):
        eid = self.append()
        conn = sqlite3.connect(self.db)
        for sql in ("UPDATE events SET summary = 'x' WHERE event_id = ?", "DELETE FROM events WHERE event_id = ?"):
            with self.assertRaisesRegex(sqlite3.IntegrityError, "APPEND_ONLY_VIOLATION"):
                conn.execute(sql, (eid,))
        conn.close()

    def test_supersessions_cannot_be_updated_or_deleted(self):
        e1 = self.append()
        e2 = self.append(supersedes=[e1])
        conn = sqlite3.connect(self.db)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "APPEND_ONLY_VIOLATION"):
            conn.execute("DELETE FROM event_supersessions WHERE child_event_id = ?", (e2,))
        with self.assertRaisesRegex(sqlite3.IntegrityError, "APPEND_ONLY_VIOLATION"):
            conn.execute("UPDATE event_supersessions SET parent_event_id = ? WHERE child_event_id = ?", (e2, e2))
        conn.close()

    def test_executive_approved_requires_verified_receipt(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.append(execution_status="executive_approved", approval_verification_status="UNVERIFIED")
        with self.assertRaises(sqlite3.IntegrityError):
            self.append(execution_status="executive_approved", approval_verification_status="VERIFIED_HMAC")
        eid = self.append(
            execution_status="executive_approved",
            approval_verification_status="VERIFIED_HMAC",
            approval_verifier_receipt="hmac-sha256:abc",
            approval_provenance={"approver": "Example Approver", "channel": "imessage", "source_ref": "msg:1"},
        )
        self.assertEqual(json.loads(self.store.get_event(eid)["approval_provenance"])["approver"], "Example Approver")

    def test_enumerated_statuses_rejected(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.append(epistemic_status="TRUST_ME")

    def test_validation(self):
        with self.assertRaises(EventValidationError):
            self.store.append_event({"summary": "x"})
        with self.assertRaises(EventValidationError):
            self.store.append_event(make_event(event_id="forged"))

    def test_open_connector_strings(self):
        eid = self.append(channel="discord", source_system="linear", source_ref="linear:ISS-1")
        self.assertEqual(self.store.get_event(eid)["channel"], "discord")


class TestIdempotency(StoreTestCase):
    def test_duplicate_returns_original(self):
        ev = make_event()
        first = self.store.append_event(ev)
        second = self.store.append_event(ev)
        self.assertFalse(first["duplicate"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(first["event"]["event_id"], second["event"]["event_id"])
        self.assertEqual(sum(1 for _ in self.store.iter_events_jsonl()), 1)

    def test_key_reuse_with_different_content_rejected(self):
        ev = make_event()
        self.store.append_event(ev)
        with self.assertRaises(IdempotencyMismatch):
            self.store.append_event({**ev, "summary": "different"})


class TestDagSupersession(StoreTestCase):
    def test_case_a_linear_update(self):
        e1 = self.append()
        e2 = self.append(supersedes=[e1])
        active = self.store.active_events(correlation_id="cal:evt_123")
        self.assertEqual([a["event_id"] for a in active], [e2])
        self.assertEqual(active[0]["active_branch_count"], 1)
        self.assertEqual(active[0]["conflict_status"], "NONE")
        self.assertEqual(active[0]["effective_epistemic_status"], "VERIFIED_HISTORICAL")

    def test_case_b_expected_head_mismatch_409(self):
        e1 = self.append()
        e2 = self.append(expected=e1)  # supersedes e1 implicitly
        self.assertEqual(self.store.current_heads("cal:evt_123"), [e2])
        with self.assertRaises(ConcurrencyConflict) as ctx:
            self.append(expected=e1)
        self.assertEqual(ctx.exception.current_heads, [e2])
        self.assertEqual(len(list(self.store.iter_events_jsonl())), 2)  # nothing persisted on conflict

    def test_expected_head_rejected_while_conflicted(self):
        e1 = self.append()
        e2 = self.append(supersedes=[e1])
        self.append(supersedes=[e1])
        with self.assertRaises(ConcurrencyConflict):
            self.append(expected=e2)

    def test_case_c_fork_flags_conflict_then_merge_resolves(self):
        e1 = self.append()
        e2 = self.append(supersedes=[e1], channel="chat")
        e3 = self.append(supersedes=[e1], channel="imessage")
        active = self.store.active_events(correlation_id="cal:evt_123")
        self.assertEqual({a["event_id"] for a in active}, {e2, e3})
        for a in active:
            self.assertEqual(a["active_branch_count"], 2)
            self.assertEqual(a["conflict_status"], "CONFLICT_UNRESOLVED")
            self.assertEqual(a["effective_epistemic_status"], "CONFLICTED")
        self.assertEqual(len(self.store.active_events(conflicts_only=True)), 2)

        e4 = self.append(supersedes=[e2, e3], epistemic_status="VERIFIED_CURRENT")
        active = self.store.active_events(correlation_id="cal:evt_123")
        self.assertEqual([(a["event_id"], a["conflict_status"]) for a in active], [(e4, "NONE")])
        self.assertEqual(active[0]["effective_epistemic_status"], "VERIFIED_CURRENT")
        for eid in (e1, e2, e3):
            self.assertIsNotNone(self.store.get_event(eid))  # history remains auditable

    def test_unlinked_dual_heads_conflict(self):
        self.append()
        self.append()
        self.assertEqual(len(self.store.active_events(conflicts_only=True)), 2)

    def test_correlations_independent(self):
        self.append(correlation_id="task:a")
        self.append(correlation_id="task:b")
        self.assertEqual(self.store.active_events(conflicts_only=True), [])

    def test_unknown_parent(self):
        with self.assertRaises(UnknownParentEvent):
            self.append(supersedes=["does-not-exist"])

    def test_cross_correlation_edge_rejected(self):
        e1 = self.append(correlation_id="task:a")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "SUPERSESSION_SCOPE_VIOLATION"):
            self.append(correlation_id="task:b", supersedes=[e1])
        self.assertEqual(len(list(self.store.iter_events_jsonl())), 1)  # child rolled back with edge

    def test_cycle_rejected_at_db_level(self):
        e1 = self.append()
        e2 = self.append(supersedes=[e1])
        conn = sqlite3.connect(self.db)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "SUPERSESSION_CYCLE_VIOLATION"):
            conn.execute("INSERT INTO event_supersessions VALUES (?, ?)", (e1, e2))
        with self.assertRaises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO event_supersessions VALUES (?, ?)", (e2, e2))
        conn.close()


class TestOrgScoping(StoreTestCase):
    def test_same_correlation_different_orgs_do_not_conflict(self):
        self.append(org_id="default")
        self.append(org_id="acme")
        self.assertEqual(self.store.active_events(org_id="default", conflicts_only=True), [])
        self.assertEqual(len(self.store.active_events(org_id="acme")), 1)

    def test_cross_org_parent_invisible(self):
        e1 = self.append(org_id="acme")
        with self.assertRaises(UnknownParentEvent):
            self.append(org_id="default", supersedes=[e1])
        self.assertIsNone(self.store.get_event(e1, org_id="default"))

    def test_default_org(self):
        eid = self.append()
        self.assertEqual(self.store.get_event(eid)["org_id"], "default")


class TestFts5(StoreTestCase):
    def test_search_active_and_superseded(self):
        e1 = self.append(summary="Dentist appointment Friday 2pm")
        e2 = self.append(summary="Dentist appointment moved to Monday 10am", supersedes=[e1])
        self.append(correlation_id="task:x", summary="Unrelated Tracker review")
        hits = self.store.search("dentist")
        self.assertEqual([h["event_id"] for h in hits], [e2])
        self.assertEqual(hits[0]["conflict_status"], "NONE")
        all_hits = self.store.search("dentist", include_superseded=True)
        self.assertEqual({h["event_id"] for h in all_hits}, {e1, e2})
        self.assertEqual(self.store.search("dentist", org_id="acme"), [])

    def test_search_injection_safe(self):
        self.append(summary='Quote "this" AND that')
        for q in ('"', "AND", "NEAR(", "summary:*", "-) OR ("):
            self.store.search(q)  # must not raise
        self.assertEqual(len(self.store.search('"this"')), 1)

    def test_rebuild(self):
        self.append(summary="rebuild target")
        self.store.rebuild_fts()
        self.assertEqual(len(self.store.search("rebuild target")), 1)


class TestConcurrencyAndWal(StoreTestCase):
    def test_racing_writers_single_winner(self):
        e1 = self.append()
        results: list[str] = []
        barrier = threading.Barrier(8)

        def worker(i: int):
            store = MemoryStore(self.db)
            try:
                barrier.wait()
                store.append_event(make_event(summary=f"racer {i}"), expected_head_event_id=e1)
                results.append("ok")
            except ConcurrencyConflict:
                results.append("409")
            finally:
                store.close()

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count("ok"), 1)
        self.assertEqual(results.count("409"), 7)
        self.assertEqual(self.store.active_events(conflicts_only=True), [])

    def test_wal_bounded_after_500_writes(self):
        stores = [MemoryStore(self.db) for _ in range(4)]
        threads = [
            threading.Thread(target=lambda s=s, n=n: [s.append_event(make_event(correlation_id=f"w{n}:{i}"))
                                                       for i in range(125)])
            for n, s in enumerate(stores)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertLessEqual(self.store.wal_size_bytes(), WAL_SIZE_LIMIT_BYTES)
        busy, _, _ = self.store.checkpoint("TRUNCATE")
        self.assertEqual(busy, 0)
        self.assertEqual(self.store.wal_size_bytes(), 0)
        self.assertEqual(sum(1 for _ in self.store.iter_events_jsonl()), 500)
        for s in stores:
            s.close()


class TestExport(StoreTestCase):
    def test_jsonl_export(self):
        e1 = self.append()
        e2 = self.append(supersedes=[e1])
        self.append(org_id="acme")
        events = [json.loads(line) for line in self.store.iter_events_jsonl()]
        edges = [json.loads(line) for line in self.store.iter_supersessions_jsonl()]
        self.assertEqual([e["event_id"] for e in events], [e1, e2])
        self.assertEqual(len(events[0]), 23)
        self.assertEqual(edges, [{"child_event_id": e2, "parent_event_id": e1}])


if __name__ == "__main__":
    unittest.main(verbosity=2)
