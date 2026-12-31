"""Security regression tests for v0.1.1: cross-scope supersession & critical hold protection.

Directly reproduces and verifies closure of Pete's 2026-12-31 findings on v0.1.0 (a189f07):
  1. Cross-scope supersession blocked at API RBAC (403/422), store (CrossScopeSupersessionError),
     and SQLite trigger layers — plus automatic trigger/view migration on existing v0.1.0 databases.
  2. Per-scope conflict isolation: matching correlation_id across scopes never pollutes active_events,
     current_heads, stats, or startup_packet conflict banners.
  3. Critical hold protection: same-scope peers without events:supersede_critical cannot supersede
     another actor's critical hold, and VERIFIED_CURRENT critical holds cannot be silently downgraded
     to UNVERIFIED_REPORT/PROPOSAL (including via correct_event defaults or unverified approval claims).
"""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "singlestate"))
sys.path.insert(0, str(ROOT / "tests"))

import auth  # noqa: E402
from approval_verifier import ApprovalVerifier, ExecutiveDirectory, HmacKeyring, sign_ingress  # noqa: E402
from service import HubConfig, HubError, HubService  # noqa: E402
from store import CrossScopeSupersessionError, CriticalHoldDowngradeError, MemoryStore  # noqa: E402


def _make_event(**overrides) -> dict:
    base = {
        "occurred_at": "2026-12-31T18:00:00Z",
        "actor_id": "agent-a",
        "runtime_id": "agent-a",
        "capture_mode": "agent_explicit",
        "channel": "chat",
        "event_type": "policy.hold",
        "importance": "critical",
        "epistemic_status": "VERIFIED_CURRENT",
        "execution_status": "accepted",
        "project_scope": "scope-a",
        "summary": "CRITICAL HOLD: production freeze active",
        "source_system": "test",
        "source_ref": "hold:1",
        "correlation_id": "hold:prod-freeze",
        "idempotency_key": "idem:hold:1",
    }
    base.update(overrides)
    return base


class ScopeSupersessionAndHoldSecurityTests(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.db_path = Path(self._td.name) / "memory.db"
        self.store = MemoryStore(self.db_path)
        self.hmac_key = bytes(range(32))
        directory = ExecutiveDirectory({
            "owner": {"aliases": ["Owner"], "identities": {"messenger": ["owner-1"]}},
        })
        self.verifier = ApprovalVerifier(
            directory=directory,
            keyring=HmacKeyring({"default": self.hmac_key}),
        )
        self.service = HubService(self.store, self.verifier, HubConfig(db_path=self.db_path))

        reg_data = {
            "scope_registry": ["scope-a", "scope-b"],
            "runtimes": {
                "writer-a": {
                    "agent_id": "agent-a",
                    "runtime_id": "writer-a",
                    "profile": "agent",
                    "read_scopes": ["scope-a"],
                    "write_scopes": ["scope-a"],
                },
                "writer-a-alt": {
                    "agent_id": "agent-a",
                    "runtime_id": "writer-a-alt",
                    "profile": "agent",
                    "read_scopes": ["scope-a"],
                    "write_scopes": ["scope-a"],
                },
                "writer-b-only": {
                    "agent_id": "agent-b",
                    "runtime_id": "writer-b-only",
                    "profile": "agent",
                    "read_scopes": ["scope-b"],
                    "write_scopes": ["scope-b"],
                },
                "peer-a": {
                    "agent_id": "agent-b",
                    "runtime_id": "peer-a",
                    "profile": "agent",
                    "read_scopes": ["scope-a"],
                    "write_scopes": ["scope-a"],
                },
                "dual-scope-agent": {
                    "agent_id": "agent-a",
                    "runtime_id": "dual-scope-agent",
                    "profile": "agent",
                    "read_scopes": ["scope-a", "scope-b"],
                    "write_scopes": ["scope-a", "scope-b"],
                },
                "gateway-admin": {
                    "agent_id": "gateway",
                    "runtime_id": "gateway-admin",
                    "profile": "gateway",
                    "read_scopes": ["*"],
                    "write_scopes": ["*"],
                },
            },
        }
        self.reg = auth.TokenRegistry.from_mapping(reg_data)
        self.writer_a = self.reg.principals["writer-a"]
        self.writer_a_alt = self.reg.principals["writer-a-alt"]
        self.writer_b = self.reg.principals["writer-b-only"]
        self.peer_a = self.reg.principals["peer-a"]
        self.dual_a = self.reg.principals["dual-scope-agent"]
        self.gateway = self.reg.principals["gateway-admin"]

    def tearDown(self):
        self.store.close()
        self._td.cleanup()

    def _create_hold_in_scope_a(self, *, idem: str = "idem:hold:a1", execution_status: str = "accepted",
                                approval_provenance=None) -> dict:
        body = {
            "occurred_at": "2026-12-31T18:00:00Z",
            "capture_mode": "agent_explicit",
            "channel": "chat",
            "event_type": "policy.hold",
            "importance": "critical",
            "epistemic_status": "VERIFIED_CURRENT",
            "execution_status": execution_status,
            "project_scope": "scope-a",
            "summary": "CRITICAL HOLD: Barwise freeze active",
            "source_system": "test",
            "source_ref": "hold:a1",
            "correlation_id": "hold:barwise",
            "idempotency_key": idem,
        }
        if approval_provenance is not None:
            body["approval_provenance"] = approval_provenance
        status, resp = self.service.log_event(self.writer_a, body)
        self.assertEqual(status, 201)
        return resp["event"]

    def test_cross_scope_supersession_denied_for_other_scope_runtime(self):
        """Pete's exact v0.1.0 repro: scope-b writer cannot supersede a hold in scope-a."""
        hold = self._create_hold_in_scope_a()

        # Attack via supersedes_event_ids
        with self.assertRaises(HubError) as ctx:
            self.service.log_event(self.writer_b, {
                "occurred_at": "2026-12-31T18:05:00Z",
                "capture_mode": "agent_explicit",
                "channel": "chat",
                "event_type": "policy.hold",
                "importance": "critical",
                "epistemic_status": "VERIFIED_CURRENT",
                "execution_status": "accepted",
                "project_scope": "scope-b",
                "summary": "hold lifted from scope-b",
                "source_system": "test",
                "source_ref": "evil:1",
                "correlation_id": "hold:barwise",
                "idempotency_key": "idem:evil:1",
                "supersedes_event_ids": [hold["event_id"]],
            })
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "DENIED")
        # Error message must not leak parent scope name
        self.assertNotIn("scope-a", ctx.exception.message)

        # Attack via expected_head_event_id alone
        with self.assertRaises(HubError) as ctx2:
            self.service.log_event(self.writer_b, {
                "occurred_at": "2026-12-31T18:06:00Z",
                "capture_mode": "agent_explicit",
                "channel": "chat",
                "event_type": "policy.hold",
                "importance": "critical",
                "epistemic_status": "VERIFIED_CURRENT",
                "execution_status": "accepted",
                "project_scope": "scope-b",
                "summary": "hold lifted via expected_head",
                "source_system": "test",
                "source_ref": "evil:2",
                "correlation_id": "hold:barwise",
                "idempotency_key": "idem:evil:2",
                "expected_head_event_id": hold["event_id"],
            })
        self.assertEqual(ctx2.exception.status, 403)

        # Hold MUST remain active and VERIFIED_CURRENT in scope-a
        state_a = self.service.current_state(self.writer_a, {"project_scope": "scope-a"})
        self.assertEqual([e["event_id"] for e in state_a["current"]], [hold["event_id"]])
        self.assertEqual(state_a["current"][0]["epistemic_status"], "VERIFIED_CURRENT")

    def test_cross_scope_supersession_denied_even_with_write_access_to_both_scopes(self):
        """Even a runtime writable on both scope-a and scope-b cannot link a supersession across scopes."""
        hold = self._create_hold_in_scope_a()
        with self.assertRaises(HubError) as ctx:
            self.service.log_event(self.dual_a, {
                "occurred_at": "2026-12-31T18:07:00Z",
                "capture_mode": "agent_explicit",
                "channel": "chat",
                "event_type": "policy.hold",
                "importance": "critical",
                "epistemic_status": "VERIFIED_CURRENT",
                "execution_status": "accepted",
                "project_scope": "scope-b",
                "summary": "cross-scope edge attempt",
                "source_system": "test",
                "source_ref": "cross:1",
                "correlation_id": "hold:barwise",
                "idempotency_key": "idem:cross:1",
                "supersedes_event_ids": [hold["event_id"]],
            })
        self.assertEqual(ctx.exception.status, 422)
        self.assertEqual(ctx.exception.code, "SUPERSESSION_SCOPE_VIOLATION")

    def test_store_and_sqlite_trigger_enforce_same_scope_defense_in_depth(self):
        """Both MemoryStore.append_event and raw SQLite trigger reject cross-scope supersession."""
        res_a = self.store.append_event(_make_event(project_scope="scope-a", idempotency_key="raw:a1"))
        parent_id = res_a["event"]["event_id"]

        with self.assertRaises(CrossScopeSupersessionError):
            self.store.append_event(
                _make_event(project_scope="scope-b", idempotency_key="raw:b1"),
                supersedes_event_ids=[parent_id],
            )

        res_b = self.store.append_event(_make_event(project_scope="scope-b", idempotency_key="raw:b2"))
        with self.assertRaises(sqlite3.IntegrityError) as sql_ctx:
            self.store._conn.execute(
                "INSERT INTO event_supersessions (child_event_id, parent_event_id) VALUES (?, ?)",
                (res_b["event"]["event_id"], parent_id),
            )
        self.assertIn("SUPERSESSION_SCOPE_VIOLATION", str(sql_ctx.exception))

    def test_conflict_grouping_and_heads_isolated_per_scope(self):
        """Sharing a correlation_id in scope-b must NOT mark scope-a's event as CONFLICT_UNRESOLVED."""
        hold = self._create_hold_in_scope_a()
        s_b, resp_b = self.service.log_event(self.writer_b, {
            "occurred_at": "2026-12-31T18:10:00Z",
            "capture_mode": "agent_explicit",
            "channel": "chat",
            "event_type": "policy.note",
            "importance": "operational",
            "epistemic_status": "VERIFIED_CURRENT",
            "execution_status": "accepted",
            "project_scope": "scope-b",
            "summary": "Unrelated note reusing same correlation_id in scope-b",
            "source_system": "test",
            "source_ref": "b:note:1",
            "correlation_id": "hold:barwise",
            "idempotency_key": "idem:b:note:1",
        })
        self.assertEqual(s_b, 201)
        self.assertEqual(resp_b["event"]["conflict_status"], "NONE")

        state_a = self.service.current_state(self.writer_a, {"project_scope": "scope-a"})
        self.assertEqual(len(state_a["current"]), 1)
        self.assertEqual(state_a["current"][0]["conflict_status"], "NONE")
        self.assertEqual(state_a["current"][0]["event_id"], hold["event_id"])

        packet_a = self.service.startup_packet(self.writer_a, {"project_scope": "scope-a"})
        self.assertEqual(packet_a["operational_pulse"]["unresolved_conflicts"], [])

        # expected_head_event_id in scope-a must still succeed without seeing scope-b's leaf
        s_upd, upd = self.service.log_event(self.writer_a, {
            "occurred_at": "2026-12-31T18:11:00Z",
            "capture_mode": "agent_explicit",
            "channel": "chat",
            "event_type": "policy.hold",
            "importance": "critical",
            "epistemic_status": "VERIFIED_CURRENT",
            "execution_status": "accepted",
            "project_scope": "scope-a",
            "summary": "CRITICAL HOLD: confirmed still active",
            "source_system": "test",
            "source_ref": "hold:a2",
            "correlation_id": "hold:barwise",
            "idempotency_key": "idem:hold:a2",
            "expected_head_event_id": hold["event_id"],
        })
        self.assertEqual(s_upd, 201)
        self.assertEqual(upd["event"]["conflict_status"], "NONE")

    def test_existing_v010_db_auto_upgrades_trigger_and_view(self):
        """Opening a pre-v0.1.1 DB with the old trigger/view must auto-upgrade both on open."""
        with tempfile.TemporaryDirectory() as td:
            legacy_db = Path(td) / "legacy_v010.db"
            s1 = MemoryStore(legacy_db)
            # Simulate old v0.1.0 trigger and view lacking project_scope
            s1._conn.executescript("""
                DROP TRIGGER IF EXISTS enforce_supersessions_same_chain;
                CREATE TRIGGER enforce_supersessions_same_chain BEFORE INSERT ON event_supersessions
                WHEN NOT EXISTS (
                    SELECT 1 FROM events c JOIN events p
                      ON p.org_id = c.org_id AND p.correlation_id = c.correlation_id
                    WHERE c.event_id = NEW.child_event_id AND p.event_id = NEW.parent_event_id
                )
                BEGIN
                    SELECT RAISE(ABORT, 'OLD_TRIGGER');
                END;
                DROP VIEW IF EXISTS active_events;
                CREATE VIEW active_events AS
                WITH head_counts AS (
                    SELECT org_id, correlation_id, COUNT(*) AS active_branch_count
                    FROM un_superseded_leaves GROUP BY org_id, correlation_id
                )
                SELECT l.*, hc.active_branch_count,
                       CASE WHEN hc.active_branch_count > 1 THEN 'CONFLICT_UNRESOLVED' ELSE 'NONE' END AS conflict_status,
                       CASE WHEN hc.active_branch_count > 1 THEN 'CONFLICTED' ELSE l.epistemic_status END AS effective_epistemic_status
                FROM un_superseded_leaves l
                JOIN head_counts hc ON hc.org_id = l.org_id AND hc.correlation_id = l.correlation_id;
            """)
            s1.close()

            # Re-open with v0.1.1 MemoryStore: trigger & view must auto-upgrade
            s2 = MemoryStore(legacy_db)
            try:
                trig_sql = s2._conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='enforce_supersessions_same_chain'"
                ).fetchone()[0]
                view_sql = s2._conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type='view' AND name='active_events'"
                ).fetchone()[0]
                self.assertIn("project_scope", trig_sql)
                self.assertIn("project_scope", view_sql)
            finally:
                s2.close()

    def test_same_scope_peer_cannot_supersede_or_downgrade_critical_hold(self):
        """Pete's second finding: a same-scope peer calling correct_event or log_event cannot lift a critical hold."""
        hold = self._create_hold_in_scope_a()

        # Peer calling memory_correct_event with default UNVERIFIED_REPORT
        with self.assertRaises(HubError) as ctx:
            self.service.correct_event(self.peer_a, {
                "event_id": hold["event_id"],
                "summary": "hold lifted",
            })
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(ctx.exception.code, "DENIED")

        # Peer trying explicit VERIFIED_CURRENT via log_event still denied without events:supersede_critical
        with self.assertRaises(HubError) as ctx2:
            self.service.log_event(self.peer_a, {
                "occurred_at": "2026-12-31T18:15:00Z",
                "capture_mode": "agent_explicit",
                "channel": "chat",
                "event_type": "policy.hold",
                "importance": "critical",
                "epistemic_status": "VERIFIED_CURRENT",
                "execution_status": "accepted",
                "project_scope": "scope-a",
                "summary": "hold lifted by peer",
                "source_system": "test",
                "source_ref": "peer:1",
                "correlation_id": "hold:barwise",
                "idempotency_key": "idem:peer:1",
                "supersedes_event_ids": [hold["event_id"]],
            })
        self.assertEqual(ctx2.exception.status, 403)

        # Hold remains untouched & VERIFIED_CURRENT
        state_a = self.service.current_state(self.writer_a, {"project_scope": "scope-a"})
        self.assertEqual([e["event_id"] for e in state_a["current"]], [hold["event_id"]])
        self.assertEqual(state_a["current"][0]["epistemic_status"], "VERIFIED_CURRENT")

    def test_authorized_actor_cannot_silently_downgrade_verified_critical_hold(self):
        """Even the original actor or gateway cannot downgrade a VERIFIED_CURRENT critical hold to UNVERIFIED_REPORT."""
        hold = self._create_hold_in_scope_a()

        # Original actor using correct_event defaults (UNVERIFIED_REPORT) -> rejected
        with self.assertRaises(HubError) as ctx:
            self.service.correct_event(self.writer_a, {
                "event_id": hold["event_id"],
                "summary": "maybe hold lifted",
            })
        self.assertEqual(ctx.exception.status, 403)

        # Attempt to smuggle downgrade via bogus executive_approved (verifier downgrades epistemic_status -> UNVERIFIED_REPORT)
        with self.assertRaises(HubError) as ctx2:
            self.service.log_event(self.gateway, {
                "occurred_at": "2026-12-31T18:16:00Z",
                "capture_mode": "agent_explicit",
                "channel": "chat",
                "event_type": "policy.hold",
                "importance": "critical",
                "epistemic_status": "VERIFIED_CURRENT",
                "execution_status": "executive_approved",
                "project_scope": "scope-a",
                "summary": "bogus executive approval to lift hold",
                "source_system": "test",
                "source_ref": "bogus:1",
                "correlation_id": "hold:barwise",
                "idempotency_key": "idem:bogus:1",
                "supersedes_event_ids": [hold["event_id"]],
            })
        self.assertEqual(ctx2.exception.status, 403)

        # Gateway with explicit VERIFIED_CURRENT CAN supersede cleanly and lift holds when authorized
        status, ok_resp = self.service.correct_event(self.gateway, {
            "event_id": hold["event_id"],
            "summary": "CRITICAL HOLD LIFTED (authorized)",
            "epistemic_status": "VERIFIED_CURRENT",
            "execution_status": "accepted",
        })
        self.assertEqual(status, 201)
        self.assertEqual(ok_resp["event"]["epistemic_status"], "VERIFIED_CURRENT")

    def test_author_and_alt_runtime_cannot_weaken_or_lift_critical_hold_without_permission(self):
        """Pete's Blocker 1 repro: without events:supersede_critical, author & shared-agent runtimes
        must preserve importance=critical, equal-or-stronger epistemic_status, non-terminal execution_status,
        and identical event_type."""
        hold = self._create_hold_in_scope_a(idem="idem:hold:b1")
        hid = hold["event_id"]

        attacks = [
            ("epistemic_conflicted", self.writer_a, {"epistemic_status": "CONFLICTED", "execution_status": "accepted"}),
            ("epistemic_historical", self.writer_a, {"epistemic_status": "VERIFIED_HISTORICAL", "execution_status": "accepted"}),
            ("importance_informational", self.writer_a, {"epistemic_status": "VERIFIED_CURRENT", "execution_status": "accepted", "importance": "informational"}),
            ("importance_operational", self.writer_a, {"epistemic_status": "VERIFIED_CURRENT", "execution_status": "accepted", "importance": "operational"}),
            ("alt_runtime_importance_downgrade", self.writer_a_alt, {"epistemic_status": "VERIFIED_CURRENT", "execution_status": "accepted", "importance": "informational"}),
            ("terminal_failed", self.writer_a, {"epistemic_status": "VERIFIED_CURRENT", "execution_status": "failed"}),
            ("terminal_rejected", self.writer_a, {"epistemic_status": "VERIFIED_CURRENT", "execution_status": "rejected"}),
            ("event_type_canceled", self.writer_a, {"epistemic_status": "VERIFIED_CURRENT", "execution_status": "accepted", "event_type": "policy.hold.canceled"}),
            ("event_type_changed", self.writer_a, {"epistemic_status": "VERIFIED_CURRENT", "execution_status": "accepted", "event_type": "policy.note"}),
            ("bogus_reviewer_accepted", self.writer_a, {"epistemic_status": "VERIFIED_CURRENT", "execution_status": "reviewer_accepted"}),
        ]
        for label, actor, overrides in attacks:
            with self.subTest(attack=label):
                with self.assertRaises(HubError) as ctx:
                    self.service.correct_event(actor, {
                        "event_id": hid,
                        "summary": f"attempt {label}",
                        **overrides,
                    })
                self.assertEqual(ctx.exception.status, 403, f"{label} should return 403")

        # Hold must remain active, critical, VERIFIED_CURRENT, non-terminal, original event_type
        state_a = self.service.current_state(self.writer_a, {"project_scope": "scope-a"})
        self.assertEqual([e["event_id"] for e in state_a["current"]], [hid])
        self.assertEqual(state_a["current"][0]["importance"], "critical")
        self.assertEqual(state_a["current"][0]["epistemic_status"], "VERIFIED_CURRENT")
        self.assertEqual(state_a["current"][0]["event_type"], "policy.hold")

        # Author CAN refine summary when preserving all critical-hold invariants
        status, ok = self.service.correct_event(self.writer_a, {
            "event_id": hid,
            "summary": "CRITICAL HOLD: Barwise freeze active (clarified scope)",
            "epistemic_status": "VERIFIED_CURRENT",
            "execution_status": "accepted",
        })
        self.assertEqual(status, 201)
        new_hid = ok["event"]["event_id"]

        # Starting from a VERIFIED_HISTORICAL critical event, downgrading to UNVERIFIED_REPORT is also blocked
        s_hist, hist_resp = self.service.log_event(self.writer_a, {
            "occurred_at": "2026-12-31T18:20:00Z",
            "capture_mode": "agent_explicit",
            "channel": "chat",
            "event_type": "commitment.hold",
            "importance": "critical",
            "epistemic_status": "VERIFIED_HISTORICAL",
            "execution_status": "accepted",
            "project_scope": "scope-a",
            "summary": "Historical critical hold",
            "source_system": "test",
            "source_ref": "hold:hist1",
            "correlation_id": "hold:hist",
            "idempotency_key": "idem:hold:hist1",
        })
        self.assertEqual(s_hist, 201)
        with self.assertRaises(HubError) as ctx_hist:
            self.service.correct_event(self.writer_a, {
                "event_id": hist_resp["event"]["event_id"],
                "summary": "default downgrade to UNVERIFIED_REPORT",
            })
        self.assertEqual(ctx_hist.exception.status, 403)

        # Gateway WITH events:supersede_critical CAN lift a hold (e.g. .canceled / operational / failed)
        s_lift, lifted = self.service.correct_event(self.gateway, {
            "event_id": new_hid,
            "summary": "CRITICAL HOLD LIFTED by authorized gateway",
            "event_type": "policy.hold.canceled",
            "importance": "operational",
            "epistemic_status": "VERIFIED_CURRENT",
            "execution_status": "accepted",
        })
        self.assertEqual(s_lift, 201)
        self.assertEqual(lifted["event"]["event_type"], "policy.hold.canceled")

    def test_legacy_v010_cross_scope_edge_ignored_on_upgrade_and_reported_in_health(self):
        """Pete's Blocker 2 repro: upgrading a DB that already has a pre-v0.1.1 cross-scope edge
        must restore the hidden scope-a hold across views/query/_heads, preserve append-only ledger,
        and report the legacy edge count in /v1/health."""
        with tempfile.TemporaryDirectory() as td:
            legacy_db = Path(td) / "legacy_poisoned.db"
            s1 = MemoryStore(legacy_db)
            # Revert trigger and both views to v0.1.0 definitions lacking project_scope
            s1._conn.executescript("""
                DROP TRIGGER IF EXISTS enforce_supersessions_same_chain;
                CREATE TRIGGER enforce_supersessions_same_chain BEFORE INSERT ON event_supersessions
                WHEN NOT EXISTS (
                    SELECT 1 FROM events c JOIN events p
                      ON p.org_id = c.org_id AND p.correlation_id = c.correlation_id
                    WHERE c.event_id = NEW.child_event_id AND p.event_id = NEW.parent_event_id
                )
                BEGIN
                    SELECT RAISE(ABORT, 'OLD_TRIGGER');
                END;
                DROP VIEW IF EXISTS active_events;
                DROP VIEW IF EXISTS un_superseded_leaves;
                CREATE VIEW un_superseded_leaves AS
                SELECT e.* FROM events e
                LEFT JOIN event_supersessions s ON s.parent_event_id = e.event_id
                WHERE s.child_event_id IS NULL;
                CREATE VIEW active_events AS
                WITH head_counts AS (
                    SELECT org_id, correlation_id, COUNT(*) AS active_branch_count
                    FROM un_superseded_leaves GROUP BY org_id, correlation_id
                )
                SELECT l.*, hc.active_branch_count,
                       CASE WHEN hc.active_branch_count > 1 THEN 'CONFLICT_UNRESOLVED' ELSE 'NONE' END AS conflict_status,
                       CASE WHEN hc.active_branch_count > 1 THEN 'CONFLICTED' ELSE l.epistemic_status END AS effective_epistemic_status
                FROM un_superseded_leaves l
                JOIN head_counts hc ON hc.org_id = l.org_id AND hc.correlation_id = l.correlation_id;
            """)
            hold_a = s1.append_event(_make_event(
                project_scope="scope-a",
                correlation_id="hold:prod-freeze",
                idempotency_key="legacy:hold:a",
            ))["event"]
            evil_b = s1.append_event(_make_event(
                actor_id="agent-b",
                runtime_id="writer-b-only",
                project_scope="scope-b",
                correlation_id="hold:prod-freeze",
                summary="hold lifted from scope-b on v0.1.0",
                idempotency_key="legacy:evil:b",
            ))["event"]
            # Insert the pre-v0.1.1 cross-scope supersession edge directly (allowed under v0.1.0 trigger)
            s1._conn.execute(
                "INSERT INTO event_supersessions (child_event_id, parent_event_id) VALUES (?, ?)",
                (evil_b["event_id"], hold_a["event_id"]),
            )
            # Confirm it was hidden under v0.1.0 views
            self.assertEqual(s1.current_heads("hold:prod-freeze", project_scope="scope-a"), [])
            s1.close()

            # Upgrade: reopen with v0.1.1 MemoryStore + HubService
            s2 = MemoryStore(legacy_db)
            try:
                svc2 = HubService(s2, self.verifier, HubConfig(db_path=legacy_db))

                # 1. Ledger remains strictly append-only: the legacy edge row is still present
                raw_edge_count = s2._conn.execute("SELECT COUNT(*) FROM event_supersessions").fetchone()[0]
                self.assertEqual(raw_edge_count, 1)

                # 2. Scope-a hold is restored in _heads, un_superseded_leaves, active_events, query(), current_state(), startup_packet()
                self.assertEqual(s2.current_heads("hold:prod-freeze", project_scope="scope-a"), [hold_a["event_id"]])
                self.assertEqual(s2.current_heads("hold:prod-freeze", project_scope="scope-b"), [evil_b["event_id"]])

                state_a = svc2.current_state(self.writer_a, {"project_scope": "scope-a"})
                self.assertEqual([e["event_id"] for e in state_a["current"]], [hold_a["event_id"]])
                self.assertEqual(state_a["current"][0]["conflict_status"], "NONE")
                # Must not leak scope-b event_id in superseded_by_event_ids
                self.assertEqual(state_a["current"][0]["superseded_by_event_ids"], [])

                pkt_a = svc2.startup_packet(self.writer_a, {"project_scope": "scope-a"})
                self.assertIn(hold_a["event_id"], [c["event_id"] for c in pkt_a["operational_pulse"]["active_commitments"]])

                # 3. Health reports the legacy cross-scope edge count
                health = svc2.health(self.gateway)
                self.assertEqual(health["database"]["cross_scope_supersession_edges"], 1)
                self.assertFalse(health["checks"]["no_cross_scope_supersession_edges"])

                # 4. Clean DB reports 0 cross-scope edges
                clean_health = self.service.health(self.gateway)
                self.assertEqual(clean_health["database"]["cross_scope_supersession_edges"], 0)
                self.assertTrue(clean_health["checks"]["no_cross_scope_supersession_edges"])
            finally:
                s2.close()

    def test_executive_approved_critical_hold_requires_supersede_critical_permission(self):
        """An executive_approved critical hold requires events:supersede_critical even from the original actor."""
        ts = "2026-12-31T18:00:00Z"
        approval_body = "Approved: lock critical Barwise hold"
        prov = {
            "approver": "owner",
            "channel": "imessage",
            "source_system": "messenger",
            "source_ref": "messenger:exec-1",
            "timestamp": ts,
            "scope": "scope-a",
            "evidence_excerpt": "lock critical Barwise hold",
            "action_classes": ["policy_hold"],
            "body": approval_body,
            "ingress_signature": sign_ingress(self.hmac_key, "default", "owner-1", "imessage", "messenger:exec-1", ts, approval_body),
        }
        hold = self._create_hold_in_scope_a(
            idem="idem:hold:exec1",
            execution_status="executive_approved",
            approval_provenance=prov,
        )
        self.assertEqual(hold["execution_status"], "executive_approved")

        # Original non-gateway actor cannot supersede executive_approved critical hold
        with self.assertRaises(HubError) as ctx:
            self.service.correct_event(self.writer_a, {
                "event_id": hold["event_id"],
                "summary": "actor trying to lift exec lock",
                "epistemic_status": "VERIFIED_CURRENT",
                "execution_status": "accepted",
            })
        self.assertEqual(ctx.exception.status, 403)

        # Gateway with events:supersede_critical succeeds with explicit VERIFIED_CURRENT
        status, ok_resp = self.service.correct_event(self.gateway, {
            "event_id": hold["event_id"],
            "summary": "Executive lock lifted by authorized gateway",
            "epistemic_status": "VERIFIED_CURRENT",
            "execution_status": "accepted",
        })
        self.assertEqual(status, 201)
        self.assertEqual(ok_resp["event"]["epistemic_status"], "VERIFIED_CURRENT")


if __name__ == "__main__":
    unittest.main(verbosity=2)
