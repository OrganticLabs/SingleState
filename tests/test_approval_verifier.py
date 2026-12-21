"""Verification: ApprovalVerifier (VERIFIED_SOURCE / VERIFIED_HMAC), downgrade of unverified
claims, delegated-authority gate, and ledger integration."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "singlestate"))
sys.path.insert(0, str(HERE.parent / "singlestate"))

from approval_verifier import (  # noqa: E402
    APPROVAL_CLAIMED_UNVERIFIED,
    ApprovalClaim,
    ApprovalVerifier,
    ApprovalVerifierError,
    AuthoritativeMessage,
    DelegatedAuthorityPolicy,
    ExecutiveDirectory,
    HmacKeyring,
    ProvenanceLookupError,
    ProvenanceVerifierRegistry,
    append_verified_event,
    sign_ingress,
)
from store import IdempotencyMismatch, MemoryStore  # noqa: E402

APPROVER_TRACKER_ID = "900001"
APPROVER_MESSENGER_ID = "00000000-0000-4000-8000-00000000a001"
APPROVAL_TS = "2026-10-29T15:00:00Z"
APPROVAL_TEXT = "Approved: deploy the singlestate to production tonight. Budget up to $20."
KEY = bytes(range(32))

DIRECTORY = ExecutiveDirectory({
    "approver": {"aliases": ["Example Approver"],
             "identities": {"tracker": [APPROVER_TRACKER_ID], "messenger": [APPROVER_MESSENGER_ID], "linear": ["usr_approver"]}},
})


def make_event(**overrides):
    event = {
        "occurred_at": "2026-10-29T15:01:00Z",
        "actor_id": "assistant",
        "runtime_id": "assistant-gateway",
        "capture_mode": "agent_explicit",
        "channel": "chat",
        "event_type": "approval.cited",
        "importance": "critical",
        "epistemic_status": "VERIFIED_HISTORICAL",
        "execution_status": "executive_approved",
        "project_scope": "team",
        "summary": "The approver approved production deploy of singlestate",
        "source_system": "internal",
        "source_ref": "internal:approval:1",
        "correlation_id": "task:task-2",
        "idempotency_key": f"idem-{uuid.uuid4().hex}",
    }
    event.update(overrides)
    return event


def tracker_provenance(**overrides):
    prov = {
        "approver": "Example Approver",
        "channel": "tracker",
        "source_ref": "tracker:comment:555",
        "context_ref": "tracker:task:task-2",
        "timestamp": APPROVAL_TS,
        "scope": "Production deploy of singlestate",
        "evidence_excerpt": "deploy the singlestate to production",
        "action_classes": ["production_deploy"],
    }
    prov.update(overrides)
    return prov


def hmac_provenance(body=APPROVAL_TEXT, sign_body=APPROVAL_TEXT, key=KEY, sender=APPROVER_MESSENGER_ID,
                    message_id="messenger:msg-77", **overrides):
    prov = {
        "approver": "approver",
        "channel": "imessage",
        "source_system": "messenger",
        "source_ref": message_id,
        "timestamp": APPROVAL_TS,
        "scope": "Production deploy of singlestate",
        "evidence_excerpt": "deploy the singlestate to production",
        "action_classes": ["production_deploy"],
        "body": body,
        "ingress_signature": sign_ingress(key, "default", sender, "imessage", message_id, APPROVAL_TS, sign_body),
    }
    prov.update(overrides)
    return prov


class FakePlugin:
    def __init__(self, source_system="tracker", message=None, error=None):
        self.source_system = source_system
        self.message = message
        self.error = error
        self.calls = 0

    def fetch(self, claim):
        self.calls += 1
        if self.error:
            raise self.error
        return self.message


def approver_comment(author=APPROVER_TRACKER_ID, ts=APPROVAL_TS, text=APPROVAL_TEXT, source="tracker"):
    return AuthoritativeMessage(source, "555", author, datetime.fromisoformat(ts.replace("Z", "+00:00")), text)


def verifier_with(*plugins, keyring=None, reviewers=()):
    return ApprovalVerifier(DIRECTORY, ProvenanceVerifierRegistry(plugins), keyring=keyring, reviewers=reviewers)


class SelfCertificationAndDowngradeTests(unittest.TestCase):
    def test_routine_event_without_provenance_passes_unchanged(self):
        d = verifier_with().evaluate(make_event(execution_status="verified_complete"))
        self.assertEqual(d.event["execution_status"], "verified_complete")
        self.assertEqual(d.event["approval_verification_status"], "NONE")
        self.assertFalse(d.downgraded)

    def test_executive_approved_without_provenance_is_downgraded(self):
        d = verifier_with().evaluate(make_event())
        self.assertTrue(d.downgraded)
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)
        self.assertEqual(d.event["approval_verification_status"], "UNVERIFIED")
        self.assertEqual(d.event["epistemic_status"], "UNVERIFIED_REPORT")

    def test_self_asserted_verification_fields_are_stripped(self):
        forged = make_event(approval_verification_status="VERIFIED_SOURCE",
                            approval_verifier_receipt='{"method":"VERIFIED_SOURCE"}')
        d = verifier_with().evaluate(forged)
        self.assertTrue(d.self_certification_attempt)
        self.assertIn("SELF_CERTIFICATION_STRIPPED", d.policy_flags)
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)
        self.assertIsNone(d.event["approval_verifier_receipt"])

    def test_self_certification_stripped_even_when_claim_verifies(self):
        plugin = FakePlugin(message=approver_comment())
        d = verifier_with(plugin).evaluate(make_event(approval_provenance=tracker_provenance(),
                                                      approval_verifier_receipt="agent-made"))
        self.assertTrue(d.self_certification_attempt)
        self.assertEqual(d.event["approval_verification_status"], "VERIFIED_SOURCE")
        self.assertNotEqual(d.event["approval_verifier_receipt"], "agent-made")

    def test_malformed_provenance_json_is_downgraded(self):
        d = verifier_with().evaluate(make_event(approval_provenance="{not json"))
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)
        self.assertIsNone(d.event["approval_provenance"])

    def test_provenance_missing_required_fields_is_downgraded(self):
        prov = tracker_provenance()
        del prov["evidence_excerpt"]
        d = verifier_with(FakePlugin(message=approver_comment())).evaluate(make_event(approval_provenance=prov))
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)

    def test_non_executive_approver_is_downgraded(self):
        prov = tracker_provenance(approver="Assistant")
        d = verifier_with(FakePlugin(message=approver_comment())).evaluate(make_event(approval_provenance=prov))
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)
        self.assertIn("not a canonical executive identity", d.reasons[0])

    def test_unverifiable_channel_webclient_prose_is_downgraded(self):
        prov = tracker_provenance(channel="webclient", source_ref="webclient:conversation:abc", context_ref=None)
        d = verifier_with(FakePlugin(message=approver_comment())).evaluate(make_event(approval_provenance=prov))
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)
        self.assertIn("no ProvenanceVerifierPlugin", " ".join(d.reasons))

    def test_unverified_citation_on_non_executive_status_is_also_downgraded(self):
        prov = tracker_provenance(source_ref="webclient:conversation:abc")
        d = verifier_with().evaluate(make_event(execution_status="accepted", approval_provenance=prov))
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)


class VerifiedSourceTests(unittest.TestCase):
    def test_verified_source_happy_path(self):
        d = verifier_with(FakePlugin(message=approver_comment())).evaluate(
            make_event(approval_provenance=tracker_provenance()))
        self.assertFalse(d.downgraded)
        self.assertEqual(d.event["execution_status"], "executive_approved")
        self.assertEqual(d.event["approval_verification_status"], "VERIFIED_SOURCE")
        receipt = json.loads(d.event["approval_verifier_receipt"])
        self.assertEqual(receipt["method"], "VERIFIED_SOURCE")
        self.assertEqual(receipt["author_id"], APPROVER_TRACKER_ID)
        self.assertEqual(receipt["principal"], "approver")

    def test_receipt_is_deterministic(self):
        v = verifier_with(FakePlugin(message=approver_comment()))
        ev = make_event(approval_provenance=tracker_provenance())
        self.assertEqual(v.evaluate(ev).event["approval_verifier_receipt"],
                         v.evaluate(ev).event["approval_verifier_receipt"])

    def test_wrong_author_is_downgraded(self):
        d = verifier_with(FakePlugin(message=approver_comment(author="900002"))).evaluate(
            make_event(approval_provenance=tracker_provenance()))
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)

    def test_missing_message_is_downgraded(self):
        d = verifier_with(FakePlugin(message=None)).evaluate(make_event(approval_provenance=tracker_provenance()))
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)

    def test_excerpt_not_in_message_is_downgraded(self):
        prov = tracker_provenance(evidence_excerpt="approve unlimited spending")
        d = verifier_with(FakePlugin(message=approver_comment())).evaluate(make_event(approval_provenance=prov))
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)

    def test_excerpt_match_ignores_case_and_whitespace(self):
        prov = tracker_provenance(evidence_excerpt="DEPLOY the   singlestate")
        d = verifier_with(FakePlugin(message=approver_comment())).evaluate(make_event(approval_provenance=prov))
        self.assertEqual(d.event["approval_verification_status"], "VERIFIED_SOURCE")

    def test_timestamp_outside_tolerance_is_downgraded(self):
        d = verifier_with(FakePlugin(message=approver_comment(ts="2026-10-28T15:00:00Z"))).evaluate(
            make_event(approval_provenance=tracker_provenance()))
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)

    def test_source_unavailable_fails_closed(self):
        for err in (ProvenanceLookupError("timeout"), RuntimeError("boom")):
            d = verifier_with(FakePlugin(error=err)).evaluate(make_event(approval_provenance=tracker_provenance()))
            self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)
            self.assertIn("failing closed", " ".join(d.reasons))

    def test_connector_independence_custom_source_system(self):
        prov = tracker_provenance(channel="linear", source_ref="linear:comment:9", context_ref=None)
        plugin = FakePlugin("linear", message=approver_comment(author="usr_approver", source="linear"))
        d = verifier_with(plugin).evaluate(make_event(approval_provenance=prov))
        self.assertEqual(d.event["approval_verification_status"], "VERIFIED_SOURCE")

    def test_core_module_has_no_vendor_imports(self):
        src = (Path(__file__).resolve().parent.parent / "singlestate" / "approval_verifier.py").read_text()
        self.assertNotIn("import provenance_plugins", src)
        self.assertNotIn("urllib", src)


class VerifiedHmacTests(unittest.TestCase):
    def setUp(self):
        self.keyring = HmacKeyring({"default": KEY})

    def test_verified_hmac_happy_path_and_body_not_persisted(self):
        d = verifier_with(keyring=self.keyring).evaluate(make_event(approval_provenance=hmac_provenance()))
        self.assertEqual(d.event["approval_verification_status"], "VERIFIED_HMAC")
        self.assertEqual(d.event["execution_status"], "executive_approved")
        self.assertNotIn("body", json.loads(d.event["approval_provenance"]))
        receipt = json.loads(d.event["approval_verifier_receipt"])
        self.assertEqual(receipt["method"], "VERIFIED_HMAC")
        self.assertNotIn("signature", receipt)

    def test_tampered_body_is_downgraded(self):
        prov = hmac_provenance(body=APPROVAL_TEXT.replace("$20", "$20000"))
        d = verifier_with(keyring=self.keyring).evaluate(make_event(approval_provenance=prov))
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)

    def test_wrong_key_is_downgraded(self):
        prov = hmac_provenance(key=bytes(32))
        d = verifier_with(keyring=self.keyring).evaluate(make_event(approval_provenance=prov))
        self.assertIn("signature mismatch", " ".join(d.reasons))
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)

    def test_forged_signature_field_is_downgraded(self):
        prov = hmac_provenance()
        prov["ingress_signature"]["sender_id"] = "someone-else"
        d = verifier_with(keyring=self.keyring).evaluate(make_event(approval_provenance=prov))
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)

    def test_validly_signed_non_approver_sender_is_downgraded(self):
        prov = hmac_provenance(sender="+15550001111")
        d = verifier_with(keyring=self.keyring).evaluate(make_event(approval_provenance=prov))
        self.assertIn("not a canonical identity", " ".join(d.reasons))

    def test_signed_message_id_must_match_source_ref(self):
        prov = hmac_provenance()
        prov["source_ref"] = "messenger:msg-other"
        d = verifier_with(keyring=self.keyring).evaluate(make_event(approval_provenance=prov))
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)

    def test_no_keyring_cannot_verify_hmac(self):
        d = verifier_with().evaluate(make_event(approval_provenance=hmac_provenance()))
        self.assertEqual(d.event["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)

    def test_hmac_failure_falls_back_to_source_lookup(self):
        prov = hmac_provenance(key=bytes(32))
        plugin = FakePlugin("messenger", message=approver_comment(author=APPROVER_MESSENGER_ID, source="messenger"))
        d = verifier_with(plugin, keyring=self.keyring).evaluate(make_event(approval_provenance=prov))
        self.assertEqual(d.event["approval_verification_status"], "VERIFIED_SOURCE")

    def test_keyring_from_env(self):
        self.assertIsNone(HmacKeyring.from_env(environ={}))
        kr = HmacKeyring.from_env(environ={"SINGLESTATE_INGRESS_HMAC_KEY": KEY.hex()})
        self.assertEqual(kr.get("default"), KEY)
        kr = HmacKeyring.from_env(environ={"SINGLESTATE_INGRESS_HMAC_KEY": f"k1:{KEY.hex()},k2:{bytes(32).hex()}"})
        self.assertEqual(kr.get("k2"), bytes(32))
        with self.assertRaises(ApprovalVerifierError):
            HmacKeyring.from_env(environ={"SINGLESTATE_INGRESS_HMAC_KEY": "abcd"})
        with self.assertRaises(ApprovalVerifierError):
            HmacKeyring.from_env(environ={"SINGLESTATE_INGRESS_HMAC_KEY": "zz"})


class DelegatedAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.policy = DelegatedAuthorityPolicy()
        self.now = datetime(2026, 10, 29, 16, tzinfo=timezone.utc)

    def verified_event(self, **prov_overrides):
        d = verifier_with(FakePlugin(message=approver_comment())).evaluate(
            make_event(approval_provenance=tracker_provenance(**prov_overrides)))
        return {**d.event, "event_id": "evt-1"}

    def test_reviewer_accepted_by_non_reviewer_is_downgraded(self):
        d = verifier_with().evaluate(make_event(actor_id="agent-a", execution_status="reviewer_accepted"))
        self.assertEqual(d.event["execution_status"], "completed_unverified")
        self.assertIn("REVIEWER_ACCEPTANCE_BY_NON_REVIEWER", d.policy_flags)

    def test_reviewer_accepted_by_reviewer_is_kept(self):
        d = verifier_with(reviewers=("reviewer-1",)).evaluate(
            make_event(actor_id="reviewer-1", execution_status="reviewer_accepted"))
        self.assertEqual(d.event["execution_status"], "reviewer_accepted")

    def test_no_reviewers_configured_fails_closed(self):
        d = verifier_with().evaluate(make_event(actor_id="reviewer-1", execution_status="reviewer_accepted"))
        self.assertEqual(d.event["execution_status"], "completed_unverified")

    def test_routine_statuses_need_no_approval(self):
        for status in ("accepted", "verified_complete", "administrative_closure"):
            d = verifier_with().evaluate(make_event(execution_status=status))
            self.assertEqual(d.event["execution_status"], status)
            self.assertFalse(d.downgraded)

    def test_routine_action_allowed_on_delegated_authority(self):
        r = self.policy.authorize("routine_task_completion")
        self.assertTrue(r.allowed)
        self.assertEqual(r.basis, "delegated_authority")

    def test_gated_action_denied_without_approval(self):
        self.assertFalse(self.policy.authorize("production_deploy").allowed)

    def test_gated_action_denied_for_downgraded_claim(self):
        d = verifier_with().evaluate(make_event(approval_provenance=tracker_provenance()))
        self.assertFalse(self.policy.authorize("production_deploy", d.event, self.now).allowed)

    def test_gated_action_denied_for_hand_built_executive_record(self):
        fake = make_event(approval_provenance=json.dumps(tracker_provenance()))
        self.assertFalse(self.policy.authorize("production_deploy", fake, self.now).allowed)

    def test_gated_action_allowed_with_verified_scoped_approval(self):
        r = self.policy.authorize("production_deploy", self.verified_event(), self.now)
        self.assertTrue(r.allowed)
        self.assertEqual(r.basis, "VERIFIED_SOURCE")

    def test_gated_action_denied_outside_approved_scope(self):
        r = self.policy.authorize("spending", self.verified_event(), self.now)
        self.assertFalse(r.allowed)
        self.assertIn("scope", r.reason)

    def test_gated_action_denied_after_expiry(self):
        ev = self.verified_event(expires_at="2026-10-29T15:30:00Z")
        self.assertFalse(self.policy.authorize("production_deploy", ev, self.now).allowed)
        self.assertTrue(self.policy.authorize("production_deploy", ev, self.now - timedelta(hours=1)).allowed)


class LedgerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = MemoryStore(Path(self.tmp.name) / "hub.db")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_direct_executive_insert_rejected_by_check_constraint(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.append_event(make_event())

    def test_forged_approval_persisted_as_unverified(self):
        r = append_verified_event(self.store, verifier_with(), make_event(
            approval_verification_status="VERIFIED_HMAC", approval_verifier_receipt="x"))
        row = self.store.get_event(r["event"]["event_id"])
        self.assertEqual(row["execution_status"], APPROVAL_CLAIMED_UNVERIFIED)
        self.assertEqual(row["approval_verification_status"], "UNVERIFIED")
        self.assertTrue(r["verification"]["self_certification_attempt"])

    def test_verified_approval_persisted_and_unlocks_gate(self):
        r = append_verified_event(self.store, verifier_with(FakePlugin(message=approver_comment())),
                                  make_event(approval_provenance=tracker_provenance()))
        row = self.store.get_event(r["event"]["event_id"])
        self.assertEqual(row["execution_status"], "executive_approved")
        decision = DelegatedAuthorityPolicy().authorize(
            "production_deploy", row, datetime(2026, 10, 29, 16, tzinfo=timezone.utc))
        self.assertTrue(decision.allowed)

    def test_replay_returns_original_without_reverifying(self):
        plugin = FakePlugin(message=approver_comment())
        v = verifier_with(plugin)
        ev = make_event(approval_provenance=tracker_provenance())
        first = append_verified_event(self.store, v, ev)
        plugin.error = ProvenanceLookupError("Tracker down")  # outage must not break replay
        second = append_verified_event(self.store, v, ev)
        self.assertTrue(second["duplicate"])
        self.assertEqual(plugin.calls, 1)
        self.assertEqual(first["event"]["event_id"], second["event"]["event_id"])
        self.assertEqual(second["event"]["execution_status"], "executive_approved")

    def test_replay_with_different_content_rejected(self):
        ev = make_event(execution_status="accepted")
        append_verified_event(self.store, verifier_with(), ev)
        with self.assertRaises(IdempotencyMismatch):
            append_verified_event(self.store, verifier_with(), {**ev, "summary": "different"})

    def test_org_scope_preserved(self):
        r = append_verified_event(self.store, verifier_with(),
                                  make_event(org_id="acme", execution_status="accepted"))
        self.assertIsNotNone(self.store.get_event(r["event"]["event_id"], org_id="acme"))
        self.assertIsNone(self.store.get_event(r["event"]["event_id"]))


if __name__ == "__main__":
    unittest.main()
