"""ApprovalVerifier & delegated-authority policy enforcement.

* Agent runtimes cannot self-certify: caller-supplied ``approval_verification_status`` /
  ``approval_verifier_receipt`` are discarded and recomputed here.
* Plugin lookup ``VERIFIED_SOURCE``: an out-of-band lookup through a registered ``ProvenanceVerifierPlugin``
  confirms the cited message exists, was authored by a canonical executive identity, and matches the
  claimed timestamp and evidence excerpt.
* HMAC ingress ``VERIFIED_HMAC``: an ingress gateway signature over
  ``(sender_id, channel, message_id, timestamp, body_sha256)`` made with ``SINGLESTATE_INGRESS_HMAC_KEY``.
* Anything else is downgraded to ``approval_claimed_unverified`` / ``UNVERIFIED`` / ``UNVERIFIED_REPORT``
  and can never unlock a gated action.

Connector-independent: this module knows no vendor. Deployments may register lookup plugins keyed by an open
``source_system`` string; none are bundled, so by default only the HMAC route can verify an approval.
Standard library only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping, Protocol, runtime_checkable

from store import DEFAULT_ORG_ID, IdempotencyMismatch, MemoryStore

EXECUTIVE_APPROVED = "executive_approved"
APPROVAL_CLAIMED_UNVERIFIED = "approval_claimed_unverified"
VERIFIED_STATUSES = frozenset({"VERIFIED_SOURCE", "VERIFIED_HMAC"})
HMAC_KEY_ENV = "SINGLESTATE_INGRESS_HMAC_KEY"
HMAC_MIN_KEY_BYTES = 32
HMAC_DOMAIN = b"singlestate-ingress-v1\n"
RECEIPT_VERSION = 1

# Genuine exceptions that require explicit, verifiable executive authorization.
GATED_ACTION_CLASSES = frozenset({
    "spending",
    "material_scope_change",
    "production_deploy",
    "security_sensitive",
    "live_trading",
    "normative_soul_mutation",
    "gated_execution",
})

# Fields that identify "the same submission" for idempotent replay (verifier-managed fields excluded,
# because a replay must return the original receipt without re-running out-of-band verification).
_REPLAY_IDENTITY_FIELDS = (
    "org_id", "actor_id", "runtime_id", "channel", "event_type",
    "project_scope", "summary", "source_system", "source_ref", "correlation_id",
)


class ApprovalVerifierError(Exception):
    """Misconfiguration of the verifier (bad key material, malformed directory)."""


class ClaimMalformed(ValueError):
    """``approval_provenance`` is missing fields required for independent verification."""


class ProvenanceLookupError(Exception):
    """A plugin could not reach or parse its authoritative source. Verification fails closed."""


# --------------------------------------------------------------------------- time helpers


def parse_rfc3339(value: Any) -> datetime:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and value:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    else:
        raise ValueError(f"not an RFC3339 timestamp: {value!r}")
    if dt.tzinfo is None:
        raise ValueError(f"timestamp must carry a timezone: {value!r}")
    return dt.astimezone(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_text(text: str) -> str:
    return " ".join(text.split()).casefold()


# --------------------------------------------------------------------------- claim model


@dataclass(frozen=True)
class ApprovalClaim:
    """Parsed ``approval_provenance`` JSON (provenance fields)."""

    approver: str
    channel: str
    source_system: str
    source_ref: str
    timestamp: datetime
    scope: str
    evidence_excerpt: str
    context_ref: str | None = None
    action_classes: tuple[str, ...] = ()
    expires_at: datetime | None = None
    ingress_signature: Mapping[str, Any] | None = None
    body: str | None = None

    @classmethod
    def from_provenance(cls, prov: Mapping[str, Any]) -> "ApprovalClaim":
        missing = [k for k in ("approver", "channel", "source_ref", "timestamp", "scope", "evidence_excerpt")
                   if not prov.get(k)]
        if missing:
            raise ClaimMalformed(f"approval_provenance missing {missing}")
        source_ref = str(prov["source_ref"])
        source_system = str(prov.get("source_system") or source_ref.split(":", 1)[0]).strip().lower()
        try:
            ts = parse_rfc3339(prov["timestamp"])
            expires = parse_rfc3339(prov["expires_at"]) if prov.get("expires_at") else None
        except ValueError as exc:
            raise ClaimMalformed(str(exc)) from exc
        classes = prov.get("action_classes") or ()
        if isinstance(classes, str) or not all(isinstance(c, str) for c in classes):
            raise ClaimMalformed("action_classes must be a list of strings")
        sig = prov.get("ingress_signature")
        if sig is not None and not isinstance(sig, Mapping):
            raise ClaimMalformed("ingress_signature must be an object")
        return cls(
            approver=str(prov["approver"]),
            channel=str(prov["channel"]),
            source_system=source_system,
            source_ref=source_ref,
            timestamp=ts,
            scope=str(prov["scope"]),
            evidence_excerpt=str(prov["evidence_excerpt"]),
            context_ref=prov.get("context_ref"),
            action_classes=tuple(classes),
            expires_at=expires,
            ingress_signature=sig,
            body=prov.get("body"),
        )


def _load_provenance(raw: Any) -> dict[str, Any] | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, Mapping):
        return dict(raw)
    try:
        value = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise ClaimMalformed(f"approval_provenance is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ClaimMalformed("approval_provenance must be a JSON object")
    return value


def _persisted_provenance(prov: Mapping[str, Any]) -> str:
    """Provenance as stored: the raw message body is never persisted (only its hash, via the receipt)."""
    kept = {k: v for k, v in prov.items() if k != "body"}
    return json.dumps(kept, sort_keys=True, ensure_ascii=False)


# --------------------------------------------------------------------------- plugins & identity


@dataclass(frozen=True)
class AuthoritativeMessage:
    """What a plugin read from the authoritative system using the hub's own read-only credentials."""

    source_system: str
    message_id: str
    author_id: str
    timestamp: datetime
    text: str


@runtime_checkable
class ProvenanceVerifierPlugin(Protocol):
    """Out-of-band lookup for one ``source_system``. Return None if the message does not exist;
    raise ProvenanceLookupError if the source cannot be consulted."""

    source_system: str

    def fetch(self, claim: ApprovalClaim) -> AuthoritativeMessage | None: ...


class ProvenanceVerifierRegistry:
    def __init__(self, plugins: Iterable[ProvenanceVerifierPlugin] = ()):
        self._plugins: dict[str, ProvenanceVerifierPlugin] = {}
        for p in plugins:
            self.register(p)

    def register(self, plugin: ProvenanceVerifierPlugin) -> None:
        key = plugin.source_system.strip().lower()
        if not key:
            raise ApprovalVerifierError("plugin source_system must be non-empty")
        self._plugins[key] = plugin

    def get(self, source_system: str) -> ProvenanceVerifierPlugin | None:
        return self._plugins.get(source_system.strip().lower())

    def source_systems(self) -> list[str]:
        return sorted(self._plugins)


class ExecutiveDirectory:
    """Canonical executive identities per open ``source_system`` slug.

    Config shape (JSON)::

        {"principals": {"approver-1": {"aliases": ["Example Approver"],
                                       "identities": {"chat": ["<user id>"], "email": ["<address>"]}}}}
    """

    def __init__(self, principals: Mapping[str, Mapping[str, Any]]):
        self._aliases: dict[str, str] = {}
        self._ids: dict[str, dict[str, frozenset[str]]] = {}
        for name, spec in principals.items():
            key = name.strip().casefold()
            identities = spec.get("identities") or {}
            if not isinstance(identities, Mapping):
                raise ApprovalVerifierError(f"identities for {name!r} must be an object")
            self._ids[key] = {
                str(sys_).strip().lower(): frozenset(str(i) for i in ids) for sys_, ids in identities.items()
            }
            for alias in [name, *(spec.get("aliases") or [])]:
                self._aliases[str(alias).strip().casefold()] = key

    @classmethod
    def from_json_file(cls, path: str | os.PathLike[str]) -> "ExecutiveDirectory":
        with open(path, encoding="utf-8") as fh:
            return cls(json.load(fh)["principals"])

    def principal_for(self, approver: str) -> str | None:
        return self._aliases.get(approver.strip().casefold())

    def is_identity(self, principal: str, source_system: str, sender_id: str) -> bool:
        return str(sender_id) in self._ids.get(principal, {}).get(source_system.strip().lower(), frozenset())


# --------------------------------------------------------------------------- HMAC ingress (HMAC route)


class HmacKeyring:
    """Ingress verifier keys, loaded only in the hub process (never exposed to LLM subprocesses).

    ``SINGLESTATE_INGRESS_HMAC_KEY`` is either a single hex key (key id ``default``) or a comma-separated
    ``key_id:hexkey`` list to support rotation.
    """

    def __init__(self, keys: Mapping[str, bytes]):
        for kid, key in keys.items():
            if len(key) < HMAC_MIN_KEY_BYTES:
                raise ApprovalVerifierError(f"HMAC key {kid!r} shorter than {HMAC_MIN_KEY_BYTES} bytes")
        self._keys = dict(keys)

    @classmethod
    def from_env(cls, var: str = HMAC_KEY_ENV, environ: Mapping[str, str] | None = None) -> "HmacKeyring | None":
        raw = (environ if environ is not None else os.environ).get(var, "").strip()
        if not raw:
            return None
        keys: dict[str, bytes] = {}
        try:
            for part in raw.split(","):
                kid, _, hexkey = part.strip().rpartition(":")
                keys[kid or "default"] = bytes.fromhex(hexkey)
        except ValueError:
            raise ApprovalVerifierError(f"{var} is not valid hex key material") from None
        return cls(keys)

    def get(self, key_id: str) -> bytes | None:
        return self._keys.get(key_id)


def ingress_signing_payload(sender_id: str, channel: str, message_id: str, timestamp: str, body_sha256: str) -> bytes:
    fields = [str(sender_id), str(channel), str(message_id), str(timestamp), str(body_sha256)]
    return HMAC_DOMAIN + json.dumps(fields, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_ingress(key: bytes, key_id: str, sender_id: str, channel: str, message_id: str,
                 timestamp: str, body: str) -> dict[str, str]:
    """Ingress-side helper: produce the ``ingress_signature`` envelope."""
    body_sha256 = _sha256(body)
    sig = hmac.new(key, ingress_signing_payload(sender_id, channel, message_id, timestamp, body_sha256),
                   hashlib.sha256).hexdigest()
    return {"key_id": key_id, "sender_id": sender_id, "channel": channel, "message_id": message_id,
            "timestamp": timestamp, "body_sha256": body_sha256, "signature": sig}


# --------------------------------------------------------------------------- verifier


@dataclass
class VerificationDecision:
    event: dict[str, Any]
    approval_verification_status: str
    downgraded: bool = False
    self_certification_attempt: bool = False
    reasons: list[str] = field(default_factory=list)
    policy_flags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "approval_verification_status": self.approval_verification_status,
            "execution_status": self.event["execution_status"],
            "epistemic_status": self.event["epistemic_status"],
            "downgraded": self.downgraded,
            "self_certification_attempt": self.self_certification_attempt,
            "reasons": list(self.reasons),
            "policy_flags": list(self.policy_flags),
        }


class ApprovalVerifier:
    """Normalizes every inbound event before it reaches ``MemoryStore.append_event``."""

    def __init__(
        self,
        directory: ExecutiveDirectory,
        registry: ProvenanceVerifierRegistry | None = None,
        keyring: HmacKeyring | None = None,
        timestamp_tolerance_seconds: int = 300,
        reviewers: Iterable[str] = (),
    ):
        self.directory = directory
        self.registry = registry or ProvenanceVerifierRegistry()
        self.keyring = keyring
        self.tolerance = timedelta(seconds=timestamp_tolerance_seconds)
        self.reviewers = frozenset(r.casefold() for r in reviewers)

    def evaluate(self, event: Mapping[str, Any]) -> VerificationDecision:
        ev = dict(event)
        self_cert = (
            ev.get("approval_verification_status") not in (None, "", "NONE")
            or ev.get("approval_verifier_receipt") not in (None, "")
        )
        ev["approval_verification_status"] = "NONE"
        ev["approval_verifier_receipt"] = None
        decision = VerificationDecision(event=ev, approval_verification_status="NONE",
                                        self_certification_attempt=self_cert)
        if self_cert:
            decision.policy_flags.append("SELF_CERTIFICATION_STRIPPED")

        try:
            prov = _load_provenance(ev.get("approval_provenance"))
        except ClaimMalformed as exc:
            ev["approval_provenance"] = None
            self._downgrade(decision, f"malformed approval_provenance: {exc}")
            return self._apply_delegated_rules(decision)

        if prov is None:
            ev["approval_provenance"] = None
            if ev.get("execution_status") == EXECUTIVE_APPROVED:
                self._downgrade(decision, "executive_approved claimed without approval_provenance")
            return self._apply_delegated_rules(decision)

        ev["approval_provenance"] = _persisted_provenance(prov)
        try:
            claim = ApprovalClaim.from_provenance(prov)
        except ClaimMalformed as exc:
            self._downgrade(decision, str(exc))
            return self._apply_delegated_rules(decision)

        status, receipt, reasons = self._verify(claim)
        decision.reasons.extend(reasons)
        if status in VERIFIED_STATUSES:
            ev["approval_verification_status"] = status
            ev["approval_verifier_receipt"] = receipt
            decision.approval_verification_status = status
        else:
            self._downgrade(decision, None)
        return self._apply_delegated_rules(decision)

    # -- paths

    def _verify(self, claim: ApprovalClaim) -> tuple[str, str | None, list[str]]:
        reasons: list[str] = []
        principal = self.directory.principal_for(claim.approver)
        if principal is None:
            return "UNVERIFIED", None, [f"approver {claim.approver!r} is not a canonical executive identity"]

        if claim.ingress_signature is not None:
            receipt, why = self._verify_hmac(claim, principal)
            if receipt:
                return "VERIFIED_HMAC", receipt, []
            reasons.append(f"HMAC: {why}")

        plugin = self.registry.get(claim.source_system)
        if plugin is None:
            reasons.append(f"no ProvenanceVerifierPlugin registered for source_system {claim.source_system!r}")
            return "UNVERIFIED", None, reasons
        receipt, why = self._verify_source(claim, principal, plugin)
        if receipt:
            return "VERIFIED_SOURCE", receipt, []
        reasons.append(f"SOURCE: {why}")
        return "UNVERIFIED", None, reasons

    def _verify_hmac(self, claim: ApprovalClaim, principal: str) -> tuple[str | None, str]:
        if self.keyring is None:
            return None, "no ingress HMAC keyring configured"
        sig = claim.ingress_signature or {}
        needed = ("key_id", "sender_id", "channel", "message_id", "timestamp", "body_sha256", "signature")
        if any(not isinstance(sig.get(k), str) or not sig.get(k) for k in needed):
            return None, "ingress_signature envelope incomplete"
        key = self.keyring.get(sig["key_id"])
        if key is None:
            return None, f"unknown key_id {sig['key_id']!r}"
        expected = hmac.new(key, ingress_signing_payload(sig["sender_id"], sig["channel"], sig["message_id"],
                                                         sig["timestamp"], sig["body_sha256"]),
                            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig["signature"]):
            return None, "signature mismatch"
        if sig["message_id"] != claim.source_ref:
            return None, "signed message_id does not match source_ref"
        if sig["channel"] != claim.channel:
            return None, "signed channel does not match claimed channel"
        if not self.directory.is_identity(principal, claim.source_system, sig["sender_id"]):
            return None, "signed sender_id is not a canonical identity of the approver"
        try:
            signed_ts = parse_rfc3339(sig["timestamp"])
        except ValueError:
            return None, "signed timestamp unparseable"
        if abs(signed_ts - claim.timestamp) > self.tolerance:
            return None, "claimed timestamp outside tolerance of signed timestamp"
        if claim.body is None or _sha256(claim.body) != sig["body_sha256"]:
            return None, "message body missing or does not match signed body_sha256"
        if _normalize_text(claim.evidence_excerpt) not in _normalize_text(claim.body):
            return None, "evidence_excerpt not present in signed message body"
        return _receipt({
            "method": "VERIFIED_HMAC", "principal": principal, "key_id": sig["key_id"],
            "sender_id": sig["sender_id"], "channel": sig["channel"], "message_id": sig["message_id"],
            "timestamp": sig["timestamp"], "body_sha256": sig["body_sha256"],
            "signature_sha256": _sha256(sig["signature"]),
        }), ""

    def _verify_source(self, claim: ApprovalClaim, principal: str,
                       plugin: ProvenanceVerifierPlugin) -> tuple[str | None, str]:
        try:
            msg = plugin.fetch(claim)
        except ProvenanceLookupError as exc:
            return None, f"authoritative source unavailable ({exc}); failing closed"
        except Exception as exc:  # a broken plugin must never elevate trust
            return None, f"plugin error {type(exc).__name__}; failing closed"
        if msg is None:
            return None, f"source_ref {claim.source_ref!r} not found in authoritative source"
        if not self.directory.is_identity(principal, claim.source_system, msg.author_id):
            return None, "authoritative author is not a canonical identity of the approver"
        if abs(msg.timestamp - claim.timestamp) > self.tolerance:
            return None, "claimed timestamp outside tolerance of authoritative timestamp"
        if _normalize_text(claim.evidence_excerpt) not in _normalize_text(msg.text):
            return None, "evidence_excerpt not present in authoritative message text"
        return _receipt({
            "method": "VERIFIED_SOURCE", "principal": principal, "verifier": claim.source_system,
            "source_ref": claim.source_ref, "message_id": msg.message_id, "author_id": msg.author_id,
            "timestamp": _iso(msg.timestamp), "text_sha256": _sha256(msg.text),
        }), ""

    # -- policy

    def _downgrade(self, decision: VerificationDecision, reason: str | None) -> None:
        ev = decision.event
        ev["approval_verification_status"] = "UNVERIFIED"
        ev["approval_verifier_receipt"] = None
        ev["execution_status"] = APPROVAL_CLAIMED_UNVERIFIED
        ev["epistemic_status"] = "UNVERIFIED_REPORT"
        decision.approval_verification_status = "UNVERIFIED"
        decision.downgraded = True
        if reason:
            decision.reasons.append(reason)

    def _apply_delegated_rules(self, decision: VerificationDecision) -> VerificationDecision:
        """Routine statuses are fine; a review acceptance must come from a configured reviewer (none by default)."""
        ev = decision.event
        if ev.get("execution_status") == "reviewer_accepted" and \
                str(ev.get("actor_id", "")).casefold() not in self.reviewers:
            ev["execution_status"] = "completed_unverified"
            ev["epistemic_status"] = "UNVERIFIED_REPORT"
            decision.downgraded = True
            decision.policy_flags.append("REVIEWER_ACCEPTANCE_BY_NON_REVIEWER")
            decision.reasons.append(f"actor {ev.get('actor_id')!r} is not a designated reviewer")
        return decision


def _receipt(body: dict[str, Any]) -> str:
    # Deterministic (no wall-clock fields) so idempotent replays hash identically.
    return json.dumps({"v": RECEIPT_VERSION, **body}, sort_keys=True, separators=(",", ":"))


# --------------------------------------------------------------------------- delegated authority gate


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    basis: str
    reason: str


class DelegatedAuthorityPolicy:
    """Delegated-authority gate: routine work proceeds on delegated authority; genuine exceptions need a
    verified ``executive_approved`` event whose provenance scope names the action class."""

    def __init__(self, gated_action_classes: Iterable[str] = GATED_ACTION_CLASSES):
        self.gated = frozenset(gated_action_classes)

    def authorize(self, action_class: str, approval_event: Mapping[str, Any] | None = None,
                  now: datetime | None = None) -> AuthorizationDecision:
        if action_class not in self.gated:
            return AuthorizationDecision(True, "delegated_authority", "routine work within delegated scope")
        if approval_event is None:
            return AuthorizationDecision(False, "denied", f"{action_class} requires verified executive approval")
        if approval_event.get("execution_status") != EXECUTIVE_APPROVED:
            return AuthorizationDecision(
                False, "denied", f"approval event status is {approval_event.get('execution_status')!r}")
        if approval_event.get("approval_verification_status") not in VERIFIED_STATUSES \
                or not approval_event.get("approval_verifier_receipt"):
            return AuthorizationDecision(False, "denied", "approval is not independently verified")
        try:
            prov = _load_provenance(approval_event.get("approval_provenance")) or {}
            claim = ApprovalClaim.from_provenance(prov)
        except ClaimMalformed as exc:
            return AuthorizationDecision(False, "denied", f"approval provenance unusable: {exc}")
        if action_class not in claim.action_classes:
            return AuthorizationDecision(False, "denied", f"approval scope does not include {action_class!r}")
        now = now or datetime.now(timezone.utc)
        if claim.expires_at is not None and now >= claim.expires_at:
            return AuthorizationDecision(False, "denied", "approval has expired")
        return AuthorizationDecision(True, approval_event["approval_verification_status"],
                                     f"verified executive approval {approval_event.get('event_id')}")


# --------------------------------------------------------------------------- ledger integration


def append_verified_event(
    store: MemoryStore,
    verifier: ApprovalVerifier,
    event: Mapping[str, Any],
    supersedes_event_ids: Iterable[str] | None = None,
    expected_head_event_id: str | None = None,
    allow_critical_relaxation: bool = False,
) -> dict[str, Any]:
    """The only write path the API layer should expose for agent runtimes.

    A replayed ``idempotency_key`` returns the original receipt without re-running out-of-band
    verification (scenario 1), provided the submission's identity fields match.
    """
    existing = store.get_event_by_idempotency_key(event.get("idempotency_key", ""))
    if existing is not None:
        probe = {"org_id": DEFAULT_ORG_ID, **event}
        if any(probe.get(f) != existing[f] for f in _REPLAY_IDENTITY_FIELDS):
            raise IdempotencyMismatch(f"idempotency_key {event['idempotency_key']!r} reused with different content")
        return {"event": existing, "duplicate": True, "verification": None}

    decision = verifier.evaluate(event)
    result = store.append_event(
        decision.event,
        supersedes_event_ids,
        expected_head_event_id,
        allow_critical_relaxation=allow_critical_relaxation,
    )
    result["verification"] = decision.to_dict()
    return result
