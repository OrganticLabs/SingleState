"""Protocol-independent SingleState operations.

``HubService`` is the single implementation behind both REST ``/v1/*`` and MCP ``/mcp``, so the two
protocols expose identical operations, RBAC and ``_freshness`` envelopes. Every agent write goes through
``approval_verifier.append_verified_event`` (never ``MemoryStore.append_event`` directly), so a caller can
never self-certify an approval.

Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import resource
import sqlite3
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from approval_verifier import ApprovalVerifier, append_verified_event, parse_rfc3339
from auth import (P_CRITICAL_SUPERSEDE, P_EVENTS_ATTRIBUTE, P_EVENTS_READ, P_EVENTS_WRITE, P_EXPORT, P_HEALTH,
                  P_SOULS_PROPOSE, P_SOULS_READ, P_STARTUP, PRIVATE_SCOPE_PREFIX, Principal)
from store import (CAPTURE_MODES, DEFAULT_ORG_ID, EPISTEMIC_STATUSES, EXECUTION_STATUSES, IMPORTANCE_LEVELS,
                   ConcurrencyConflict, CriticalHoldDowngradeError, CrossScopeSupersessionError,
                   EventValidationError, IdempotencyMismatch, MemoryStore, UnknownParentEvent, utc_now)

SERVICE_NAME = "singlestate"
SERVICE_VERSION = "0.1.1"
HUB_SOURCE_SYSTEM = "singlestate"
RECENT_WINDOW = timedelta(hours=48)
DEFAULT_TTL_SECONDS = 3600
# Live task/calendar state is owned elsewhere; cached receipts of it go stale quickly.
DEFAULT_TTL_BY_PREFIX = {"task.": 300, "calendar.": 900}
COMMITMENT_PREFIXES = ("calendar.", "commitment.")
TERMINAL_EXECUTION = ("rejected", "failed")
NORMATIVE_SOUL_SECTIONS = frozenset({"identity", "authority", "security_boundaries", "delegation_rules",
                                     "standing_preferences"})
SOUL_FILE_SUFFIX = "_SOUL.md"
_HINT_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_-]{2,}")
_HINT_STOPWORDS = frozenset({
    "and", "are", "but", "for", "from", "has", "have", "into", "not", "our", "out",
    "per", "set", "that", "the", "their", "this", "use", "using", "was", "were",
    "what", "when", "where", "which", "who", "why", "will", "with",
})
_ENV_GROUPS: dict[str, str] = {
    "prod": "prod",
    "production": "prod",
    "live": "prod",
    "staging": "staging",
    "stage": "staging",
    "preprod": "staging",
    "dev": "dev",
    "development": "dev",
    "local": "local",
    "sandbox": "sandbox",
    "qa": "qa",
    "test": "test",
    "testing": "test",
}


def _env_qualifiers(text: str) -> set[str]:
    found: set[str] = set()
    for tok in re.findall(r"[a-z0-9]+", (text or "").lower()):
        grp = _ENV_GROUPS.get(tok)
        if grp:
            found.add(grp)
    return found


def _lexical_tokens(text: str) -> set[str]:
    return {
        tok for tok in _HINT_TOKEN_RE.findall((text or "").lower())
        if tok not in _HINT_STOPWORDS and tok not in _ENV_GROUPS
    }


class HubError(Exception):
    """An operation failure with an HTTP status and a stable machine code."""

    def __init__(self, status: int, code: str, message: str, **extra: Any):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.extra = extra

    def to_dict(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message, **self.extra}}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class HubConfig:
    db_path: str
    policy_path: str | None = None
    souls_dir: str | None = None
    backup_receipt_path: str | None = None
    security_log_path: str | None = None
    default_ttl_seconds: int = DEFAULT_TTL_SECONDS
    ttl_by_prefix: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_TTL_BY_PREFIX))
    ttl_by_source_system: dict[str, int] = field(default_factory=dict)


class HubService:
    def __init__(
        self,
        store: MemoryStore,
        verifier: ApprovalVerifier,
        config: HubConfig,
    ):
        self.store = store
        self.verifier = verifier
        self.config = config
        self.started_at = time.time()
        self._security_lock = threading.Lock()

    # ------------------------------------------------------------------ guards

    def _require(self, principal: Principal, permission: str) -> None:
        if not principal.can(permission):
            self.security_event(principal, "PERMISSION_DENIED", permission=permission)
            raise HubError(403, "DENIED", f"runtime {principal.runtime!r} lacks {permission!r}")

    def _org(self, principal: Principal, org_id: Any) -> str:
        org = str(org_id or DEFAULT_ORG_ID)
        if not principal.can_org(org):
            self.security_event(principal, "ORG_DENIED", org_id=org)
            raise HubError(403, "DENIED", "org_id not permitted for this runtime")
        return org

    def _read_scope(self, principal: Principal, scope: str | None) -> None:
        if scope is not None and not principal.can_read_scope(scope):
            self.security_event(principal, "SCOPE_READ_DENIED", project_scope=scope)
            raise HubError(403, "DENIED", "project_scope not readable by this runtime")

    def security_event(self, principal: Principal | None, kind: str, **detail: Any) -> None:
        """Append a security record (JSONL, mode 0600). Never contains tokens or event content."""
        record = {"at": utc_now(), "kind": kind,
                  "runtime": principal.runtime if principal else None,
                  "agent_id": principal.agent_id if principal else None, **detail}
        path = self.config.security_log_path
        if not path:
            return
        line = json.dumps(record, sort_keys=True) + "\n"
        with self._security_lock:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line)

    # --------------------------------------------------------------- freshness

    def _ttl(self, event_type: str, source_system: str) -> int:
        if source_system in self.config.ttl_by_source_system:
            return int(self.config.ttl_by_source_system[source_system])
        for prefix, ttl in self.config.ttl_by_prefix.items():
            if event_type.startswith(prefix):
                return int(ttl)
        return int(self.config.default_ttl_seconds)

    def freshness_for_event(self, row: Mapping[str, Any], now: datetime | None = None) -> dict[str, Any]:
        """Freshness envelope for one ledger record.

        ``VERIFIED_CURRENT`` only holds within TTL: once stale it is reported as ``VERIFIED_HISTORICAL``.
        Conflicted heads are always ``CONFLICTED``; superseded records are historical by definition.
        """
        now = now or _now()
        ttl = self._ttl(row["event_type"], row["source_system"])
        recorded = parse_rfc3339(row["recorded_at"])
        is_stale = (now - recorded).total_seconds() > ttl
        conflict = row.get("conflict_status") or "NONE"
        status = row.get("effective_epistemic_status") or row["epistemic_status"]
        if conflict == "CONFLICT_UNRESOLVED":
            status = "CONFLICTED"
        elif status == "VERIFIED_CURRENT" and (is_stale or row.get("is_head") is False):
            status = "VERIFIED_HISTORICAL"
        return {
            "last_synced_at": row["recorded_at"],
            "source_system": row["source_system"],
            "source_ref": row["source_ref"],
            "verification_status": status,
            "ttl_seconds": ttl,
            "is_stale": is_stale,
            "sync_error": None,
            "conflict_status": conflict,
        }

    def _decorate(self, rows: list[dict[str, Any]], now: datetime) -> list[dict[str, Any]]:
        out = []
        for r in rows:
            item = dict(r)
            if isinstance(item.get("approval_provenance"), str):
                try:
                    item["approval_provenance"] = json.loads(item["approval_provenance"])
                except ValueError:
                    pass
            item["_freshness"] = self.freshness_for_event(item, now)
            out.append(item)
        return out

    def _envelope(self, items: list[dict[str, Any]], now: datetime, ttl: int = 0,
                  sync_error: str | None = None, source_ref: str = "ledger") -> dict[str, Any]:
        """Response-level ``_freshness``: conflicted if any item is, stale if any item is."""
        statuses = {i["_freshness"]["verification_status"] for i in items}
        if "CONFLICTED" in statuses:
            status = "CONFLICTED"
        elif not items:
            status = "VERIFIED_CURRENT"
        elif statuses <= {"VERIFIED_CURRENT"}:
            status = "VERIFIED_CURRENT"
        else:
            status = "VERIFIED_HISTORICAL"
        return {
            "last_synced_at": _iso(now),
            "source_system": HUB_SOURCE_SYSTEM,
            "source_ref": source_ref,
            "verification_status": status,
            "ttl_seconds": ttl,
            "is_stale": any(i["_freshness"]["is_stale"] for i in items),
            "sync_error": sync_error,
            "conflict_status": "CONFLICT_UNRESOLVED" if status == "CONFLICTED" else "NONE",
        }

    # ------------------------------------------------------------------ events

    def log_event(self, principal: Principal, body: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        """``POST /v1/events`` / ``memory_log_event``. Returns (http_status, payload)."""
        self._require(principal, P_EVENTS_WRITE)
        if not isinstance(body, Mapping):
            raise HubError(400, "INVALID_EVENT", "body must be a JSON object")
        event = dict(body)
        supersedes = event.pop("supersedes_event_ids", None)
        expected_head = event.pop("expected_head_event_id", None)
        if supersedes is not None and (not isinstance(supersedes, list)
                                       or not all(isinstance(s, str) and s for s in supersedes)):
            raise HubError(400, "INVALID_EVENT", "supersedes_event_ids must be a list of event ids")
        if expected_head is not None and (not isinstance(expected_head, str) or not expected_head):
            raise HubError(400, "INVALID_EVENT", "expected_head_event_id must be an event id")
        bad_types = [k for k, v in event.items() if v is not None and not isinstance(v, str)
                     and k != "approval_provenance"]
        if bad_types:
            raise HubError(400, "INVALID_EVENT", f"fields must be strings: {sorted(bad_types)}")

        for field, allowed in (("capture_mode", CAPTURE_MODES), ("importance", IMPORTANCE_LEVELS),
                               ("epistemic_status", EPISTEMIC_STATUSES), ("execution_status", EXECUTION_STATUSES)):
            if event.get(field) is not None and event[field] not in allowed:
                raise HubError(400, "INVALID_EVENT", f"{field} {event[field]!r} is not allowed",
                               field=field, allowed=list(allowed))

        event["org_id"] = self._org(principal, event.get("org_id"))
        # Identity is derived from the bearer token, never trusted from the body.
        claimed_runtime = event.get("runtime_id")
        if claimed_runtime and claimed_runtime != principal.runtime_id:
            self.security_event(principal, "RUNTIME_SPOOF", claimed_runtime_id=claimed_runtime)
            raise HubError(403, "DENIED", "runtime_id does not match the authenticated runtime")
        event["runtime_id"] = principal.runtime_id
        actor = event.get("actor_id") or principal.agent_id
        if actor != principal.agent_id and not principal.can(P_EVENTS_ATTRIBUTE):
            self.security_event(principal, "ACTOR_SPOOF", claimed_actor_id=actor)
            raise HubError(403, "DENIED", "actor_id must match the authenticated agent")
        event["actor_id"] = actor
        scope = event.get("project_scope")
        if scope and not principal.can_write_scope(scope):
            self.security_event(principal, "SCOPE_WRITE_DENIED", project_scope=scope)
            raise HubError(403, "DENIED", "project_scope not writable by this runtime")
        if str(event.get("event_type") or "").startswith("soul."):
            raise HubError(400, "INVALID_EVENT", "soul.* events must go through the soul proposal operation")

        # Fail-closed supersession parent authority & critical-hold protection (v0.1.1):
        # Every supersession parent must belong to a scope writable by this runtime AND match the child's
        # project_scope. Active critical events/holds may only be superseded by their original actor or a
        # runtime with events:supersede_critical, and VERIFIED_CURRENT critical holds cannot be silently
        # downgraded to UNVERIFIED_REPORT or PROPOSAL.
        checked_parents = list(dict.fromkeys([
            *(supersedes or []),
            *([expected_head] if expected_head else []),
        ]))
        for pid in checked_parents:
            parent_row = self.store.get_event(pid, event["org_id"])
            if parent_row is None:
                continue  # append_event raises UnknownParentEvent (422) atomically
            parent_scope = parent_row["project_scope"]
            if not principal.can_write_scope(parent_scope):
                self.security_event(principal, "SUPERSESSION_SCOPE_DENIED",
                                    parent_event_id=pid, project_scope=scope)
                raise HubError(403, "DENIED", "cannot supersede parent event outside writable project_scope")
            if scope and parent_scope != scope:
                self.security_event(principal, "SUPERSESSION_CROSS_SCOPE_DENIED",
                                    parent_event_id=pid, project_scope=scope)
                raise HubError(422, "SUPERSESSION_SCOPE_VIOLATION",
                               "parent and child events must share the same project_scope")
            if parent_row["importance"] == "critical":
                is_owner_actor = (parent_row["actor_id"] == principal.agent_id)
                is_exec_approved = (parent_row["execution_status"] == "executive_approved")
                if is_exec_approved and not principal.can(P_CRITICAL_SUPERSEDE):
                    self.security_event(principal, "CRITICAL_SUPERSESSION_DENIED",
                                        parent_event_id=pid, project_scope=scope)
                    raise HubError(403, "DENIED",
                                   "superseding an executive_approved critical event requires events:supersede_critical")
                if not (principal.can(P_CRITICAL_SUPERSEDE) or is_owner_actor):
                    self.security_event(principal, "CRITICAL_SUPERSESSION_DENIED",
                                        parent_event_id=pid, project_scope=scope)
                    raise HubError(403, "DENIED",
                                   "only the original actor or a runtime with events:supersede_critical may supersede a critical event")
                if parent_row["epistemic_status"] == "VERIFIED_CURRENT":
                    child_epi = event.get("epistemic_status")
                    if child_epi in ("UNVERIFIED_REPORT", "PROPOSAL"):
                        self.security_event(principal, "CRITICAL_DOWNGRADE_DENIED",
                                            parent_event_id=pid, project_scope=scope,
                                            attempted_epistemic_status=child_epi)
                        raise HubError(403, "DENIED",
                                       "cannot downgrade a VERIFIED_CURRENT critical event to an unverified or proposal status")

        try:
            result = append_verified_event(self.store, self.verifier, event, supersedes, expected_head)
        except EventValidationError as exc:
            raise HubError(400, "INVALID_EVENT", str(exc)) from None
        except ConcurrencyConflict as exc:
            raise HubError(409, "CONFLICT", str(exc), correlation_id=exc.correlation_id,
                           expected_head_event_id=exc.expected_head_event_id,
                           current_heads=exc.current_heads) from None
        except IdempotencyMismatch as exc:
            raise HubError(409, "IDEMPOTENCY_MISMATCH", str(exc)) from None
        except CriticalHoldDowngradeError as exc:
            self.security_event(principal, "CRITICAL_DOWNGRADE_DENIED",
                                project_scope=scope, detail=str(exc))
            raise HubError(403, "DENIED", str(exc)) from None
        except CrossScopeSupersessionError as exc:
            raise HubError(422, "SUPERSESSION_SCOPE_VIOLATION", str(exc)) from None
        except UnknownParentEvent as exc:
            raise HubError(422, "UNKNOWN_PARENT_EVENT", str(exc)) from None
        except sqlite3.IntegrityError as exc:
            raise HubError(422, "CONSTRAINT_VIOLATION", str(exc)) from None

        verification = result.get("verification") or {}
        if verification.get("self_certification_attempt"):
            self.security_event(principal, "SELF_CERTIFICATION_STRIPPED",
                                idempotency_key=event.get("idempotency_key"))
        if verification.get("downgraded") and body.get("execution_status") == "executive_approved":
            self.security_event(principal, "UNVERIFIED_APPROVAL_DOWNGRADED",
                                idempotency_key=event.get("idempotency_key"), reasons=verification.get("reasons"))

        now = _now()
        stored = result["event"]
        rows = self.store.query(org_id=stored["org_id"], correlation_id=stored["correlation_id"],
                                source_ref=stored["source_ref"], include_superseded=True,
                                scope_clause=principal.scope_clause(), limit=500)
        row = next((r for r in rows if r["event_id"] == stored["event_id"]), dict(stored))
        item = self._decorate([row], now)[0]
        related_heads = ([] if (result["duplicate"] or supersedes or expected_head)
                         else self._find_possible_related_heads(principal, stored))
        payload = {"event": item, "duplicate": result["duplicate"], "verification": result.get("verification"),
                   "possible_related_heads": related_heads,
                   "_freshness": self._envelope([item], now, source_ref=f"event:{item['event_id']}")}
        return (200 if result["duplicate"] else 201), payload

    def _find_possible_related_heads(
        self,
        principal: Principal,
        stored: Mapping[str, Any],
        max_hints: int = 3,
    ) -> list[dict[str, Any]]:
        """Advisory-only lookup for existing active heads in the same scope that may relate to a new write.

        Strictly read-only: never creates supersession edges or modifies any event. Events carrying
        distinct environment qualifiers (e.g. prod vs. staging) are kept distinct and never cross-flagged.
        """
        new_summary = str(stored.get("summary") or "")
        new_corr = str(stored.get("correlation_id") or "")
        new_type = str(stored.get("event_type") or "")
        new_env = _env_qualifiers(f"{new_summary} {new_corr} {new_type}")
        new_tokens = _lexical_tokens(new_summary)
        if len(new_tokens) < 2:
            return []

        candidates = self.store.query(
            org_id=stored["org_id"],
            project_scope=stored["project_scope"],
            include_superseded=False,
            scope_clause=principal.scope_clause(),
            limit=200,
        )
        scored: list[tuple[float, int, dict[str, Any]]] = []
        for cand in candidates:
            if cand["event_id"] == stored["event_id"] or cand["correlation_id"] == new_corr:
                continue
            cand_env = _env_qualifiers(f"{cand['summary']} {cand['correlation_id']} {cand['event_type']}")
            # Distinct environment qualifiers (e.g. staging vs prod) stay strictly separate.
            if new_env and cand_env and new_env != cand_env:
                continue
            cand_tokens = _lexical_tokens(cand["summary"])
            if not cand_tokens:
                continue
            shared = sorted(new_tokens & cand_tokens)
            same_type = cand["event_type"] == new_type
            min_overlap = 2 if not same_type else 1
            if len(shared) < min_overlap:
                continue
            union = new_tokens | cand_tokens
            jaccard = len(shared) / len(union) if union else 0.0
            if not same_type and jaccard < 0.35:
                continue
            if same_type and len(shared) == 1 and jaccard < 0.25:
                continue
            scored.append((jaccard + (0.15 if same_type else 0.0), len(shared), {
                "event_id": cand["event_id"],
                "correlation_id": cand["correlation_id"],
                "event_type": cand["event_type"],
                "summary": cand["summary"],
                "epistemic_status": cand["epistemic_status"],
                "overlap_terms": shared[:8],
                "advisory": "advisory_only_no_auto_supersession",
            }))
        scored.sort(key=lambda item: (-item[0], -item[1], item[2]["event_id"]))
        return [entry for _, _, entry in scored[:max_hints]]

    def get_event(self, principal: Principal, event_id: str, org_id: Any = None) -> dict[str, Any]:
        self._require(principal, P_EVENTS_READ)
        org = self._org(principal, org_id)
        row = self.store.get_event(event_id, org)
        if row is None or not principal.can_read_scope(row["project_scope"]):
            # Same answer for "absent" and "hidden" so existence does not leak.
            raise HubError(404, "NOT_FOUND", "event not found")
        rows = self.store.query(org_id=org, correlation_id=row["correlation_id"], include_superseded=True,
                                scope_clause=principal.scope_clause(), limit=500)
        full = next((r for r in rows if r["event_id"] == event_id), row)
        now = _now()
        item = self._decorate([full], now)[0]
        return {"event": item, "_freshness": self._envelope([item], now, source_ref=f"event:{event_id}")}

    def search(self, principal: Principal, params: Mapping[str, Any]) -> dict[str, Any]:
        """``GET /v1/events/search`` / ``memory_search``."""
        self._require(principal, P_EVENTS_READ)
        org = self._org(principal, params.get("org_id"))
        scope = params.get("project_scope") or None
        self._read_scope(principal, scope)
        try:
            limit = int(params.get("limit") or 50)
        except (TypeError, ValueError):
            raise HubError(400, "INVALID_QUERY", "limit must be an integer") from None
        text = params.get("q") or params.get("text") or None
        if text is not None and not isinstance(text, str):
            raise HubError(400, "INVALID_QUERY", "q must be a string")
        limit = max(1, min(limit, 500))
        info: dict[str, Any] = {}
        try:
            rows = self.store.query(
                match_info=info, org_id=org, text=text, correlation_id=params.get("correlation_id") or None,
                source_ref=params.get("source_ref") or None, project_scope=scope,
                conflict_status=params.get("conflict_status") or None,
                include_superseded=_as_bool(params.get("include_superseded", False)),
                scope_clause=principal.scope_clause(), limit=limit,
            )
        except EventValidationError as exc:
            raise HubError(400, "INVALID_QUERY", str(exc)) from None
        now = _now()
        items = self._decorate(rows, now)
        return {"results": items, "count": len(items), "match_mode": info.get("match_mode"),
                "_freshness": self._envelope(items, now)}

    # ------------------------------------------------- current state / correction

    CURRENT_STATE_FIELDS = ("event_id", "correlation_id", "event_type", "project_scope", "summary",
                            "epistemic_status", "execution_status", "importance", "actor_id",
                            "occurred_at", "recorded_at")

    def current_state(self, principal: Principal, params: Mapping[str, Any]) -> dict[str, Any]:
        """``GET /v1/current-state`` / ``memory_get_current_state``.

        Heads (un-superseded events) of one project scope, newest first, independent of any recency window
        or the 100-event stream. ``current`` and ``superseded`` are separate lists; every item says which
        it is. Returns a minimal projection: no soul, policy_ref, org_id, runtime ids or approval metadata.
        """
        self._require(principal, P_EVENTS_READ)
        org = self._org(principal, params.get("org_id"))
        scope = params.get("project_scope") or None
        if not scope or not isinstance(scope, str):
            raise HubError(400, "INVALID_QUERY", "project_scope is required")
        self._read_scope(principal, scope)
        try:
            limit = max(1, min(int(params.get("limit") or 50), 200))
        except (TypeError, ValueError):
            raise HubError(400, "INVALID_QUERY", "limit must be an integer") from None
        prefix = params.get("event_type_prefix") or None
        if prefix is not None and not isinstance(prefix, str):
            raise HubError(400, "INVALID_QUERY", "event_type_prefix must be a string")
        with_history = _as_bool(params.get("include_superseded", True))
        clause = principal.scope_clause()
        common = {"org_id": org, "project_scope": scope, "scope_clause": clause}
        prefixes = (prefix,) if prefix else ()
        heads = self.store.query(event_type_prefixes=prefixes, limit=limit, **common)
        history: list[dict[str, Any]] = []
        if with_history and heads:
            cids = sorted({h["correlation_id"] for h in heads})
            history = [r for r in self.store.query(correlation_ids=cids, include_superseded=True, limit=500, **common)
                       if not r["is_head"]]
        edges = self.store.supersession_edges(org, [r["event_id"] for r in heads + history])
        parents: dict[str, list[str]] = {}
        children: dict[str, list[str]] = {}
        for child, parent in edges:
            parents.setdefault(child, []).append(parent)
            children.setdefault(parent, []).append(child)

        def project(row: dict[str, Any], state: str) -> dict[str, Any]:
            out = {k: row[k] for k in self.CURRENT_STATE_FIELDS}
            out["state"] = state
            out["supersedes_event_ids"] = sorted(parents.get(row["event_id"], []))
            out["superseded_by_event_ids"] = sorted(children.get(row["event_id"], []))
            return out

        current = []
        for h in heads:
            item = project(h, "CURRENT")
            item["conflict_status"] = h["conflict_status"]
            current.append(item)
        superseded = [project(r, "SUPERSEDED") for r in history]
        return {"project_scope": scope, "current": current, "superseded": superseded,
                "current_count": len(current), "superseded_count": len(superseded),
                "truncated": len(heads) >= limit,
                "note": "current = un-superseded heads; use expected_head_event_id=<event_id> when correcting"}

    def correct_event(self, principal: Principal, args: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        """``memory_correct_event``: supersede exactly one head with a corrected event.

        ``event_id`` is the head the caller observed; it is both the supersession parent and the
        expected-head concurrency guard, so a stale correction returns 409 CONFLICT with ``current_heads``.
        Auth, scope and approval checks are those of ``log_event`` (this is a thin wrapper, not a bypass).
        """
        self._require(principal, P_EVENTS_WRITE)
        if not isinstance(args, Mapping):
            raise HubError(400, "INVALID_EVENT", "arguments must be an object")
        head_id = args.get("event_id")
        if not isinstance(head_id, str) or not head_id:
            raise HubError(400, "INVALID_EVENT", "event_id (the current head being corrected) is required")
        if not args.get("summary"):
            raise HubError(400, "INVALID_EVENT", "summary (the corrected statement) is required")
        org = self._org(principal, args.get("org_id"))
        head = self.store.get_event(head_id, org)
        if head is None or not principal.can_read_scope(head["project_scope"]):
            raise HubError(404, "NOT_FOUND", "event not found")
        body = {k: v for k, v in args.items() if k != "event_id"}
        # Chain identity is inherited from the head; a caller cannot move a correction to another chain.
        for key in ("correlation_id", "project_scope"):
            if body.get(key) not in (None, head[key]):
                raise HubError(400, "INVALID_EVENT", f"{key} cannot differ from the corrected event")
        for key in ("correlation_id", "project_scope", "source_ref", "source_system", "event_type", "channel",
                    "importance"):
            body.setdefault(key, head[key])
        body["org_id"] = org
        body.setdefault("occurred_at", _iso(_now()))
        body.setdefault("capture_mode", "agent_explicit")
        # Trust defaults: an omitted status never promotes a correction. Verified/accepted states must be explicit.
        body.setdefault("epistemic_status", "UNVERIFIED_REPORT")
        body.setdefault("execution_status", "requested")
        body.setdefault("idempotency_key", "correct:" + hashlib.sha256(
            json.dumps({"head": head_id, "summary": body["summary"], "actor": principal.agent_id},
                       sort_keys=True).encode()).hexdigest()[:32])
        body["expected_head_event_id"] = head_id
        body["supersedes_event_ids"] = [head_id]
        return self.log_event(principal, body)

    # ---------------------------------------------------------- startup packet

    def startup_packet(self, principal: Principal, params: Mapping[str, Any]) -> dict[str, Any]:
        """``GET /v1/startup-packet``: policy_ref, soul, operational_pulse, active_board, _freshness."""
        self._require(principal, P_STARTUP)
        org = self._org(principal, params.get("org_id"))
        scope = params.get("project_scope") or None
        self._read_scope(principal, scope)
        now = _now()
        clause = principal.scope_clause()
        common = {"org_id": org, "project_scope": scope, "scope_clause": clause}
        conflicts = self._decorate(self.store.query(conflict_status="CONFLICT_UNRESOLVED", limit=100, **common), now)
        commitments = self._decorate(self.store.query(
            event_type_prefixes=COMMITMENT_PREFIXES, importance=("critical",),
            exclude_execution_statuses=TERMINAL_EXECUTION, limit=50, **common), now)
        commitments = [c for c in commitments if not c["event_type"].endswith(".canceled")]
        recent = self._decorate(self.store.query(
            recorded_since=_iso(now - RECENT_WINDOW), include_superseded=True, limit=100, **common), now)
        board = self._decorate(self.store.query(
            event_type_prefixes=("task.",), exclude_execution_statuses=TERMINAL_EXECUTION, limit=50, **common), now)

        banners = []
        by_corr: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for c in conflicts:
            by_corr.setdefault((c["project_scope"], c["correlation_id"]), []).append(c)
        for (c_scope, corr), branches in sorted(by_corr.items()):
            desc = " vs. ".join(f"{b['event_id']} via {b['channel']} at {b['occurred_at']}" for b in branches)
            banners.append(f"[CONFLICT_UNRESOLVED on correlation_id='{corr}': {len(branches)} competing active "
                           f"branches detected in scope '{c_scope}' ({desc}). You MUST query the authoritative source before "
                           f"stating current truth.]")
        stale_board = [b["correlation_id"] for b in board if b["_freshness"]["is_stale"]]
        if stale_board:
            banners.append(f"[STALE: {len(stale_board)} active_board item(s) exceed freshness TTL; verify live "
                           f"status in the authoritative system before asserting it.]")

        all_items = conflicts + commitments + recent + board
        soul = self._soul_document(principal.agent_id) if principal.can(P_SOULS_READ) else None
        return {
            "agent_id": principal.agent_id,
            "runtime_id": principal.runtime_id,
            "org_id": org,
            "generated_at": _iso(now),
            "policy_ref": self._policy_ref(),
            "soul": soul,
            "operational_pulse": {
                "banners": banners,
                "unresolved_conflicts": conflicts,
                "active_commitments": commitments,
                "recent_stream": recent,
                "recent_window_hours": int(RECENT_WINDOW.total_seconds() // 3600),
            },
            "active_board": board,
            "_freshness": self._envelope(all_items, now, source_ref="startup-packet"),
        }

    def _policy_ref(self) -> dict[str, Any]:
        path = self.config.policy_path
        if not path or not Path(path).is_file():
            return {"name": Path(path).name if path else None, "available": False, "sha256": None}
        p = Path(path)
        return {"name": p.name, "available": True, "sha256": _sha256_file(p),
                "modified_at": _iso(datetime.fromtimestamp(p.stat().st_mtime, timezone.utc)),
                "authority": "The policy file hash is authoritative; SingleState cannot override it."}

    # ------------------------------------------------------------------- souls

    def _soul_path(self, agent_id: str) -> Path | None:
        if not self.config.souls_dir or not agent_id.replace("-", "").replace("_", "").isalnum():
            return None
        return Path(self.config.souls_dir) / f"{agent_id.upper()}{SOUL_FILE_SUFFIX}"

    def _soul_document(self, agent_id: str) -> dict[str, Any]:
        path = self._soul_path(agent_id)
        now = _now()
        if path is None or not path.is_file():
            return {"agent_id": agent_id, "available": False, "name": path.name if path else None,
                    "content": None, "sha256": None,
                    "_freshness": {"last_synced_at": _iso(now), "source_system": "file", "source_ref": f"file:{path.name if path else agent_id}",
                                   "verification_status": "UNVERIFIED_REPORT", "ttl_seconds": 0,
                                   "is_stale": True, "sync_error": "SOUL_NOT_FOUND", "conflict_status": "NONE"}}
        content = path.read_text(encoding="utf-8")
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return {"agent_id": agent_id, "available": True, "name": path.name, "content": content, "sha256": digest,
                "_freshness": {"last_synced_at": _iso(datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)),
                               "source_system": "file", "source_ref": f"sha256:{digest}",
                               "verification_status": "VERIFIED_CURRENT", "ttl_seconds": 0,
                               "is_stale": False, "sync_error": None, "conflict_status": "NONE"}}

    def get_soul(self, principal: Principal, agent_id: str) -> dict[str, Any]:
        """``GET /v1/souls/{agent_id}``. Souls are readable baselines for any runtime with souls:read."""
        self._require(principal, P_SOULS_READ)
        return self._soul_document(agent_id)

    def propose_soul_change(self, principal: Principal, agent_id: str, body: Mapping[str, Any],
                            trust_level: str | None = None) -> tuple[int, dict[str, Any]]:
        """``POST /v1/souls/{agent_id}/proposals``. Never mutates SOUL.md; records a ledger event.

        Tier A (``tier = observation``, non-normative section) -> ``soul.observation``.
        Tier B (any normative section, or ``tier = proposal``) -> ``soul.proposal`` pending approval.
        """
        self._require(principal, P_SOULS_PROPOSE)
        if (trust_level or body.get("trust_level")) == "untrusted_external":
            self.security_event(principal, "UNTRUSTED_TURN_CONTEXT", target_agent_id=agent_id)
            raise HubError(403, "UNTRUSTED_TURN_CONTEXT",
                           "turns that ingested untrusted external content cannot submit soul proposals")
        if agent_id != principal.agent_id:
            self.security_event(principal, "UNAUTHORIZED_SOUL_UPDATE", target_agent_id=agent_id)
            raise HubError(403, "DENIED", "a runtime may only propose changes to its own agent's soul")
        section = str(body.get("section") or "").strip().lower()
        summary = str(body.get("summary") or "").strip()
        idem = str(body.get("idempotency_key") or "").strip()
        if not section or not summary or not idem:
            raise HubError(400, "INVALID_PROPOSAL", "section, summary and idempotency_key are required")
        normative = section in NORMATIVE_SOUL_SECTIONS or body.get("tier") == "proposal"
        event = {
            "org_id": body.get("org_id") or DEFAULT_ORG_ID,
            "occurred_at": body.get("occurred_at") or utc_now(),
            "actor_id": principal.agent_id,
            "runtime_id": principal.runtime_id,
            "capture_mode": "agent_explicit",
            "channel": str(body.get("channel") or "api"),
            "event_type": "soul.proposal" if normative else "soul.observation",
            "importance": "operational" if normative else "informational",
            "epistemic_status": "PROPOSAL" if normative else "UNVERIFIED_REPORT",
            "execution_status": "requested" if normative else "accepted",
            "project_scope": PRIVATE_SCOPE_PREFIX + agent_id,
            "summary": f"[{section}] {summary}",
            "source_system": HUB_SOURCE_SYSTEM,
            "source_ref": f"soul-proposal:{agent_id}:{idem}",
            "correlation_id": f"soul:{agent_id}:{section}",
            "idempotency_key": f"soul:{agent_id}:{idem}",
        }
        event["org_id"] = self._org(principal, event["org_id"])
        existing = self.store.get_event_by_idempotency_key(event["idempotency_key"])
        if existing is not None and not body.get("occurred_at"):
            event["occurred_at"] = existing["occurred_at"]  # replay without a timestamp stays idempotent
        try:
            result = append_verified_event(self.store, self.verifier, event)
        except IdempotencyMismatch as exc:
            raise HubError(409, "IDEMPOTENCY_MISMATCH", str(exc)) from None
        except (EventValidationError, sqlite3.IntegrityError) as exc:
            raise HubError(400, "INVALID_PROPOSAL", str(exc)) from None
        now = _now()
        item = self._decorate([dict(result["event"], is_head=True)], now)[0]
        payload = {"tier": "B" if normative else "A",
                   "status": "pending_approval" if normative else "observed",
                   "event": item, "duplicate": result["duplicate"],
                   "_freshness": self._envelope([item], now, source_ref=f"event:{item['event_id']}")}
        return (200 if result["duplicate"] else 201), payload

    # ------------------------------------------------------------------ export

    def export_bundle(self, principal: Principal, params: Mapping[str, Any]) -> dict[str, Any]:
        """``GET /v1/export``: vendor-neutral bundle (JSONL ledger + Markdown syntheses + souls).

        Scope RBAC applies: the caller gets only events it may read, and only edges between them.
        """
        self._require(principal, P_EXPORT)
        org = self._org(principal, params.get("org_id"))
        events = []
        visible: set[str] = set()
        for line in self.store.iter_events_jsonl(org):
            row = json.loads(line)
            if principal.can_read_scope(row["project_scope"]):
                events.append(line)
                visible.add(row["event_id"])
        edges = [line for line in self.store.iter_supersessions_jsonl(org)
                 if json.loads(line)["child_event_id"] in visible and json.loads(line)["parent_event_id"] in visible]
        now = _now()
        active = self._decorate(self.store.query(org_id=org, scope_clause=principal.scope_clause(), limit=500), now)
        files: dict[str, str] = {
            "events.jsonl": "".join(l + "\n" for l in events),
            "event_supersessions.jsonl": "".join(l + "\n" for l in edges),
            "ACTIVE_MEMORY.md": self._active_memory_md(org, active, now),
        }
        if self.config.souls_dir and Path(self.config.souls_dir).is_dir():
            for p in sorted(Path(self.config.souls_dir).glob(f"*{SOUL_FILE_SUFFIX}")):
                files[f"souls/{p.name}"] = p.read_text(encoding="utf-8")
        manifest = {name: hashlib.sha256(body.encode("utf-8")).hexdigest() for name, body in files.items()}
        return {"format": "singlestate-export/v1", "org_id": org, "generated_at": _iso(now),
                "event_count": len(events), "supersession_count": len(edges),
                "files": files, "sha256": manifest,
                "_freshness": self._envelope(active, now, source_ref="export")}

    @staticmethod
    def _active_memory_md(org: str, active: list[dict[str, Any]], now: datetime) -> str:
        lines = ["---", f"org_id: {org}", f"generated_at: {_iso(now)}", f"active_heads: {len(active)}",
                 "format: singlestate-active-memory/v1", "---", "", "# Active Memory", ""]
        conflicted = [a for a in active if a["conflict_status"] == "CONFLICT_UNRESOLVED"]
        if conflicted:
            lines += ["## Unresolved conflicts", ""]
            lines += [f"- **{a['correlation_id']}** — {a['summary']} (`{a['event_id']}`, {a['channel']}, "
                      f"{a['occurred_at']}, source `{a['source_ref']}`)" for a in conflicted]
            lines.append("")
        lines += ["## Current state", ""]
        for a in active:
            if a["conflict_status"] == "CONFLICT_UNRESOLVED":
                continue
            lines.append(f"- **{a['correlation_id']}** [{a['_freshness']['verification_status']}] {a['summary']} "
                         f"(`{a['event_type']}`, {a['occurred_at']}, source `{a['source_ref']}`)")
        return "\n".join(lines) + "\n"

    # ------------------------------------------------------------------ health

    def health(self, principal: Principal) -> dict[str, Any]:
        """``GET /v1/health``: WAL size, backup verification receipt, external sync lag, process RSS."""
        self._require(principal, P_HEALTH)
        now = _now()
        db = Path(self.config.db_path)
        wal = self.store.wal_size_bytes()
        stats = self.store.stats(DEFAULT_ORG_ID)
        lag = []
        for s in stats["sources"]:
            last = parse_rfc3339(s["last_recorded_at"])
            lag.append({**s, "seconds_since_last_receipt": round((now - last).total_seconds(), 3)})
        backup = self._backup_receipt()
        checks = {
            "wal_within_limit": wal <= 16 * 1024 * 1024,
            "backup_verified": bool(backup.get("verified")),
            "no_unresolved_conflicts": stats["unresolved_conflicts"] == 0,
        }
        return {
            "status": "ok" if checks["wal_within_limit"] else "degraded",
            "service": SERVICE_NAME, "version": SERVICE_VERSION, "pid": os.getpid(),
            "uptime_seconds": round(time.time() - self.started_at, 3),
            "process": _proc_memory(),
            "database": {"name": db.name, "db_bytes": db.stat().st_size if db.exists() else 0,
                         "wal_bytes": wal, "wal_limit_bytes": 16 * 1024 * 1024,
                         "journal_mode": self.store.pragma("journal_mode"),
                         "event_count": stats["event_count"],
                         "unresolved_conflict_chains": stats["unresolved_conflicts"]},
            "backup": backup,
            "external_sync": lag,
            "checks": checks,
            "caller": principal.describe(),
            "_freshness": {"last_synced_at": _iso(now), "source_system": HUB_SOURCE_SYSTEM, "source_ref": "health",
                           "verification_status": "VERIFIED_CURRENT", "ttl_seconds": 0, "is_stale": False,
                           "sync_error": None if backup.get("verified") else backup.get("error"),
                           "conflict_status": "CONFLICT_UNRESOLVED" if stats["unresolved_conflicts"] else "NONE"},
        }

    def _backup_receipt(self) -> dict[str, Any]:
        path = self.config.backup_receipt_path
        if not path:
            return {"verified": False, "error": "NO_BACKUP_RECEIPT_CONFIGURED"}
        try:
            receipt = json.loads(Path(path).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"verified": False, "error": "NO_BACKUP_RECEIPT"}
        except ValueError:
            return {"verified": False, "error": "BACKUP_RECEIPT_UNREADABLE"}
        ok = receipt.get("integrity_check") == "ok" and bool(receipt.get("sha256"))
        safe = {k: receipt[k] for k in ("integrity_check", "sha256", "bytes", "created_at", "verified")
                if k in receipt}  # never echo server filesystem paths to clients
        return {"verified": ok, "error": None if ok else "BACKUP_RECEIPT_NOT_VERIFIED", "receipt": safe}


def _proc_memory() -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            key, _, value = line.partition(":")
            if key in ("VmRSS", "VmHWM", "VmSwap"):
                out[key.lower() + "_kib"] = int(value.split()[0])
    except OSError:
        pass
    if not out:
        try:
            raw_rss = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
            rss_kib = raw_rss // 1024 if sys.platform == "darwin" else raw_rss
            if rss_kib > 0:
                out["vmrss_kib"] = rss_kib
                out["vmhwm_kib"] = rss_kib
        except (AttributeError, OSError, ValueError):
            pass
    return out
