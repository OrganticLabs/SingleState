"""SingleState event ledger: SQLite (WAL, STRICT, FTS5) with DAG supersession.

append-only `events`, `event_supersessions` DAG edges, `active_events` branch-conflict view,
optimistic concurrency via `expected_head_event_id`, and bounded WAL/cache pragmas.

Connector-independent: `channel` and `source_system` are open strings; nothing here knows about
any particular chat, ticketing or email product. Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

SCHEMA_PATH = Path(__file__).with_name("schema.sql")
FALLBACK_ORG_ID = "default"  # used only when SINGLESTATE_ORG_ID is unset
DEFAULT_ORG_ID = (os.environ.get("SINGLESTATE_ORG_ID") or "").strip() or FALLBACK_ORG_ID
WAL_SIZE_LIMIT_BYTES = 16 * 1024 * 1024

# bounded-memory pragmas, applied to every connection.
PRAGMAS: tuple[tuple[str, str], ...] = (
    ("journal_mode", "WAL"),
    ("synchronous", "NORMAL"),
    ("busy_timeout", "5000"),
    ("wal_autocheckpoint", "1000"),
    ("journal_size_limit", str(WAL_SIZE_LIMIT_BYTES)),
    ("cache_size", "-4096"),
    ("temp_store", "FILE"),
    ("foreign_keys", "ON"),
)

REQUIRED_FIELDS = (
    "occurred_at", "actor_id", "runtime_id", "capture_mode", "channel", "event_type",
    "importance", "epistemic_status", "execution_status", "project_scope", "summary",
    "source_system", "source_ref", "correlation_id", "idempotency_key",
)
OPTIONAL_FIELDS = (
    "org_id", "approval_provenance", "approval_verification_status", "approval_verifier_receipt",
)
EVENT_COLUMNS = (
    "event_id", "org_id", "occurred_at", "recorded_at", "actor_id", "runtime_id", "capture_mode",
    "channel", "event_type", "importance", "epistemic_status", "execution_status", "project_scope",
    "summary", "source_system", "source_ref", "correlation_id", "idempotency_key",
    "expected_head_event_id", "approval_provenance", "approval_verification_status",
    "approval_verifier_receipt", "payload_hash",
)


class MemoryHubError(Exception):
    """Base class for ledger errors."""


class DatabaseIntegrityError(MemoryHubError):
    """SQLite database failed integrity verification on open or check."""


class EventValidationError(MemoryHubError):
    """Caller supplied a malformed event."""


class ConcurrencyConflict(MemoryHubError):
    """`expected_head_event_id` is no longer the sole head (maps to HTTP 409)."""

    def __init__(self, org_id: str, correlation_id: str, expected: str, current_heads: list[str]):
        self.org_id = org_id
        self.correlation_id = correlation_id
        self.expected_head_event_id = expected
        self.current_heads = current_heads
        super().__init__(
            f"CONFLICT on {org_id}/{correlation_id}: expected head {expected}, current heads {current_heads}"
        )


class IdempotencyMismatch(MemoryHubError):
    """An `idempotency_key` was reused with different event content."""


class UnknownParentEvent(MemoryHubError):
    """A `supersedes_event_ids` entry does not exist in this org."""


class CrossScopeSupersessionError(MemoryHubError):
    """A supersession edge attempted to link events across different `project_scope` values."""


class CriticalHoldDowngradeError(MemoryHubError):
    """A supersession attempted to downgrade a VERIFIED_CURRENT critical event to unverified/proposal."""


def uuid7() -> str:
    """RFC 9562 UUIDv7: 48-bit Unix ms timestamp + version/variant + 74 random bits."""
    ms = time.time_ns() // 1_000_000
    rand = int.from_bytes(secrets.token_bytes(10), "big")
    value = (ms & ((1 << 48) - 1)) << 80
    value |= 0x7 << 76
    value |= ((rand >> 62) & 0xFFF) << 64
    value |= 0b10 << 62
    value |= rand & ((1 << 62) - 1)
    h = f"{value:032x}"
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _canonical_payload_hash(event: dict[str, Any], supersedes: list[str]) -> str:
    content = {k: event.get(k) for k in REQUIRED_FIELDS + OPTIONAL_FIELDS if k != 'occurred_at'}
    content["supersedes_event_ids"] = sorted(supersedes)
    blob = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


CAPTURE_MODES = ("adapter_auto", "agent_explicit")
IMPORTANCE_LEVELS = ("critical", "operational", "informational")
EPISTEMIC_STATUSES = ("VERIFIED_CURRENT", "VERIFIED_HISTORICAL", "CONFLICTED", "UNVERIFIED_REPORT", "PROPOSAL")
EPISTEMIC_STRENGTH: dict[str, int] = {
    "UNVERIFIED_REPORT": 0,
    "PROPOSAL": 1,
    "CONFLICTED": 2,
    "VERIFIED_HISTORICAL": 3,
    "VERIFIED_CURRENT": 4,
}
EXECUTION_STATUSES = ("requested", "accepted", "completed_unverified", "verified_complete", "reviewed",
                      "reviewer_accepted", "administrative_closure", "executive_approved",
                      "approval_claimed_unverified", "rejected", "failed")
TERMINAL_EXECUTION_STATUSES = frozenset({"rejected", "failed"})

MAX_QUERY_CHARS = 256
MAX_QUERY_TERMS = 12
MAX_TERM_CHARS = 64
_BOOLEAN_WORDS = frozenset({"AND", "OR", "NOT", "NEAR"})
_SEARCH_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "been", "by", "did", "do", "does",
    "for", "from", "had", "has", "have", "how", "in", "is", "it", "its", "of",
    "on", "or", "our", "that", "the", "their", "this", "to", "was", "we", "were",
    "what", "when", "where", "which", "who", "why", "with",
})


def _query_terms(text: str) -> tuple[list[str], bool]:
    """Split user text into bounded literal terms. Returns (terms, explicit_or).

    Bare uppercase boolean words are never passed to FTS5 as operators; ``OR`` only signals that the
    caller wants any-term matching. Everything else is quoted, so user text cannot inject FTS5 syntax.
    """
    if not isinstance(text, str):
        raise EventValidationError("q must be a string")
    words = text[:MAX_QUERY_CHARS].split()
    explicit_or = any(w == "OR" for w in words)
    terms: list[str] = []
    for w in words:
        if w in _BOOLEAN_WORDS:
            continue
        w = w[:MAX_TERM_CHARS]
        if w and w not in terms:
            terms.append(w)
    return terms[:MAX_QUERY_TERMS], explicit_or


def _content_terms(terms: list[str]) -> list[str]:
    """Filter common English stopwords when at least one substantive term remains."""
    filtered = [t for t in terms if t.lower().strip(".,?!:;()[]\"'") not in _SEARCH_STOPWORDS]
    return filtered if filtered else terms


def _fts_query(text: str, mode: str = "all") -> str:
    """Build a safe FTS5 MATCH string. ``all`` = every term (AND); ``any`` = any substantive term (OR, prefix-expanded)."""
    terms, _ = _query_terms(text)
    if mode == "any":
        terms = _content_terms(terms)
    quoted = [t.replace('"', '""') for t in terms]
    if mode == "any":
        return " OR ".join(f'"{t}"' + ("*" if len(t) >= 3 else "") for t in quoted)
    return " ".join(f'"{t}"' for t in quoted)


def _like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class MemoryStore:
    """One SQLite connection per instance; thread-safe via an internal lock."""

    def __init__(self, db_path: str | os.PathLike[str]):
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, isolation_level=None, check_same_thread=False)
        if self.db_path != ":memory:" and os.path.isfile(self.db_path):
            try:
                os.chmod(self.db_path, 0o600)  # defense in depth; the data directory is already 0700
            except OSError:
                pass
        self._conn.row_factory = sqlite3.Row
        try:
            for name, value in PRAGMAS:
                self._conn.execute(f"PRAGMA {name} = {value}")
            ok, details = self._run_quick_check_unlocked()
            if not ok:
                raise DatabaseIntegrityError(f"database failed PRAGMA quick_check: {'; '.join(details)}")
            self._conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
            self._migrate_v011_scope_objects_unlocked()
        except DatabaseIntegrityError:
            self._conn.close()
            raise
        except sqlite3.DatabaseError as exc:
            self._conn.close()
            raise DatabaseIntegrityError(f"database integrity error on open: {exc}") from exc

    def _migrate_v011_scope_objects_unlocked(self) -> None:
        """Upgrade pre-v0.1.1 trigger/views in place only when missing project_scope (zero DDL when current)."""
        trig = self._conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='enforce_supersessions_same_chain'"
        ).fetchone()
        leaves_view = self._conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='view' AND name='un_superseded_leaves'"
        ).fetchone()
        view = self._conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='view' AND name='active_events'"
        ).fetchone()
        needs_trig = trig is not None and "project_scope" not in (trig[0] or "")
        needs_leaves = leaves_view is not None and "project_scope" not in (leaves_view[0] or "")
        needs_view = view is not None and "project_scope" not in (view[0] or "")
        if not (needs_trig or needs_leaves or needs_view):
            return
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            if needs_trig:
                self._conn.execute("DROP TRIGGER IF EXISTS enforce_supersessions_same_chain")
                self._conn.execute("""
                    CREATE TRIGGER enforce_supersessions_same_chain BEFORE INSERT ON event_supersessions
                    WHEN NOT EXISTS (
                        SELECT 1 FROM events c JOIN events p
                          ON p.org_id = c.org_id
                         AND p.project_scope = c.project_scope
                         AND p.correlation_id = c.correlation_id
                        WHERE c.event_id = NEW.child_event_id AND p.event_id = NEW.parent_event_id
                    )
                    BEGIN
                        SELECT RAISE(ABORT, 'SUPERSESSION_SCOPE_VIOLATION: parent and child must share org_id, project_scope, and correlation_id.');
                    END
                """)
            if needs_leaves:
                self._conn.execute("DROP VIEW IF EXISTS un_superseded_leaves")
                self._conn.execute("""
                    CREATE VIEW un_superseded_leaves AS
                    SELECT e.*
                    FROM events e
                    WHERE NOT EXISTS (
                        SELECT 1 FROM event_supersessions s
                        JOIN events c ON c.event_id = s.child_event_id
                        WHERE s.parent_event_id = e.event_id
                          AND c.org_id = e.org_id
                          AND c.project_scope = e.project_scope
                          AND c.correlation_id = e.correlation_id
                    )
                """)
            if needs_view:
                self._conn.execute("DROP VIEW IF EXISTS active_events")
                self._conn.execute("""
                    CREATE VIEW active_events AS
                    WITH head_counts AS (
                        SELECT org_id, project_scope, correlation_id, COUNT(*) AS active_branch_count
                        FROM un_superseded_leaves
                        GROUP BY org_id, project_scope, correlation_id
                    )
                    SELECT
                        l.*,
                        hc.active_branch_count,
                        CASE WHEN hc.active_branch_count > 1 THEN 'CONFLICT_UNRESOLVED' ELSE 'NONE' END AS conflict_status,
                        CASE WHEN hc.active_branch_count > 1 THEN 'CONFLICTED' ELSE l.epistemic_status END AS effective_epistemic_status
                    FROM un_superseded_leaves l
                    JOIN head_counts hc
                      ON hc.org_id = l.org_id
                     AND hc.project_scope = l.project_scope
                     AND hc.correlation_id = l.correlation_id
                """)
            self._conn.execute("COMMIT")
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    def _run_quick_check_unlocked(self) -> tuple[bool, list[str]]:
        rows = [str(r[0]) for r in self._conn.execute("PRAGMA quick_check").fetchall()]
        return (rows == ["ok"]), rows

    def quick_check(self) -> tuple[bool, list[str]]:
        """Run SQLite PRAGMA quick_check under the store lock."""
        with self._lock:
            try:
                return self._run_quick_check_unlocked()
            except sqlite3.DatabaseError as exc:
                return False, [str(exc)]

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "MemoryStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------ writes

    def append_event(
        self,
        event: dict[str, Any],
        supersedes_event_ids: Iterable[str] | None = None,
        expected_head_event_id: str | None = None,
        allow_critical_relaxation: bool = False,
    ) -> dict[str, Any]:
        """Append one event atomically with its supersession edges.

        Returns ``{"event": <row>, "duplicate": bool}``. A replayed ``idempotency_key`` with identical
        content returns the original receipt; with different content raises IdempotencyMismatch.

        If ``expected_head_event_id`` is given, the write succeeds only if that event is the sole
        un-superseded head of its ``(org_id, correlation_id)`` chain; otherwise ConcurrencyConflict.
        When it is given and ``supersedes_event_ids`` is omitted, the expected head is superseded.
        """
        event = dict(event)
        missing = [f for f in REQUIRED_FIELDS if not event.get(f)]
        if missing:
            raise EventValidationError(f"missing required fields: {missing}")
        unknown = set(event) - set(REQUIRED_FIELDS) - set(OPTIONAL_FIELDS)
        if unknown:
            raise EventValidationError(f"unknown fields: {sorted(unknown)}")
        event.setdefault("org_id", DEFAULT_ORG_ID)
        event.setdefault("approval_verification_status", "NONE")
        if isinstance(event.get("approval_provenance"), (dict, list)):
            event["approval_provenance"] = json.dumps(event["approval_provenance"], sort_keys=True)

        if supersedes_event_ids is None:
            parents = [expected_head_event_id] if expected_head_event_id else []
        else:
            parents = list(dict.fromkeys(supersedes_event_ids))
        payload_hash = _canonical_payload_hash(event, parents)

        with self._lock:
            conn = self._conn
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT * FROM events WHERE idempotency_key = ?", (event["idempotency_key"],)
                ).fetchone()
                if existing is not None:
                    conn.execute("ROLLBACK")
                    if existing["payload_hash"] != payload_hash:
                        raise IdempotencyMismatch(
                            f"idempotency_key {event['idempotency_key']!r} reused with different content"
                        )
                    return {"event": dict(existing), "duplicate": True}

                if expected_head_event_id is not None:
                    heads = self._heads(event["org_id"], event["correlation_id"], event["project_scope"])
                    if heads != [expected_head_event_id]:
                        raise ConcurrencyConflict(
                            event["org_id"], event["correlation_id"], expected_head_event_id, heads
                        )

                for parent in parents:
                    found = conn.execute(
                        "SELECT project_scope, importance, epistemic_status, execution_status, event_type FROM events "
                        "WHERE event_id = ? AND org_id = ?",
                        (parent, event["org_id"]),
                    ).fetchone()
                    if found is None:
                        raise UnknownParentEvent(f"parent event {parent!r} not found in org {event['org_id']!r}")
                    if found["project_scope"] != event["project_scope"]:
                        raise CrossScopeSupersessionError(
                            f"parent event {parent!r} belongs to a different project_scope than child event"
                        )
                    if found["importance"] == "critical":
                        if not allow_critical_relaxation:
                            if event.get("importance") != "critical":
                                raise CriticalHoldDowngradeError(
                                    f"cannot downgrade importance of critical event {parent!r} "
                                    f"to {event.get('importance')!r} without events:supersede_critical"
                                )
                            parent_rank = EPISTEMIC_STRENGTH.get(found["epistemic_status"], -1)
                            child_rank = EPISTEMIC_STRENGTH.get(event.get("epistemic_status"), -1)
                            if child_rank < parent_rank:
                                raise CriticalHoldDowngradeError(
                                    f"cannot downgrade epistemic_status of critical event {parent!r} "
                                    f"from {found['epistemic_status']!r} to {event.get('epistemic_status')!r} "
                                    f"without events:supersede_critical"
                                )
                            if event.get("execution_status") in TERMINAL_EXECUTION_STATUSES:
                                raise CriticalHoldDowngradeError(
                                    f"cannot set terminal execution_status {event.get('execution_status')!r} "
                                    f"on critical event {parent!r} without events:supersede_critical"
                                )
                            if event.get("event_type") != found["event_type"]:
                                raise CriticalHoldDowngradeError(
                                    f"cannot change event_type of critical event {parent!r} "
                                    f"from {found['event_type']!r} to {event.get('event_type')!r} "
                                    f"without events:supersede_critical"
                                )
                        elif (
                            found["epistemic_status"] == "VERIFIED_CURRENT"
                            and event.get("epistemic_status") in ("UNVERIFIED_REPORT", "PROPOSAL")
                        ):
                            raise CriticalHoldDowngradeError(
                                f"cannot downgrade VERIFIED_CURRENT critical event {parent!r} to {event.get('epistemic_status')!r}"
                            )

                row = {
                    **{k: event.get(k) for k in EVENT_COLUMNS},
                    "event_id": uuid7(),
                    "recorded_at": utc_now(),
                    "expected_head_event_id": expected_head_event_id,
                    "payload_hash": payload_hash,
                }
                cols = ", ".join(EVENT_COLUMNS)
                marks = ", ".join("?" for _ in EVENT_COLUMNS)
                conn.execute(f"INSERT INTO events ({cols}) VALUES ({marks})", [row[c] for c in EVENT_COLUMNS])
                conn.executemany(
                    "INSERT INTO event_supersessions (child_event_id, parent_event_id) VALUES (?, ?)",
                    [(row["event_id"], p) for p in parents],
                )
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        return {"event": row, "duplicate": False}

    # ------------------------------------------------------------------- reads

    def _heads(self, org_id: str, correlation_id: str, project_scope: str | None = None) -> list[str]:
        if project_scope is not None:
            rows = self._conn.execute(
                "SELECT event_id FROM un_superseded_leaves "
                "WHERE org_id = ? AND project_scope = ? AND correlation_id = ? ORDER BY event_id",
                (org_id, project_scope, correlation_id),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT event_id FROM un_superseded_leaves WHERE org_id = ? AND correlation_id = ? ORDER BY event_id",
                (org_id, correlation_id),
            ).fetchall()
        return [r["event_id"] for r in rows]

    def current_heads(
        self,
        correlation_id: str,
        org_id: str = DEFAULT_ORG_ID,
        project_scope: str | None = None,
    ) -> list[str]:
        with self._lock:
            return self._heads(org_id, correlation_id, project_scope=project_scope)

    def get_event(self, event_id: str, org_id: str = DEFAULT_ORG_ID) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM events WHERE event_id = ? AND org_id = ?", (event_id, org_id)
            ).fetchone()
        return dict(row) if row else None

    def get_event_by_idempotency_key(self, idempotency_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM events WHERE idempotency_key = ?", (idempotency_key,)
            ).fetchone()
        return dict(row) if row else None

    def active_events(
        self,
        org_id: str = DEFAULT_ORG_ID,
        correlation_id: str | None = None,
        conflicts_only: bool = False,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM active_events WHERE org_id = ?"
        args: list[Any] = [org_id]
        if correlation_id is not None:
            sql += " AND correlation_id = ?"
            args.append(correlation_id)
        if conflicts_only:
            sql += " AND conflict_status = 'CONFLICT_UNRESOLVED'"
        sql += " ORDER BY correlation_id, occurred_at, event_id"
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, args)]

    def search(
        self,
        text: str,
        org_id: str = DEFAULT_ORG_ID,
        correlation_id: str | None = None,
        include_superseded: bool = False,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """FTS5 search; by default returns only un-superseded events with conflict annotations."""
        match = _fts_query(text)
        if not match:
            return []
        if include_superseded:
            sql = ("SELECT e.* FROM events_fts f JOIN events e ON e.rowid = f.rowid "
                   "WHERE events_fts MATCH ? AND e.org_id = ?")
        else:
            sql = ("SELECT a.* FROM events_fts f JOIN events e ON e.rowid = f.rowid "
                   "JOIN active_events a ON a.event_id = e.event_id "
                   "WHERE events_fts MATCH ? AND e.org_id = ?")
        args: list[Any] = [match, org_id]
        if correlation_id is not None:
            sql += " AND e.correlation_id = ?"
            args.append(correlation_id)
        sql += " ORDER BY f.rank LIMIT ?"
        args.append(int(limit))
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, args)]

    def query(self, text: str | None = None, match_info: dict[str, Any] | None = None, **kwargs: Any
              ) -> list[dict[str, Any]]:
        """Structured search with deterministic text recall.

        Text plan, first non-empty stage wins and is reported in ``match_info['match_mode']``:
        ``all_terms`` (FTS5 AND) -> ``any_term`` (FTS5 OR + prefix, bm25-ranked; first when the query
        contains an explicit OR) -> ``substring`` (literal LIKE of the whole query). No stage invents
        rows: zero results stay zero with ``match_mode='none'``.
        """
        info = match_info if match_info is not None else {}
        if text is None:
            info["match_mode"] = "structured"
            return self._query_once(**kwargs)
        terms, explicit_or = _query_terms(text)
        if not terms:
            info["match_mode"] = "none"
            return []
        info["terms"] = terms
        stages = ["all_terms", "any_term", "substring"]
        if explicit_or:
            stages.remove("all_terms")
        for stage in stages:
            if stage == "substring":
                rows = self._query_once(like=text[:MAX_QUERY_CHARS].strip(), **kwargs)
            else:
                rows = self._query_once(match=_fts_query(text, "all" if stage == "all_terms" else "any"), **kwargs)
            if rows:
                info["match_mode"] = stage
                return rows
        info["match_mode"] = "none"
        return []

    def _query_once(
        self,
        org_id: str = DEFAULT_ORG_ID,
        match: str | None = None,
        like: str | None = None,
        correlation_ids: Iterable[str] = (),
        correlation_id: str | None = None,
        source_ref: str | None = None,
        project_scope: str | None = None,
        conflict_status: str | None = None,
        include_superseded: bool = False,
        recorded_since: str | None = None,
        event_type_prefixes: Iterable[str] = (),
        importance: Iterable[str] = (),
        exclude_execution_statuses: Iterable[str] = (),
        scope_clause: tuple[str, list[Any]] = ("1 = 1", []),
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Structured (+ optional FTS5) search used by the service layer.

        Every row carries ``is_head`` (not superseded) and ``active_branch_count`` for its
        ``(org_id, correlation_id)`` chain. ``scope_clause`` is an RBAC predicate over the column
        ``project_scope`` (built by ``auth.Principal.scope_clause``), applied inside SQL so the limit
        is never consumed by rows the caller cannot see. Text results are ranked by FTS5; the rest
        are newest-first.
        """
        if conflict_status not in (None, "NONE", "CONFLICT_UNRESOLVED"):
            raise EventValidationError(f"unknown conflict_status {conflict_status!r}")
        args: list[Any] = []
        joins = ""
        text = match
        if match is not None:
            joins = "JOIN events_fts f ON f.rowid = e.rowid AND events_fts MATCH ?"
            args.append(match)
        where = ["e.org_id = ?"]
        args.append(org_id)
        if like is not None:
            pat = "%" + _like_escape(like) + "%"
            where.append("(e.summary LIKE ? ESCAPE '\\' OR e.correlation_id LIKE ? ESCAPE '\\' "
                         "OR e.source_ref LIKE ? ESCAPE '\\' OR e.event_type LIKE ? ESCAPE '\\')")
            args.extend([pat] * 4)
        cids = list(correlation_ids)
        if cids:
            where.append(f"e.correlation_id IN ({', '.join('?' for _ in cids)})")
            args.extend(cids)
        for column, value in (("correlation_id", correlation_id), ("source_ref", source_ref),
                              ("project_scope", project_scope)):
            if value is not None:
                where.append(f"e.{column} = ?")
                args.append(value)
        if recorded_since is not None:
            where.append("e.recorded_at >= ?")
            args.append(recorded_since)
        prefixes = list(event_type_prefixes)
        importances = list(importance)
        if prefixes or importances:
            ors = ["e.event_type LIKE ? ESCAPE '\\'" for _ in prefixes]
            args.extend(p.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%" for p in prefixes)
            if importances:
                ors.append(f"e.importance IN ({', '.join('?' for _ in importances)})")
                args.extend(importances)
            where.append("(" + " OR ".join(ors) + ")")
        excluded = list(exclude_execution_statuses)
        if excluded:
            where.append(f"e.execution_status NOT IN ({', '.join('?' for _ in excluded)})")
            args.extend(excluded)
        scope_sql, scope_args = scope_clause
        where.append(f"({scope_sql.replace('project_scope', 'e.project_scope')})")
        args.extend(scope_args)

        outer = []
        if not include_superseded or conflict_status == "CONFLICT_UNRESOLVED":
            outer.append("is_head = 1")
        if conflict_status == "CONFLICT_UNRESOLVED":
            outer.append("active_branch_count > 1")
        elif conflict_status == "NONE":
            outer.append("active_branch_count <= 1")
        sql = (
            "SELECT * FROM (SELECT e.*, "
            "NOT EXISTS ("
            " SELECT 1 FROM event_supersessions s "
            " JOIN events sc ON sc.event_id = s.child_event_id "
            " WHERE s.parent_event_id = e.event_id "
            "  AND sc.org_id = e.org_id AND sc.project_scope = e.project_scope AND sc.correlation_id = e.correlation_id"
            ") AS is_head, "
            "(SELECT COUNT(*) FROM events l WHERE l.org_id = e.org_id "
            " AND l.project_scope = e.project_scope AND l.correlation_id = e.correlation_id "
            " AND NOT EXISTS ("
            "  SELECT 1 FROM event_supersessions s2 "
            "  JOIN events sc2 ON sc2.event_id = s2.child_event_id "
            "  WHERE s2.parent_event_id = l.event_id "
            "   AND sc2.org_id = l.org_id AND sc2.project_scope = l.project_scope AND sc2.correlation_id = l.correlation_id"
            " )"
            ") AS active_branch_count, "
            f"{'f.rank' if text is not None else '0'} AS _rank, "
            "CASE e.epistemic_status "
            " WHEN 'VERIFIED_CURRENT' THEN 0 "
            " WHEN 'VERIFIED_HISTORICAL' THEN 1 "
            " WHEN 'PROPOSAL' THEN 2 "
            " WHEN 'UNVERIFIED_REPORT' THEN 3 "
            " ELSE 4 END AS _trust_rank "
            f"FROM events e {joins} WHERE {' AND '.join(where)}) "
            f"{'WHERE ' + ' AND '.join(outer) if outer else ''} "
            f"ORDER BY {'_rank, is_head DESC, _trust_rank ASC, recorded_at DESC, event_id DESC' if text is not None else 'recorded_at DESC, event_id DESC'} LIMIT ?"
        )
        args.append(max(1, min(int(limit), 500)))
        with self._lock:
            rows = [dict(r) for r in self._conn.execute(sql, args)]
        for r in rows:
            r.pop("_rank", None)
            r.pop("_trust_rank", None)
            r["is_head"] = bool(r["is_head"])
            conflicted = r["is_head"] and r["active_branch_count"] > 1
            r["conflict_status"] = "CONFLICT_UNRESOLVED" if conflicted else "NONE"
            r["effective_epistemic_status"] = "CONFLICTED" if conflicted else r["epistemic_status"]
        return rows

    def supersession_edges(self, org_id: str, event_ids: Iterable[str]) -> list[tuple[str, str]]:
        """Same-chain (child_event_id, parent_event_id) edges touching ``event_ids`` (as child or parent)."""
        ids = list(event_ids)
        if not ids:
            return []
        marks = ", ".join("?" for _ in ids)
        sql = ("SELECT s.child_event_id, s.parent_event_id FROM event_supersessions s "
               "JOIN events c ON c.event_id = s.child_event_id "
               "JOIN events p ON p.event_id = s.parent_event_id "
               "WHERE c.org_id = ? AND p.org_id = c.org_id "
               "AND p.project_scope = c.project_scope AND p.correlation_id = c.correlation_id "
               f"AND (s.child_event_id IN ({marks}) OR s.parent_event_id IN ({marks}))")
        with self._lock:
            return [(r[0], r[1]) for r in self._conn.execute(sql, [org_id, *ids, *ids])]

    def stats(self, org_id: str = DEFAULT_ORG_ID) -> dict[str, Any]:
        """Counts and per-source last-recorded timestamps for /v1/health."""
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM events WHERE org_id = ?", (org_id,)).fetchone()[0]
            conflicts = self._conn.execute(
                "SELECT COUNT(*) FROM (SELECT DISTINCT project_scope, correlation_id FROM active_events "
                "WHERE org_id = ? AND conflict_status = 'CONFLICT_UNRESOLVED')", (org_id,)).fetchone()[0]
            cross_scope_edges = self._conn.execute(
                "SELECT COUNT(*) FROM event_supersessions s "
                "JOIN events c ON c.event_id = s.child_event_id "
                "JOIN events p ON p.event_id = s.parent_event_id "
                "WHERE (c.org_id = ? OR p.org_id = ?) "
                "AND (c.project_scope != p.project_scope OR c.org_id != p.org_id)",
                (org_id, org_id),
            ).fetchone()[0]
            sources = self._conn.execute(
                "SELECT source_system, MAX(recorded_at) AS last_recorded_at, MAX(occurred_at) AS last_occurred_at "
                "FROM events WHERE org_id = ? GROUP BY source_system ORDER BY source_system", (org_id,)).fetchall()
        return {
            "event_count": total,
            "unresolved_conflicts": conflicts,
            "cross_scope_supersession_edges": cross_scope_edges,
            "sources": [dict(s) for s in sources],
        }

    def rebuild_fts(self) -> None:
        with self._lock:
            self._conn.execute("INSERT INTO events_fts(events_fts) VALUES('rebuild')")

    # ------------------------------------------------------------ maintenance

    def checkpoint(self, mode: str = "TRUNCATE") -> tuple[int, int, int]:
        if mode not in {"PASSIVE", "FULL", "RESTART", "TRUNCATE"}:
            raise ValueError(mode)
        with self._lock:
            return tuple(self._conn.execute(f"PRAGMA wal_checkpoint({mode})").fetchone())

    def pragma(self, name: str) -> Any:
        with self._lock:
            return self._conn.execute(f"PRAGMA {name}").fetchone()[0]

    def wal_size_bytes(self) -> int:
        wal = Path(self.db_path + "-wal")
        return wal.stat().st_size if wal.exists() else 0

    # ----------------------------------------------------------------- export

    def iter_events_jsonl(self, org_id: str = DEFAULT_ORG_ID) -> Iterator[str]:
        """Portable `events.jsonl` lines in ledger (rowid) order."""
        with self._lock:
            rows = self._conn.execute("SELECT * FROM events WHERE org_id = ? ORDER BY rowid", (org_id,)).fetchall()
        for r in rows:
            yield json.dumps(dict(r), sort_keys=True, ensure_ascii=False)

    def iter_supersessions_jsonl(self, org_id: str = DEFAULT_ORG_ID) -> Iterator[str]:
        """Portable `event_supersessions.jsonl` lines for one org."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT s.child_event_id, s.parent_event_id FROM event_supersessions s "
                "JOIN events c ON c.event_id = s.child_event_id WHERE c.org_id = ? "
                "ORDER BY c.rowid, s.parent_event_id",
                (org_id,),
            ).fetchall()
        for r in rows:
            yield json.dumps(dict(r), sort_keys=True)
