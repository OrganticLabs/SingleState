-- SingleState event ledger schema (append-only events + supersession DAG + FTS5)
-- Idempotent: safe to execute on every connection open.

CREATE TABLE IF NOT EXISTS events (
    event_id                        TEXT PRIMARY KEY,     -- UUIDv7 (time-ordered globally unique ID)
    org_id                          TEXT NOT NULL CHECK (length(org_id) > 0),
    occurred_at                     TEXT NOT NULL,        -- RFC3339 UTC when external action occurred
    recorded_at                     TEXT NOT NULL,        -- RFC3339 UTC when Memory Hub persisted record
    actor_id                        TEXT NOT NULL,
    runtime_id                      TEXT NOT NULL,
    capture_mode                    TEXT NOT NULL CHECK (capture_mode IN ('adapter_auto', 'agent_explicit')),
    channel                         TEXT NOT NULL,        -- Open connector identifier (no vendor enumeration)
    event_type                      TEXT NOT NULL,
    importance                      TEXT NOT NULL CHECK (importance IN ('critical', 'operational', 'informational')),
    epistemic_status                TEXT NOT NULL CHECK (epistemic_status IN (
                                        'VERIFIED_CURRENT', 'VERIFIED_HISTORICAL', 'CONFLICTED',
                                        'UNVERIFIED_REPORT', 'PROPOSAL')),
    execution_status                TEXT NOT NULL CHECK (execution_status IN (
                                        'requested', 'accepted', 'completed_unverified', 'verified_complete',
                                        'reviewed', 'reviewer_accepted', 'administrative_closure',
                                        'executive_approved', 'approval_claimed_unverified', 'rejected', 'failed')),
    project_scope                   TEXT NOT NULL,
    summary                         TEXT NOT NULL,        -- Concise human-readable receipt (zero secrets)
    source_system                   TEXT NOT NULL,        -- Open provider slug (no vendor enumeration)
    source_ref                      TEXT NOT NULL,        -- Immutable external ID
    correlation_id                  TEXT NOT NULL,        -- Logical entity/workflow ID
    idempotency_key                 TEXT NOT NULL UNIQUE, -- Deterministic key preventing duplicate ingestion
    expected_head_event_id          TEXT,                 -- Optimistic concurrency head observed by caller
    approval_provenance             TEXT CHECK (approval_provenance IS NULL OR json_valid(approval_provenance)),
    approval_verification_status    TEXT NOT NULL DEFAULT 'NONE' CHECK (approval_verification_status IN (
                                        'NONE', 'UNVERIFIED', 'VERIFIED_SOURCE', 'VERIFIED_HMAC')),
    approval_verifier_receipt       TEXT,
    payload_hash                    TEXT NOT NULL,        -- SHA-256 of canonical event content
    CHECK (
        execution_status != 'executive_approved'
        OR (approval_verification_status IN ('VERIFIED_SOURCE', 'VERIFIED_HMAC') AND approval_verifier_receipt IS NOT NULL)
    )
) STRICT;

-- DAG Supersession Join Table: 1->1 updates, 1->N forks (conflicts), N->1 merges
CREATE TABLE IF NOT EXISTS event_supersessions (
    child_event_id  TEXT NOT NULL REFERENCES events(event_id),
    parent_event_id TEXT NOT NULL REFERENCES events(event_id),
    PRIMARY KEY (child_event_id, parent_event_id),
    CHECK (child_event_id != parent_event_id)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_events_org_correlation ON events(org_id, correlation_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_events_org_scope ON events(org_id, project_scope, occurred_at);
CREATE INDEX IF NOT EXISTS idx_events_org_scope_correlation ON events(org_id, project_scope, correlation_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_supersessions_parent ON event_supersessions(parent_event_id);

-- Database-level immutability triggers
CREATE TRIGGER IF NOT EXISTS enforce_events_append_only_update BEFORE UPDATE ON events
BEGIN
    SELECT RAISE(ABORT, 'APPEND_ONLY_VIOLATION: events cannot be mutated; insert a superseding event.');
END;

CREATE TRIGGER IF NOT EXISTS enforce_events_append_only_delete BEFORE DELETE ON events
BEGIN
    SELECT RAISE(ABORT, 'APPEND_ONLY_VIOLATION: events cannot be deleted.');
END;

CREATE TRIGGER IF NOT EXISTS enforce_supersessions_append_only_update BEFORE UPDATE ON event_supersessions
BEGIN
    SELECT RAISE(ABORT, 'APPEND_ONLY_VIOLATION: supersession edges cannot be mutated.');
END;

CREATE TRIGGER IF NOT EXISTS enforce_supersessions_append_only_delete BEFORE DELETE ON event_supersessions
BEGIN
    SELECT RAISE(ABORT, 'APPEND_ONLY_VIOLATION: supersession edges cannot be deleted.');
END;

-- Edges must stay within one (org_id, project_scope, correlation_id) chain so cross-scope
-- supersession is impossible even at the SQLite layer and active_events grouping stays scope-isolated.
CREATE TRIGGER IF NOT EXISTS enforce_supersessions_same_chain BEFORE INSERT ON event_supersessions
WHEN NOT EXISTS (
    SELECT 1 FROM events c JOIN events p
      ON p.org_id = c.org_id
     AND p.project_scope = c.project_scope
     AND p.correlation_id = c.correlation_id
    WHERE c.event_id = NEW.child_event_id AND p.event_id = NEW.parent_event_id
)
BEGIN
    SELECT RAISE(ABORT, 'SUPERSESSION_SCOPE_VIOLATION: parent and child must share org_id, project_scope, and correlation_id.');
END;

-- Acyclicity: a child may only gain parents while it has no descendants of its own. Since every parent
-- already exists and the child has no descendants, no edge can close a cycle (inductive DAG guarantee).
CREATE TRIGGER IF NOT EXISTS enforce_supersessions_acyclic BEFORE INSERT ON event_supersessions
WHEN EXISTS (SELECT 1 FROM event_supersessions WHERE parent_event_id = NEW.child_event_id)
BEGIN
    SELECT RAISE(ABORT, 'SUPERSESSION_CYCLE_VIOLATION: child event has already been superseded.');
END;

-- FTS5 external-content index over the ledger (append-only, so only an INSERT sync trigger is needed)
CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    summary, event_type, correlation_id, source_ref,
    content='events', content_rowid='rowid'
);

CREATE TRIGGER IF NOT EXISTS events_fts_insert AFTER INSERT ON events
BEGIN
    INSERT INTO events_fts(rowid, summary, event_type, correlation_id, source_ref)
    VALUES (NEW.rowid, NEW.summary, NEW.event_type, NEW.correlation_id, NEW.source_ref);
END;

-- Leaf events that have NOT been superseded within their own (org_id, project_scope, correlation_id) chain.
-- Legacy cross-scope edges (pre-v0.1.1) are ignored without mutating the append-only ledger.
CREATE VIEW IF NOT EXISTS un_superseded_leaves AS
SELECT e.*
FROM events e
WHERE NOT EXISTS (
    SELECT 1 FROM event_supersessions s
    JOIN events c ON c.event_id = s.child_event_id
    WHERE s.parent_event_id = e.event_id
      AND c.org_id = e.org_id
      AND c.project_scope = e.project_scope
      AND c.correlation_id = e.correlation_id
);

-- Active resolution view surfacing branch conflicts (strictly scoped by org_id + project_scope + correlation_id)
CREATE VIEW IF NOT EXISTS active_events AS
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
 AND hc.correlation_id = l.correlation_id;
