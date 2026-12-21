# Operations

## Persistence: durable vs disposable

State is one SQLite database (`data/singlestate.db`, WAL mode) plus `state/tokens.json`.

| Mode | How | Survives |
| --- | --- | --- |
| **Durable** (default for a local install) | `init --dir` on a normal disk; in a container, mount a volume at `/data` | process restart, `kill -9`, host reboot |
| **Disposable test** | `init --dir "$(mktemp -d)"`, or a container with **no** volume | nothing once the directory/container is removed |

Notes: commits use WAL with `synchronous=NORMAL`, which survives a crashed process; an operating-system crash or power
loss can lose the last few commits (never corrupt the ledger). Stop the server with SIGTERM/Ctrl-C so it checkpoints the
WAL. The ledger is append-only (SQL triggers reject UPDATE/DELETE).

## Backup, verify, restore

```bash
D=./singlestate-data
python3 singlestate/memory_cli.py backup  --db $D/data/singlestate.db --dest $D/data/backups --receipt $D/data/backup_receipt.json
python3 singlestate/memory_cli.py verify  $D/data/backups/singlestate-<stamp>.db
python3 singlestate/memory_cli.py restore-test $D/data/backups/singlestate-<stamp>.db      # drill into a scratch DB
python3 singlestate/memory_cli.py restore $D/data/backups/singlestate-<stamp>.db --db $D/data/singlestate.db   # server STOPPED
```

Backups use SQLite's online backup API, are integrity-checked (including FTS5), SHA-256 hashed and rotated (14 kept).
The receipt feeds `/v1/health` (`checks.backup_verified`). Restore refuses to run while the database is open, keeps the
previous file as `<db>.pre-restore-<ts>.db` and removes stale `-wal/-shm` files. Exit codes: 0 ok, 1 verification
failure, 2 usage, 3 database in use, 4 server unavailable.

For offline multi-format memory import (`import preview` / `import apply`) and guarded pre-import rollback
(`import rollback` with later-write detection), see [docs/import.md](import.md).

## Current state and corrections

Events are never edited. A decision is a chain of versions sharing a `correlation_id`; the **head** is the version
nobody has superseded.

* `memory_get_current_state(project_scope)` → `current` (heads, `state: CURRENT`) and `superseded` (older versions,
  `state: SUPERSEDED`), independent of age and ledger size. Prefer it over search to learn what is true now.
* `memory_search(q)` → ranked recall: all terms, then any term, then exact substring; `match_mode` says which applied
  and `none` means a true miss. Operators in `q` are not interpreted.
* `memory_correct_event(event_id, summary)` supersedes **exactly the head you just read**. If someone corrected it first
  you get `409 CONFLICT` with `current_heads`; re-read and retry. `correlation_id` and `project_scope` are inherited.
* Two writers that each supersede the same head without the check create competing branches; both stay visible and are
  flagged `CONFLICT_UNRESOLVED` until a later event supersedes both.
* Every read item carries `_freshness` (`verification_status`, `ttl_seconds`, `is_stale`, `conflict_status`). A
  `VERIFIED_CURRENT` item past its TTL is reported as `VERIFIED_HISTORICAL`.

## Error behaviour (fail closed)

Errors are JSON `{"error": {"code", "message"}}` (MCP tool errors return `isError: true` with the same body plus `status`).

| Status | Code | Meaning |
| --- | --- | --- |
| 400 | `INVALID_EVENT`, `INVALID_QUERY`, `INVALID_JSON`, `INVALID_HEADER`, `BAD_REQUEST`, `UNSUPPORTED_PROTOCOL_VERSION` | malformed input; nothing written |
| 401 | `UNAUTHENTICATED` | missing/unknown token (logged as `AUTH_FAILED`) |
| 403 | `DENIED`, `ORIGIN_NOT_ALLOWED` | permission, scope, org or identity mismatch (logged) |
| 404 | `NOT_FOUND` | unknown route, or event absent **or hidden** (same answer for both) |
| 405/406/411/413/415 | | wrong method / Accept / no Content-Length / body > limit / not JSON |
| 409 | `CONFLICT`, `IDEMPOTENCY_MISMATCH` | stale head; key reused with different content |
| 421 | `MISDIRECTED_HOST` | Host header not in the allow-list |
| 422 | `UNKNOWN_PARENT_EVENT`, `CONSTRAINT_VIOLATION` | referential/constraint failure |
| 500 | `INTERNAL` | generic body; details go to stderr only |

An identical retry with the same `idempotency_key` returns the original (200, `duplicate: true`). Unverified approval
claims are downgraded, never honoured.

## Uninstall, revoke, teardown

* **Revoke one client:** `server.py revoke --config CONFIG --runtime NAME`, then restart the server.
* **Rotate:** `server.py mint-token --runtime NAME --replace`, then restart.
* **Stop:** SIGTERM the process (or Ctrl-C).
* **Export before removal (optional):** `memory_export_bundle` (needs `export:read`) returns events, supersessions and an
  `ACTIVE_MEMORY.md` as JSON, or take a backup.
* **Full teardown:** stop the server, `rm -rf ./singlestate-data` (this irreversibly deletes the ledger and every
  credential hash), remove client configs (`claude mcp remove singlestate`, etc.), delete the tokens you saved.
  For containers: delete the service and its volume. Nothing is installed outside the install directory and the repo
  checkout; there are no system services, cron jobs or outbound connections to remove.
