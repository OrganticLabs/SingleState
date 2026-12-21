# Offline Memory Import & Rollback

SingleState includes a zero-dependency, offline multi-format importer (`singlestate/server.py import`).
It performs **zero LLM calls**, defaults to **preview-only**, requires explicit `--apply` selection,
takes a verified pre-import backup before writing, and provides a guarded operator rollback command.

## Workflow: Preview → Apply → Rollback

### 1. Preview (read-only)

```bash
# Preview a Markdown file (default --from markdown)
python3 singlestate/server.py import preview ./CLAUDE.md

# Preview a Midas JSON or read-only SQLite database
python3 singlestate/server.py import preview ./midas_export.json --from midas
python3 singlestate/server.py import preview ~/.midas/memory.sqlite3 --from midas

# Preview with strict secret skipping instead of redaction
python3 singlestate/server.py import preview ./CLAUDE.md --secrets skip
```

Preview prints a JSON receipt with deterministic `selection_id` hashes, secret detection counts,
normalized source timestamps (`occurred_at`), and any format warnings. Control and bidi characters
are escaped so preview output cannot inject terminal escape sequences.

### 2. Apply (atomic, backed up, idempotent)

```bash
# Apply one or more specific previewed selection IDs
python3 singlestate/server.py import apply \
  --db ./singlestate-data/data/singlestate.db \
  --backup-dir ./singlestate-data/data/backups \
  --org default --scope my-project \
  --from midas --source ./midas_export.json \
  --select-id <PREVIEW_ID>

# Or apply all previewed items from a source
python3 singlestate/server.py import apply \
  --db ./singlestate-data/data/singlestate.db \
  --backup-dir ./singlestate-data/data/backups \
  --org default --scope my-project \
  --from midas --source ./midas_export.json --all
```

Before writing a single row, `import apply`:
1. Re-reads the source from disk and rejects the batch if any selected content changed since preview.
2. Takes an online SQLite backup via `memory_cli.backup()` and verifies its SHA-256 sidecar,
   `PRAGMA integrity_check`, and FTS5 integrity check.
3. Checks `PRAGMA data_version` inside `BEGIN IMMEDIATE` and aborts if the database changed during backup.
4. Inserts events (and any revision chains in topological order into `event_supersessions`) atomically.
5. Writes a `0600` `<backup>.import-receipt.json` sidecar next to the verified pre-import backup.

Re-running the exact same import is deterministically idempotent (duplicates are skipped without creating
new rows or edges).

### 3. Rollback (preview-first, later-write guarded)

Stop the SingleState server before rolling back. `import rollback` defaults to a dry-run preview:

```bash
# 1. Dry-run preview: verifies backup integrity and checks for later writes
python3 singlestate/server.py import rollback \
  --db ./singlestate-data/data/singlestate.db \
  --backup ./singlestate-data/data/backups/singlestate-<stamp>.db

# 2. Apply rollback (preserves current DB as <db>.pre-restore-<ts>.db)
python3 singlestate/server.py import rollback \
  --db ./singlestate-data/data/singlestate.db \
  --backup ./singlestate-data/data/backups/singlestate-<stamp>.db \
  --apply
```

**Later-write protection:** If live events were written to the database *after* the pre-import backup
was taken, `import rollback` flags `later_writes_detected: true` with a prominent warning and
**refuses `--apply`** unless you explicitly confirm with `--force-discard-later-writes`. Even when
forced, the current database (including those later writes) is preserved as `<db>.pre-restore-<ts>.db`
before the atomic swap.

## Supported Formats (`--from`)

| `--from` | Accepted Inputs | Revision Chains | Honest Scope & Notes |
| --- | --- | --- | --- |
| `markdown` | `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `*.md` | — | Default format. Extracts optional frontmatter timestamp. |
| `claude-memory` | Single `.md` or directory (`~/.claude/.../memory/`) | — | Preserves YAML frontmatter metadata/timestamps; skips `rollouts/`; refuses symlinks. |
| `codex-memory` | Single `.md` or directory (`MEMORY.md`, `memory_summary.md`) | — | Skips `rollouts/` and `sessions/`; refuses symlinks. |
| `midas` | `midas export` JSON (`midas_export: 1`) or read-only `.sqlite3`/`.db` | Yes (`superseded_by` / `supersedes`) | Opens SQLite with `mode=ro&immutable=1` (zero mutation to source). Downgrades `provenance=user_confirmation` to `UNVERIFIED_REPORT`. |
| `claude-export` | Claude official export `.zip`, `memories.json`, or `projects.json` | — | Imports `memories.json` and `projects.json` only; **excludes** raw `conversations.json` chat history. |
| `chatgpt-memory` | Guided `.md` / `.txt` file of pasted Saved Memories | — | OpenAI's official export ZIP does **not** include Saved Memories. |
| `chatgpt-chats` | Opt-in ChatGPT export `.zip` or `conversations.json` | — | Explicitly labeled `event_type = import.chat_excerpt` (raw chat history, **not** Saved Memories). |
| `gemini-memory` | Guided `.md` / `.txt` file of pasted Saved Info | — | Google Takeout does **not** export Gemini Saved Info or Gems. |
| `singlestate` | `singlestate-export/v1` `.json` bundle or directory (`events.jsonl` + `event_supersessions.jsonl`) | Yes (DAG edges) | Strips and downgrades all elevated trust/approval fields unconditionally. |
| `jsonl` | Generic `.jsonl`/`.ndjson` or `.json` array/object | Yes (`supersedes` / `parent_id` / `superseded_by`) | Portable structured migration format. |
| `mem0` | Mem0 `.json` export (`results` / `memories`) | Optional | Preserves `created_at` timestamps and item IDs in `source_ref`. |
| `zep` | Zep `.json` export (`facts` / `memories`) | Optional | Preserves `valid_at` / `created_at` timestamps and UUIDs in `source_ref`. |

## Security Invariants & Limitations

* **Zero auto-elevation:** Every imported event is written with `epistemic_status = UNVERIFIED_REPORT`,
  `execution_status = requested`, `approval_verification_status = NONE`, and empty
  `approval_provenance` / `approval_verifier_receipt`, regardless of claims in the source file.
* **Imports never assert source completion:** `requested` is the conservative default; the sidecar
  `<backup>.import-receipt.json` is an *import operation receipt* (`receipt_kind = import_operation_receipt`,
  `source_work_completion = not_asserted`), not a source event.
* **Fail-closed rollback:** `rollback --apply` requires `--force-discard-later-writes` unless the receipt sidecar is
  present, well-formed, and the current `events` + `event_supersessions` content hash equals the post-import
  fingerprint (detects later inserts, edits and deletes in those tables). Bound: other tables are not fingerprinted.
* **Ambiguous ZIPs rejected:** archives with duplicate wanted basenames (e.g. two `memories.json`) are rejected before apply.
* **Symlink & archive hardening:** All local file reads refuse symlinks in every path component (`O_NOFOLLOW`
  + `dir_fd`), reject FIFOs/devices, enforce byte/item limits, and reject zip-slip traversal and zip symlinks.
* **Best-effort secret filtering:** Detects common bearer tokens, AWS keys (`AKIA*`/`ASIA*`), Anthropic
  (`sk-ant-*`), OpenAI (`sk-*`), GitHub (`ghp_*`/`github_pat_*`), Slack (`xox*`), JWTs, PEM private keys,
  and `key/token/secret/password=` assignments. Regex redaction is best-effort, not a guarantee — always
  review previews before applying.
* **Offline & zero-LLM:** No network calls, no semantic summarization, and no automatic extraction from
  unstructured chat transcripts.
