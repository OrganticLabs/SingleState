# Security model

* **Authentication:** per-runtime bearer tokens (`ss_` + 256 random bits). Only SHA-256 hashes are stored (file mode
  0600, enforced at start-up); comparison is constant-time. Tokens are shown once at creation.
* **Authorization:** permission profiles plus scope allow-lists, enforced inside the SQL predicate so denied rows never
  leave the database. Unknown scopes and other agents' private scopes are denied even with wildcard allow-lists.
* **Identity:** `runtime_id`/`actor_id` come from the token; spoofing attempts are rejected and logged.
* **No self-certified approvals:** caller-supplied verification fields are discarded and recomputed; unverifiable
  approval claims are downgraded. Soul/baseline changes are proposals only; the server never edits `SOUL.md`.
* **Advisory conflict hints only:** `possible_related_heads` on event writes is strictly read-only and advisory;
  SingleState never performs silent auto-supersession across correlation chains, and distinct environment qualifiers
  (such as `staging` vs. `prod`) are kept separate.
* **Storage integrity & fail-closed startup:** `MemoryStore` runs SQLite `PRAGMA quick_check` on open and refuses to
  serve a corrupted database (`DatabaseIntegrityError`). Data directories are created mode `0700` and SQLite/token
  files mode `0600`.
* **Import non-elevation boundary:** external memory imports default to preview-only, require explicit `--apply`, take
  a verified pre-import backup, redact or skip detected secret patterns, and store imported entries strictly as
  `UNVERIFIED_REPORT` / `requested` with `approval_verification_status = NONE` regardless of claims in source files.
* **Client setup token hygiene:** `setup` defaults to `--dry-run`, mints per-client scoped tokens, prefers environment
  variable indirection (`bearer_token_env_var` / `${SINGLESTATE_TOKEN}`) with `0600` token files over literal bearer
  headers in shared client configs, refuses symlinks, and writes atomic `.singlestate-bak` rollback manifests.
* **Network:** loopback bind by default; Host and Origin allow-lists; 256 KiB body cap; bounded concurrency; no
  chunked uploads; generic 500s; no filesystem paths in responses.
* **Data handling:** the security log records event kinds and identifiers, not tokens or event text. The client library
  redacts bearer-like strings and token/password patterns from receipts it writes.

## Explicit trust boundaries (file-level insider & sidecar model)

* **Inside the boundary:** authenticated HTTP/MCP clients talking over loopback (or TLS-terminated proxy), enforcing
  RBAC, scope isolation, append-only SQLite triggers, and server-side approval verification.
* **Outside the boundary (OS / local file insider):** any local process or operator running as the same OS user (or
  `root`) with direct filesystem access to `singlestate.db`, `tokens.json`, or `config.json` bypasses the HTTP/MCP
  server entirely. `0700`/`0600` permissions and `PRAGMA quick_check` defend against casual exposure and accidental
  corruption, **not** a malicious local root/file-level insider modifying SQLite bytes directly. Tamper-evident
  hash-chained ledger exports and external append-only log shipping are deferred to `v0.1.1`.
* **Not provided:** TLS (terminate it in front), rate limiting, multi-tenant isolation beyond `org_id` allow-lists,
  at-rest encryption (use disk/volume encryption), HA/replication.
* **Report a vulnerability:** open a private issue with the maintainers of your copy; do not post exploit details publicly.
