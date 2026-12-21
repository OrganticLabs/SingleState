# Install and configuration

## Standard local install

```bash
python3 singlestate/server.py init --dir ./singlestate-data --scope my-project --runtime agent-a --profile agent
```

`init` refuses to overwrite an existing install and creates (all mode `0700`, files `0600`):

```
singlestate-data/
  config.json            settings (relative paths resolve against this file)
  data/singlestate.db    empty ledger (SQLite WAL); backups go in data/backups/
  state/tokens.json      scope registry + runtimes + SHA-256 of each token (never the token)
  state/security_events.jsonl   created on first denied/spoofed request; never contains tokens or event text
  souls/                 optional <AGENT>_SOUL.md baselines
```

Flags: `--scope` (the single registered shared scope; default `shared`), `--runtime` (first runtime name),
`--profile`, `--port`, `--no-token`.

## Scopes

Every event has a `project_scope`. A runtime may touch only:

* its own private scope `agent:<agent_id>`, and
* **registered shared scopes** (`scope_registry` in `tokens.json`; `init --scope` sets it) that are also in the runtime's
  `read_scopes` / `write_scopes` allowlist (default `*` = all registered scopes).

Anything else, including another agent's private scope, is denied (default-deny). Denied rows never leave SQLite.
Add scopes by editing `scope_registry` in `state/tokens.json` and restarting.

## Tokens and profiles

```bash
python3 singlestate/server.py mint-token --config CONFIG --runtime agent-b --profile reader
python3 singlestate/server.py mint-token --config CONFIG --runtime agent-c --agent-id analyst --read-scope my-project --write-scope my-project
python3 singlestate/server.py mint-token --config CONFIG --runtime agent-a --replace      # rotate: old tokens die
python3 singlestate/server.py revoke     --config CONFIG --runtime agent-b                 # delete runtime + tokens
```

| Profile | Permissions |
| --- | --- |
| `agent` (default) | events read/write, startup packet, export, souls read/propose, health |
| `agent-no-export` | `agent` without bulk export |
| `reader` | events read, health |
| `gateway` | `agent` plus `events:attribute_other_actor` (an ingress gateway recording receipts for other actors; grant sparingly) |

The server derives `runtime_id` and `actor_id` from the token, so a runtime cannot write as someone else.
The tokens file is read **at start-up**: restart the server after minting scopes/runtimes or revoking.
The server refuses to start if the tokens file is group/world accessible.

## Configuration reference

`config.json` keys (all optional except the two paths; **environment variables only fill keys the file omits**):

| Key | Env var | Default |
| --- | --- | --- |
| `db_path` | `SINGLESTATE_DATA_DIR` (+`/singlestate.db`) | required |
| `tokens_file` | `SINGLESTATE_STATE_DIR` (+`/tokens.json`) | required |
| `security_log_path` | `SINGLESTATE_STATE_DIR` | off |
| `backup_receipt_path` | `SINGLESTATE_DATA_DIR` | none (health reports `backup_verified: false`) |
| `souls_dir` | `SINGLESTATE_SOULS_DIR` | none |
| `policy_path` | — | none (a policy file whose SHA-256 is surfaced in the startup packet) |
| `host` / `port` | `SINGLESTATE_HOST` / `SINGLESTATE_PORT` or `PORT` | `127.0.0.1` / `8770` |
| `allowed_hosts`, `allowed_origins` | `SINGLESTATE_ALLOWED_HOSTS`, `SINGLESTATE_ALLOWED_ORIGINS` | loopback names only / none |
| `allow_non_loopback` | `SINGLESTATE_ALLOW_NON_LOOPBACK=1` | false |
| `approver_directory` | — | none (JSON of approver identities; only needed for approval verification) |
| `reviewers` | — | none (agent ids allowed to record `reviewer_accepted`) |
| `max_body_bytes`, `max_concurrency`, `log_requests` | — | 262144, 8, true |
| `freshness.default_ttl_seconds`, `freshness.ttl_by_prefix`, `freshness.ttl_by_source_system` | — | 3600; `task.`=300, `calendar.`=900 |

Other env vars: `SINGLESTATE_ORG_ID` (default `default`), `SINGLESTATE_CONFIG` (config path for `serve`/`mint-token`/`revoke`),
`SINGLESTATE_INGRESS_HMAC_KEY` (only if you verify approvals through an ingress signer).
See [.env.example](../.env.example) — placeholders only.

## Guided client setup, doctor & rollback

After `init`, preview or apply per-client MCP configuration with `setup`, verify your install with `doctor`, and
undo any setup write atomically with `rollback`:

```bash
python3 singlestate/server.py setup    --config CONFIG --client codex --runtime codex-dev             # dry-run preview (default)
python3 singlestate/server.py setup    --config CONFIG --client codex --runtime codex-dev --apply     # mints 0600 token + backup
python3 singlestate/server.py doctor   --config CONFIG --token-file TOKEN_FILE                        # read-only checks + /mcp probe
python3 singlestate/server.py rollback --config CONFIG --apply [--revoke-runtime]                     # atomic SHA-256-verified restore
```

`setup` defaults to dry-run preview, refuses symlinks, prefers environment-variable references (`bearer_token_env_var`
or `${SINGLESTATE_TOKEN}`) with `0600` token files over literal bearer headers, and writes a timestamped
`.singlestate-bak` backup plus rollback manifest before modifying any existing client config.

## Approvals

`execution_status` values `executive_approved` / `approval_claimed_unverified` are approval-gated. Agents cannot
self-certify: a claim is downgraded unless it verifies through an HMAC-signed ingress envelope
(`SINGLESTATE_INGRESS_HMAC_KEY`) or a lookup plugin you register in code. No lookup plugins ship with this release,
so by default **every unverified approval claim is downgraded** — a fail-closed default, not a bug.
