# Client and transport configuration

* **Endpoint:** `http://127.0.0.1:8770/mcp` (change host/port in `config.json`; put TLS in front for anything non-local).
* **Transport:** MCP Streamable HTTP, JSON responses, stateless. Protocol versions `2025-06-18`, `2025-03-26`, `2024-11-05`.
* **Auth:** `Authorization: Bearer <token>` on every request. `GET /mcp` returns 405 (no SSE stream, no sessions).
* **REST:** the same operations under `/v1/*` (`/v1/health`, `/v1/events`, `/v1/events/search`, `/v1/current-state`,
  `/v1/startup-packet`, `/v1/export`, `/v1/souls/{agent}`). REST `POST /v1/events` requires every event field; MCP
  `memory_log_event` fills safe defaults (`UNVERIFIED_REPORT` / `requested`).
* **Rejected on purpose:** client-supplied identity headers (`X-Actor-Id`, `X-Forwarded-User`, `X-Remote-User`,
  `X-Principal-Id`, `X-Scope`, `X-SingleState-Principal`) get `400 INVALID_HEADER`; identity comes only from the token.
  If a reverse proxy injects one of these, strip it there.

## Claude Code

```bash
claude mcp add --transport http singlestate http://127.0.0.1:8770/mcp --header "Authorization: Bearer $SINGLESTATE_TOKEN"
claude mcp list        # shows singlestate as connected when the server is up and the token is valid
```

## Codex CLI

Verified against Codex CLI 0.164.0 and OpenAI's Codex MCP configuration reference
(<https://developers.openai.com/codex/mcp>). Codex speaks Streamable HTTP and reads the bearer token from an environment
variable, so the token never appears in `config.toml`.

```bash
export SINGLESTATE_TOKEN=...            # the runtime's token; keep it out of shell history and config files
codex mcp add singlestate --url http://127.0.0.1:8770/mcp --bearer-token-env-var SINGLESTATE_TOKEN
codex mcp get singlestate               # transport: streamable_http, bearer_token_env_var: SINGLESTATE_TOKEN
```

Approval is scoped to this one server. Without it, non-interactive `codex exec` cannot get a human to approve each
MCP tool call; with it, only these SingleState tools run unprompted. Edit `~/.codex/config.toml` (or a project
`.codex/config.toml`):

```toml
[mcp_servers.singlestate]
url = "http://127.0.0.1:8770/mcp"
bearer_token_env_var = "SINGLESTATE_TOKEN"
enabled_tools = ["memory_log_event", "memory_correct_event", "memory_get_current_state",
                 "memory_get_startup_packet", "memory_search"]
default_tools_approval_mode = "approve"   # auto | prompt | writes | approve; applies to this server only
# tools.memory_correct_event.approval_mode = "prompt"   # optional: keep a human in the loop for corrections
```

Do **not** use `--dangerously-bypass-approvals-and-sandbox` (or `--yolo`) for SingleState: it disables approvals and
the sandbox for every tool, not just this server, and SingleState does not need it. `memory_export_bundle` is left out
of `enabled_tools` on purpose; add it only for runtimes whose token carries the export permission.

Both clients write the same trust defaults: an omitted `execution_status` is stored as `requested` and an omitted
`epistemic_status` as `UNVERIFIED_REPORT` (including on `memory_correct_event`). Nothing is stored as `accepted` or
`VERIFIED_CURRENT` unless the caller sets it explicitly. Supported execution statuses: `requested`, `accepted`,
`completed_unverified`, `verified_complete`, `reviewed`, `reviewer_accepted`, `administrative_closure`,
`executive_approved`, `approval_claimed_unverified`, `rejected`, `failed`; an unsupported value returns
`400 INVALID_EVENT` listing the allowed ones. `executive_approved` and `approval_claimed_unverified` remain
approval-gated. Events already stored are not rewritten, and REST `POST /v1/events` still requires every field.

## Generic MCP client (JSON config)

```json
{ "mcpServers": { "singlestate": {
    "type": "http",
    "url": "http://127.0.0.1:8770/mcp",
    "headers": { "Authorization": "Bearer ${SINGLESTATE_TOKEN}" } } } }
```

Field names differ between clients (`type`/`transport`, `headers`/`http_headers`); check your client's docs.
Automated `server.py setup` emits a `verified` badge **only** for live-tested **Claude Code** and **Codex CLI**;
all other client templates (`cursor`, `windsurf`, `cline`, `grok`, `generic`) are explicitly labeled
`config-emitted / unverified`. Which clients have actually been exercised against this build is recorded in the
release receipt, not assumed here.

## Raw HTTP (any language)

```bash
curl -s http://127.0.0.1:8770/mcp -H "Authorization: Bearer $SINGLESTATE_TOKEN" -H "Accept: application/json" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_log_event","arguments":{
        "project_scope":"my-project","event_type":"decision.example","summary":"We ship on Fridays"}}}'
```

## Python client library

`singlestate/memory_interceptor.py` (stdlib) provides `HubClient`, a pre-turn startup-packet prepender with a hard 1.5 s
deadline and a visible `[WARNING: SINGLESTATE_UNAVAILABLE]` fallback, a post-tool `ReceiptRecorder`, and a bounded
`ReceiptSpool` for receipts the server could not take. Environment: `SINGLESTATE_URL`, `SINGLESTATE_TOKEN` or
`SINGLESTATE_TOKEN_FILE` (mode 0600), `SINGLESTATE_ORG_ID`, `SINGLESTATE_TIMEOUT`, `SINGLESTATE_SPOOL_PATH`.
Approval-gated actions are **blocked** while the server is unreachable.
