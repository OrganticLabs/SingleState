# SingleState

[![CI](https://github.com/OrganticLabs/SingleState/actions/workflows/ci.yml/badge.svg)](https://github.com/OrganticLabs/SingleState/actions/workflows/ci.yml) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE) [![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](README.md#prerequisites)

SingleState is a small, self-hosted **shared memory service for AI agents and the people who work with them**. Agents
write decisions and receipts to an append-only ledger, read back what is *currently* true, correct earlier
decisions without losing history, and see freshness and conflict markers on everything they read.

* Pure Python 3.12 standard library + SQLite (WAL, FTS5). No third-party packages, no external services.
* One implementation, two protocols: REST (`/v1/*`) and MCP over Streamable HTTP (`/mcp`).
* Scoped bearer tokens (least privilege), fail-closed defaults, loopback-only bind by default.
* A blank install creates its own state and credentials. Nothing is bundled: no database, no memory, no accounts.

> **License:** Apache License 2.0 (`Apache-2.0`, see [LICENSE](LICENSE)). **Platform status:** Linux and macOS verified (zero third-party dependencies — clone and run, no `pip install` required); Windows is not yet tested.

## Prerequisites

* Python **3.12+** with SQLite **3.35+** built with FTS5 (`python3 -c "import sqlite3; sqlite3.connect(':memory:').execute('create virtual table t using fts5(x)')"` must succeed).
* Linux or macOS (the interceptor library uses `fcntl`). Docker is only needed for the optional container setup.

## Quickstart (about 2 minutes)

```bash
git clone https://github.com/OrganticLabs/SingleState.git && cd singlestate

# 1. Create a blank install: private dirs, config, empty ledger, ONE registered scope, ONE scoped token.
python3 singlestate/server.py init --dir ./singlestate-data --scope my-project
#    -> prints the token ONCE on stdout. Only its SHA-256 is stored. Save it in a secret store.
export SINGLESTATE_TOKEN='<paste the token>'

# 2. Start the server (127.0.0.1:8770 only).
python3 singlestate/server.py serve --config ./singlestate-data/config.json

# 3. In another shell: check it.
curl -s -H "Authorization: Bearer $SINGLESTATE_TOKEN" http://127.0.0.1:8770/v1/health | python3 -m json.tool
```

Prefer a scripted proof? `python3 -I scripts/smoke_quickstart.py` performs a full blank-install run (init, serve,
write, search, correct, restart, revoke, negative controls) on a temp dir and prints PASS/FAIL.

### Connect an agent / MCP client

SingleState speaks MCP **Streamable HTTP** at `http://127.0.0.1:8770/mcp` and expects
`Authorization: Bearer <token>`. It is stateless (no sessions; `GET /mcp` answers 405 by design).
Client-specific configuration lives in [docs/clients.md](docs/clients.md).

Tools: `memory_log_event`, `memory_correct_event`, `memory_get_current_state`, `memory_search`,
`memory_get_startup_packet`, `memory_export_bundle`, `memory_get_soul`, `memory_propose_soul_change`,
`memory_health`. A client only sees the tools its token's permissions allow.

Minimum write: `project_scope` + `event_type` + `summary` (everything else has a safe default, and an identical
retry is a no-op). Typical first session: `memory_log_event` → `memory_search` →
`memory_get_current_state` → `memory_correct_event`.

## Documentation

| Topic | Where |
| --- | --- |
| Install, config reference, scopes, tokens, profiles | [docs/install.md](docs/install.md) |
| Client / transport configuration | [docs/clients.md](docs/clients.md) |
| Persistence, backup/restore, correction & current state, errors, uninstall/revoke/teardown | [docs/operations.md](docs/operations.md) |
| Offline multi-format memory import & guarded rollback | [docs/import.md](docs/import.md) |
| Optional isolated container (Railway-compatible) | [docs/container.md](docs/container.md) |
| Security model and what is deliberately not supported | [docs/security.md](docs/security.md) |

## Tests

```bash
python3 -I -m unittest discover -s tests          # full suite, ~1 min, stdlib only, all synthetic data
python3 -I scripts/smoke_quickstart.py            # blank-install end-to-end smoke
```

## Layout

```
singlestate/   server, service, store, auth, MCP endpoint, approval verifier, operator CLI, client library, schema
deploy/        container entrypoint (fail-closed)
tests/         unit, integration and failure-scenario tests (synthetic fixtures only)
scripts/       blank-install smoke
docs/          install, clients, operations, container, security
```
