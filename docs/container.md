# Optional isolated container (Railway-compatible)

The image is a plain `python:3.12-slim` container running as a non-root user; no ports other than the HTTP port,
no outbound calls. Use it only in a **separate, disposable project** you control.

```bash
docker build -t singlestate:local .
```

## Credentials without secrets in the platform

```bash
python3 singlestate/server.py new-token      # prints  token: ss_...   sha256: <64 hex>   (stores nothing)
```

Keep the **token** in your own secret store/clients. Give the platform **only the SHA-256**.

## Environment (see [.env.example](../.env.example))

| Variable | Required | Purpose |
| --- | --- | --- |
| `SINGLESTATE_ALLOWED_HOSTS` | **yes** | public hostname(s) the service answers to (DNS-rebinding guard); startup aborts if unset |
| `SINGLESTATE_BOOTSTRAP_TOKEN_SHA256` | first boot | creates runtime `agent-a` (profile `agent`); startup aborts on blank state without it |
| `SINGLESTATE_SCOPE` | no | the registered shared scope (default `shared`) |
| `PORT` / `SINGLESTATE_PORT` | no | listen port (platforms inject `PORT`; default 8770) |

The entrypoint binds `0.0.0.0` only because the platform router needs it; `server.py` enforces that a non-loopback bind
requires both `allow_non_loopback` and a non-empty `allowed_hosts`. **TLS must be terminated by the platform**; never
publish the port over plain HTTP.

## Storage mode (state it explicitly)

* **Disposable test:** no volume. The entrypoint logs `storage mode = DISPOSABLE`; ledger and tokens vanish on restart.
* **Durable:** mount a volume at `/data`; the entrypoint logs `DURABLE`. Back up from a shell in the container with `python3 -I /app/singlestate/memory_cli.py backup --db /data/ledger/singlestate.db --dest /data/ledger/backups --receipt /data/ledger/backup_receipt.json`.

## Local run

```bash
docker run --rm -p 127.0.0.1:8770:8770 \
  -e SINGLESTATE_ALLOWED_HOSTS=127.0.0.1:8770 -e SINGLESTATE_BOOTSTRAP_TOKEN_SHA256=<sha256> singlestate:local
```

## Railway

Create a new empty project (not one that holds anything else), deploy this repo with the root `Dockerfile`, set the
variables above, generate a public domain and put it in `SINGLESTATE_ALLOWED_HOSTS`. A single replica only (SQLite).
Extra runtimes: open a shell in the service and run `python3 -I /app/singlestate/server.py mint-token --runtime NAME`
(the container already sets `SINGLESTATE_DATA_DIR`/`SINGLESTATE_STATE_DIR`, so no config file is needed),
then restart. Teardown: delete the project and its volume.
