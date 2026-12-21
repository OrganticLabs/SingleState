"""Container entrypoint: validate configuration fail-closed, bootstrap a blank volume, then exec the server.

Required environment (placeholders only; see .env.example):

    SINGLESTATE_ALLOWED_HOSTS            public Host header(s) this deployment answers to (comma separated)
    SINGLESTATE_BOOTSTRAP_TOKEN_SHA256   SHA-256 of the first token (never the token itself); first boot only

The first token is generated outside the container (``python3 singlestate/server.py new-token``) so the secret
never enters the platform's environment variables or logs. Further runtimes: ``server.py mint-token`` in a shell.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

SERVER = Path(__file__).resolve().parent.parent / "singlestate" / "server.py"
DATA_DIR = os.environ.setdefault("SINGLESTATE_DATA_DIR", "/data/ledger")
STATE_DIR = os.environ.setdefault("SINGLESTATE_STATE_DIR", "/data/state")
os.environ.setdefault("SINGLESTATE_SOULS_DIR", "/data/souls")
os.environ.setdefault("SINGLESTATE_HOST", "0.0.0.0")
os.environ.setdefault("SINGLESTATE_ALLOW_NON_LOOPBACK", "1")
if not (os.environ.get("SINGLESTATE_PORT") or os.environ.get("PORT")):
    os.environ["SINGLESTATE_PORT"] = "8770"


def die(msg: str) -> "None":
    sys.stderr.write(f"singlestate-container: {msg}\n")
    raise SystemExit(2)


def main() -> None:
    if not (os.environ.get("SINGLESTATE_ALLOWED_HOSTS") or "").strip():
        die("SINGLESTATE_ALLOWED_HOSTS is required (the public hostname); refusing to start")
    for d in (DATA_DIR, STATE_DIR, os.environ["SINGLESTATE_SOULS_DIR"]):
        Path(d).mkdir(parents=True, exist_ok=True, mode=0o700)
    tokens = Path(STATE_DIR) / "tokens.json"
    if not tokens.exists():
        digest = (os.environ.get("SINGLESTATE_BOOTSTRAP_TOKEN_SHA256") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            die("blank state and no valid SINGLESTATE_BOOTSTRAP_TOKEN_SHA256 (64 hex chars); refusing to start "
                "without credentials")
        scope = os.environ.get("SINGLESTATE_SCOPE", "shared")
        fd = os.open(tokens, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"scope_registry": [scope], "runtimes": {"agent-a": {
                "agent_id": "agent-a", "runtime_id": "agent-a", "profile": "agent", "token_sha256": [digest]}}}, fh)
    durable = os.path.ismount("/data")
    sys.stderr.write("singlestate-container: storage mode = "
                     + ("DURABLE (/data is a mounted volume)" if durable else
                        "DISPOSABLE (no volume at /data; all state is lost on restart/redeploy)") + "\n")
    os.execv(sys.executable, [sys.executable, "-I", str(SERVER), "serve"])


if __name__ == "__main__":
    main()
