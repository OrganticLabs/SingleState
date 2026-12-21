"""SingleState daemon: REST ``/v1/*`` + MCP Streamable-HTTP ``/mcp`` (default 127.0.0.1:8770).

Single worker process (stdlib ``http.server``), loopback-only bind by default, bearer-token RBAC on every
route, Host/Origin validation against DNS rebinding, bounded request bodies, and a bounded handler pool.

Usage::

    python3 server.py init --dir ./singlestate-data           # blank install: config, state, first token
    python3 server.py serve --config ./singlestate-data/config.json
    python3 server.py mint-token --config CONFIG --runtime agent-b [--profile reader] [--replace]
    python3 server.py revoke --config CONFIG --runtime agent-b  # restart the server to apply
    python3 server.py new-token                                  # token + sha256, stores nothing

Standard library only.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import sys
import threading
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

from approval_verifier import (ApprovalVerifier, ExecutiveDirectory, HmacKeyring,  # noqa: E402
                               ProvenanceVerifierRegistry)
from auth import (DEFAULT_PROFILE, PROFILES, TOKEN_PREFIX, AuthError, Principal, TokenRegistry,  # noqa: E402
                  hash_token, mint_token, revoke_runtime)
from mcp_endpoint import SUPPORTED_PROTOCOL_VERSIONS, McpEndpoint  # noqa: E402
from service import SERVICE_NAME, SERVICE_VERSION, HubConfig, HubError, HubService  # noqa: E402
from setup_cli import register_setup_subparsers, run_setup_cli  # noqa: E402
from store import DatabaseIntegrityError, MemoryStore  # noqa: E402

try:
    import importers as _importers_mod  # noqa: E402
except ImportError:
    _importers_mod = None

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8770
DEFAULT_MAX_BODY = 256 * 1024
DEFAULT_MAX_CONCURRENCY = 8
REQUEST_TIMEOUT_SECONDS = 15
TRUST_HEADER = "X-SingleState-Trust-Level"
_SPOOFED_IDENTITY_HEADERS = (
    "X-SingleState-Principal",
    "X-Principal-Id",
    "X-Actor-Id",
    "X-Scope",
    "X-Forwarded-User",
    "X-Remote-User",
)
_SOUL_PATH = re.compile(r"^/v1/souls/([A-Za-z0-9_-]{1,64})$")
_SOUL_PROPOSALS_PATH = re.compile(r"^/v1/souls/([A-Za-z0-9_-]{1,64})/proposals$")
_EVENT_PATH = re.compile(r"^/v1/events/([0-9a-fA-F-]{36})$")


@dataclass
class ServerSettings:
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    max_body_bytes: int = DEFAULT_MAX_BODY
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY
    allowed_hosts: frozenset[str] = field(default_factory=frozenset)
    allowed_origins: frozenset[str] = field(default_factory=frozenset)
    log_requests: bool = True


class MemoryHubHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128
    """One process; at most ``max_concurrency`` requests in flight (bounds RSS under load)."""

    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self) -> None:
        # Skip HTTPServer.server_bind()'s socket.getfqdn() reverse-DNS lookup (can stall 10-30s on macOS).
        import socketserver
        socketserver.TCPServer.server_bind(self)
        self.server_name = str(self.server_address[0])
        self.server_port = int(self.server_address[1])

    def __init__(self, settings: ServerSettings, service: HubService, tokens: TokenRegistry):
        self.settings = settings
        self.service = service
        self.tokens = tokens
        self.mcp = McpEndpoint(service)
        self._slots = threading.BoundedSemaphore(settings.max_concurrency)
        super().__init__((settings.host, settings.port), HubRequestHandler)
        if settings.port == 0:  # ephemeral port (tests): allow the bound port in Host headers
            bound = self.server_address[1]
            settings.port = bound
            settings.allowed_hosts = settings.allowed_hosts | {f"127.0.0.1:{bound}", f"localhost:{bound}"}

    def process_request(self, request: Any, client_address: Any) -> None:
        self._slots.acquire()
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class HubRequestHandler(BaseHTTPRequestHandler):
    server: MemoryHubHTTPServer
    protocol_version = "HTTP/1.1"
    server_version = f"{SERVICE_NAME}/{SERVICE_VERSION}"
    sys_version = ""
    timeout = REQUEST_TIMEOUT_SECONDS

    def setup(self) -> None:
        super().setup()
        # Headers and body are separate writes; without NODELAY, Nagle + delayed ACK adds ~40 ms per keep-alive call.
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        # Path only (no query string: it may carry search text); never headers.
        if not self.server.settings.log_requests:
            return
        sys.stderr.write(f"{self.log_date_time_string()} {self.command} {urlsplit(self.path).path} "
                         f"{args[1] if len(args) > 1 else ''}\n")

    # ----------------------------------------------------------------- output

    def _send(self, status: int, payload: Any = None, headers: dict[str, str] | None = None) -> None:
        body = b"" if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if status >= 400:
            self.close_connection = True  # an unread request body must never be parsed as the next request
        self.send_response(status)
        if payload is not None:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if self.close_connection:
            self.send_header("Connection", "close")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _error(self, status: int, code: str, message: str, headers: dict[str, str] | None = None,
               **extra: Any) -> None:
        self._send(status, {"error": {"code": code, "message": message, **extra}}, headers)

    # ------------------------------------------------------------------ guards

    def _host_and_origin_ok(self) -> bool:
        s = self.server.settings
        host = (self.headers.get("Host") or "").strip().lower()
        if host not in s.allowed_hosts:
            self._error(421, "MISDIRECTED_HOST", "Host header not allowed")
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin.strip().lower() not in s.allowed_origins:
            self.server.service.security_event(None, "ORIGIN_REJECTED", origin=origin[:200])
            self._error(403, "ORIGIN_NOT_ALLOWED", "Origin not allowed")
            return False
        return True

    def _authenticate(self) -> Principal | None:
        principal = self.server.tokens.authenticate(self.headers.get("Authorization"))
        if principal is None:
            self.server.service.security_event(
                None, "AUTH_FAILED", path=urlsplit(self.path).path,
                had_credentials=bool(self.headers.get("Authorization")))
            self._error(401, "UNAUTHENTICATED", "valid bearer token required",
                        {"WWW-Authenticate": f'Bearer realm="{SERVICE_NAME}"'})
        return principal

    def _read_json(self) -> tuple[bool, Any]:
        if self.headers.get("Transfer-Encoding"):
            self._error(411, "LENGTH_REQUIRED", "chunked bodies are not accepted; send Content-Length")
            return False, None
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._error(400, "BAD_REQUEST", "invalid Content-Length")
            return False, None
        if length > self.server.settings.max_body_bytes:
            self.close_connection = True
            self._error(413, "PAYLOAD_TOO_LARGE", f"body exceeds {self.server.settings.max_body_bytes} bytes")
            return False, None
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self.close_connection = True
            self._error(415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json")
            return False, None
        raw = self.rfile.read(length) if length else b""
        try:
            return True, json.loads(raw.decode("utf-8")) if raw else None
        except (UnicodeDecodeError, ValueError):
            return True, _ParseError()

    # ---------------------------------------------------------------- routing

    def _dispatch(self) -> None:
        if not self._host_and_origin_ok():
            return
        url = urlsplit(self.path)
        path = url.path.rstrip("/") or "/"
        if path == "/mcp":
            self._handle_mcp()
            return
        if not path.startswith("/v1/"):
            self._error(404, "NOT_FOUND", "unknown route")
            return
        principal = self._authenticate()
        if principal is None:
            return
        if not self._no_spoofed_identity(principal):
            return
        query = {k: v[-1] for k, v in parse_qs(url.query, keep_blank_values=False).items()}
        svc = self.server.service
        try:
            if self.command == "GET":
                if path == "/v1/health":
                    self._send(200, svc.health(principal))
                elif path == "/v1/events/search":
                    self._send(200, svc.search(principal, query))
                elif path == "/v1/current-state":
                    self._send(200, svc.current_state(principal, query))
                elif path == "/v1/startup-packet":
                    self._send(200, svc.startup_packet(principal, query))
                elif path == "/v1/export":
                    self._send(200, svc.export_bundle(principal, query))
                elif m := _EVENT_PATH.match(path):
                    self._send(200, svc.get_event(principal, m.group(1).lower(), query.get("org_id")))
                elif m := _SOUL_PATH.match(path):
                    self._send(200, svc.get_soul(principal, m.group(1)))
                else:
                    self._error(404, "NOT_FOUND", "unknown route")
            elif self.command == "POST":
                if path == "/v1/events":
                    body = self._json_body()
                    if body is not _ABORT:
                        self._send(*svc.log_event(principal, body))
                elif m := _SOUL_PROPOSALS_PATH.match(path):
                    body = self._json_body()
                    if body is not _ABORT:
                        if not isinstance(body, dict):
                            raise HubError(400, "INVALID_PROPOSAL", "body must be a JSON object")
                        self._send(*svc.propose_soul_change(principal, m.group(1), body,
                                                            self.headers.get(TRUST_HEADER)))
                else:
                    self._error(404, "NOT_FOUND", "unknown route")
            else:
                self._error(405, "METHOD_NOT_ALLOWED", "method not allowed", {"Allow": "GET, POST"})
        except HubError as exc:
            self._send(exc.status, exc.to_dict())

    def _no_spoofed_identity(self, principal: Principal) -> bool:
        """Identity comes only from the bearer token; client-supplied identity headers are rejected."""
        for hdr in _SPOOFED_IDENTITY_HEADERS:
            if self.headers.get(hdr) is not None:
                self.server.service.security_event(principal, "SPOOFED_IDENTITY_HEADER", header=hdr)
                self._error(400, "INVALID_HEADER", "client-supplied identity headers are not permitted")
                return False
        return True

    def _json_body(self) -> Any:
        ok, body = self._read_json()
        if not ok:
            return _ABORT
        if isinstance(body, _ParseError):
            self._error(400, "INVALID_JSON", "request body is not valid JSON")
            return _ABORT
        return body

    def _handle_mcp(self) -> None:
        if self.command != "POST":
            # Stateless server: no standalone SSE stream and no sessions to DELETE.
            self._error(405, "METHOD_NOT_ALLOWED", "only POST is supported on /mcp", {"Allow": "POST"})
            return
        principal = self._authenticate()
        if principal is None or not self._no_spoofed_identity(principal):
            return
        accept = (self.headers.get("Accept") or "*/*").lower()
        if not any(t in accept for t in ("application/json", "*/*", "application/*")):
            self._error(406, "NOT_ACCEPTABLE", "client must accept application/json")
            return
        version = self.headers.get("MCP-Protocol-Version")
        if version is not None and version not in SUPPORTED_PROTOCOL_VERSIONS:
            self._error(400, "UNSUPPORTED_PROTOCOL_VERSION", f"unsupported MCP-Protocol-Version {version!r}",
                        supported=list(SUPPORTED_PROTOCOL_VERSIONS))
            return
        ok, body = self._read_json()
        if not ok:
            return
        if isinstance(body, _ParseError) or body is None:
            self._send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            return
        response = self.server.mcp.handle(principal, body, self.headers.get(TRUST_HEADER))
        if response is None:
            self._send(202)
        else:
            self._send(200, response)

    def _safe_dispatch(self) -> None:
        try:
            self._dispatch()
        except Exception as exc:  # never leak a traceback to the client
            sys.stderr.write(f"internal error: {type(exc).__name__}: {exc}\n")
            try:
                self._error(500, "INTERNAL", "internal error")
            except Exception:
                pass

    do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = _safe_dispatch


class _ParseError:
    pass


_ABORT = object()


# --------------------------------------------------------------------------- assembly

_PATH_KEYS = ("db_path", "tokens_file", "approver_directory", "policy_path", "souls_dir",
              "backup_receipt_path", "security_log_path")
CONFIG_ENV = "SINGLESTATE_CONFIG"


def _env(name: str) -> str | None:
    return (os.environ.get(name) or "").strip() or None


def apply_env_defaults(cfg: dict[str, Any]) -> dict[str, Any]:
    """Fill keys the config file leaves out from the environment (a key present in the file always wins).

    ``SINGLESTATE_DATA_DIR`` holds the ledger and backups, ``SINGLESTATE_STATE_DIR`` the tokens file,
    security log and spool, ``SINGLESTATE_SOULS_DIR`` the optional SOUL.md baselines.
    """
    data_dir, state_dir, souls_dir = (_env("SINGLESTATE_DATA_DIR"), _env("SINGLESTATE_STATE_DIR"),
                                      _env("SINGLESTATE_SOULS_DIR"))
    if data_dir:
        cfg.setdefault("db_path", os.path.join(data_dir, "singlestate.db"))
        cfg.setdefault("backup_receipt_path", os.path.join(data_dir, "backup_receipt.json"))
    if state_dir:
        cfg.setdefault("tokens_file", os.path.join(state_dir, "tokens.json"))
        cfg.setdefault("security_log_path", os.path.join(state_dir, "security_events.jsonl"))
    if souls_dir:
        cfg.setdefault("souls_dir", souls_dir)
    if _env("SINGLESTATE_HOST"):
        cfg.setdefault("host", _env("SINGLESTATE_HOST"))
    port = _env("SINGLESTATE_PORT") or _env("PORT")
    if port:
        cfg.setdefault("port", int(port))
    if _env("SINGLESTATE_ALLOWED_HOSTS"):
        cfg.setdefault("allowed_hosts", [h.strip() for h in _env("SINGLESTATE_ALLOWED_HOSTS").split(",") if h.strip()])
    if _env("SINGLESTATE_ALLOWED_ORIGINS"):
        cfg.setdefault("allowed_origins", [h.strip() for h in _env("SINGLESTATE_ALLOWED_ORIGINS").split(",") if h.strip()])
    if _env("SINGLESTATE_ALLOW_NON_LOOPBACK") in ("1", "true", "yes"):
        cfg.setdefault("allow_non_loopback", True)
    return cfg


def load_config(path: str | os.PathLike[str] | None) -> dict[str, Any]:
    cfg: dict[str, Any] = {}
    base = Path.cwd()
    if path:
        cfg = json.loads(Path(path).read_text(encoding="utf-8"))
        base = Path(path).resolve().parent
    for key in _PATH_KEYS:
        if cfg.get(key) and not os.path.isabs(cfg[key]):
            cfg[key] = str(base / cfg[key])
    apply_env_defaults(cfg)
    for key in ("db_path", "tokens_file"):
        if not cfg.get(key):
            raise SystemExit(f"{key} is not configured: pass --config (or set {CONFIG_ENV}) or set "
                             "SINGLESTATE_DATA_DIR and SINGLESTATE_STATE_DIR")
    return cfg


def _settings(cfg: dict[str, Any]) -> ServerSettings:
    host = cfg.get("host", DEFAULT_HOST)
    port = int(cfg.get("port", DEFAULT_PORT))
    extra_hosts = {h.lower() for h in cfg.get("allowed_hosts", [])}
    if not ipaddress.ip_address(host).is_loopback:
        # Container platforms must bind a routable interface. Fail closed unless the operator opts in AND
        # names the exact public Host header(s), so DNS-rebinding protection stays on. TLS is terminated by
        # the platform in front of this process; never expose it over plain HTTP on the open internet.
        if not cfg.get("allow_non_loopback") or not extra_hosts:
            raise SystemExit(f"refusing to bind non-loopback address {host!r}: set allow_non_loopback=true "
                             "and a non-empty allowed_hosts list (see docs/container.md), or front it with a "
                             "reverse proxy")
    hosts = {f"{h}:{port}" for h in ("127.0.0.1", "localhost")} | {"127.0.0.1", "localhost"} | extra_hosts
    return ServerSettings(
        host=host, port=port,
        max_body_bytes=int(cfg.get("max_body_bytes", DEFAULT_MAX_BODY)),
        max_concurrency=int(cfg.get("max_concurrency", DEFAULT_MAX_CONCURRENCY)),
        allowed_hosts=frozenset(hosts),
        allowed_origins=frozenset(o.lower() for o in cfg.get("allowed_origins", [])),
        log_requests=bool(cfg.get("log_requests", True)),
    )


def build_verifier(cfg: dict[str, Any]) -> ApprovalVerifier:
    directory = (ExecutiveDirectory.from_json_file(cfg["approver_directory"])
                 if cfg.get("approver_directory") else ExecutiveDirectory({}))
    return ApprovalVerifier(directory, ProvenanceVerifierRegistry(), HmacKeyring.from_env(),
                            reviewers=cfg.get("reviewers") or ())


def build_server(cfg: dict[str, Any], tokens: TokenRegistry | None = None) -> MemoryHubHTTPServer:
    fresh = cfg.get("freshness") or {}
    hub_cfg = HubConfig(
        db_path=cfg["db_path"],
        policy_path=cfg.get("policy_path"),
        souls_dir=cfg.get("souls_dir"),
        backup_receipt_path=cfg.get("backup_receipt_path"),
        security_log_path=cfg.get("security_log_path"),
    )
    if "default_ttl_seconds" in fresh:
        hub_cfg.default_ttl_seconds = int(fresh["default_ttl_seconds"])
    hub_cfg.ttl_by_prefix.update(fresh.get("ttl_by_prefix") or {})
    hub_cfg.ttl_by_source_system.update(fresh.get("ttl_by_source_system") or {})
    if tokens is None:
        tokens = TokenRegistry.from_file(cfg["tokens_file"])
    settings = _settings(cfg)  # validate bind policy before touching the database
    Path(cfg["db_path"]).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    store = MemoryStore(cfg["db_path"])
    service = HubService(store, build_verifier(cfg), hub_cfg)
    return MemoryHubHTTPServer(settings, service, tokens)


def init_install(directory: str | os.PathLike[str], *, scope: str = "shared", runtime: str = "agent-a",
                 profile: str = DEFAULT_PROFILE, port: int = DEFAULT_PORT, with_token: bool = True) -> str | None:
    """Blank install: create ``directory`` (0700) with config, state dirs and, optionally, a first token.

    Refuses to touch a directory that already has a config. Returns the first token (shown once) or None.
    """
    root = Path(directory).resolve()
    cfg_path = root / "config.json"
    if cfg_path.exists():
        raise SystemExit(f"{cfg_path} already exists; refusing to overwrite an existing install")
    for sub in ("data", "state", "souls"):
        (root / sub).mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(root, 0o700)
    cfg = {
        "host": DEFAULT_HOST, "port": port,
        "db_path": "data/singlestate.db",
        "backup_receipt_path": "data/backup_receipt.json",
        "tokens_file": "state/tokens.json",
        "security_log_path": "state/security_events.jsonl",
        "souls_dir": "souls",
        "allowed_hosts": [], "allowed_origins": [],
        "max_body_bytes": DEFAULT_MAX_BODY, "max_concurrency": DEFAULT_MAX_CONCURRENCY, "log_requests": True,
        "freshness": {"default_ttl_seconds": 3600, "ttl_by_prefix": {"task.": 300, "calendar.": 900},
                      "ttl_by_source_system": {}},
    }
    fd = os.open(cfg_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
        fh.write("\n")
    tokens_file = root / "state" / "tokens.json"
    fd = os.open(tokens_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"scope_registry": [scope], "runtimes": {}}, fh, indent=2)
        fh.write("\n")
    MemoryStore(str(root / "data" / "singlestate.db")).close()  # create + migrate the empty ledger
    return mint_token(tokens_file, runtime, profile=profile) if with_token else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="singlestate")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init", help="create a blank install and its first scoped token")
    p_init.add_argument("--dir", required=True)
    p_init.add_argument("--scope", default="shared", help="the one registered shared project scope")
    p_init.add_argument("--runtime", default="agent-a", help="name of the first runtime")
    p_init.add_argument("--profile", default=DEFAULT_PROFILE, choices=sorted(PROFILES))
    p_init.add_argument("--port", type=int, default=DEFAULT_PORT)
    p_init.add_argument("--no-token", action="store_true", help="do not mint a first token")
    p_serve = sub.add_parser("serve")
    p_serve.add_argument("--config", default=os.environ.get(CONFIG_ENV))
    p_mint = sub.add_parser("mint-token")
    p_mint.add_argument("--config", default=os.environ.get(CONFIG_ENV))
    p_mint.add_argument("--runtime", required=True)
    p_mint.add_argument("--agent-id")
    p_mint.add_argument("--runtime-id")
    p_mint.add_argument("--profile", choices=sorted(PROFILES))
    p_mint.add_argument("--read-scope", action="append", help="limit reads to this scope (repeatable)")
    p_mint.add_argument("--write-scope", action="append", help="limit writes to this scope (repeatable)")
    p_mint.add_argument("--replace", action="store_true", help="revoke this runtime's existing tokens")
    p_rev = sub.add_parser("revoke", help="delete a runtime and all its tokens (restart the server to apply)")
    p_rev.add_argument("--config", default=os.environ.get(CONFIG_ENV))
    p_rev.add_argument("--runtime", required=True)
    sub.add_parser("new-token", help="print a fresh token and its sha256; stores nothing")
    register_setup_subparsers(sub)
    if _importers_mod is not None and hasattr(_importers_mod, "register_import_subparser"):
        _importers_mod.register_import_subparser(sub)
    args = parser.parse_args(argv)

    if args.cmd in ("setup", "doctor", "rollback"):
        return run_setup_cli(args)
    if args.cmd == "import" and _importers_mod is not None and hasattr(_importers_mod, "run_import_cli"):
        return _importers_mod.run_import_cli(args)

    if args.cmd == "new-token":
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        print(f"token:  {token}\nsha256: {hash_token(token)}")
        return 0
    if args.cmd == "init":
        try:
            token = init_install(args.dir, scope=args.scope, runtime=args.runtime, profile=args.profile,
                                 port=args.port, with_token=not args.no_token)
        except AuthError as exc:
            parser.error(str(exc))
        root = Path(args.dir).resolve()
        sys.stderr.write(f"initialized {root} (config.json, data/, state/, souls/)\n")
        if token:
            sys.stderr.write(f"token for runtime {args.runtime!r} (shown once; only its SHA-256 is stored):\n")
            print(token)
        return 0
    cfg = load_config(args.config)

    if args.cmd == "mint-token":
        try:
            token = mint_token(cfg["tokens_file"], args.runtime, replace=args.replace, agent_id=args.agent_id,
                               runtime_id=args.runtime_id, profile=args.profile, read_scopes=args.read_scope,
                               write_scopes=args.write_scope)
        except AuthError as exc:
            parser.error(str(exc))
        print(token)  # shown once; only its SHA-256 is stored
        return 0
    if args.cmd == "revoke":
        try:
            revoke_runtime(cfg["tokens_file"], args.runtime)
        except AuthError as exc:
            parser.error(str(exc))
        sys.stderr.write(f"revoked {args.runtime!r}; restart the server for this to take effect\n")
        return 0

    os.umask(0o077)
    try:
        httpd = build_server(cfg)
    except AuthError as exc:
        raise SystemExit(f"token configuration error: {exc}")
    except DatabaseIntegrityError as exc:
        raise SystemExit(f"database integrity error: {exc}")
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=httpd.shutdown, daemon=True).start())
    sys.stderr.write(f"{SERVICE_NAME} {SERVICE_VERSION} listening on {httpd.settings.host}:{httpd.settings.port} "
                     f"(runtimes: {', '.join(sorted(httpd.tokens.principals))})\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        httpd.service.store.checkpoint("TRUNCATE")
        httpd.service.store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
