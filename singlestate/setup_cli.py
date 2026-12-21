"""Zero-friction secure client setup, doctor, and atomic rollback CLI for SingleState.

Design invariants:
- Preview-only (dry-run) by default; explicit ``--apply`` required to mint tokens or touch files.
- Per-client scoped bearer tokens via ``auth.mint_token`` (only SHA-256 stored in ``tokens.json``).
- Environment-variable token references preferred (Codex ``bearer_token_env_var``, JSON ``${VAR}``)
  paired with ``0600`` token files; explicit security warning + ``0600`` mode if ``--literal-header`` is requested.
- Honest support badges: ``verified`` strictly for live-tested Claude Code + Codex CLI; all other
  client templates are explicitly labeled ``config-emitted / unverified``.
- Atomic timestamped ``.singlestate-bak`` backups + SHA-256-verified 1-command rollback; symlink refusal.

Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from auth import AuthError, DEFAULT_PROFILE, PROFILES, TokenRegistry, mint_token
from store import DatabaseIntegrityError, MemoryStore

DEFAULT_ENV_VAR = "SINGLESTATE_TOKEN"
CODEX_SAFE_TOOLS = [
    "memory_log_event",
    "memory_correct_event",
    "memory_get_current_state",
    "memory_get_startup_packet",
    "memory_search",
]
ENV_VAR_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

CLIENT_SPECS: dict[str, dict[str, Any]] = {
    "claude-code": {
        "display_name": "Claude Code",
        "format": "json",
        "support_status": "verified",
        "support_note": "Live-tested against 34cc894 (Streamable HTTP + Bearer header).",
        "default_config_rel": ".mcp.json",
        "supports_env_ref": True,
    },
    "codex": {
        "display_name": "Codex CLI",
        "format": "toml",
        "support_status": "verified",
        "support_note": "Live-tested against 34cc894 (Codex CLI Streamable HTTP + bearer_token_env_var).",
        "default_config_rel": ".codex/config.toml",
        "supports_env_ref": True,
    },
    "cursor": {
        "display_name": "Cursor",
        "format": "json",
        "support_status": "config-emitted / unverified",
        "support_note": "Standard MCP JSON template emitted; not live-tested against this build.",
        "default_config_rel": ".cursor/mcp.json",
        "supports_env_ref": True,
    },
    "windsurf": {
        "display_name": "Windsurf",
        "format": "json",
        "support_status": "config-emitted / unverified",
        "support_note": "Standard MCP JSON template emitted; not live-tested against this build.",
        "default_config_rel": ".codeium/windsurf/mcp_config.json",
        "supports_env_ref": True,
    },
    "cline": {
        "display_name": "Cline",
        "format": "json",
        "support_status": "config-emitted / unverified",
        "support_note": "Standard MCP JSON template emitted; not live-tested against this build.",
        "default_config_rel": ".cline/mcp_settings.json",
        "supports_env_ref": True,
    },
    "grok": {
        "display_name": "Grok CLI / MCP",
        "format": "json",
        "support_status": "config-emitted / unverified",
        "support_note": "Standard MCP JSON template with ${VAR} emitted; not live-tested against this build.",
        "default_config_rel": ".grok/mcp.json",
        "supports_env_ref": True,
    },
    "generic": {
        "display_name": "Generic MCP Client",
        "format": "json",
        "support_status": "config-emitted / unverified",
        "support_note": "Generic Streamable HTTP MCP JSON template emitted; verify field names for your client.",
        "default_config_rel": "singlestate-mcp.json",
        "supports_env_ref": True,
    },
}


class SetupError(RuntimeError):
    """Configuration, safety, or rollback failure in setup_cli."""


def _utc_compact() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


_DARWIN_OS_ROOT_SYMLINKS = {
    Path("/var"): "/private/var",
    Path("/tmp"): "/private/tmp",
    Path("/etc"): "/private/etc",
}


def _is_darwin_os_root_symlink(parent: Path) -> bool:
    if sys.platform != "darwin" or parent not in _DARWIN_OS_ROOT_SYMLINKS:
        return False
    try:
        return parent.is_symlink() and os.path.realpath(parent) == _DARWIN_OS_ROOT_SYMLINKS[parent]
    except OSError:
        return False


def _refuse_symlink(path: Path, label: str = "path") -> None:
    if path.is_symlink():
        raise SetupError(f"refusing symlink for {label}: {path}")
    for parent in path.parents:
        if parent.is_symlink() and not _is_darwin_os_root_symlink(parent):
            raise SetupError(f"refusing symlink ancestor for {label}: {parent}")


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    _refuse_symlink(path, "target file")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.singlestate-tmp-{os.getpid()}")
    _refuse_symlink(tmp, "temp file")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        os.chmod(path, mode)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _load_server_config(config_path: str | os.PathLike[str]) -> tuple[Path, dict[str, Any]]:
    p = Path(config_path).resolve()
    _refuse_symlink(p, "config.json")
    if not p.is_file():
        raise SetupError(f"SingleState config not found: {p}")
    raw = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise SetupError("config.json must be a JSON object")
    root = p.parent
    resolved = dict(raw)
    for key in ("db_path", "tokens_file", "backup_receipt_path", "security_log_path", "souls_dir"):
        val = resolved.get(key)
        if val and not Path(val).is_absolute():
            resolved[key] = str((root / val).resolve())
    return p, resolved


def _render_json_config(
    existing_text: str | None,
    url: str,
    env_var: str,
    literal_token: str | None,
    server_name: str = "singlestate",
) -> str:
    if existing_text and existing_text.strip():
        try:
            doc = json.loads(existing_text)
        except ValueError as exc:
            raise SetupError(f"existing client config is not valid JSON: {exc}") from None
        if not isinstance(doc, dict):
            raise SetupError("existing client JSON config root must be an object")
    else:
        doc = {}
    servers = doc.get("mcpServers")
    if servers is None:
        servers = {}
        doc["mcpServers"] = servers
    elif not isinstance(servers, dict):
        raise SetupError("existing client JSON 'mcpServers' field must be an object")

    auth_value = f"Bearer {literal_token}" if literal_token is not None else f"Bearer ${{{env_var}}}"
    servers[server_name] = {
        "type": "http",
        "url": url,
        "headers": {"Authorization": auth_value},
    }
    return json.dumps(doc, indent=2) + "\n"


def _render_codex_toml(existing_text: str | None, url: str, env_var: str, server_name: str = "singlestate") -> str:
    tools_toml = ", ".join(f'"{t}"' for t in CODEX_SAFE_TOOLS)
    section = (
        f"[mcp_servers.{server_name}]\n"
        f'url = "{url}"\n'
        f'bearer_token_env_var = "{env_var}"\n'
        f"enabled_tools = [{tools_toml}]\n"
        'default_tools_approval_mode = "approve"\n'
    )
    if not existing_text or not existing_text.strip():
        return section
    lines = existing_text.splitlines(keepends=True)
    header = f"[mcp_servers.{server_name}]"
    out: list[str] = []
    skip = False
    replaced = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if stripped == header:
                if not replaced:
                    out.append(section)
                    replaced = True
                skip = True
                continue
            if skip:
                skip = False
        if not skip:
            out.append(line)
    if not replaced:
        if out and not out[-1].endswith("\n"):
            out[-1] = out[-1] + "\n"
        if out and out[-1].strip():
            out.append("\n")
        out.append(section)
    return "".join(out)


def _rollback_dir(cfg: dict[str, Any]) -> Path:
    tokens_path = Path(cfg["tokens_file"])
    return tokens_path.parent / "setup_rollbacks"


def run_setup(
    *,
    config_path: str | os.PathLike[str],
    client: str,
    runtime: str | None = None,
    profile: str = DEFAULT_PROFILE,
    config_file: str | os.PathLike[str] | None = None,
    token_file: str | os.PathLike[str] | None = None,
    env_var: str = DEFAULT_ENV_VAR,
    url: str | None = None,
    apply: bool = False,
    replace_token: bool = False,
    literal_header: bool = False,
    server_name: str = "singlestate",
) -> dict[str, Any]:
    if client not in CLIENT_SPECS:
        raise SetupError(f"unsupported client {client!r}; expected one of {sorted(CLIENT_SPECS)}")
    if profile not in PROFILES:
        raise SetupError(f"unsupported profile {profile!r}; expected one of {sorted(PROFILES)}")
    if not ENV_VAR_RE.match(env_var or ""):
        raise SetupError(f"env_var {env_var!r} must match {ENV_VAR_RE.pattern}")
    spec = CLIENT_SPECS[client]
    if literal_header and spec["format"] == "toml":
        raise SetupError("Codex CLI uses bearer_token_env_var; --literal-header is not permitted for codex")

    cfg_path, cfg = _load_server_config(config_path)
    host = cfg.get("host", "127.0.0.1")
    port = int(cfg.get("port", 8770))
    mcp_url = url or f"http://{host}:{port}/mcp"
    runtime_name = runtime or f"client-{client}"

    target_config = Path(config_file) if config_file else (Path.home() / spec["default_config_rel"])
    _refuse_symlink(target_config, "target client config")

    state_dir = Path(cfg["tokens_file"]).parent
    target_token_file = Path(token_file) if token_file else (state_dir / "client_tokens" / f"{runtime_name}.token")
    _refuse_symlink(target_token_file, "token file")

    existed_before = target_config.exists()
    existing_bytes = target_config.read_bytes() if existed_before else None
    existing_text = existing_bytes.decode("utf-8") if existing_bytes is not None else None

    warnings: list[str] = []
    if spec["support_status"] != "verified":
        warnings.append(
            f"Client '{client}' is '{spec['support_status']}': {spec['support_note']}"
        )
    if literal_header:
        warnings.append(
            "SECURITY WARNING: --literal-header writes a raw bearer token into the client config file. "
            "Prefer environment-variable indirection (${ENV_VAR}) whenever your client supports it; "
            "target config permissions will be tightened to 0600."
        )
    if host not in LOOPBACK_HOSTS and mcp_url.startswith("http://"):
        warnings.append(
            f"SECURITY WARNING: Non-loopback HTTP URL ({mcp_url}) without TLS; terminate TLS in front."
        )

    preview_placeholder = "<MINTED_ON_APPLY>" if literal_header else None
    if spec["format"] == "toml":
        preview_content = _render_codex_toml(existing_text, mcp_url, env_var, server_name=server_name)
    else:
        preview_content = _render_json_config(existing_text, mcp_url, env_var, preview_placeholder, server_name=server_name)

    cli_hint = None
    if client == "claude-code":
        cli_hint = (
            f'claude mcp add --transport http {server_name} {mcp_url} '
            f'--header "Authorization: Bearer ${env_var}"'
        )
    elif client == "codex":
        cli_hint = (
            f"codex mcp add {server_name} --url {mcp_url} --bearer-token-env-var {env_var}"
        )

    result: dict[str, Any] = {
        "mode": "apply" if apply else "dry-run",
        "client": client,
        "display_name": spec["display_name"],
        "support_status": spec["support_status"],
        "support_note": spec["support_note"],
        "runtime": runtime_name,
        "profile": profile,
        "mcp_url": mcp_url,
        "env_var": env_var,
        "literal_header": literal_header,
        "target_config": str(target_config),
        "token_file": str(target_token_file),
        "existed_before": existed_before,
        "cli_hint": cli_hint,
        "warnings": warnings,
        "rendered_preview": preview_content,
    }

    if not apply:
        return result

    # Apply path: mint scoped token, write 0600 token file, create backup + manifest, write client config.
    token = mint_token(cfg["tokens_file"], runtime_name, replace=replace_token, profile=profile)
    token_file_bytes = (
        f"# SingleState bearer token for runtime '{runtime_name}' (mode 0600; do not commit)\n"
        f"{env_var}={token}\n"
    ).encode("utf-8")
    _atomic_write_bytes(target_token_file, token_file_bytes, mode=0o600)

    ts = _utc_compact()
    backup_path: Path | None = None
    original_sha256: str | None = None
    if existed_before and existing_bytes is not None:
        original_sha256 = _sha256_bytes(existing_bytes)
        backup_path = target_config.with_name(f"{target_config.name}.singlestate-bak.{ts}")
        _atomic_write_bytes(backup_path, existing_bytes, mode=0o600)

    if spec["format"] == "toml":
        final_content = _render_codex_toml(existing_text, mcp_url, env_var, server_name=server_name)
    else:
        final_content = _render_json_config(
            existing_text, mcp_url, env_var, token if literal_header else None, server_name=server_name
        )
    target_mode = 0o600 if (literal_header or not existed_before) else stat.S_IMODE(target_config.stat().st_mode)
    _atomic_write_bytes(target_config, final_content.encode("utf-8"), mode=target_mode)

    manifest_dir = _rollback_dir(cfg)
    manifest_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(manifest_dir, 0o700)
    manifest_id = f"setup-{ts}-{runtime_name}"
    manifest_path = manifest_dir / f"{manifest_id}.json"
    manifest = {
        "schema": "singlestate-setup-rollback/v1",
        "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "config_path": str(cfg_path),
        "client": client,
        "runtime": runtime_name,
        "profile": profile,
        "env_var": env_var,
        "target_config": str(target_config),
        "existed_before": existed_before,
        "backup_path": str(backup_path) if backup_path else None,
        "original_sha256": original_sha256,
        "applied_sha256": _sha256_bytes(final_content.encode("utf-8")),
        "token_file": str(target_token_file),
    }
    _atomic_write_bytes(manifest_path, (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)

    result.update({
        "backup_path": str(backup_path) if backup_path else None,
        "rollback_manifest": str(manifest_path),
        "rollback_command": (
            f"python3 singlestate/server.py rollback --config {cfg_path} "
            f"--manifest {manifest_path} --apply"
        ),
        "rendered_preview": preview_content,  # always masked / token-free
    })
    return result


def _read_token_value(token_file: str | os.PathLike[str] | None, env_var: str) -> str | None:
    if token_file:
        p = Path(token_file)
        _refuse_symlink(p, "token file")
        if not p.is_file():
            raise SetupError(f"token file not found: {p}")
        mode = stat.S_IMODE(p.stat().st_mode)
        if mode & 0o077:
            raise SetupError(f"token file {p} must not be group/world accessible (mode {oct(mode)}); chmod 600")
        for line in p.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if "=" in s:
                k, _, v = s.partition("=")
                if k.strip() == env_var or not env_var:
                    return v.strip().strip("'\"")
            else:
                return s
    val = os.environ.get(env_var)
    return val.strip() if val else None


def probe_mcp_handshake(url: str, token: str, timeout: float = 3.0) -> dict[str, Any]:
    """Run a read-only MCP initialize + tools/list probe without logging or returning the token."""
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    def _rpc(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body_raw = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(body_raw)
            except ValueError:
                parsed = {"raw": body_raw[:200]}
            return exc.code, parsed

    init_status, init_body = _rpc({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "singlestate-doctor", "version": "0.1.0"},
        },
    })
    if init_status != 200 or "result" not in init_body:
        return {"ok": False, "status": init_status, "detail": "MCP initialize failed"}
    tools_status, tools_body = _rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    if tools_status != 200 or "result" not in tools_body:
        return {"ok": False, "status": tools_status, "detail": "MCP tools/list failed"}
    tools = tools_body["result"].get("tools") or []
    return {
        "ok": True,
        "status": 200,
        "protocol_version": init_body["result"].get("protocolVersion"),
        "server_info": init_body["result"].get("serverInfo"),
        "tool_count": len(tools),
    }


def run_doctor(
    *,
    config_path: str | os.PathLike[str],
    url: str | None = None,
    token_file: str | os.PathLike[str] | None = None,
    env_var: str = DEFAULT_ENV_VAR,
    probe: bool = True,
    timeout: float = 3.0,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str, **extra: Any) -> None:
        entry = {"check": name, "ok": ok, "detail": detail}
        entry.update(extra)
        checks.append(entry)

    try:
        cfg_path, cfg = _load_server_config(config_path)
        add("config", True, f"loaded {cfg_path.name}")
    except Exception as exc:
        add("config", False, str(exc))
        return {"ok": False, "checks": checks}

    host = str(cfg.get("host", "127.0.0.1"))
    port = int(cfg.get("port", 8770))
    mcp_url = url or f"http://{host}:{port}/mcp"
    add(
        "network_bind",
        host in LOOPBACK_HOSTS,
        f"host={host} port={port}" + ("" if host in LOOPBACK_HOSTS else " (non-loopback: ensure TLS proxy)"),
    )

    tokens_path = Path(cfg["tokens_file"])
    try:
        _refuse_symlink(tokens_path, "tokens_file")
        reg = TokenRegistry.from_file(tokens_path)
        add("tokens_file", True, f"valid 0600 registry ({len(reg.principals)} runtime(s))",
            runtimes=sorted(reg.principals))
    except (AuthError, SetupError, OSError, ValueError) as exc:
        add("tokens_file", False, str(exc))

    db_path = Path(cfg["db_path"])
    try:
        _refuse_symlink(db_path, "db_path")
        if not db_path.is_file():
            add("database", False, "database file does not exist")
        else:
            mode = stat.S_IMODE(db_path.stat().st_mode)
            if mode & 0o077:
                add("database_mode", False, f"mode {oct(mode)} is group/world accessible; chmod 600")
            else:
                add("database_mode", True, f"mode {oct(mode)}")
            with MemoryStore(db_path) as st:
                ok_qc, qc_details = st.quick_check()
                add("database_quick_check", ok_qc, ", ".join(qc_details))
    except (DatabaseIntegrityError, SetupError, OSError) as exc:
        add("database_quick_check", False, str(exc))

    if probe:
        try:
            tok = _read_token_value(token_file, env_var)
        except SetupError as exc:
            add("mcp_probe", False, str(exc))
            tok = None
        if tok:
            try:
                probe_res = probe_mcp_handshake(mcp_url, tok, timeout=timeout)
                add(
                    "mcp_probe",
                    bool(probe_res["ok"]),
                    (f"protocol={probe_res.get('protocol_version')} tools={probe_res.get('tool_count')}"
                     if probe_res["ok"] else f"http={probe_res.get('status')} {probe_res.get('detail')}"),
                )
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                add("mcp_probe", False, f"unreachable ({exc.__class__.__name__})")
        elif not any(c["check"] == "mcp_probe" for c in checks):
            add("mcp_probe", True, "skipped (no token supplied via --token-file or env)", skipped=True)
    else:
        add("mcp_probe", True, "skipped (--no-probe)", skipped=True)

    return {"ok": all(c["ok"] for c in checks), "mcp_url": mcp_url, "checks": checks}


def _revoke_runtime_in_tokens(tokens_file: str | os.PathLike[str], runtime: str) -> bool:
    p = Path(tokens_file)
    _refuse_symlink(p, "tokens_file")
    if not p.is_file():
        return False
    data = json.loads(p.read_text(encoding="utf-8"))
    runtimes = data.get("runtimes") or {}
    if runtime not in runtimes:
        return False
    del runtimes[runtime]
    TokenRegistry.from_mapping(data)
    _atomic_write_bytes(p, (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
    return True


def run_rollback(
    *,
    config_path: str | os.PathLike[str],
    manifest_path: str | os.PathLike[str] | None = None,
    apply: bool = False,
    revoke_runtime: bool = False,
) -> dict[str, Any]:
    _, cfg = _load_server_config(config_path)
    if manifest_path:
        mpath = Path(manifest_path).resolve()
    else:
        rdir = _rollback_dir(cfg)
        candidates = sorted(rdir.glob("setup-*.json")) if rdir.is_dir() else []
        if not candidates:
            raise SetupError(f"no setup rollback manifests found in {rdir}")
        mpath = candidates[-1]
    _refuse_symlink(mpath, "rollback manifest")
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    if manifest.get("schema") != "singlestate-setup-rollback/v1":
        raise SetupError(f"unrecognized rollback manifest schema: {manifest.get('schema')!r}")

    target_config = Path(manifest["target_config"])
    _refuse_symlink(target_config, "target client config")
    token_file = Path(manifest["token_file"]) if manifest.get("token_file") else None
    if token_file:
        _refuse_symlink(token_file, "token file")

    existed_before = bool(manifest.get("existed_before"))
    backup_path = Path(manifest["backup_path"]) if manifest.get("backup_path") else None
    if existed_before:
        if not backup_path or not backup_path.is_file():
            raise SetupError(f"backup file missing for rollback: {backup_path}")
        _refuse_symlink(backup_path, "backup file")
        bak_bytes = backup_path.read_bytes()
        expected_sha = manifest.get("original_sha256")
        actual_sha = _sha256_bytes(bak_bytes)
        if expected_sha and actual_sha != expected_sha:
            raise SetupError(f"backup SHA-256 mismatch: expected {expected_sha}, got {actual_sha}")
        action = f"restore {target_config} from {backup_path}"
    else:
        bak_bytes = None
        action = f"remove newly created {target_config}"

    plan = {
        "mode": "apply" if apply else "dry-run",
        "manifest": str(mpath),
        "client": manifest.get("client"),
        "runtime": manifest.get("runtime"),
        "action": action,
        "remove_token_file": str(token_file) if (token_file and token_file.exists()) else None,
        "revoke_runtime": revoke_runtime,
    }
    if not apply:
        return plan

    if existed_before and bak_bytes is not None:
        mode = stat.S_IMODE(target_config.stat().st_mode) if target_config.exists() else 0o600
        _atomic_write_bytes(target_config, bak_bytes, mode=mode)
    else:
        target_config.unlink(missing_ok=True)

    if token_file and token_file.exists():
        token_file.unlink()
    revoked = False
    if revoke_runtime and manifest.get("runtime"):
        revoked = _revoke_runtime_in_tokens(cfg["tokens_file"], str(manifest["runtime"]))
    plan["runtime_revoked"] = revoked
    return plan


def register_setup_subparsers(subparsers: Any) -> None:
    p_setup = subparsers.add_parser("setup", help="preview or apply secure MCP client configuration (dry-run default)")
    p_setup.add_argument("--config", required=True, help="path to SingleState config.json")
    p_setup.add_argument("--client", required=True, choices=sorted(CLIENT_SPECS))
    p_setup.add_argument("--runtime", help="runtime name to mint (default: client-<client>)")
    p_setup.add_argument("--profile", default=DEFAULT_PROFILE, choices=sorted(PROFILES))
    p_setup.add_argument("--config-file", help="override target client config file path")
    p_setup.add_argument("--token-file", help="override 0600 token file path")
    p_setup.add_argument("--env-var", default=DEFAULT_ENV_VAR, help="environment variable holding the bearer token")
    p_setup.add_argument("--url", help="override MCP endpoint URL")
    p_setup.add_argument("--server-name", default="singlestate", help="MCP server key name in client config")
    p_setup.add_argument("--replace", action="store_true", help="replace existing tokens if runtime already exists")
    p_setup.add_argument("--literal-header", action="store_true",
                         help="embed raw bearer token in JSON config (discouraged; forces 0600 and prints warning)")
    p_setup.add_argument("--apply", action="store_true", help="apply changes (omit for dry-run preview)")
    p_setup.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    p_doc = subparsers.add_parser("doctor", help="run read-only SingleState security, integrity, and MCP handshake checks")
    p_doc.add_argument("--config", required=True, help="path to SingleState config.json")
    p_doc.add_argument("--url", help="override MCP endpoint URL")
    p_doc.add_argument("--token-file", help="path to 0600 token file for live /mcp probe")
    p_doc.add_argument("--env-var", default=DEFAULT_ENV_VAR, help="env var name for token lookup")
    p_doc.add_argument("--no-probe", action="store_true", help="skip live /mcp HTTP handshake probe")
    p_doc.add_argument("--timeout", type=float, default=3.0)
    p_doc.add_argument("--json", action="store_true", help="emit machine-readable JSON")

    p_rb = subparsers.add_parser("rollback", help="preview or apply atomic rollback of a setup operation")
    p_rb.add_argument("--config", required=True, help="path to SingleState config.json")
    p_rb.add_argument("--manifest", help="path to setup rollback manifest (default: latest)")
    p_rb.add_argument("--revoke-runtime", action="store_true", help="also revoke the minted runtime in tokens.json")
    p_rb.add_argument("--apply", action="store_true", help="apply rollback (omit for dry-run preview)")
    p_rb.add_argument("--json", action="store_true", help="emit machine-readable JSON")


def run_setup_cli(args: argparse.Namespace) -> int:
    try:
        if args.cmd == "setup":
            res = run_setup(
                config_path=args.config,
                client=args.client,
                runtime=args.runtime,
                profile=args.profile,
                config_file=args.config_file,
                token_file=args.token_file,
                env_var=args.env_var,
                url=args.url,
                apply=args.apply,
                replace_token=args.replace,
                literal_header=args.literal_header,
                server_name=args.server_name,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"[{res['mode'].upper()}] {res['display_name']} ({res['support_status']})")
                print(f"Target config: {res['target_config']}")
                print(f"Token file:    {res['token_file']} (env: {res['env_var']})")
                for w in res["warnings"]:
                    print(f"WARNING: {w}")
                if res.get("cli_hint"):
                    print(f"CLI hint: {res['cli_hint']}")
                if res.get("rollback_command"):
                    print(f"Rollback: {res['rollback_command']}")
                print("--- rendered config preview ---")
                print(res["rendered_preview"], end="")
            return 0

        if args.cmd == "doctor":
            res = run_doctor(
                config_path=args.config,
                url=args.url,
                token_file=args.token_file,
                env_var=args.env_var,
                probe=not args.no_probe,
                timeout=args.timeout,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                for chk in res["checks"]:
                    tag = "SKIP" if chk.get("skipped") else ("PASS" if chk["ok"] else "FAIL")
                    print(f"[{tag}] {chk['check']}: {chk['detail']}")
            return 0 if res["ok"] else 1

        if args.cmd == "rollback":
            res = run_rollback(
                config_path=args.config,
                manifest_path=args.manifest,
                apply=args.apply,
                revoke_runtime=args.revoke_runtime,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"[{res['mode'].upper()}] {res['action']}")
                if res.get("remove_token_file"):
                    print(f"Token file removal: {res['remove_token_file']}")
                if res.get("runtime_revoked"):
                    print(f"Revoked runtime: {res['runtime']} (restart server to apply)")
            return 0
    except (SetupError, AuthError, OSError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="singlestate-setup")
    sub = parser.add_subparsers(dest="cmd", required=True)
    register_setup_subparsers(sub)
    return run_setup_cli(parser.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
