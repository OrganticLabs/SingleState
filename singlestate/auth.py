"""Per-runtime bearer-token RBAC for SingleState.

* One bearer token per runtime (a runtime is one client/agent process you provision, e.g. ``agent-a``).
  Only the SHA-256 of each token is stored (tokens file, mode 0600); comparison is constant-time.
* Shared identity != shared permissions: two runtimes may act as the same ``agent_id`` but carry
  different permission overlays (profiles below).
* The server derives ``runtime_id`` (and by default ``actor_id``) from the token, so a runtime cannot
  write receipts as someone else.
* Scope RBAC: ``project_scope = "agent:<agent_id>"`` is private to that agent; every other scope must be in
  the scope registry (default-deny for unknown prefixes) and in the token's ``read_scopes`` /
  ``write_scopes`` allowlists (``"*"`` = all registered shared scopes). Legacy ``private:<agent_id>`` rows
  are readable only by that agent.
  The predicate is applied inside SQL so denied rows never leave the database.

Standard library only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from store import DEFAULT_ORG_ID

TOKEN_PREFIX = "ss_"
PRIVATE_SCOPE_PREFIX = "agent:"
# Legacy private-looking prefix ("private:<agent_id>") that the hub never enforced. Rows already filed
# under it are kept (ledger is append-only) but are treated as private to <agent_id>; new writes are denied.
LEGACY_PRIVATE_PREFIX = "private:"
# Registered shared scopes. Any scope outside this set (and outside the caller's own private scope) is
# unreadable and unwritable, so an unknown prefix can never be a side door. The only built-in shared scope
# is "shared"; override with a top-level "scope_registry" list in the tokens file (``init --scope`` writes it).
DEFAULT_SHARED_SCOPES = frozenset({"shared"})

P_EVENTS_WRITE = "events:write"
P_EVENTS_READ = "events:read"
P_EVENTS_ATTRIBUTE = "events:attribute_other_actor"  # write receipts whose actor_id != own agent_id
P_CRITICAL_SUPERSEDE = "events:supersede_critical"   # supersede critical holds/events authored by other actors
P_STARTUP = "startup:read"
P_EXPORT = "export:read"
P_SOULS_READ = "souls:read"
P_SOULS_PROPOSE = "souls:propose"
P_HEALTH = "health:read"
ALL_PERMISSIONS = frozenset({P_EVENTS_WRITE, P_EVENTS_READ, P_EVENTS_ATTRIBUTE, P_CRITICAL_SUPERSEDE,
                             P_STARTUP, P_EXPORT, P_SOULS_READ, P_SOULS_PROPOSE, P_HEALTH})
_AGENT_BASE = frozenset({P_EVENTS_WRITE, P_EVENTS_READ, P_STARTUP, P_EXPORT, P_SOULS_READ,
                         P_SOULS_PROPOSE, P_HEALTH})

# Permission profiles used by ``mint_token`` / ``server.py init``. Default is the least-privileged profile
# that is still useful to an agent: no attribution on behalf of others (``gateway`` adds it).
PROFILES: dict[str, frozenset[str]] = {
    "agent": _AGENT_BASE,
    "agent-no-export": _AGENT_BASE - {P_EXPORT},
    "reader": frozenset({P_EVENTS_READ, P_HEALTH}),
    "gateway": _AGENT_BASE | {P_EVENTS_ATTRIBUTE, P_CRITICAL_SUPERSEDE},
}
DEFAULT_PROFILE = "agent"
_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


class AuthError(Exception):
    """Configuration problem with the tokens file."""


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Principal:
    runtime: str
    agent_id: str
    runtime_id: str
    permissions: frozenset[str]
    orgs: frozenset[str] = frozenset({DEFAULT_ORG_ID})
    read_scopes: frozenset[str] = frozenset({"*"})
    write_scopes: frozenset[str] = frozenset({"*"})
    registered_scopes: frozenset[str] = DEFAULT_SHARED_SCOPES

    @property
    def private_scope(self) -> str:
        return PRIVATE_SCOPE_PREFIX + self.agent_id

    def can(self, permission: str) -> bool:
        return permission in self.permissions

    def can_org(self, org_id: str) -> bool:
        return "*" in self.orgs or org_id in self.orgs

    @property
    def legacy_private_scope(self) -> str:
        return LEGACY_PRIVATE_PREFIX + self.agent_id

    def _scope_allowed(self, scope: str, allow: frozenset[str], *, write: bool = False) -> bool:
        if scope == self.private_scope:
            return True
        if scope == self.legacy_private_scope:
            return not write  # owner may still read pre-existing rows; no new writes under the legacy prefix
        if scope not in self.registered_scopes:
            return False  # unknown prefix, another agent's private scope, or legacy private:<other>
        return scope in allow or "*" in allow

    def can_read_scope(self, scope: str) -> bool:
        return self._scope_allowed(scope, self.read_scopes)

    def can_write_scope(self, scope: str) -> bool:
        return self._scope_allowed(scope, self.write_scopes, write=True)

    def scope_clause(self) -> tuple[str, list[Any]]:
        """SQL predicate over ``project_scope`` equivalent to ``can_read_scope``."""
        visible = sorted(self.registered_scopes if "*" in self.read_scopes
                         else self.registered_scopes & self.read_scopes)
        args: list[Any] = [self.private_scope, self.legacy_private_scope]
        parts = ["project_scope = ?", "project_scope = ?"]
        if visible:
            parts.append(f"project_scope IN ({', '.join('?' for _ in visible)})")
            args.extend(visible)
        return " OR ".join(parts), args

    def describe(self) -> dict[str, Any]:
        return {"runtime": self.runtime, "agent_id": self.agent_id, "runtime_id": self.runtime_id,
                "permissions": sorted(self.permissions), "orgs": sorted(self.orgs)}


@dataclass
class TokenRegistry:
    """Maps sha256(token) -> Principal. File shape::

        {"runtimes": {"agent-a": {"token_sha256": ["<hex>", ...], "permissions": [...], ...}}}

    Several hashes per runtime allow rotation without downtime.
    """

    principals: dict[str, Principal] = field(default_factory=dict)
    _by_hash: dict[str, Principal] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "TokenRegistry":
        reg = cls()
        registered = frozenset(data.get("scope_registry") or DEFAULT_SHARED_SCOPES)
        bad = [x for x in registered if x.startswith((PRIVATE_SCOPE_PREFIX, LEGACY_PRIVATE_PREFIX))]
        if bad:
            raise AuthError(f"scope_registry may not contain private prefixes: {sorted(bad)}")
        for runtime, spec in (data.get("runtimes") or {}).items():
            if not _NAME.match(runtime):
                raise AuthError(f"runtime name {runtime!r} must match {_NAME.pattern}")
            base = {k: v for k, v in spec.items() if k != "token_sha256"}
            if "profile" in base:
                profile = base.pop("profile")
                if profile not in PROFILES:
                    raise AuthError(f"runtime {runtime!r} has unknown profile {profile!r}")
                base.setdefault("permissions", sorted(PROFILES[profile]))
            if not base.get("agent_id") or not base.get("runtime_id"):
                raise AuthError(f"runtime {runtime!r} needs agent_id and runtime_id")
            perms = frozenset(base.get("permissions") or ())
            unknown = perms - ALL_PERMISSIONS
            if unknown:
                raise AuthError(f"runtime {runtime!r} has unknown permissions {sorted(unknown)}")
            principal = Principal(
                runtime=runtime,
                agent_id=str(base["agent_id"]),
                runtime_id=str(base["runtime_id"]),
                permissions=perms,
                orgs=frozenset(base.get("orgs") or [DEFAULT_ORG_ID]),
                read_scopes=frozenset(base.get("read_scopes") or ["*"]),
                write_scopes=frozenset(base.get("write_scopes") or ["*"]),
                registered_scopes=registered,
            )
            reg.principals[runtime] = principal
            hashes = spec.get("token_sha256") or []
            if isinstance(hashes, str):
                hashes = [hashes]
            for h in hashes:
                h = str(h).lower()
                if len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
                    raise AuthError(f"runtime {runtime!r} has a malformed token_sha256")
                if h in reg._by_hash:
                    raise AuthError("the same token hash is assigned to two runtimes")
                reg._by_hash[h] = principal
        return reg

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> "TokenRegistry":
        p = Path(path)
        mode = stat.S_IMODE(p.stat().st_mode)
        if mode & 0o077:
            raise AuthError(f"{p} must not be group/world accessible (mode {oct(mode)}); chmod 600")
        return cls.from_mapping(json.loads(p.read_text(encoding="utf-8")))

    def authenticate(self, authorization: str | None) -> Principal | None:
        if not authorization:
            return None
        scheme, _, token = authorization.partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token:
            return None
        digest = hash_token(token)
        # Constant-time comparison over every known hash (small N) so timing reveals nothing.
        match = None
        for known, principal in self._by_hash.items():
            if hmac.compare_digest(known, digest):
                match = principal
        return match


def mint_token(tokens_file: str | os.PathLike[str], runtime: str, replace: bool = False, *,
               agent_id: str | None = None, runtime_id: str | None = None, profile: str | None = None,
               read_scopes: Iterable[str] | None = None, write_scopes: Iterable[str] | None = None) -> str:
    """Generate a token for ``runtime``, store only its hash in ``tokens_file`` (0600), return it once.

    A new runtime is created from ``profile`` (default ``agent``), ``agent_id`` / ``runtime_id`` (default: the
    runtime name) and optional scope allowlists (default: all registered shared scopes). Re-minting an existing
    runtime keeps its identity and permissions; passing a conflicting identity or profile is an error.
    """
    if not _NAME.match(runtime or ""):
        raise AuthError(f"runtime name {runtime!r} must match {_NAME.pattern}")
    p = Path(tokens_file)
    data: dict[str, Any] = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {"runtimes": {}}
    runtimes_map = data.setdefault("runtimes", {})
    creating = runtime not in runtimes_map
    entry = runtimes_map.setdefault(runtime, {})
    if creating:
        profile = profile or DEFAULT_PROFILE
        if profile not in PROFILES:
            raise AuthError(f"unknown profile {profile!r}; expected one of {sorted(PROFILES)}")
        entry.update({"agent_id": agent_id or runtime, "runtime_id": runtime_id or runtime,
                      "permissions": sorted(PROFILES[profile])})
        if read_scopes is not None:
            entry["read_scopes"] = sorted(read_scopes)
        if write_scopes is not None:
            entry["write_scopes"] = sorted(write_scopes)
    elif any(v is not None for v in (agent_id, runtime_id, profile, read_scopes, write_scopes)):
        raise AuthError(f"runtime {runtime!r} already exists; edit the tokens file to change its permissions")
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    hashes = [] if replace else list(entry.get("token_sha256") or [])
    entry["token_sha256"] = hashes + [hash_token(token)]
    TokenRegistry.from_mapping(data)  # validate before writing
    tmp = p.with_suffix(p.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, p)
    os.chmod(p, 0o600)
    return token


def revoke_runtime(tokens_file: str | os.PathLike[str], runtime: str) -> None:
    """Remove ``runtime`` (and every token hash it holds) from ``tokens_file``."""
    p = Path(tokens_file)
    data = json.loads(p.read_text(encoding="utf-8"))
    if runtime not in (data.get("runtimes") or {}):
        raise AuthError(f"unknown runtime {runtime!r}")
    del data["runtimes"][runtime]
    TokenRegistry.from_mapping(data)
    tmp = p.with_suffix(p.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, p)
    os.chmod(p, 0o600)
