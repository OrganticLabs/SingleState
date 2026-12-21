"""MCP (Streamable HTTP transport) JSON-RPC dispatcher for ``/mcp``.

Stateless server: each ``POST /mcp`` carries one JSON-RPC message (or a batch, for 2025-03-26 clients) and
gets ``application/json`` back; notifications get ``202``. No server-initiated SSE stream is offered, so
``GET /mcp`` answers ``405`` as the transport spec allows. Every tool delegates to ``HubService``, so MCP and
REST share one implementation, one RBAC check and one ``_freshness`` envelope.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Callable

from auth import (P_EVENTS_READ, P_EVENTS_WRITE, P_EXPORT, P_HEALTH, P_SOULS_PROPOSE, P_SOULS_READ,
                  P_STARTUP, Principal)
from store import EXECUTION_STATUSES
from service import SERVICE_NAME, SERVICE_VERSION, HubError, HubService

SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
LATEST_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0]

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602

_STR = {"type": "string"}
_FILTERS = {
    "org_id": _STR,
    "project_scope": _STR,
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "memory_log_event",
        "permission": P_EVENTS_WRITE,
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "description": ("Append an immutable receipt/decision to the shared event ledger (POST /v1/events). "
                        "Minimum call: project_scope + summary + event_type; every other field has a safe "
                        "default (capture_mode=agent_explicit, importance=operational, "
                        "epistemic_status=UNVERIFIED_REPORT, execution_status=requested, channel/source_system=mcp, "
                        "correlation_id=idempotency_key, idempotency_key=hash of your arguments so an identical "
                        "retry is a no-op). runtime_id and actor_id come from your token. execution_status values "
                        "'executive_approved' and 'approval_claimed_unverified' are approval-gated: claims are "
                        "independently verified and unverifiable ones are downgraded. To CHANGE an earlier "
                        "decision do not log a new event: use memory_correct_event."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "occurred_at": {"type": "string", "description": "RFC3339 UTC time the action happened (default: now)"},
                "capture_mode": {"type": "string", "enum": ["adapter_auto", "agent_explicit"]},
                "channel": _STR, "event_type": {"type": "string", "description": "e.g. decision.pricing"},
                "importance": {"type": "string", "enum": ["critical", "operational", "informational"]},
                "epistemic_status": {"type": "string", "enum": ["VERIFIED_CURRENT", "VERIFIED_HISTORICAL",
                                                                "CONFLICTED", "UNVERIFIED_REPORT", "PROPOSAL"]},
                "execution_status": {"type": "string", "enum": list(EXECUTION_STATUSES),
                                     "description": "Lifecycle of the item; omitted = requested. Supported: "
                                                    + ", ".join(EXECUTION_STATUSES) + ". Set accepted etc. explicitly."},
                "project_scope": _STR, "summary": _STR,
                "source_system": _STR, "source_ref": _STR,
                "correlation_id": {"type": "string", "description": "Logical entity id; all versions of one "
                                                                    "decision share it. Reuse it only via "
                                                                    "memory_correct_event."},
                "idempotency_key": _STR, "org_id": _STR, "actor_id": _STR,
                "expected_head_event_id": _STR,
                "supersedes_event_ids": {"type": "array", "items": _STR},
                "approval_provenance": {"type": "object"},
            },
            "required": ["project_scope", "summary", "event_type"],
        },
    },
    {
        "name": "memory_correct_event",
        "permission": P_EVENTS_WRITE,
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "description": ("Correct/supersede one CURRENT decision with a new version. event_id must be the head you "
                        "just read (memory_get_current_state / memory_search). The server uses it as both the "
                        "superseded parent and the expected-head check: if someone else corrected it first you get "
                        "a 409 CONFLICT listing current_heads; re-read and retry. The old version stays in history "
                        "as SUPERSEDED. correlation_id and project_scope are inherited and cannot change."),
        "inputSchema": {"type": "object", "properties": {
            "event_id": {"type": "string", "description": "The current head being corrected"},
            "summary": {"type": "string", "description": "The corrected statement (full replacement text)"},
            "execution_status": {"type": "string", "enum": list(EXECUTION_STATUSES),
                                 "description": "Omitted = requested (never auto-accepted)."},
            "epistemic_status": {"type": "string", "enum": ["VERIFIED_CURRENT", "VERIFIED_HISTORICAL",
                                                            "CONFLICTED", "UNVERIFIED_REPORT", "PROPOSAL"],
                                 "description": "Omitted = UNVERIFIED_REPORT (a correction is never auto-verified)."},
            "idempotency_key": _STR,
        }, "required": ["event_id", "summary"]},
    },
    {
        "name": "memory_get_current_state",
        "permission": P_EVENTS_READ,
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "description": ("Current decisions of one project (GET /v1/current-state): un-superseded heads under "
                        "'current' (state=CURRENT) and replaced versions under 'superseded' (state=SUPERSEDED), "
                        "regardless of age or ledger size. No soul/policy_ref/org metadata. Prefer this over "
                        "memory_search to learn what is true now."),
        "inputSchema": {"type": "object", "properties": {
            "project_scope": _STR, "event_type_prefix": _STR, "include_superseded": {"type": "boolean"},
            "limit": {"type": "integer", "minimum": 1, "maximum": 200},
        }, "required": ["project_scope"]},
    },
    {
        "name": "memory_get_startup_packet",
        "permission": P_STARTUP,
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "description": ("Scoped startup briefing (GET /v1/startup-packet): policy_ref, soul, operational_pulse "
                        "(unresolved conflicts, active commitments, 48h stream), active_board, _freshness."),
        "inputSchema": {"type": "object", "properties": dict(_FILTERS)},
    },
    {
        "name": "memory_search",
        "permission": P_EVENTS_READ,
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "description": ("Search the ledger (GET /v1/events/search). q is plain words (max 256 chars/12 terms; "
                        "operators are not interpreted): tries all terms, then any term (ranked, prefix), then "
                        "exact substring. Response match_mode says which applied; 'none' means truly no match. "
                        "Older events are searched too. For current truth use memory_get_current_state."),
        "inputSchema": {"type": "object", "properties": {
            **_FILTERS, "q": _STR, "correlation_id": _STR, "source_ref": _STR,
            "conflict_status": {"type": "string", "enum": ["NONE", "CONFLICT_UNRESOLVED"]},
            "include_superseded": {"type": "boolean"},
            "limit": {"type": "integer", "minimum": 1, "maximum": 500},
        }},
    },
    {
        "name": "memory_export_bundle",
        "permission": P_EXPORT,
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "description": "Portable export (GET /v1/export): events.jsonl, event_supersessions.jsonl, "
                       "ACTIVE_MEMORY.md, SOUL.md files.",
        "inputSchema": {"type": "object", "properties": {"org_id": _STR}},
    },
    {
        "name": "memory_get_soul",
        "permission": P_SOULS_READ,
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "description": "Read an agent's approved SOUL.md baseline (GET /v1/souls/{agent_id}).",
        "inputSchema": {"type": "object", "properties": {"agent_id": _STR}, "required": ["agent_id"]},
    },
    {
        "name": "memory_propose_soul_change",
        "permission": P_SOULS_PROPOSE,
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "description": ("Submit a Tier A observation or Tier B normative proposal for your own soul "
                        "(POST /v1/souls/{agent_id}/proposals). Never edits SOUL.md directly."),
        "inputSchema": {"type": "object", "properties": {
            "agent_id": _STR, "section": _STR, "summary": _STR, "idempotency_key": _STR,
            "tier": {"type": "string", "enum": ["observation", "proposal"]},
            "channel": _STR, "occurred_at": _STR, "trust_level": _STR,
        }, "required": ["agent_id", "section", "summary", "idempotency_key"]},
    },
    {
        "name": "memory_health",
        "permission": P_HEALTH,
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "description": "Service health (GET /v1/health): WAL size, backup receipt, sync lag, RSS.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]
_TOOLS_BY_NAME = {t["name"]: t for t in TOOLS}


def _rpc_error(msg_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": err}


def _rpc_result(msg_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _log_defaults(args: dict[str, Any]) -> dict[str, Any]:
    """Safe defaults for the minimal memory_log_event call; never touches approval/auth fields."""
    out = dict(args)
    key = out.get("idempotency_key") or "mcp:" + hashlib.sha256(
        json.dumps(out, sort_keys=True, default=str).encode()).hexdigest()[:32]
    out["idempotency_key"] = key
    out.setdefault("occurred_at", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
    for k, v in (("capture_mode", "agent_explicit"), ("channel", "mcp"), ("importance", "operational"),
                 ("epistemic_status", "UNVERIFIED_REPORT"), ("execution_status", "requested"),
                 ("source_system", "mcp"), ("source_ref", key), ("correlation_id", key)):
        out.setdefault(k, v)
    return out


class McpEndpoint:
    def __init__(self, service: HubService):
        self.service = service

    def _call_tool(self, principal: Principal, name: str, args: dict[str, Any],
                   trust_level: str | None) -> dict[str, Any]:
        s = self.service
        handlers: dict[str, Callable[[], Any]] = {
            "memory_log_event": lambda: s.log_event(principal, _log_defaults(args))[1],
            "memory_correct_event": lambda: s.correct_event(principal, args)[1],
            "memory_get_current_state": lambda: s.current_state(principal, args),
            "memory_get_startup_packet": lambda: s.startup_packet(principal, args),
            "memory_search": lambda: s.search(principal, args),
            "memory_export_bundle": lambda: s.export_bundle(principal, args),
            "memory_get_soul": lambda: s.get_soul(principal, str(args.get("agent_id") or "")),
            "memory_propose_soul_change": lambda: s.propose_soul_change(
                principal, str(args.get("agent_id") or ""),
                {k: v for k, v in args.items() if k != "agent_id"}, trust_level)[1],
            "memory_health": lambda: s.health(principal),
        }
        try:
            payload = handlers[name]()
            is_error = False
        except HubError as exc:
            payload = {**exc.to_dict(), "status": exc.status}
            is_error = True
        return {"content": [{"type": "text", "text": json.dumps(payload, sort_keys=True, ensure_ascii=False)}],
                "structuredContent": payload, "isError": is_error}

    @staticmethod
    def _instructions(principal: Principal) -> str:
        text = ("Treat items whose _freshness.conflict_status is CONFLICT_UNRESOLVED or is_stale is true as "
                "unverified until checked against the authoritative system.")
        startup = _TOOLS_BY_NAME.get("memory_get_startup_packet")
        if startup is not None and principal.can(startup["permission"]):
            text = "Call memory_get_startup_packet at session start. " + text
        return text

    def handle_message(self, principal: Principal, msg: Any, trust_level: str | None) -> dict[str, Any] | None:
        """Process one JSON-RPC message; returns a response, or None for notifications/responses."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return _rpc_error(msg.get("id") if isinstance(msg, dict) else None, INVALID_REQUEST, "Invalid Request")
        if "method" not in msg:
            return None  # a client response to a server request; we never send any
        method = msg["method"]
        msg_id = msg.get("id")
        is_notification = "id" not in msg
        params = msg.get("params") or {}
        if not isinstance(params, dict):
            return None if is_notification else _rpc_error(msg_id, INVALID_PARAMS, "params must be an object")

        if is_notification:
            return None  # notifications/initialized, notifications/cancelled, ...
        if method == "initialize":
            requested = params.get("protocolVersion")
            version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else LATEST_PROTOCOL_VERSION
            return _rpc_result(msg_id, {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVICE_NAME, "title": "SingleState shared memory",
                               "version": SERVICE_VERSION},
                "instructions": self._instructions(principal),
            })
        if method == "ping":
            return _rpc_result(msg_id, {})
        if method == "tools/list":
            tools = [{k: v for k, v in t.items() if k != "permission"}
                     for t in TOOLS if principal.can(t["permission"])]
            return _rpc_result(msg_id, {"tools": tools})
        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            tool = _TOOLS_BY_NAME.get(name) if isinstance(name, str) else None
            if tool is None:
                return _rpc_error(msg_id, INVALID_PARAMS, f"Unknown tool: {name!r}")
            if not isinstance(args, dict):
                return _rpc_error(msg_id, INVALID_PARAMS, "arguments must be an object")
            return _rpc_result(msg_id, self._call_tool(principal, name, args, trust_level))
        return _rpc_error(msg_id, METHOD_NOT_FOUND, f"Method not found: {method}")

    def handle(self, principal: Principal, body: Any, trust_level: str | None) -> Any:
        """Returns a response object, a list (batch), or None (=> HTTP 202)."""
        if isinstance(body, list):
            if not body:
                return _rpc_error(None, INVALID_REQUEST, "empty batch")
            responses = [r for r in (self.handle_message(principal, m, trust_level) for m in body) if r]
            return responses or None
        return self.handle_message(principal, body, trust_level)
