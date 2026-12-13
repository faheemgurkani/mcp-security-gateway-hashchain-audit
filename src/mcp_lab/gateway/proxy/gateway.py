"""Reference gateway: Streamable HTTP in (agent zone), stdio out (tool zone).

Every tools/call runs this pipeline, and every outcome is logged (argument
rules come from ``--arg-rules`` or each tool's pinned schema, validation/rules.py):

    authenticate -> reject identity fields -> pin check -> policy -> validate
      -> log call_request (fail closed) -> forward -> log call_result

A denial is logged before it is returned. If the request can't be logged,
the call is not forwarded: completeness beats availability. A request whose
tool name or arguments RFC 8785 cannot encode (integers beyond 2^53, lone
surrogates) is denied and logged with a digest of its text instead (#15).

Unauthenticated callers can't fill the disk (#41): a logged tool name is cut to
``MAX_LOGGED_NAME`` characters (with its length and SHA-256), and ``auth_failed``
entries are rate limited by a token bucket. Past the limit the gateway counts
instead of writing, and logs the count as ``auth_failed_suppressed`` once per
heartbeat interval, so the record stays complete.

The pin check re-lists the upstream tools on every call by default. With
``pin_ttl_s`` (``--pin-ttl``) a call re-lists only when the last listing is older
than that, which saves one upstream round trip per call (#34). The trade-off: a
rug pull is caught up to ``pin_ttl_s`` seconds late. A ``tools/list`` from the agent
always re-lists, so the agent never sees a changed definition.
"""

import contextlib
import hashlib
import shlex
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import anyio
import httpx2
from mcp import Client, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server, ServerRequestContext
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
    Tool,
)
from starlette.applications import Starlette

from mcp_lab.gateway.audit import AuditChain, AuditWriteError
from mcp_lab.gateway.audit.canonical import canonical
from mcp_lab.gateway.audit.heartbeat import run_heartbeat
from mcp_lab.gateway.identity import Principal, SessionRegistry, find_impersonation_fields
from mcp_lab.gateway.policy import Policy, ToolPins, tool_fingerprint
from mcp_lab.gateway.validation import ArgumentError, ArgumentRules


@dataclass
class GatewayConfig:
    upstream_command: str
    policy: Policy
    sessions: SessionRegistry
    chain: AuditChain
    heartbeat_s: float = 5.0
    upstream_env: dict[str, str] | None = None
    upstream_token: str | None = None  # gateway's own credential to the tool zone
    allowed_hosts: list[str] | None = None  # Host-header allowlist (DNS-rebinding protection)
    arg_rules: dict[str, dict] | None = None  # operator JSON Schemas per tool (--arg-rules)
    upstream_schemas: bool = True  # fall back to each tool's pinned advertised schema
    host: str = "127.0.0.1"  # bind address; loopback turns on the SDK's rebinding checks
    auth_fail_rate: float = 10.0  # auth_failed entries per second, sustained (#41)
    auth_fail_burst: int = 50
    pin_ttl_s: float = 0.0  # 0: re-list upstream tools on every call (#34)


MAX_LOGGED_NAME = 128  # MCP tool names are at most 128 characters


class FailureBudget:
    """Token bucket for entries anyone can cause without a token (#41)."""

    def __init__(self, rate: float, burst: int):
        self.rate, self.burst = rate, burst
        self.tokens, self.t = float(burst), time.monotonic()
        self.suppressed = 0

    def take(self) -> bool:
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate)
        self.t = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        self.suppressed += 1
        return False


def _deny(reason: str) -> CallToolResult:
    return CallToolResult(
        content=[TextContent(type="text", text=f"denied by gateway: {reason}")], is_error=True
    )


def _bearer(ctx: ServerRequestContext) -> str | None:
    request = ctx.request
    if request is None:
        return None
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    return token.strip() if scheme.lower() == "bearer" else None


def _encodable(value: Any) -> bool:
    try:
        canonical(value)
    except (ValueError, TypeError, OverflowError):
        return False
    return True


def _unencodable(value: Any) -> dict[str, Any]:
    """A loggable stand-in for a value RFC 8785 cannot encode."""
    text = repr(value).encode("utf-8", "backslashreplace")
    return {"unencodable": True, "repr_sha256": hashlib.sha256(text).hexdigest()}


def _loggable_name(name: str) -> Any:
    """A tool name, or for an over-long one, a bounded stand-in."""
    if len(name) <= MAX_LOGGED_NAME:
        return name
    return {
        "truncated": name[:MAX_LOGGED_NAME],
        "length": len(name),
        "sha256": hashlib.sha256(name.encode("utf-8")).hexdigest(),
    }


def _fingerprints(tools: list[Tool]) -> dict[str, str]:
    return {t.name: tool_fingerprint(t.name, t.description, t.input_schema) for t in tools}


class Gateway:
    def __init__(self, cfg: GatewayConfig):
        self.cfg = cfg
        self.upstream: Client | None = None
        self.pins: ToolPins | None = None
        self._pins_listed_at = float("-inf")
        self._tools: dict[str, Tool] = {}
        self.rules = ArgumentRules({}, {})
        self.auth_failures = FailureBudget(cfg.auth_fail_rate, cfg.auth_fail_burst)

    # ---- lifecycle -------------------------------------------------------
    @contextlib.asynccontextmanager
    async def running(self) -> AsyncIterator["Gateway"]:
        async with Client(self._upstream_transport()) as upstream:
            self.upstream = upstream
            tools = (await upstream.list_tools()).tools
            self._tools = {t.name: t for t in tools}
            self.pins = ToolPins(_fingerprints(tools))
            self._pins_listed_at = time.monotonic()
            upstream_schemas = {t.name: t.input_schema for t in tools}
            self.rules = ArgumentRules.build(
                self.cfg.arg_rules, upstream_schemas if self.cfg.upstream_schemas else None
            )
            self.cfg.chain.append(
                "proxy_start",
                {
                    "policy_sha256": self.cfg.policy.sha256,
                    "tools_sha256": self.pins.sha256,
                    "arg_rules_sha256": self.rules.sha256,
                    "arg_rule_sources": self.rules.sources,
                    "tools": sorted(self._tools),
                    "upstream": self.cfg.upstream_command,
                    **({"pin_ttl_s": self.cfg.pin_ttl_s} if self.cfg.pin_ttl_s else {}),
                },
            )
            async with anyio.create_task_group() as tg:
                tg.start_soon(run_heartbeat, self.cfg.chain, self.cfg.heartbeat_s)
                tg.start_soon(self._report_suppressed)
                try:
                    yield self
                finally:
                    tg.cancel_scope.cancel()
            self.upstream = None

    def _upstream_transport(self) -> Any:
        """stdio child process, or a Streamable HTTP tool server in the tool zone."""
        cmd = self.cfg.upstream_command
        if cmd.startswith(("http://", "https://")):
            headers = (
                {"Authorization": f"Bearer {self.cfg.upstream_token}"}
                if self.cfg.upstream_token
                else {}
            )
            http = httpx2.AsyncClient(headers=headers, timeout=httpx2.Timeout(30, read=300))
            return streamable_http_client(cmd, http_client=http)
        argv = shlex.split(cmd)
        return StdioServerParameters(command=argv[0], args=argv[1:], env=self.cfg.upstream_env)

    # ---- helpers ---------------------------------------------------------
    async def _report_suppressed(self) -> None:
        """Log how many auth_failed entries the budget held back, once per interval."""
        while True:
            await anyio.sleep(self.cfg.heartbeat_s)
            n = self.auth_failures.suppressed
            if n:
                try:
                    self.cfg.chain.append("auth_failed_suppressed", {"count": n})
                    self.auth_failures.suppressed -= n
                except AuditWriteError:
                    pass  # counted again next interval

    def _log(self, type_: str, payload: dict[str, Any], principal: Principal | None) -> None:
        self.cfg.chain.append(type_, payload, session=None if principal is None else principal.name)

    async def _refresh_pins(self, force: bool = True) -> list[str]:
        """Re-list upstream tools and quarantine any whose definition changed (A10).

        Unless ``force``, skip the listing while the last one is younger than the pin TTL.
        """
        assert self.upstream is not None and self.pins is not None
        now = time.monotonic()
        if not force and now - self._pins_listed_at < self.cfg.pin_ttl_s:
            return []
        self._pins_listed_at = now
        tools = (await self.upstream.list_tools()).tools
        changed = self.pins.check(_fingerprints(tools))
        for name in changed:
            self._log("tool_definition_changed", {"tool": name}, None)
        return changed

    def input_schema(self, name: str) -> dict[str, Any] | None:
        """The pinned input schema, for the SDK's ``Mcp-Param-*`` header check.

        Without this hook, the MCP SDK (2.3, protocol 2026-07-28) runs the server's own
        ``tools/list`` handler before every ``tools/call`` to find the schema. Here that
        handler forces an upstream re-list, so each call cost two upstream listings and
        ``--pin-ttl`` could not save either. None (skip the header check) for a tool that
        isn't pinned or is quarantined; ``call_tool`` refuses those anyway.
        """
        if self.pins is None or not self.pins.allowed(name) or name not in self._tools:
            return None
        return self._tools[name].input_schema

    # ---- MCP handlers ----------------------------------------------------
    async def list_tools(
        self, ctx: ServerRequestContext, params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        principal = self.cfg.sessions.resolve(_bearer(ctx))
        if principal is None:
            return ListToolsResult(tools=[])
        await self._refresh_pins()
        assert self.pins is not None
        visible = [
            t
            for name, t in self._tools.items()
            if self.pins.allowed(name) and self.cfg.policy.is_visible(principal.role, name)
        ]
        return ListToolsResult(tools=visible)

    async def call_tool(
        self, ctx: ServerRequestContext, params: CallToolRequestParams
    ) -> CallToolResult:
        tool, args = params.name, params.arguments
        principal, status = self.cfg.sessions.check(_bearer(ctx))
        encodable = _encodable(tool) and _encodable(args or {})
        base: dict[str, Any] = (
            {
                "tool": _loggable_name(tool),
                "args_sha256": hashlib.sha256(canonical(args or {})).hexdigest(),
            }
            if encodable
            else {
                "tool": _loggable_name(tool) if _encodable(tool) else _unencodable(tool),
                "args": _unencodable(args),
            }  # fmt: skip
        )

        def deny(kind: str, reason: str) -> CallToolResult:
            if kind in ("auth_failed", "session_expired") and not self.auth_failures.take():
                return _deny(reason)  # counted; logged as auth_failed_suppressed
            try:
                self._log(kind, {**base, "reason": reason}, principal)
            except AuditWriteError:
                pass  # denying anyway; nothing executed
            return _deny(reason)

        if status == "expired":
            return deny("session_expired", "session token expired")
        if principal is None:
            return deny("auth_failed", "missing or unknown session token")
        if not encodable:
            return deny("call_denied", "tool name or arguments cannot be encoded for the log")

        identity_fields = find_impersonation_fields(args)
        if identity_fields:
            return deny("impersonation_attempt", f"identity fields not accepted: {identity_fields}")

        await self._refresh_pins(force=False)
        assert self.pins is not None
        if not self.pins.allowed(tool):
            shown = tool if len(tool) <= MAX_LOGGED_NAME else tool[:MAX_LOGGED_NAME] + "..."
            return deny("call_denied", f"tool {shown!r} is unknown or its definition changed")

        decision = self.cfg.policy.decide(principal.role, tool)
        if not decision.allowed:
            return deny("call_denied", decision.reason)

        try:
            clean_args = self.rules.validate(tool, args)
        except ArgumentError as e:
            return deny("call_denied", f"invalid arguments: {e}")

        try:
            self._log(
                "call_request", {**base, "role": principal.role, "args": clean_args}, principal
            )
        except AuditWriteError:
            return _deny("audit log unavailable; failing closed")

        assert self.upstream is not None
        try:
            result = await self.upstream.call_tool(tool, clean_args)
        except Exception as e:  # noqa: BLE001 - whatever failed, the outcome is recorded
            result = CallToolResult(
                content=[TextContent(type="text", text=f"upstream error: {type(e).__name__}")],
                is_error=True,
            )
        result_payload = result.model_dump(mode="json", exclude_none=True)
        try:
            self._log(
                "call_result",
                {
                    "tool": tool,
                    "is_error": bool(result.is_error),
                    "result_sha256": hashlib.sha256(canonical(result_payload)).hexdigest(),
                    "result": result_payload,
                },
                principal,
            )
        except AuditWriteError:
            return _deny("executed, but result could not be logged; result withheld")
        return result


def build_app(cfg: GatewayConfig) -> Starlette:
    gateway = Gateway(cfg)
    server = Server(
        "mcp-gateway-reference",
        on_list_tools=gateway.list_tools,
        on_call_tool=gateway.call_tool,
        get_tool_input_schema=gateway.input_schema,
    )
    security = (
        TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=cfg.allowed_hosts
        )
        if cfg.allowed_hosts
        else None
    )
    # The SDK enables its Host/Origin allowlist itself when ``host`` is a loopback
    # address and no explicit settings are given, so pass the real bind address (#40).
    app = server.streamable_http_app(host=cfg.host, transport_security=security)
    inner_lifespan = app.router.lifespan_context

    @contextlib.asynccontextmanager
    async def lifespan(a: Starlette) -> AsyncIterator[None]:
        async with gateway.running(), inner_lifespan(a):
            yield

    app.router.lifespan_context = lifespan
    app.state.gateway = gateway
    return app
