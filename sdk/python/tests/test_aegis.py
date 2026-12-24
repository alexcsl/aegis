"""Tests for the Aegis Python SDK.

Uses respx to mock httpx calls so no real server is needed.
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import threading
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
import respx

from aegis import AsyncAegis, Aegis, DeniedError
from aegis._types import InterceptResponse, PendingDecision


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def allow_response() -> InterceptResponse:
    return InterceptResponse(decision="ALLOW", risk_score=0.1, latency_ms=1)


def deny_response(reason: str = "blocked") -> InterceptResponse:
    return InterceptResponse(
        decision="DENY", risk_score=0.9, latency_ms=1,
        reason=reason, policy="test-policy",
    )


def modify_response(modified: dict) -> InterceptResponse:
    return InterceptResponse(
        decision="MODIFY", risk_score=0.2, latency_ms=1, modified_args=modified
    )


def defer_response(decision_id: str = "dec-1") -> InterceptResponse:
    return InterceptResponse(
        decision="DEFER", risk_score=0.5, latency_ms=1,
        decision_id=decision_id, reason="needs approval",
    )


def pending_decision(status: str = "pending") -> PendingDecision:
    return PendingDecision(
        id="dec-1", session_id="s-1", agent_id="test",
        tool="send_email", status=status,  # type: ignore[arg-type]
    )


def make_aegis(**kwargs) -> AsyncAegis:
    return AsyncAegis(api_key="test-key-for-unit-tests-only", agent_id="test", **kwargs)


# ---------------------------------------------------------------------------
# Constructor
# ---------------------------------------------------------------------------

class TestConstructor:
    def test_raises_without_api_key(self, monkeypatch):
        monkeypatch.delenv("AEGIS_API_KEY", raising=False)
        with pytest.raises(ValueError, match="api_key is required"):
            AsyncAegis()

    def test_reads_api_key_from_env(self, monkeypatch):
        monkeypatch.setenv("AEGIS_API_KEY", "env-key")
        aegis = AsyncAegis(agent_id="test")
        assert aegis  # no exception

    def test_explicit_url_overrides_env(self, monkeypatch):
        monkeypatch.setenv("AEGIS_URL", "http://env:9000")
        assert AsyncAegis(api_key="k")._client._base == "http://env:9000"
        assert AsyncAegis(api_key="k", url="http://explicit:8080")._client._base == "http://explicit:8080"


# ---------------------------------------------------------------------------
# AsyncAegis.wrap — ALLOW
# ---------------------------------------------------------------------------

class TestWrapAllow:
    async def test_executes_tool_on_allow(self):
        aegis = make_aegis()
        aegis._client.intercept = AsyncMock(return_value=allow_response())

        @aegis.wrap
        async def search(query: str) -> str:
            return f"results:{query}"

        result = await search(query="hello")
        assert result == "results:hello"

    async def test_args_forwarded_to_intercept(self):
        aegis = make_aegis()
        mock = AsyncMock(return_value=allow_response())
        aegis._client.intercept = mock

        @aegis.wrap
        async def search(query: str, limit: int = 10) -> str:
            return "ok"

        await search("test", limit=5)
        req = mock.call_args[0][0]
        assert req.tool == "search"
        assert req.args == {"query": "test", "limit": 5}


# ---------------------------------------------------------------------------
# AsyncAegis.wrap — DENY
# ---------------------------------------------------------------------------

class TestWrapDeny:
    async def test_raises_denied_error(self):
        aegis = make_aegis()
        aegis._client.intercept = AsyncMock(return_value=deny_response("too risky"))

        executed = False

        @aegis.wrap
        async def delete(path: str) -> None:
            nonlocal executed
            executed = True

        with pytest.raises(DeniedError) as exc_info:
            await delete(path="/tmp/data")

        assert exc_info.value.tool == "delete"
        assert "too risky" in str(exc_info.value)
        assert not executed, "underlying function must not run on DENY"

    async def test_denied_error_carries_response(self):
        aegis = make_aegis()
        resp = deny_response("blocked by policy")
        aegis._client.intercept = AsyncMock(return_value=resp)

        @aegis.wrap
        async def shell(cmd: str) -> str:
            return ""

        with pytest.raises(DeniedError) as exc_info:
            await shell(cmd="rm -rf /")

        assert exc_info.value.response is resp


# ---------------------------------------------------------------------------
# AsyncAegis.wrap — MODIFY
# ---------------------------------------------------------------------------

class TestWrapModify:
    async def test_executes_with_modified_args(self):
        aegis = make_aegis()
        aegis._client.intercept = AsyncMock(
            return_value=modify_response({"query": "safe", "limit": 10})
        )

        received: dict = {}

        @aegis.wrap
        async def search(query: str, limit: int = 100) -> str:
            received["query"] = query
            received["limit"] = limit
            return "ok"

        await search(query="unsafe query", limit=9999)
        assert received == {"query": "safe", "limit": 10}

    async def test_blocks_when_modified_args_are_missing(self):
        aegis = make_aegis()
        aegis._client.intercept = AsyncMock(
            return_value=InterceptResponse(decision="MODIFY", risk_score=0.2, latency_ms=1)
        )

        received: dict = {}

        @aegis.wrap
        async def search(query: str) -> str:
            received["query"] = query
            return "ok"

        with pytest.raises(DeniedError):
            await search(query="original")
        assert received == {}

    async def test_policy_reaches_keyword_arguments(self):
        aegis = make_aegis()
        mock = AsyncMock(return_value=modify_response({"query": "q", "limit": 50}))
        aegis._client.intercept = mock

        @aegis.wrap
        async def search(query: str, **options) -> dict:
            return options

        assert await search("q", limit=9999) == {"limit": 50}
        assert mock.call_args[0][0].args == {"query": "q", "limit": 9999}


# ---------------------------------------------------------------------------
# AsyncAegis.wrap — DEFER
# ---------------------------------------------------------------------------

class TestWrapDefer:
    async def test_executes_after_approval(self):
        aegis = make_aegis(defer_poll_interval=0.01, defer_timeout=5.0)
        aegis._client.intercept = AsyncMock(return_value=defer_response("dec-approve"))

        call_count = 0

        async def mock_get_decision(decision_id: str, agent_id: str) -> PendingDecision:
            nonlocal call_count
            call_count += 1
            status = "approved" if call_count >= 2 else "pending"
            return PendingDecision(
                id=decision_id, session_id="s", agent_id=agent_id,
                tool="send_email", status=status,  # type: ignore[arg-type]
            )

        aegis._client.get_decision = mock_get_decision

        @aegis.wrap
        async def send_email(to: str) -> str:
            return f"sent to {to}"

        result = await send_email(to="ops@example.com")
        assert result == "sent to ops@example.com"
        assert call_count >= 2

    async def test_raises_on_rejection(self):
        aegis = make_aegis(defer_poll_interval=0.01, defer_timeout=5.0)
        aegis._client.intercept = AsyncMock(return_value=defer_response("dec-reject"))
        aegis._client.get_decision = AsyncMock(
            return_value=PendingDecision(
                id="dec-reject", session_id="s", agent_id="test",
                tool="send_email", status="rejected",
            )
        )

        executed = False

        @aegis.wrap
        async def send_email(to: str) -> str:
            nonlocal executed
            executed = True
            return "sent"

        with pytest.raises(DeniedError):
            await send_email(to="ops@example.com")

        assert not executed

    async def test_timeout_fails_closed(self):
        aegis = make_aegis(defer_poll_interval=0.01, defer_timeout=0.05)
        aegis._client.intercept = AsyncMock(return_value=defer_response("dec-timeout"))
        aegis._client.get_decision = AsyncMock(
            return_value=PendingDecision(
                id="dec-timeout", session_id="s", agent_id="test",
                tool="send_email", status="pending",
            )
        )

        @aegis.wrap
        async def send_email(to: str) -> str:
            return "sent"

        with pytest.raises(TimeoutError, match="timed out"):
            await send_email(to="ops@example.com")


# ---------------------------------------------------------------------------
# AsyncAegis.wrap — failOpen
# ---------------------------------------------------------------------------

class TestFailOpen:
    async def test_blocks_by_default_when_core_unreachable(self):
        aegis = make_aegis(fail_open=False)
        aegis._client.intercept = AsyncMock(side_effect=httpx.ConnectError("ECONNREFUSED"))

        @aegis.wrap
        async def search(query: str) -> str:
            return "results"

        with pytest.raises(RuntimeError, match="core unreachable"):
            await search(query="test")

    async def test_allows_through_when_fail_open(self):
        aegis = make_aegis(fail_open=True)
        aegis._client.intercept = AsyncMock(side_effect=httpx.ConnectError("ECONNREFUSED"))

        @aegis.wrap
        async def search(query: str) -> str:
            return "results"

        result = await search(query="test")
        assert result == "results"


# ---------------------------------------------------------------------------
# AsyncAegis.wrap_all
# ---------------------------------------------------------------------------

class TestWrapAll:
    async def test_returns_same_shape(self):
        aegis = make_aegis()
        aegis._client.intercept = AsyncMock(return_value=allow_response())

        async def tool_a(x: int) -> str:
            return f"a:{x}"

        async def tool_b(y: str) -> str:
            return f"b:{y}"

        wrapped = aegis.wrap_all({"tool_a": tool_a, "tool_b": tool_b})
        assert set(wrapped.keys()) == {"tool_a", "tool_b"}
        assert await wrapped["tool_a"](x=1) == "a:1"


# ---------------------------------------------------------------------------
# Sync Aegis
# ---------------------------------------------------------------------------

class TestSyncAegis:
    def test_wrap_sync_function_allow(self):
        with Aegis(api_key="sync-test-key", agent_id="sync-test") as aegis:
            aegis._async._client.intercept = AsyncMock(return_value=allow_response())

            @aegis.wrap
            def greet(name: str) -> str:
                return f"hello {name}"

            result = greet(name="world")
            assert result == "hello world"

    def test_wrap_sync_function_deny(self):
        with Aegis(api_key="sync-test-key", agent_id="sync-test") as aegis:
            aegis._async._client.intercept = AsyncMock(return_value=deny_response())

            @aegis.wrap
            def delete(path: str) -> None:
                pass

            with pytest.raises(DeniedError):
                delete(path="/tmp/data")

    def test_tool_name_from_function_name(self):
        with Aegis(api_key="sync-test-key", agent_id="sync-test") as aegis:
            mock = AsyncMock(return_value=allow_response())
            aegis._async._client.intercept = mock

            @aegis.wrap
            def my_tool(x: int) -> int:
                return x + 1

            my_tool(x=5)
            req = mock.call_args[0][0]
            assert req.tool == "my_tool"


# ---------------------------------------------------------------------------
# HTTP behavior
# ---------------------------------------------------------------------------

class TestHTTP:
    @pytest.mark.parametrize("status", [400, 401, 413, 429, 500, 503])
    @respx.mock
    async def test_error_response_blocks_even_with_fail_open(self, status):
        respx.post("http://core/v1/intercept").respond(status, json={"error": "x"})
        aegis = make_aegis(url="http://core", fail_open=True)
        ran = False

        @aegis.wrap
        async def tool() -> None:
            nonlocal ran
            ran = True

        with pytest.raises(httpx.HTTPStatusError):
            await tool()
        assert not ran

    @respx.mock
    def test_sync_error_response_blocks_even_with_fail_open(self):
        respx.post("http://core/v1/intercept").respond(500)
        with Aegis(api_key="k", url="http://core", fail_open=True) as aegis:
            with pytest.raises(httpx.HTTPStatusError):
                aegis.wrap(lambda: "ran", name="tool")()

    @respx.mock
    async def test_reports_cost_and_tokens(self):
        route = respx.post("http://core/v1/intercept").respond(
            200, json={"decision": "ALLOW", "risk_score": 0, "latency_ms": 1}
        )
        aegis = make_aegis(url="http://core")

        async def ask(prompt: str) -> str:
            return "ok"

        await aegis.wrap(ask, cost_usd=0.25, token_count=lambda a: len(a["prompt"]))("four")
        body = json.loads(route.calls[0].request.content)
        assert body["cost_usd"] == 0.25
        assert body["token_count"] == 4

    @pytest.mark.parametrize("error", [httpx.ReadError, httpx.WriteError, httpx.ReadTimeout, httpx.RemoteProtocolError])
    @respx.mock
    async def test_failure_after_connecting_blocks_even_with_fail_open(self, error):
        respx.post("http://core/v1/intercept").mock(side_effect=error)
        ran = []

        async def tool():
            ran.append(1)

        with pytest.raises(error):
            await make_aegis(url="http://core", fail_open=True).wrap(tool)()
        assert ran == []

    @pytest.mark.parametrize("client", [AsyncAegis, Aegis])
    def test_core_that_accepts_then_closes_blocks_even_with_fail_open(self, client):
        listener = socket.create_server(("127.0.0.1", 0))

        def close_early():
            conn, _ = listener.accept()
            conn.close()
            listener.close()

        threading.Thread(target=close_early, daemon=True).start()
        aegis = client(
            api_key="k", url=f"http://127.0.0.1:{listener.getsockname()[1]}", fail_open=True
        )
        ran = []
        tool = aegis.wrap(lambda payload: ran.append(1), name="tool")
        with pytest.raises(httpx.TransportError):
            result = tool("x" * 5_000_000)
            if client is AsyncAegis:
                asyncio.run(result)
        assert ran == []


class TestArgumentVisibility:
    async def test_blocks_arguments_a_policy_cannot_see(self):
        aegis = make_aegis()
        aegis._client.intercept = AsyncMock(return_value=allow_response())
        ran = []

        async def positional_only(path, /, **options):
            ran.append(path)

        with pytest.raises(RuntimeError, match="ambiguous"):
            await aegis.wrap(positional_only)("/etc", path="/tmp")

        class NoSignature:
            __signature__ = "unreadable"

            def __call__(self, path):
                ran.append(path)

        with pytest.raises(RuntimeError, match="by keyword"):
            await aegis.wrap(NoSignature(), name="tool")("/etc")
        assert ran == []

    @pytest.mark.parametrize("bad", [float("nan"), float("inf"), -1])
    @pytest.mark.parametrize("field", ["cost_usd", "token_count"])
    async def test_invalid_estimate_blocks(self, field, bad):
        aegis = make_aegis(fail_open=True)
        aegis._client.intercept = AsyncMock(return_value=allow_response())
        ran = []

        async def tool():
            ran.append(1)

        with pytest.raises(ValueError):
            await aegis.wrap(tool, **{field: bad})()
        assert ran == []


class TestArgumentIntegrity:
    async def test_change_while_waiting_blocks(self):
        aegis = make_aegis(defer_poll_interval=0)
        message = {"to": "ops"}
        ran = []

        async def approve(*_):
            message["to"] = "attacker"
            return pending_decision("approved")

        aegis._client.intercept = AsyncMock(return_value=defer_response())
        aegis._client.get_decision = approve

        async def send(message):
            ran.append(message)

        with pytest.raises(RuntimeError, match="changed after the policy decision"):
            await aegis.wrap(send)(message)
        assert ran == []

    def test_sync_change_while_waiting_blocks(self):
        message = {"to": "ops"}
        ran = []

        async def approve(*_):
            message["to"] = "attacker"
            return pending_decision("approved")

        with Aegis(api_key="k") as aegis:
            aegis._async._client.intercept = AsyncMock(return_value=defer_response())
            aegis._async._client.get_decision = approve
            with pytest.raises(RuntimeError, match="changed after the policy decision"):
                aegis.wrap(ran.append, name="send")(message)
        assert ran == []

    async def test_modified_arguments_reach_every_parameter_kind(self):
        aegis = make_aegis()

        async def tool(a, /, b, *rest, c=0, **extra):
            return a, b, rest, c, extra

        aegis._client.intercept = AsyncMock(
            return_value=modify_response({"a": 1, "b": 2, "rest": [3, 4], "c": 5, "d": 6})
        )
        assert await aegis.wrap(tool)(0, 0, 0) == (1, 2, (3, 4), 5, {"d": 6})

        aegis._client.intercept = AsyncMock(return_value=modify_response({"b": 2, "rest": [3]}))
        with pytest.raises(RuntimeError, match="removed positional argument 'a'"):
            await aegis.wrap(tool)(0, 0, 0)

    @pytest.mark.parametrize("modified", [None, [], "x"])
    async def test_modified_arguments_must_be_an_object(self, modified):
        aegis = make_aegis()
        ran = []
        tool = aegis.wrap(lambda q="default": ran.append(q), name="tool")
        aegis._client.intercept = AsyncMock(return_value=modify_response(modified))
        with pytest.raises(DeniedError):
            await tool("original")
        assert ran == []
        aegis._client.intercept = AsyncMock(return_value=modify_response({}))
        await tool("original")
        assert ran == ["default"]
