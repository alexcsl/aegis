"""Aegis Python SDK — wrap agent tools with Aegis safety policies."""
from __future__ import annotations

import asyncio
import concurrent.futures
import functools
import inspect
import json
import math
import os
import threading
import uuid
from typing import Any, Callable, TypeVar

from ._client import UNREACHABLE, AegisClient
from ._types import (
    Decision,
    DecisionStatus,
    InterceptRequest,
    InterceptResponse,
    PendingDecision,
)

__all__ = [
    "AsyncAegis",
    "Aegis",
    "DeniedError",
    "Decision",
    "DecisionStatus",
    "InterceptResponse",
    "PendingDecision",
]

F = TypeVar("F", bound=Callable[..., Any])

# A fixed number, or a function that receives the tool's arguments as a dict.
Estimate = float | Callable[[dict[str, Any]], float]


class DeniedError(Exception):
    """Raised when Aegis blocks a tool call (DENY, REJECT, or timeout)."""

    def __init__(self, tool: str, response: InterceptResponse) -> None:
        self.tool = tool
        self.response = response
        reason = response.reason or "denied by policy"
        super().__init__(f"aegis: tool '{tool}' was denied — {reason}")


class AsyncAegis:
    """Async Aegis client.

    Use this class from async code (OpenAI Agents SDK, asyncio-based frameworks).
    For sync code (LangChain sync tools, scripts) use :class:`Aegis` instead.

    Example::

        from aegis import AsyncAegis

        aegis = AsyncAegis(agent_id="my-agent")

        @aegis.wrap
        async def search(query: str) -> list[str]:
            ...

        # or with an explicit name
        wrapped = aegis.wrap(search_fn, name="search_web")
        results = await wrapped(query="hello")
    """

    def __init__(
        self,
        *,
        api_key: str | None = None,
        url: str | None = None,
        agent_id: str = "default",
        session_id: str | None = None,
        fail_open: bool = False,
        defer_poll_interval: float = 2.0,
        defer_timeout: float = 300.0,
    ) -> None:
        resolved_key = api_key or os.environ.get("AEGIS_API_KEY") or ""
        if not resolved_key:
            raise ValueError(
                "aegis: api_key is required — set AEGIS_API_KEY or pass api_key="
            )
        resolved_url = url or os.environ.get("AEGIS_URL") or "http://localhost:8080"
        self._client = AegisClient(resolved_url, resolved_key)
        self.agent_id = agent_id
        self.session_id = session_id or str(uuid.uuid4())
        self.fail_open = fail_open
        self.defer_poll_interval = defer_poll_interval
        self.defer_timeout = defer_timeout

    def wrap(
        self,
        fn: F,
        *,
        name: str | None = None,
        cost_usd: Estimate = 0,
        token_count: Estimate = 0,
    ) -> F:  # type: ignore[return]
        """Wrap an async callable so every call is intercepted through Aegis.

        Can be used as a decorator::

            @aegis.wrap
            async def delete_file(path: str) -> None: ...

        Or to wrap an existing callable::

            safe_delete = aegis.wrap(delete_file, name="delete_file")

        ``cost_usd`` and ``token_count`` count toward ``session_cost_usd`` and
        ``token_count`` policies.
        """
        tool_name = name or getattr(fn, "__name__", None) or getattr(fn, "name", None)
        if not tool_name:
            raise ValueError(
                "aegis: cannot determine tool name — pass name= explicitly"
            )

        @functools.wraps(fn)
        async def _wrapped(*args: Any, **kwargs: Any) -> Any:
            args_dict = _bind_args(fn, args, kwargs)
            evaluated = json.dumps(args_dict)

            try:
                response = await self._client.intercept(
                    InterceptRequest(
                        session_id=self.session_id,
                        agent_id=self.agent_id,
                        tool=tool_name,
                        args=args_dict,
                        cost_usd=_estimate(cost_usd, args_dict),
                        token_count=math.ceil(_estimate(token_count, args_dict)),
                    )
                )
            except UNREACHABLE as exc:
                if self.fail_open:
                    return await _call(fn, args, kwargs)
                raise RuntimeError(
                    f"aegis: core unreachable ({exc}) — call blocked (fail-closed)"
                ) from exc

            decision = response.decision

            if decision == "ALLOW":
                _require_unchanged(tool_name, evaluated, args_dict)
                return await _call(fn, args, kwargs)
            elif decision == "MODIFY":
                modified = _modified_args(tool_name, response)
                return await _call(fn, *_unbind_args(fn, modified))
            elif decision == "DEFER":
                await self._await_approval(response, tool_name)
                _require_unchanged(tool_name, evaluated, args_dict)
                return await _call(fn, args, kwargs)
            else:
                raise DeniedError(tool_name, response)

        return _wrapped  # type: ignore[return-value]

    def wrap_all(self, tools: dict[str, Callable]) -> dict[str, Callable]:
        """Wrap every callable in a dict; returns the same shape."""
        return {n: self.wrap(f, name=n) for n, f in tools.items()}

    async def _await_approval(
        self, response: InterceptResponse, tool_name: str
    ) -> None:
        decision_id = response.decision_id
        if not decision_id:
            raise DeniedError(tool_name, response)

        deadline = asyncio.get_event_loop().time() + self.defer_timeout
        while True:
            pd = await self._client.get_decision(decision_id, self.agent_id)
            if pd.status == "approved":
                return
            if pd.status == "rejected":
                raise DeniedError(tool_name, response)
            if asyncio.get_event_loop().time() >= deadline:
                raise TimeoutError(
                    f"aegis: tool '{tool_name}' deferred for approval but timed out "
                    f"after {self.defer_timeout}s — call blocked (fail-closed)"
                )
            await asyncio.sleep(self.defer_poll_interval)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "AsyncAegis":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()


class Aegis:
    """Synchronous Aegis client.

    Wraps :class:`AsyncAegis` via a dedicated background event loop so it is
    safe to call from *any* sync context — including inside an existing async
    event loop (e.g. Jupyter, LangChain's async executor).

    Example::

        from aegis import Aegis

        aegis = Aegis(agent_id="my-agent")

        @aegis.wrap
        def delete_file(path: str) -> None:
            os.remove(path)

        delete_file(path="/tmp/test.txt")  # blocks until decision is returned
    """

    def __init__(self, **kwargs: Any) -> None:
        # Run a background event loop on a dedicated daemon thread so we can
        # safely bridge sync → async regardless of what the caller's thread is doing.
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._loop.run_forever, daemon=True, name="aegis-event-loop"
        )
        self._thread.start()
        self._async = AsyncAegis(**kwargs)

    def _run(self, coro: Any) -> Any:
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return future.result()

    def wrap(
        self,
        fn: F,
        *,
        name: str | None = None,
        cost_usd: Estimate = 0,
        token_count: Estimate = 0,
    ) -> F:  # type: ignore[return]
        """Wrap a sync or async callable; every call blocks until Aegis decides."""
        tool_name = name or getattr(fn, "__name__", None) or getattr(fn, "name", None)
        if not tool_name:
            raise ValueError(
                "aegis: cannot determine tool name — pass name= explicitly"
            )

        @functools.wraps(fn)
        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            args_dict = _bind_args(fn, args, kwargs)
            evaluated = json.dumps(args_dict)

            try:
                response = self._run(
                    self._async._client.intercept(
                        InterceptRequest(
                            session_id=self._async.session_id,
                            agent_id=self._async.agent_id,
                            tool=tool_name,
                            args=args_dict,
                            cost_usd=_estimate(cost_usd, args_dict),
                            token_count=math.ceil(_estimate(token_count, args_dict)),
                        )
                    )
                )
            except UNREACHABLE as exc:
                if self._async.fail_open:
                    return fn(*args, **kwargs) if not asyncio.iscoroutinefunction(fn) \
                        else self._run(fn(*args, **kwargs))
                raise RuntimeError(
                    f"aegis: core unreachable ({exc}) — call blocked (fail-closed)"
                ) from exc

            decision = response.decision

            if decision == "ALLOW":
                _require_unchanged(tool_name, evaluated, args_dict)
                return fn(*args, **kwargs) if not asyncio.iscoroutinefunction(fn) \
                    else self._run(fn(*args, **kwargs))
            elif decision == "MODIFY":
                modified = _modified_args(tool_name, response)
                m_args, m_kwargs = _unbind_args(fn, modified)
                return fn(*m_args, **m_kwargs) if not asyncio.iscoroutinefunction(fn) \
                    else self._run(fn(*m_args, **m_kwargs))
            elif decision == "DEFER":
                self._run(self._async._await_approval(response, tool_name))
                _require_unchanged(tool_name, evaluated, args_dict)
                return fn(*args, **kwargs) if not asyncio.iscoroutinefunction(fn) \
                    else self._run(fn(*args, **kwargs))
            else:
                raise DeniedError(tool_name, response)

        return _wrapped  # type: ignore[return-value]

    def wrap_all(self, tools: dict[str, Callable]) -> dict[str, Callable]:
        return {n: self.wrap(f, name=n) for n, f in tools.items()}

    def close(self) -> None:
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5)

    def __enter__(self) -> "Aegis":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

async def _call(fn: Callable, args: tuple, kwargs: dict) -> Any:
    """Call fn with args/kwargs, awaiting the result if it is a coroutine."""
    result = fn(*args, **kwargs)
    if inspect.isawaitable(result):
        return await result
    return result


def _estimate(value: Estimate, args: dict[str, Any]) -> float:
    n = value(args) if callable(value) else value
    if not math.isfinite(n) or n < 0:
        raise ValueError(
            f"aegis: cost_usd and token_count must be finite and non-negative, got {n}"
        )
    return n


def _modified_args(tool: str, response: InterceptResponse) -> dict[str, Any]:
    if not isinstance(response.modified_args, dict):
        response.reason = "policy modified the call but sent no arguments"
        raise DeniedError(tool, response)
    return response.modified_args


def _require_unchanged(tool: str, evaluated: str, args: dict[str, Any]) -> None:
    """The decision covers the arguments as sent, so a later change blocks the call."""
    if json.dumps(args) != evaluated:
        raise RuntimeError(
            f"aegis: arguments of '{tool}' changed after the policy decision, so the call was blocked"
        )


def _unbind_args(fn: Callable, named: dict[str, Any]) -> tuple[list[Any], dict[str, Any]]:
    """Reverse _bind_args, so rewritten arguments reach positional parameters."""
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return [], named
    kwargs = dict(named)
    rest: list[Any] = []
    for p in params:
        if p.kind is p.VAR_POSITIONAL:
            rest = list(kwargs.pop(p.name, None) or [])
    args: list[Any] = []
    missing = None
    for p in params:
        if p.kind is p.POSITIONAL_ONLY or (rest and p.kind is p.POSITIONAL_OR_KEYWORD):
            if p.name not in kwargs:
                missing = p.name
            elif missing:
                raise RuntimeError(f"aegis: policy removed positional argument '{missing}'")
            else:
                args.append(kwargs.pop(p.name))
    if rest and missing:
        raise RuntimeError(f"aegis: policy removed positional argument '{missing}'")
    return args + rest, kwargs


def _bind_args(fn: Callable, args: tuple, kwargs: dict) -> dict[str, Any]:
    """Name every argument, or raise if a policy could not see one of them."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        if args:
            raise RuntimeError(
                "aegis: this tool has no readable signature, so pass its arguments by keyword"
            ) from None
        return dict(kwargs)
    bound = sig.bind(*args, **kwargs)
    bound.apply_defaults()
    result = dict(bound.arguments)
    # Flatten **kwargs so policies see, and can modify, each argument by name.
    for param in sig.parameters.values():
        if param.kind is inspect.Parameter.VAR_KEYWORD:
            extra = result.pop(param.name)
            clash = set(result) & set(extra)
            if clash:
                raise RuntimeError(f"aegis: ambiguous arguments {sorted(clash)}")
            result.update(extra)
    return result
