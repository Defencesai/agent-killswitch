"""KillSwitchClient: sub-millisecond runtime guard and decorator for AI agents."""

from __future__ import annotations

import functools
from typing import Any, Callable, TypeVar

from .registry import HaltRecord, HeartbeatLease, KillSwitchRegistry

F = TypeVar("F", bound=Callable[..., Any])


class AgentHaltedError(RuntimeError):
    """Raised immediately when an agent, org, tool, or global fleet is halted."""

    def __init__(self, record: HaltRecord) -> None:
        self.record = record
        super().__init__(
            f"Agent execution halted [{record.scope.value}:{record.target}]: "
            f"{record.reason} (by {record.actor})"
        )


class KillSwitchClient:
    """Thin sub-millisecond client enforcing KillSwitchRegistry state on every tool call."""

    def __init__(self, registry: KillSwitchRegistry) -> None:
        self.registry = registry

    def assert_alive(
        self,
        agent_id: str,
        tool_name: str | None = None,
        org_id: str | None = None,
        now: float | None = None,
    ) -> None:
        record = self.registry.check_halt(
            agent_id=agent_id, tool_name=tool_name, org_id=org_id, now=now
        )
        if record is not None:
            raise AgentHaltedError(record)

    def heartbeat(
        self,
        agent_id: str,
        ttl_seconds: float = 30.0,
        now: float | None = None,
    ) -> HeartbeatLease:
        return self.registry.heartbeat(agent_id, ttl_seconds=ttl_seconds, now=now)

    def record_success(self, agent_id: str, spend_usd: float = 0.0) -> HaltRecord | None:
        return self.registry.record_outcome(agent_id, error=False, spend_usd=spend_usd)

    def record_error(self, agent_id: str, spend_usd: float = 0.0) -> HaltRecord | None:
        return self.registry.record_outcome(agent_id, error=True, spend_usd=spend_usd)

    def guard(
        self,
        agent_id: str,
        tool_name: str | None = None,
        org_id: str | None = None,
    ) -> Callable[[F], F]:
        """Decorator that verifies kill-switch status before invoking *fn*."""

        def decorator(fn: F) -> F:
            effective_tool = tool_name or fn.__name__

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                self.assert_alive(
                    agent_id=agent_id, tool_name=effective_tool, org_id=org_id
                )
                try:
                    result = fn(*args, **kwargs)
                except Exception:
                    self.record_error(agent_id)
                    raise
                self.record_success(agent_id)
                return result

            return wrapper  # type: ignore[return-value]

        return decorator
