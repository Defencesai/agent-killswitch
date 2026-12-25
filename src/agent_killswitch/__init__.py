"""agent-killswitch: Emergency halt, dead-man's switch, & capability revocation engine."""

from .client import AgentHaltedError, KillSwitchClient
from .registry import (
    AnomalyRule,
    AuditEntry,
    FleetStatus,
    HaltRecord,
    HaltScope,
    HeartbeatLease,
    KillSwitchRegistry,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "AgentHaltedError",
    "AnomalyRule",
    "AuditEntry",
    "FleetStatus",
    "HaltRecord",
    "HaltScope",
    "HeartbeatLease",
    "KillSwitchClient",
    "KillSwitchRegistry",
]
