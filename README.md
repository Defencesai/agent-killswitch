# agent-killswitch

**Emergency Halt, Dead-Man's Switch, & Instant Capability Revocation Engine for Autonomous Agent Fleets**

Part of the open-source Agentic AI Security suite by **[Defences.ai](https://defences.ai)**.

## Why agent-killswitch?

When an autonomous agent enters a runaway spend loop, hits cascading tool errors, or loses contact with its control plane, you need an atomic, sub-millisecond hardware-grade stop button. `agent-killswitch` provides an **SQLite WAL-backed kill-switch registry** (zero external dependencies) with global `HALT_ALL`, per-org/per-agent/per-tool revocation, **dead-man's switch heartbeat leases**, **anomaly auto-trip**, and an **HMAC-SHA256 signed audit trail**.

## Architecture

```mermaid
flowchart LR
    OP[Operator CLI / Anomaly Guard] --> REG[(KillSwitchRegistry · SQLite WAL)]
    REG --> AUD[HMAC-SHA256 Signed Audit Trail]
    AG[Autonomous Agent Tool Call] --> CL["@client.guard / assert_alive()"]
    CL --> CHK{Global / Org / Agent / Tool Halted or Lease Expired?}
    CHK -->|No| RUN[Execute Tool + Track Errors & Spend]
    CHK -->|Yes| ERR[Raise AgentHaltedError Immediately]
```

## Features

- **4-Level Scoped Halts**: Global `HALT_ALL`, per-organization, per-agent, and per-tool capability revocation (`tool` or `agent:tool`).
- **Dead-Man's Switch Heartbeat Leases**: Agents renew TTL leases via `heartbeat()`; if a heartbeat expires, `assert_alive()` automatically persists a `DEAD_MAN_SWITCH_EXPIRED` halt.
- **Anomaly Auto-Trip**: Configurable `AnomalyRule` trips the kill switch automatically on consecutive tool errors or rolling-window spend velocity.
- **HMAC-SHA256 Signed Audit Trail**: Every halt, auto-trip, and resume is signed and verifiable via `verify_audit_trail()`.
- **Drop-In Python Decorator & CLI**: `@client.guard(agent_id=..., tool_name=...)` plus `agent-killswitch` CLI.

## Quickstart

```bash
pip install -e .
```

```python
from agent_killswitch import AnomalyRule, HaltScope, KillSwitchClient, KillSwitchRegistry

reg = KillSwitchRegistry("fleet.db", anomaly_rule=AnomalyRule(max_consecutive_errors=3, max_spend_usd=50.0))
client = KillSwitchClient(reg)

@client.guard(agent_id="billing-agent-01", tool_name="wire_transfer", org_id="acme")
def wire_transfer(amount: float) -> str:
    return f"Wired ${amount:.2f}"

client.heartbeat("billing-agent-01", ttl_seconds=60.0)
reg.halt(HaltScope.TOOL, "wire_transfer", reason="Suspicious payout pattern", actor="ciso")
```

## Real CLI Output

```text
$ agent-killswitch --db fleet.db heartbeat --agent billing-agent-01 --ttl 60
HEARTBEAT [billing-agent-01] ttl=60.0s

$ agent-killswitch --db fleet.db halt --agent billing-agent-01 --reason "Anomalous wire velocity"
HALTED [agent:billing-agent-01] -> Anomalous wire velocity

$ agent-killswitch --db fleet.db status
Fleet Status : OPERATIONAL
Active Halts : 1
  - [AGENT] billing-agent-01 -> Anomalous wire velocity (by operator)
Leases       : 1
  - billing-agent-01: ALIVE (ttl=60.0s)
Audit Trail  : 1 signed record(s) (valid=True)
```

## License

Apache-2.0 — Built with precision by **[Defences.ai](https://defences.ai)**.

---

## Enterprise, Nexus Pro Packs & Compliance

This repository ships the **Apache-2.0 open-core single-node engine**. For production multi-agent fleets and regulated enterprises, **Defences.ai** offers:

- **Nexus Runtime Pro:** Fleet-wide policy orchestration, distributed kill-switches, RBAC/SSO, and real-time SIEM/SOAR streaming.
- **Compliance & Audit Export Packs:** Automated evidence bundles mapped to **SOC2, ISO 42001, NIST AI RMF, and the EU AI Act**.
- **Enterprise Threat & Red-Team Feeds:** 250+ adversarial OWASP Agentic attack probes and continuous prompt/MCP threat signatures.

**Explore Defences.ai:** [https://defences.ai](https://defences.ai) · **Enterprise & Security Lab:** [info@defences.ai](mailto:info@defences.ai)
