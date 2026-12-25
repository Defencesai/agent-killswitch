"""End-to-end demo of agent-killswitch governing an autonomous agent fleet."""

import time

from agent_killswitch import (
    AgentHaltedError,
    AnomalyRule,
    HaltScope,
    KillSwitchClient,
    KillSwitchRegistry,
)


def main() -> None:
    reg = KillSwitchRegistry(
        db_path=":memory:",
        anomaly_rule=AnomalyRule(max_consecutive_errors=3, max_spend_usd=50.0),
    )
    client = KillSwitchClient(reg)

    @client.guard(agent_id="billing-agent-01", tool_name="wire_transfer", org_id="acme")
    def wire_transfer(amount: float) -> str:
        return f"Wired ${amount:.2f}"

    print("=== 1. Normal Guarded Execution + Heartbeat Lease ===")
    client.heartbeat("billing-agent-01", ttl_seconds=60.0)
    print(wire_transfer(120.0))

    print("\n=== 2. Instant Capability Revocation (Per-Tool Kill) ===")
    reg.halt(HaltScope.TOOL, "wire_transfer", reason="Suspicious payout pattern", actor="ciso")
    try:
        wire_transfer(5000.0)
    except AgentHaltedError as exc:
        print(f"Blocked: {exc}")

    reg.resume(HaltScope.TOOL, "wire_transfer", actor="ciso")

    print("\n=== 3. Anomaly Auto-Trip on Spend Velocity ===")
    reg.record_outcome("billing-agent-01", spend_usd=35.0)
    reg.record_outcome("billing-agent-01", spend_usd=25.0)
    try:
        wire_transfer(10.0)
    except AgentHaltedError as exc:
        print(f"Auto-tripped: {exc}")

    print("\n=== 4. Dead-Man's Switch Expiry ===")
    t0 = time.time()
    client.heartbeat("ops-agent-02", ttl_seconds=5.0, now=t0)
    try:
        client.assert_alive("ops-agent-02", now=t0 + 12.0)
    except AgentHaltedError as exc:
        print(f"Dead-man's switch: {exc}")

    print(
        f"\n=== 5. Signed Audit Trail ===\n"
        f"Records: {len(reg.audit_trail())} | HMAC valid: {reg.verify_audit_trail()}"
    )
    reg.close()


if __name__ == "__main__":
    main()
