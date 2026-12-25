"""Comprehensive test suite for agent-killswitch."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest

from agent_killswitch import (
    AgentHaltedError,
    AnomalyRule,
    HaltScope,
    KillSwitchClient,
    KillSwitchRegistry,
)
from agent_killswitch.cli import main as cli_main


def test_global_org_agent_and_tool_halts() -> None:
    reg = KillSwitchRegistry(":memory:")
    client = KillSwitchClient(reg)

    client.assert_alive("a1", tool_name="deploy", org_id="org1")

    reg.halt(HaltScope.TOOL, "deploy", reason="Freeze window")
    with pytest.raises(AgentHaltedError, match="Freeze window"):
        client.assert_alive("a1", tool_name="deploy", org_id="org1")
    client.assert_alive("a1", tool_name="read_logs", org_id="org1")
    reg.resume(HaltScope.TOOL, "deploy")

    reg.halt(HaltScope.AGENT, "a1", reason="Runaway loop")
    with pytest.raises(AgentHaltedError, match="Runaway loop"):
        client.assert_alive("a1", tool_name="read_logs", org_id="org1")
    client.assert_alive("a2", tool_name="read_logs", org_id="org1")
    reg.resume(HaltScope.AGENT, "a1")

    reg.halt(HaltScope.ORG, "org1", reason="Billing hold")
    with pytest.raises(AgentHaltedError, match="Billing hold"):
        client.assert_alive("a2", org_id="org1")
    reg.resume(HaltScope.ORG, "org1")

    reg.halt_all(reason="Sev-1 incident")
    with pytest.raises(AgentHaltedError, match="Sev-1 incident"):
        client.assert_alive("any-agent")
    assert reg.resume_all() >= 1
    client.assert_alive("any-agent")
    reg.close()


def test_dead_mans_switch_auto_halts_on_expiry() -> None:
    reg = KillSwitchRegistry(":memory:")
    client = KillSwitchClient(reg)
    t0 = 1_700_000_000.0

    client.heartbeat("drone-01", ttl_seconds=10.0, now=t0)
    client.assert_alive("drone-01", now=t0 + 9.5)

    with pytest.raises(AgentHaltedError, match="DEAD_MAN_SWITCH_EXPIRED"):
        client.assert_alive("drone-01", now=t0 + 15.0)

    st = reg.status()
    assert any(h.target == "drone-01" for h in st.active_halts)
    reg.close()


def test_anomaly_auto_trip_errors_and_spend_velocity() -> None:
    reg = KillSwitchRegistry(
        ":memory:",
        anomaly_rule=AnomalyRule(
            max_consecutive_errors=3, max_spend_usd=20.0, spend_window_seconds=60.0
        ),
    )
    client = KillSwitchClient(reg)

    reg.record_outcome("err-agent", error=True)
    reg.record_outcome("err-agent", error=True)
    reg.record_outcome("err-agent", error=False)
    client.assert_alive("err-agent")

    reg.record_outcome("err-agent", error=True)
    reg.record_outcome("err-agent", error=True)
    tripped = reg.record_outcome("err-agent", error=True)
    assert tripped is not None
    with pytest.raises(AgentHaltedError, match="consecutive errors"):
        client.assert_alive("err-agent")

    t0 = time.time()
    assert reg.record_outcome("spend-agent", spend_usd=12.0, now=t0) is None
    tripped_spend = reg.record_outcome("spend-agent", spend_usd=10.0, now=t0 + 5.0)
    assert tripped_spend is not None
    with pytest.raises(AgentHaltedError, match="spend velocity"):
        client.assert_alive("spend-agent", now=t0 + 6.0)
    reg.close()


def test_guard_decorator_blocks_halted_tool_and_tracks_errors() -> None:
    reg = KillSwitchRegistry(
        ":memory:", anomaly_rule=AnomalyRule(max_consecutive_errors=2)
    )
    client = KillSwitchClient(reg)

    @client.guard(agent_id="worker-7", tool_name="exec_sql")
    def exec_sql(fail: bool = False) -> str:
        if fail:
            raise ValueError("db timeout")
        return "ok"

    assert exec_sql(False) == "ok"
    with pytest.raises(ValueError):
        exec_sql(True)
    with pytest.raises(ValueError):
        exec_sql(True)

    with pytest.raises(AgentHaltedError):
        exec_sql(False)
    reg.close()


def test_hmac_audit_trail_detects_tampering(tmp_path: Path) -> None:
    db = tmp_path / "ks.db"
    reg = KillSwitchRegistry(db, signing_key="super-secret-hmac-key")
    reg.halt(HaltScope.AGENT, "a1", reason="Initial halt")
    reg.resume(HaltScope.AGENT, "a1")
    assert len(reg.audit_trail()) == 2
    assert reg.verify_audit_trail() is True
    reg.close()

    conn = sqlite3.connect(db)
    conn.execute("UPDATE audit_log SET reason = 'Tampered reason' WHERE seq = 1")
    conn.commit()
    conn.close()

    reg2 = KillSwitchRegistry(db, signing_key="super-secret-hmac-key")
    assert reg2.verify_audit_trail() is False
    reg2.close()


def test_cli_lifecycle(tmp_path: Path, capsys) -> None:
    db = str(tmp_path / "fleet.db")
    assert cli_main(["--db", db, "heartbeat", "--agent", "a1", "--ttl", "60"]) == 0
    capsys.readouterr()

    assert cli_main(["--db", db, "halt", "--agent", "a1", "--reason", "Manual stop"]) == 0
    capsys.readouterr()

    assert cli_main(["--db", db, "status", "--json"]) == 0
    st = json.loads(capsys.readouterr().out)
    assert st["active_halt_count"] == 1

    assert cli_main(["--db", db, "halt-all", "--reason", "Red alert"]) == 0
    capsys.readouterr()

    assert cli_main(["--db", db, "status"]) == 1
    assert "GLOBAL HALT ACTIVE" in capsys.readouterr().out

    assert cli_main(["--db", db, "resume", "--all"]) == 0
    capsys.readouterr()

    assert cli_main(["--db", db, "status"]) == 0
    assert "OPERATIONAL" in capsys.readouterr().out
