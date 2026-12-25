"""SQLite-backed atomic kill-switch state store with dead-man's switch leases and HMAC audit trail."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class HaltScope(str, Enum):
    GLOBAL = "global"
    ORG = "org"
    AGENT = "agent"
    TOOL = "tool"


@dataclass(frozen=True)
class HaltRecord:
    scope: HaltScope
    target: str
    reason: str
    actor: str
    halted_at: float

    def to_dict(self) -> dict[str, object]:
        return {
            "scope": self.scope.value,
            "target": self.target,
            "reason": self.reason,
            "actor": self.actor,
            "halted_at": self.halted_at,
        }


@dataclass(frozen=True)
class HeartbeatLease:
    agent_id: str
    ttl_seconds: float
    last_heartbeat: float
    expires_at: float

    def is_expired(self, now: float | None = None) -> bool:
        t = time.time() if now is None else now
        return t > self.expires_at

    def to_dict(self) -> dict[str, object]:
        return {
            "agent_id": self.agent_id,
            "ttl_seconds": self.ttl_seconds,
            "last_heartbeat": self.last_heartbeat,
            "expires_at": self.expires_at,
            "expired": self.is_expired(),
        }


@dataclass(frozen=True)
class AnomalyRule:
    max_consecutive_errors: int = 5
    max_spend_usd: float = 100.0
    spend_window_seconds: float = 3600.0


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    event_type: str
    scope: str
    target: str
    reason: str
    actor: str
    timestamp: float
    signature: str

    def to_dict(self) -> dict[str, object]:
        return {
            "seq": self.seq,
            "event_type": self.event_type,
            "scope": self.scope,
            "target": self.target,
            "reason": self.reason,
            "actor": self.actor,
            "timestamp": self.timestamp,
            "signature": self.signature,
        }


@dataclass
class FleetStatus:
    global_halted: bool
    active_halts: list[HaltRecord]
    leases: list[HeartbeatLease]
    audit_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "global_halted": self.global_halted,
            "active_halt_count": len(self.active_halts),
            "active_halts": [h.to_dict() for h in self.active_halts],
            "leases": [l.to_dict() for l in self.leases],
            "audit_count": self.audit_count,
        }


class KillSwitchRegistry:
    """Atomic SQLite kill-switch registry for autonomous agent fleets."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        signing_key: str = "defences-ai-killswitch-dev-key",
        anomaly_rule: AnomalyRule | None = None,
    ) -> None:
        self.db_path = str(db_path)
        self._signing_key = signing_key.encode("utf-8")
        self.anomaly_rule = anomaly_rule or AnomalyRule()
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, timeout=5.0, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._init_schema()

    def close(self) -> None:
        self._conn.close()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS halts (
                    scope TEXT NOT NULL,
                    target TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    halted_at REAL NOT NULL,
                    PRIMARY KEY (scope, target)
                );
                CREATE TABLE IF NOT EXISTS heartbeats (
                    agent_id TEXT PRIMARY KEY,
                    ttl_seconds REAL NOT NULL,
                    last_heartbeat REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS error_streaks (
                    agent_id TEXT PRIMARY KEY,
                    consecutive_errors INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS spend_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    amount_usd REAL NOT NULL,
                    ts REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    target TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    ts REAL NOT NULL,
                    signature TEXT NOT NULL
                );
                """
            )

    def _sign(
        self,
        event_type: str,
        scope: str,
        target: str,
        reason: str,
        actor: str,
        ts: float,
    ) -> str:
        canonical = json.dumps(
            [event_type, scope, target, reason, actor, round(ts, 6)],
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._signing_key, canonical, hashlib.sha256).hexdigest()

    def _append_audit(
        self,
        event_type: str,
        scope: str,
        target: str,
        reason: str,
        actor: str,
        ts: float,
    ) -> None:
        sig = self._sign(event_type, scope, target, reason, actor, ts)
        self._conn.execute(
            """
            INSERT INTO audit_log (event_type, scope, target, reason, actor, ts, signature)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (event_type, scope, target, reason, actor, ts, sig),
        )

    def halt(
        self,
        scope: HaltScope,
        target: str,
        reason: str,
        actor: str = "operator",
        now: float | None = None,
    ) -> HaltRecord:
        ts = time.time() if now is None else now
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO halts (scope, target, reason, actor, halted_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(scope, target) DO UPDATE SET
                    reason=excluded.reason,
                    actor=excluded.actor,
                    halted_at=excluded.halted_at
                """,
                (scope.value, target, reason, actor, ts),
            )
            self._append_audit("HALT", scope.value, target, reason, actor, ts)
        return HaltRecord(
            scope=scope, target=target, reason=reason, actor=actor, halted_at=ts
        )

    def halt_all(self, reason: str, actor: str = "operator") -> HaltRecord:
        return self.halt(HaltScope.GLOBAL, "*", reason=reason, actor=actor)

    def resume(
        self,
        scope: HaltScope,
        target: str,
        reason: str = "Operator resumed",
        actor: str = "operator",
        now: float | None = None,
    ) -> bool:
        ts = time.time() if now is None else now
        with self._conn:
            cur = self._conn.execute(
                "DELETE FROM halts WHERE scope = ? AND target = ?",
                (scope.value, target),
            )
            if cur.rowcount > 0:
                if scope == HaltScope.AGENT:
                    self._conn.execute(
                        "DELETE FROM error_streaks WHERE agent_id = ?", (target,)
                    )
                self._append_audit("RESUME", scope.value, target, reason, actor, ts)
                return True
        return False

    def resume_all(self, actor: str = "operator") -> int:
        ts = time.time()
        with self._conn:
            cur = self._conn.execute("DELETE FROM halts")
            self._conn.execute("DELETE FROM error_streaks")
            if cur.rowcount > 0:
                self._append_audit(
                    "RESUME_ALL", HaltScope.GLOBAL.value, "*", "Fleet resumed", actor, ts
                )
            return cur.rowcount

    def heartbeat(
        self,
        agent_id: str,
        ttl_seconds: float = 30.0,
        now: float | None = None,
    ) -> HeartbeatLease:
        ts = time.time() if now is None else now
        expires = ts + ttl_seconds
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO heartbeats (agent_id, ttl_seconds, last_heartbeat, expires_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    ttl_seconds=excluded.ttl_seconds,
                    last_heartbeat=excluded.last_heartbeat,
                    expires_at=excluded.expires_at
                """,
                (agent_id, ttl_seconds, ts, expires),
            )
        return HeartbeatLease(
            agent_id=agent_id,
            ttl_seconds=ttl_seconds,
            last_heartbeat=ts,
            expires_at=expires,
        )

    def record_outcome(
        self,
        agent_id: str,
        *,
        error: bool = False,
        spend_usd: float = 0.0,
        now: float | None = None,
    ) -> HaltRecord | None:
        """Track errors and spend velocity; auto-trip kill switch if AnomalyRule is breached."""
        ts = time.time() if now is None else now
        tripped_reason: str | None = None

        with self._conn:
            if error:
                row = self._conn.execute(
                    "SELECT consecutive_errors FROM error_streaks WHERE agent_id = ?",
                    (agent_id,),
                ).fetchone()
                streak = (row[0] if row else 0) + 1
                self._conn.execute(
                    """
                    INSERT INTO error_streaks (agent_id, consecutive_errors)
                    VALUES (?, ?)
                    ON CONFLICT(agent_id) DO UPDATE SET consecutive_errors=excluded.consecutive_errors
                    """,
                    (agent_id, streak),
                )
                if streak >= self.anomaly_rule.max_consecutive_errors:
                    tripped_reason = (
                        f"AUTO_TRIP: {streak} consecutive errors "
                        f"(limit={self.anomaly_rule.max_consecutive_errors})"
                    )
            else:
                self._conn.execute(
                    "DELETE FROM error_streaks WHERE agent_id = ?", (agent_id,)
                )

            if spend_usd > 0:
                self._conn.execute(
                    "INSERT INTO spend_events (agent_id, amount_usd, ts) VALUES (?, ?, ?)",
                    (agent_id, spend_usd, ts),
                )
                cutoff = ts - self.anomaly_rule.spend_window_seconds
                total_row = self._conn.execute(
                    "SELECT COALESCE(SUM(amount_usd), 0.0) FROM spend_events WHERE agent_id = ? AND ts >= ?",
                    (agent_id, cutoff),
                ).fetchone()
                window_spend = float(total_row[0]) if total_row else 0.0
                if window_spend >= self.anomaly_rule.max_spend_usd:
                    tripped_reason = (
                        f"AUTO_TRIP: spend velocity ${window_spend:.2f} "
                        f">= limit ${self.anomaly_rule.max_spend_usd:.2f}"
                    )

        if tripped_reason is not None:
            return self.halt(
                HaltScope.AGENT,
                agent_id,
                reason=tripped_reason,
                actor="anomaly-guard",
                now=ts,
            )
        return None

    def check_halt(
        self,
        agent_id: str,
        tool_name: str | None = None,
        org_id: str | None = None,
        now: float | None = None,
    ) -> HaltRecord | None:
        """Return active HaltRecord if global, org, agent, tool, or dead-man's switch halts execution."""
        ts = time.time() if now is None else now

        row = self._conn.execute(
            "SELECT scope, target, reason, actor, halted_at FROM halts WHERE scope = ? AND target = ?",
            (HaltScope.GLOBAL.value, "*"),
        ).fetchone()
        if row:
            return HaltRecord(HaltScope(row[0]), row[1], row[2], row[3], row[4])

        if org_id:
            row = self._conn.execute(
                "SELECT scope, target, reason, actor, halted_at FROM halts WHERE scope = ? AND target = ?",
                (HaltScope.ORG.value, org_id),
            ).fetchone()
            if row:
                return HaltRecord(HaltScope(row[0]), row[1], row[2], row[3], row[4])

        row = self._conn.execute(
            "SELECT scope, target, reason, actor, halted_at FROM halts WHERE scope = ? AND target = ?",
            (HaltScope.AGENT.value, agent_id),
        ).fetchone()
        if row:
            return HaltRecord(HaltScope(row[0]), row[1], row[2], row[3], row[4])

        if tool_name:
            row = self._conn.execute(
                "SELECT scope, target, reason, actor, halted_at FROM halts WHERE scope = ? AND target IN (?, ?)",
                (HaltScope.TOOL.value, tool_name, f"{agent_id}:{tool_name}"),
            ).fetchone()
            if row:
                return HaltRecord(HaltScope(row[0]), row[1], row[2], row[3], row[4])

        lease_row = self._conn.execute(
            "SELECT ttl_seconds, last_heartbeat, expires_at FROM heartbeats WHERE agent_id = ?",
            (agent_id,),
        ).fetchone()
        if lease_row and ts > float(lease_row[2]):
            overdue = ts - float(lease_row[2])
            return self.halt(
                HaltScope.AGENT,
                agent_id,
                reason=f"DEAD_MAN_SWITCH_EXPIRED: heartbeat overdue by {overdue:.2f}s",
                actor="dead-man-switch",
                now=ts,
            )

        return None

    def status(self) -> FleetStatus:
        halt_rows = self._conn.execute(
            "SELECT scope, target, reason, actor, halted_at FROM halts ORDER BY halted_at DESC"
        ).fetchall()
        halts = [HaltRecord(HaltScope(r[0]), r[1], r[2], r[3], r[4]) for r in halt_rows]

        lease_rows = self._conn.execute(
            "SELECT agent_id, ttl_seconds, last_heartbeat, expires_at FROM heartbeats ORDER BY agent_id"
        ).fetchall()
        leases = [HeartbeatLease(r[0], r[1], r[2], r[3]) for r in lease_rows]

        audit_count = int(
            self._conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        )
        return FleetStatus(
            global_halted=any(h.scope == HaltScope.GLOBAL for h in halts),
            active_halts=halts,
            leases=leases,
            audit_count=audit_count,
        )

    def audit_trail(self) -> list[AuditEntry]:
        rows = self._conn.execute(
            "SELECT seq, event_type, scope, target, reason, actor, ts, signature FROM audit_log ORDER BY seq ASC"
        ).fetchall()
        return [AuditEntry(*r) for r in rows]

    def verify_audit_trail(self) -> bool:
        for entry in self.audit_trail():
            expected = self._sign(
                entry.event_type,
                entry.scope,
                entry.target,
                entry.reason,
                entry.actor,
                entry.timestamp,
            )
            if not hmac.compare_digest(expected, entry.signature):
                return False
        return True
