"""Command-line interface for agent-killswitch."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .registry import HaltScope, KillSwitchRegistry


def _open_registry(args: argparse.Namespace) -> KillSwitchRegistry:
    return KillSwitchRegistry(db_path=args.db)


def _cmd_status(args: argparse.Namespace) -> int:
    reg = _open_registry(args)
    try:
        st = reg.status()
        if args.json:
            print(json.dumps(st.to_dict(), indent=2))
        else:
            state = "GLOBAL HALT ACTIVE" if st.global_halted else "OPERATIONAL"
            print(f"Fleet Status : {state}")
            print(f"Active Halts : {len(st.active_halts)}")
            for h in st.active_halts:
                print(
                    f"  - [{h.scope.value.upper()}] {h.target} -> {h.reason} (by {h.actor})"
                )
            print(f"Leases       : {len(st.leases)}")
            for l in st.leases:
                flag = "EXPIRED" if l.is_expired() else "ALIVE"
                print(f"  - {l.agent_id}: {flag} (ttl={l.ttl_seconds}s)")
            print(f"Audit Trail  : {st.audit_count} signed record(s) (valid={reg.verify_audit_trail()})")
        return 1 if st.global_halted else 0
    finally:
        reg.close()


def _cmd_halt(args: argparse.Namespace) -> int:
    reg = _open_registry(args)
    try:
        if args.agent:
            rec = reg.halt(HaltScope.AGENT, args.agent, reason=args.reason, actor=args.actor)
        elif args.org:
            rec = reg.halt(HaltScope.ORG, args.org, reason=args.reason, actor=args.actor)
        elif args.tool:
            rec = reg.halt(HaltScope.TOOL, args.tool, reason=args.reason, actor=args.actor)
        else:
            print("Error: specify one of --agent, --org, or --tool", file=sys.stderr)
            return 2
        print(f"HALTED [{rec.scope.value}:{rec.target}] -> {rec.reason}")
        return 0
    finally:
        reg.close()


def _cmd_halt_all(args: argparse.Namespace) -> int:
    reg = _open_registry(args)
    try:
        rec = reg.halt_all(reason=args.reason, actor=args.actor)
        print(f"HALT_ALL ENGAGED -> {rec.reason} (by {rec.actor})")
        return 0
    finally:
        reg.close()


def _cmd_resume(args: argparse.Namespace) -> int:
    reg = _open_registry(args)
    try:
        if args.all:
            n = reg.resume_all(actor=args.actor)
            print(f"RESUMED fleet ({n} active halt(s) cleared)")
            return 0
        if args.agent:
            ok = reg.resume(HaltScope.AGENT, args.agent, actor=args.actor)
            target = f"agent:{args.agent}"
        elif args.org:
            ok = reg.resume(HaltScope.ORG, args.org, actor=args.actor)
            target = f"org:{args.org}"
        elif args.tool:
            ok = reg.resume(HaltScope.TOOL, args.tool, actor=args.actor)
            target = f"tool:{args.tool}"
        else:
            print("Error: specify --all, --agent, --org, or --tool", file=sys.stderr)
            return 2
        print(f"RESUMED [{target}]" if ok else f"No active halt found for [{target}]")
        return 0
    finally:
        reg.close()


def _cmd_heartbeat(args: argparse.Namespace) -> int:
    reg = _open_registry(args)
    try:
        lease = reg.heartbeat(args.agent, ttl_seconds=args.ttl)
        print(f"HEARTBEAT [{lease.agent_id}] ttl={lease.ttl_seconds}s")
        return 0
    finally:
        reg.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-killswitch",
        description="Emergency halt, dead-man's switch, & capability revocation CLI for AI agent fleets.",
    )
    parser.add_argument(
        "--db",
        default=".agent-killswitch.db",
        help="Path to SQLite kill-switch state DB (default: .agent-killswitch.db)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_st = sub.add_parser("status", help="Show fleet halt status, leases, and audit integrity")
    p_st.add_argument("--json", action="store_true", help="Emit JSON output")
    p_st.set_defaults(func=_cmd_status)

    p_h = sub.add_parser("halt", help="Halt a specific agent, org, or tool capability")
    p_h.add_argument("--agent", help="Agent ID to halt")
    p_h.add_argument("--org", help="Org ID to halt")
    p_h.add_argument("--tool", help="Tool name (or agent:tool) to revoke")
    p_h.add_argument("--reason", required=True, help="Signed halt reason")
    p_h.add_argument("--actor", default="operator", help="Operator identity")
    p_h.set_defaults(func=_cmd_halt)

    p_ha = sub.add_parser("halt-all", help="Engage global fleet-wide emergency HALT_ALL")
    p_ha.add_argument("--reason", default="Emergency global halt", help="Signed halt reason")
    p_ha.add_argument("--actor", default="operator", help="Operator identity")
    p_ha.set_defaults(func=_cmd_halt_all)

    p_res = sub.add_parser("resume", help="Clear halts for an agent, org, tool, or entire fleet")
    p_res.add_argument("--all", action="store_true", help="Resume entire fleet")
    p_res.add_argument("--agent", help="Agent ID to resume")
    p_res.add_argument("--org", help="Org ID to resume")
    p_res.add_argument("--tool", help="Tool name to restore")
    p_res.add_argument("--actor", default="operator", help="Operator identity")
    p_res.set_defaults(func=_cmd_resume)

    p_hb = sub.add_parser("heartbeat", help="Renew an agent's dead-man's switch heartbeat lease")
    p_hb.add_argument("--agent", required=True, help="Agent ID")
    p_hb.add_argument("--ttl", type=float, default=30.0, help="Lease TTL in seconds")
    p_hb.set_defaults(func=_cmd_heartbeat)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
