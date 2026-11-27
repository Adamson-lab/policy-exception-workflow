from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .enforce import emit_all, gate
from .report import write_reports
from .store import Store
from .workflow import Engine, WorkflowError, parse


def _engine(args) -> Engine:
    clock = None
    if args.now:
        fixed = parse(args.now)
        clock = lambda: fixed  # noqa: E731
    return Engine(Store(args.store), clock=clock)


def _show(r) -> str:
    lines = [f"{r.id}  [{r.state}]  tier={r.tier or '-'} score={r.risk_score if r.risk_score is not None else '-'}",
             f"  policy      {r.policy_id}   cloud {r.cloud}   scope {r.scope_type}: {r.scope}",
             f"  requester   {r.requester}   owner {r.owner_manager}   env {r.environment}   data {r.data_class}",
             f"  window      {r.activated_at or '-'} -> {r.expires_at or '-'} ({r.requested_days}d requested)",
             f"  why         {r.justification}", f"  remediation {r.remediation_plan}",
             f"  controls    {'; '.join(r.compensating_controls) or '-'}"]
    for a in r.approvals:
        lines.append(f"  {a.decision:<7} {a.role} by {a.approver} at {a.at}  {a.comment}")
    if r.pending_roles() and r.state == "IN_REVIEW":
        lines.append(f"  awaiting    {', '.join(r.pending_roles())}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="exceptionflow", description="Policy exception and waiver management workflow")
    p.add_argument("--store", default=os.environ.get("EXCEPTIONFLOW_STORE", "data"), help="registry directory")
    p.add_argument("--now", help="override the clock, e.g. 2026-11-27T09:00:00Z (demos and tests)")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    n = sub.add_parser("new", help="draft an exception request")
    n.add_argument("--actor", required=True)
    n.add_argument("--policy", required=True)
    n.add_argument("--owner-manager", required=True)
    n.add_argument("--cloud", required=True, choices=["aws", "azure", "gcp"])
    n.add_argument("--scope-type", required=True, choices=["resource", "resource_group", "account", "org"])
    n.add_argument("--scope", required=True)
    n.add_argument("--environment", required=True, choices=["prod", "staging", "dev", "sandbox"])
    n.add_argument("--data-class", required=True, choices=["public", "internal", "confidential", "restricted"])
    n.add_argument("--internet-exposed", action="store_true")
    n.add_argument("--days", type=int, required=True)
    n.add_argument("--justification", required=True)
    n.add_argument("--remediation", required=True)
    n.add_argument("--control", action="append", default=[], help="compensating control (repeatable)")
    n.add_argument("--ticket")

    for name, extra in (("submit", []), ("withdraw", [])):
        s = sub.add_parser(name); s.add_argument("id"); s.add_argument("--actor", required=True)
    for name in ("approve", "reject"):
        s = sub.add_parser(name); s.add_argument("id"); s.add_argument("--actor", required=True)
        s.add_argument("--role", required=True); s.add_argument("--comment", default="")
    s = sub.add_parser("revoke"); s.add_argument("id"); s.add_argument("--actor", required=True); s.add_argument("--reason", required=True)
    s = sub.add_parser("close"); s.add_argument("id"); s.add_argument("--actor", required=True); s.add_argument("--evidence", required=True)
    s = sub.add_parser("renew"); s.add_argument("id"); s.add_argument("--actor", required=True)
    s.add_argument("--days", type=int, required=True); s.add_argument("--justification", required=True)
    sub.add_parser("sweep", help="expire lapsed exceptions and list what needs attention")
    s = sub.add_parser("list"); s.add_argument("--state"); s.add_argument("--tier")
    s = sub.add_parser("show"); s.add_argument("id")
    s = sub.add_parser("report", help="write register.md and dashboard.html"); s.add_argument("--out", default="out")
    s = sub.add_parser("emit", help="write Azure/AWS/GCP/OPA exemptions for active exceptions"); s.add_argument("--out", default="out/emit")
    s = sub.add_parser("gate", help="CI gate: exit 1 if a finding has no active exception"); s.add_argument("--findings", required=True)
    sub.add_parser("verify", help="verify the audit hash chain")
    s = sub.add_parser("demo", help="replay a simulated 116-day history"); s.add_argument("--out", default="demo-run")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "demo":
            from . import demo
            eng = demo.run(Path(args.out))
            write_reports(eng, Path(args.out) / "out")
            counts = emit_all(eng, Path(args.out) / "out" / "emit")
            print(f"\nWrote {args.out}/out (register.md, dashboard.html, emit/) {counts}")
            return 0
        eng = _engine(args)
        c = args.cmd
        if c == "new":
            r = eng.create(args.actor, policy_id=args.policy, owner_manager=args.owner_manager, cloud=args.cloud,
                           scope_type=args.scope_type, scope=args.scope, environment=args.environment,
                           data_class=args.data_class, internet_exposed=args.internet_exposed,
                           justification=args.justification, remediation_plan=args.remediation,
                           requested_days=args.days, compensating_controls=args.control, ticket=args.ticket)
            print(f"created {r.id} (DRAFT)")
        elif c == "submit":
            r = eng.submit(args.id, args.actor)
            print(f"{r.id} -> IN_REVIEW  score {r.risk_score} tier {r.tier}  needs: {', '.join(r.required_roles)}")
        elif c in ("approve", "reject"):
            r = eng.decide(args.id, args.actor, args.role, c, args.comment)
            print(f"{r.id} -> {r.state}" + (f"  (still needs {', '.join(r.pending_roles())})" if r.state == "IN_REVIEW" else ""))
        elif c == "withdraw":
            print(f"{eng.withdraw(args.id, args.actor).id} -> WITHDRAWN")
        elif c == "revoke":
            print(f"{eng.revoke(args.id, args.actor, args.reason).id} -> REVOKED")
        elif c == "close":
            print(f"{eng.close(args.id, args.actor, args.evidence).id} -> CLOSED")
        elif c == "renew":
            print(f"renewal drafted as {eng.renew(args.id, args.actor, args.days, args.justification).id}")
        elif c == "sweep":
            expired = eng.sweep()
            print("expired: " + (", ".join(expired) or "none"))
            att = eng.attention()
            for e in att["expiring"]:
                print(f"  expiring  {e['id']} in {e['days_left']}d  (notify {e['requester']})")
            for s in att["stale_reviews"]:
                print(f"  stalled   {s['id']} {s['days_waiting']}d waiting for {', '.join(s['pending_roles'])}")
        elif c == "list":
            for r in sorted(eng.store.requests.values(), key=lambda x: x.id):
                if (args.state and r.state != args.state.upper()) or (args.tier and r.tier != args.tier.upper()):
                    continue
                print(f"{r.id}  {r.state:<9} {r.tier or '-':<8} {r.policy_id:<12} {r.scope}")
        elif c == "show":
            print(_show(eng._get(args.id)))
        elif c == "report":
            write_reports(eng, Path(args.out)); print(f"wrote {args.out}/register.md and dashboard.html")
        elif c == "emit":
            print(f"emitted {emit_all(eng, Path(args.out))} to {args.out}")
        elif c == "gate":
            res = gate(eng, json.loads(Path(args.findings).read_text()))
            for f in res["covered"]:
                print(f"PASS  {f['policy_id']:<12} {f['scope']}  (covered by {f['exception_id']})")
            for f in res["blocked"]:
                print(f"FAIL  {f['policy_id']:<12} {f['scope']}  (no active exception)")
            return 1 if res["blocked"] else 0
        elif c == "verify":
            ok, msg = eng.store.verify_audit(); print(msg); return 0 if ok else 2
        return 0
    except WorkflowError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
