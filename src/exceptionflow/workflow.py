"""The exception lifecycle engine: state machine, approval matrix, separation of duties."""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import risk
from .models import Approval, ExceptionRequest, TERMINAL
from .store import Store

CONFIG_DIR = Path(os.environ.get("EXCEPTIONFLOW_CONFIG", Path(__file__).resolve().parents[2] / "config"))

TRANSITIONS = {
    "DRAFT": {"IN_REVIEW", "WITHDRAWN"},
    "IN_REVIEW": {"ACTIVE", "REJECTED", "WITHDRAWN"},
    "ACTIVE": {"EXPIRED", "REVOKED", "CLOSED"},
    "EXPIRED": set(), "REVOKED": set(), "CLOSED": set(), "REJECTED": set(), "WITHDRAWN": set(),
}


class WorkflowError(Exception):
    """A rule of the exception process was violated."""


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def load_config(config_dir: Optional[Path] = None) -> Dict[str, Any]:
    d = Path(config_dir) if config_dir else CONFIG_DIR
    return {
        "policies": {p["id"]: p for p in json.loads((d / "policies.json").read_text())["policies"]},
        "matrix": json.loads((d / "approval_matrix.json").read_text()),
        "directory": json.loads((d / "directory.json").read_text())["people"],
    }


class Engine:
    def __init__(self, store: Store, config: Optional[Dict[str, Any]] = None,
                 clock: Optional[Callable[[], datetime]] = None):
        self.store = store
        self.cfg = config or load_config()
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    # ---- helpers --------------------------------------------------------
    @property
    def tiers(self) -> Dict[str, Any]:
        return self.cfg["matrix"]["tiers"]

    def _now(self) -> datetime:
        return self.clock()

    def _get(self, rid: str) -> ExceptionRequest:
        if rid not in self.store.requests:
            raise WorkflowError(f"unknown request {rid}")
        return self.store.requests[rid]

    def _move(self, req: ExceptionRequest, new_state: str) -> None:
        if new_state not in TRANSITIONS[req.state]:
            raise WorkflowError(f"illegal transition {req.state} -> {new_state}")
        req.state = new_state

    def _log(self, actor: str, action: str, req: Optional[ExceptionRequest], **details: Any) -> None:
        self.store.audit(iso(self._now()), actor, action, req.id if req else None, details)

    def _roles_of(self, person: str) -> List[str]:
        return self.cfg["directory"].get(person, [])

    # ---- lifecycle ------------------------------------------------------
    def create(self, actor: str, *, policy_id: str, owner_manager: str, cloud: str, scope_type: str,
               scope: str, environment: str, data_class: str, internet_exposed: bool,
               justification: str, remediation_plan: str, requested_days: int,
               compensating_controls: Optional[List[str]] = None, ticket: Optional[str] = None,
               parent_id: Optional[str] = None, renewal_count: int = 0) -> ExceptionRequest:
        pol = self.cfg["policies"].get(policy_id)
        if not pol:
            raise WorkflowError(f"unknown policy {policy_id}")
        if not pol["waivable"]:
            self._log(actor, "create_refused", None, policy_id=policy_id, reason="policy is not waivable")
            self.store.save()
            raise WorkflowError(f"{policy_id} is a non-waivable control: no exception can be requested")
        if pol["cloud"] not in ("all", cloud):
            raise WorkflowError(f"{policy_id} applies to {pol['cloud']}, not {cloud}")
        for name, val, allowed in (("environment", environment, risk.ENV), ("data_class", data_class, risk.DATA),
                                   ("scope_type", scope_type, risk.SCOPE)):
            if val not in allowed:
                raise WorkflowError(f"invalid {name} '{val}' (one of {', '.join(allowed)})")
        if requested_days < 1:
            raise WorkflowError("requested_days must be >= 1: open-ended exceptions are not permitted")
        if actor == owner_manager:
            raise WorkflowError("the owning manager must be someone other than the requester")
        now = self._now()
        req = ExceptionRequest(
            id=self.store.next_id(now.year), policy_id=policy_id, requester=actor, owner_manager=owner_manager,
            cloud=cloud, scope_type=scope_type, scope=scope, environment=environment, data_class=data_class,
            internet_exposed=internet_exposed, justification=justification, remediation_plan=remediation_plan,
            requested_days=requested_days, compensating_controls=list(compensating_controls or []),
            ticket=ticket, created_at=iso(now), parent_id=parent_id, renewal_count=renewal_count)
        self.store.requests[req.id] = req
        self._log(actor, "create", req, policy_id=policy_id, scope=scope)
        self.store.save()
        return req

    def submit(self, rid: str, actor: str) -> ExceptionRequest:
        req = self._get(rid)
        if actor != req.requester:
            raise WorkflowError("only the requester can submit")
        if req.state != "DRAFT":
            raise WorkflowError(f"cannot submit from state {req.state}")
        if len(req.justification.strip()) < 30:
            raise WorkflowError("justification must be at least 30 characters: say why, not just what")
        if not req.remediation_plan.strip():
            raise WorkflowError("a remediation plan is mandatory: exceptions are temporary by design")
        pol = self.cfg["policies"][req.policy_id]
        value, factors = risk.score(pol["severity"], req.environment, req.data_class, req.scope_type,
                                    req.internet_exposed)
        tier = risk.tier_for(value, self.tiers)
        tcfg = self.tiers[tier]
        if req.requested_days > tcfg["max_days"]:
            raise WorkflowError(f"{tier} tier allows at most {tcfg['max_days']} days "
                                f"(requested {req.requested_days}, score {value})")
        if tcfg["requires_compensating_controls"] and not req.compensating_controls:
            raise WorkflowError(f"{tier} tier requires at least one compensating control")
        if req.renewal_count > tcfg["max_renewals"]:
            raise WorkflowError(f"{tier} tier allows {tcfg['max_renewals']} renewal(s); "
                                f"remediate or escalate instead")
        req.risk_score, req.tier, req.required_roles = value, tier, list(tcfg["roles"])
        req.submitted_at = iso(self._now())
        self._move(req, "IN_REVIEW")
        self._log(actor, "submit", req, score=value, tier=tier, factors={k: round(v, 3) for k, v in factors.items()},
                  required_roles=req.required_roles)
        self.store.save()
        return req

    def decide(self, rid: str, actor: str, role: str, decision: str, comment: str = "") -> ExceptionRequest:
        req = self._get(rid)
        if req.state != "IN_REVIEW":
            raise WorkflowError(f"cannot decide on a request in state {req.state}")
        if decision not in ("approve", "reject"):
            raise WorkflowError("decision must be approve or reject")
        if role not in req.pending_roles():
            raise WorkflowError(f"role '{role}' is not awaiting a decision (pending: {', '.join(req.pending_roles())})")
        if actor == req.requester:
            raise WorkflowError("separation of duties: requesters cannot approve their own exception")
        eligible = (actor == req.owner_manager) if role == "owner_manager" else (role in self._roles_of(actor))
        if not eligible:
            raise WorkflowError(f"{actor} does not hold the '{role}' role for this request")
        if any(a.approver == actor for a in req.approvals):
            raise WorkflowError("one person cannot satisfy two approval steps on the same exception")
        if decision == "reject" and not comment.strip():
            raise WorkflowError("a rejection requires a comment")
        now = self._now()
        req.approvals.append(Approval(role=role, approver=actor, decision=decision, at=iso(now), comment=comment))
        self._log(actor, f"decision_{decision}", req, role=role, comment=comment)
        if decision == "reject":
            req.closed_at = iso(now)
            self._move(req, "REJECTED")
        elif not req.pending_roles():
            req.activated_at = iso(now)
            req.expires_at = iso(now + timedelta(days=req.requested_days))
            self._move(req, "ACTIVE")
            self._log("system", "activate", req, expires_at=req.expires_at)
            parent = self.store.requests.get(req.parent_id) if req.parent_id else None
            if parent and parent.state == "ACTIVE":
                self._move(parent, "CLOSED")
                parent.closed_at = iso(now)
                self._log("system", "superseded", parent, by=req.id)
        self.store.save()
        return req

    def withdraw(self, rid: str, actor: str) -> ExceptionRequest:
        req = self._get(rid)
        if actor != req.requester:
            raise WorkflowError("only the requester can withdraw")
        self._move(req, "WITHDRAWN")
        req.closed_at = iso(self._now())
        self._log(actor, "withdraw", req)
        self.store.save()
        return req

    def revoke(self, rid: str, actor: str, reason: str) -> ExceptionRequest:
        req = self._get(rid)
        if not set(self._roles_of(actor)) & set(self.cfg["matrix"]["revoke_roles"]):
            raise WorkflowError(f"{actor} is not permitted to revoke exceptions")
        if not reason.strip():
            raise WorkflowError("a revocation reason is required")
        self._move(req, "REVOKED")
        req.closed_at = iso(self._now())
        self._log(actor, "revoke", req, reason=reason)
        self.store.save()
        return req

    def close(self, rid: str, actor: str, evidence: str) -> ExceptionRequest:
        req = self._get(rid)
        allowed = actor == req.owner_manager or actor == req.requester or \
            bool(set(self._roles_of(actor)) & set(self.cfg["matrix"]["close_roles"]))
        if not allowed:
            raise WorkflowError(f"{actor} cannot close this exception")
        if not evidence.strip():
            raise WorkflowError("closing as remediated requires evidence (link, ticket or scan result)")
        self._move(req, "CLOSED")
        req.closed_at = iso(self._now())
        self._log(actor, "close_remediated", req, evidence=evidence)
        self.store.save()
        return req

    def renew(self, rid: str, actor: str, days: int, justification: str,
              remediation_plan: Optional[str] = None) -> ExceptionRequest:
        old = self._get(rid)
        if actor != old.requester:
            raise WorkflowError("only the original requester can open a renewal")
        if old.state == "EXPIRED":
            grace = timedelta(days=self.cfg["matrix"]["renewal_grace_days"])
            if self._now() - parse(old.expires_at) > grace:  # type: ignore[arg-type]
                raise WorkflowError("renewal grace period has passed; raise a new exception")
        elif old.state != "ACTIVE":
            raise WorkflowError(f"cannot renew an exception in state {old.state}")
        tcfg = self.tiers[old.tier]  # type: ignore[index]
        if old.renewal_count + 1 > tcfg["max_renewals"]:
            raise WorkflowError(f"{old.tier} tier allows {tcfg['max_renewals']} renewal(s); this exception has used them")
        new = self.create(actor, policy_id=old.policy_id, owner_manager=old.owner_manager, cloud=old.cloud,
                          scope_type=old.scope_type, scope=old.scope, environment=old.environment,
                          data_class=old.data_class, internet_exposed=old.internet_exposed,
                          justification=justification, remediation_plan=remediation_plan or old.remediation_plan,
                          requested_days=days, compensating_controls=old.compensating_controls,
                          ticket=old.ticket, parent_id=old.id, renewal_count=old.renewal_count + 1)
        self._log(actor, "renewal_opened", old, new_request=new.id)
        self.store.save()
        return new

    # ---- time-driven ----------------------------------------------------
    def sweep(self) -> List[str]:
        """Expire everything past its end date. Run on a schedule (cron / pipeline / Azure Function)."""
        now, expired = self._now(), []
        for req in self.store.requests.values():
            if req.state == "ACTIVE" and parse(req.expires_at) <= now:  # type: ignore[arg-type]
                self._move(req, "EXPIRED")
                req.closed_at = iso(now)
                self._log("system", "expire", req, expires_at=req.expires_at)
                expired.append(req.id)
        if expired:
            self.store.save()
        return expired

    def attention(self) -> Dict[str, List[Dict[str, Any]]]:
        """What a human needs to look at today: soon-to-expire grants and stalled reviews."""
        now, cfg = self._now(), self.cfg["matrix"]
        windows = sorted(cfg["expiry_warning_days"])
        expiring, stale = [], []
        for r in self.store.requests.values():
            if r.state == "ACTIVE":
                left = (parse(r.expires_at) - now).total_seconds() / 86400  # type: ignore[arg-type]
                for w in windows:
                    if left <= w:
                        expiring.append({"id": r.id, "days_left": round(left, 1), "window": w,
                                         "requester": r.requester, "policy_id": r.policy_id})
                        break
            elif r.state == "IN_REVIEW":
                waited = (now - parse(r.submitted_at)).days  # type: ignore[arg-type]
                if waited >= cfg["review_sla_days"]:
                    stale.append({"id": r.id, "days_waiting": waited, "pending_roles": r.pending_roles()})
        return {"expiring": sorted(expiring, key=lambda x: x["days_left"]), "stale_reviews": stale}
