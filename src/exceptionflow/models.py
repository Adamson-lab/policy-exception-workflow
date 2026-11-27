from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

STATES = ("DRAFT", "IN_REVIEW", "ACTIVE", "REJECTED", "WITHDRAWN", "EXPIRED", "REVOKED", "CLOSED")
TERMINAL = ("REJECTED", "WITHDRAWN", "EXPIRED", "REVOKED", "CLOSED")


@dataclass
class Approval:
    role: str
    approver: str
    decision: str  # "approve" | "reject"
    at: str
    comment: str = ""


@dataclass
class ExceptionRequest:
    id: str
    policy_id: str
    requester: str
    owner_manager: str
    cloud: str
    scope_type: str  # resource | resource_group | account | org
    scope: str
    environment: str  # prod | staging | dev | sandbox
    data_class: str  # public | internal | confidential | restricted
    internet_exposed: bool
    justification: str
    remediation_plan: str
    requested_days: int
    compensating_controls: List[str] = field(default_factory=list)
    ticket: Optional[str] = None
    state: str = "DRAFT"
    risk_score: Optional[int] = None
    tier: Optional[str] = None
    required_roles: List[str] = field(default_factory=list)
    approvals: List[Approval] = field(default_factory=list)
    created_at: str = ""
    submitted_at: Optional[str] = None
    activated_at: Optional[str] = None
    expires_at: Optional[str] = None
    closed_at: Optional[str] = None
    parent_id: Optional[str] = None
    renewal_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ExceptionRequest":
        d = dict(d)
        d["approvals"] = [Approval(**a) for a in d.get("approvals", [])]
        return cls(**d)

    def approved_roles(self) -> List[str]:
        return [a.role for a in self.approvals if a.decision == "approve"]

    def pending_roles(self) -> List[str]:
        done = set(self.approved_roles())
        return [r for r in self.required_roles if r not in done]
